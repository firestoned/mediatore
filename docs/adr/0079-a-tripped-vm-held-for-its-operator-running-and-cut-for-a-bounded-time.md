<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR-0079: A tripped VM held for its operator, running and cut, for a bounded time

**Status:** Accepted 2026-11-28; implemented 2026-11-28, off by default (`hold_secs: 0`), with
the departures in *As built*: `tripwires.quarantine` (`crates/mediatore/src/config.rs`),
`Tripped.contained`, `TrapsPolicy.quarantine` and `MAX_QUARANTINE_SECS`
(`crates/mediatore-proto/src/trip.rs`), the guest's frozen tmpfs (`sandboxfs::freeze`,
`supervise::teardown_held`, `Cleanup::KeepForQuarantine`), the hold, `status.quarantine` and
`Quarantined` (`crates/mediatore-claims/src/sandbox.rs`), the node entry withheld
(`crates/mediatore-claims/src/watch.rs`), the sweep held (`kubestore.rs`), and `sandbox get`
(`crates/mediatore-client/src/cli.rs`). Proven hermetically and on the build host (*As built*);
not on a booted VM. Amended 2026-12-04 (decision 2: the jail's `/tmp` on the claim's tmpfs, so
the hold keeps it) and 2026-12-29 (decision 2: no mount namespace for the guest's unit, so the
hold keeps the files at all). · **Date:** 2026-11-28

Answers [ADR-0069](0069-tripwires-on-the-vm-a-decoy-the-workload-takes-ends-its-sandbox.md)'s
open question 3 ("Quarantine, if a responder's need for a live VM proves real") and revisits the
alternative it rejected ("Quarantine (the VM kept frozen for inspection)"). Amends ADR-0069
decision 9 (after a trip the reconciler deletes the `VirtualMachineClaim` at once) and decision 7
(the teardown after a trip wipes the sandbox's filesystem). Builds on
[ADR-0034](0034-the-kubernetes-api-as-the-brokers-store.md) (the record on the `AgentSandbox`
and its retention sweep), [ADR-0039](0039-a-node-leaves-the-register-when-its-vm-is-gone.md)
(node entries), [ADR-0010](0010-no-inbound-to-sandboxes.md) (no inbound path to a sandbox) and
banlieue's claim contract. Changes no token shape and no SPIFFE ID. It adds a field to the
record and to the `AgentSandbox` status, a key to the broker's `tripwires` section and one to
`GET /v1/me`'s `traps`, and changes what a trip leaves behind, so the full ADD cycle and a
threat-model pass apply when it is accepted.

## Context

What a trip under `enforce` does today, from the code:

1. On the VM (`decide`, `crates/mediatore-guest/src/trip.rs`): the sandbox uid's table is
   replaced by a drop of everything that uid sends (`drop_all_ruleset`), then the supervision
   kills the jail and every process of the sandbox user (`kill_sandbox_processes`,
   `crates/mediatore-guest/src/supervise.rs`). Measured on the build host: the cut 54 ms after
   the verdict, every process of the uid gone about 250 ms after it.
2. The guest reports on `POST /v1/me/trip` and waits at most `REPORT_WAIT` (120 s) for the
   acknowledgement, then tears down: `teardown_after(.., tripped = true)` keeps the cut table
   and the sandbox user, **unmounts the claim's tmpfs and removes `work`, `layers`, `rootfs`,
   `egress` and `home`** (`crates/mediatore-guest/src/supervise.rs`).
3. The broker (`end_claim`, `crates/mediatore-api/src/trip.rs`) writes `tripped` on the record
   by compare-and-set and releases the claim: the claim's entry is retracted and the record
   revoked (`Reconciler::release`, `crates/mediatore-claims/src/lib.rs`). From then on the
   claim's token is refused, `GET /v1/me` is `404 no_claim` for the node, and a gateway refuses
   the claim's egress.
4. The reconciler (`fail_tripped`, `crates/mediatore-claims/src/sandbox.rs`) deletes the
   `VirtualMachineClaim` and marks the sandbox `Failed` with `Tripped=True`. banlieue's claim
   contract (`banlieue-api` v0.6.0, `virtualmachineclaim.rs`): "Bound once, ever. The member it
   binds is never handed to another subject, never returned to the warm set, and never reused.
   Release is always destruction"; "Deleting the claim destroys the VM"; "`ttlSeconds` is a hard
   deadline [...] At expiry the member is deleted whether or not the consumer is finished".
5. What remains: the audit lines (`trip reported`, `claim ended by a trip`), the record's
   `tripped` and `status.tripwires` on the `AgentSandbox` until the retention sweep deletes it
   (`store.retention_secs` after the release), and the workload's output the broker took (for
   60 s after the trip, `LOGS_AFTER_A_TRIP`).

Three facts shape any quarantine:

- **Everything of the claim is in RAM.** The sandbox filesystem is a tmpfs per claim
  ([the sandbox filesystem](0021-sandbox-filesystem-tmpfs-and-rootfs-from-the-registry.md),
  `crates/mediatore-guest/src/sandboxfs.rs`): the unpacked rootfs, `/work`, the home with the
  bait files, the egress proxy's state. The member's disk is the VM image (Kairos,
  [the sandbox VM image](0023-sandbox-vm-image-kairos-derivative.md)) and the guest's journal. So a VM
  **stopped with its disk keeps nothing a responder wants**: a power-off destroys the tmpfs.
- **The guest wipes the tmpfs itself** (step 2), within about two minutes of the trip. A VM kept
  past that holds nothing either, whatever banlieue does.
- **mediatore cannot keep a VM past its claim's deadline.** The deadline is banlieue's, counted
  from binding, and the broker's RBAC on `virtualmachineclaims` is `get`, `list`, `watch`,
  `create` and `delete` (`deploy/base/rbac.yaml`): it can delete a claim early, never extend one.
  It has no verb on a `VirtualMachine`'s power state (`get`, `list`, `watch` only).

And a fact about the trips themselves: [the tripwires beyond the sandbox](0070-tripwires-beyond-the-sandbox-a-request-no-honest-build-makes.md)'s claim-scoped `protocol` classes at `trip` end
a claim through the same `end_claim`, decided by the broker. The guest is not told: its jail is
not cut and its workload is not killed on the VM. Today the VM's destruction is what stops that
workload. A quarantine that kept such a VM would keep a live workload.

## Decision

1. **Off by default, the operator's setting alone.** `tripwires.quarantine.hold_secs` in the
   broker's configuration (`TripwiresSection`, `crates/mediatore/src/config.rs`), default `0`
   (off). A value above `MAX_QUARANTINE_SECS` (14 400, four hours, a constant in
   `crates/mediatore-proto/src/trip.rs`) refuses the broker at start, as does any value while
   `policy.traps` is `off` other than `0` (it would do nothing, and a setting that does nothing
   silently is a trap for the operator). It is not in the sandbox's spec, the policy bundle or
   any `SandboxAudience`: no tenant can turn it on, off, or lengthen it.
   `tripwires.quarantine.max_held` (default `2`, at most `16`) bounds how many VMs are held at
   once by this broker (decision 6).

2. **What is held: the VM, powered, the sandbox uid cut and dead, its tmpfs kept read-only.**
   The recommendation is **running, network-cut**, not "stopped with its disk": the disk holds
   only the image, and everything the workload touched is on the claim's tmpfs, in RAM. On the
   VM nothing of containment changes: the cut first, the kill after, as today. What changes is
   the teardown after a trip, when the claim was handed `traps.quarantine: true` in `GET /v1/me`
   (a new optional field of `TrapsPolicy`, `crates/mediatore-proto/src/trip.rs`; an older guest
   ignores it): `teardown_after` keeps the tmpfs mounted and remounts it `ro,nosuid,nodev,noexec`
   (`sandboxfs::freeze`, new, `crates/mediatore-guest/src/sandboxfs.rs`), keeps the cut table and
   the sandbox user as today, and removes nothing. A new `Cleanup::KeepForQuarantine`
   (`crates/mediatore-guest/src/supervise.rs`) carries it. The guest then stays up and logs one
   line at `warn` naming the claim UID and that the VM is held; it starts nothing. When the VM
   is destroyed the tmpfs goes with it.

   *Amended 2026-12-04: "its tmpfs" now includes the jail's `/tmp`. Until this date `/tmp` was
   `nsjail`'s own `--tmpfsmount`, a tmpfs of 4 MiB (nsjail's fixed `size=4194304`) mounted in
   the jail's mount namespace alone: the kill at the trip took that namespace and everything
   the workload had written to `/tmp` with it, so a held VM kept `/work`, the home and the
   rootfs but none of `/tmp` (seen live: the files a workload staged in `/tmp` before taking a
   decoy were gone, the held `rootfs/tmp` empty). The guest now makes `tmp/` on the claim's
   tmpfs beside `work/` (`sandboxfs::prepare`, `Layout::tmp`: the sandbox user's, mode 0700)
   and binds it at `/tmp` (`JailSpec::to_args`, `crates/mediatore-guest/src/jail.rs`), in
   every mode, tripwire or not, so `sandboxfs::freeze` keeps it read-only and `noexec` with
   the rest and the teardown removes it with the rest (`sandboxfs::WIPED_DIRS`). What changes
   for the workload: `/tmp` shares the claim's size bound (`--sandbox-size`) with `/work`
   instead of a fixed 4 MiB, which a `git clone` into `/tmp` overran; it is `nosuid,nodev` as
   `/work` is (the bind carries the claim tmpfs's flags), executable as `/work` is, and Landlock
   still grants it as one of the three writable directories; and like `/work` it now lasts
   across restarts of the workload within the claim, where the old tmpfs was fresh at every
   start. Nothing the sandbox uid can write on the VM is added: the directory is under the
   root-owned sandbox root (0711), reachable only through the jail's bind and by the proxy of
   the same uid. The jail's home was already on the claim's tmpfs under an armed tripwire, the
   only case a hold follows; since the same day it is there under `off` too
   ([the VM tripwires](0069-tripwires-on-the-vm-a-decoy-the-workload-takes-ends-its-sandbox.md)
   decision 2, amended 2026-12-04).*

   *Amended 2026-12-29: the tmpfs and its freeze live in the VM's own mount table, so the guest's
   unit never takes a mount namespace of its own. From 2026-12-12 (ADR-0101's hardening of
   `image/systemd/mediatore-guest.service`) to this date the unit set `ProtectKernelModules=`
   and `ProtectKernelLogs=`. Each gives a unit a private mount namespace, so the guest's mount
   of the claim's tmpfs and the remount above existed only there and went when the guest exited
   after the teardown. It does exit then: "starts nothing more" means the process ends. A held
   VM kept the cut, the user and the power, but none of the files: `/run/mediatore-sandbox` was
   an empty directory (found on a held v0.6.5 member's console, 2026-12-28). The two settings
   are gone. Their seccomp half is `SystemCallFilter=~@module syslog` with
   `SystemCallErrorNumber=EPERM` (a refused call, not a SIGSYS kill, so the jail's own policy,
   ADR-0051, still decides how a workload's denied call ends), and their capability half was
   already the bounding set (no `SYS_MODULE`, no `SYSLOG`). `image/check.sh` refuses every unit
   setting that makes such a namespace (`Protect*` beyond the clock, `Private*`, the `*Paths=`
   lists, `MountFlags=`, a root of its own). What the two settings did with the mount
   namespace, hiding `/proc/kmsg`, `/dev/kmsg` and `/usr/lib/modules`, is covered without it: the
   kernel refuses both kernel-log files to a reader without `CAP_SYSLOG` under
   `kernel.dmesg_restrict = 1`, which the guest image sets (`image/sysctl/99-mediatore.conf`,
   pinned by `image/check.sh`), so the unit's reads of them fail with EPERM (checked under the
   unit's bounding set and filter on systemd 257, 2026-12-29). Only the listing of
   `/usr/lib/modules` stays visible to the guest, the trusted side; and the jail never had any
   of these paths (its devices are bound one by one, and its `/proc` is its own,
   [ADR-0036](0036-proc-inside-the-jail-the-workloads-own-processes-only.md)).
   The normal teardown is unchanged, because it unmounts the proxy's tmpfs and the claim's
   itself. Proven live on 2026-12-29 on a Cloud Hypervisor member built from `main` with #304: after
   a trip and the guest's exit, the host's mount table still had the claim's tmpfs at
   `/run/mediatore-sandbox`, `ro,nosuid,nodev,noexec`, with the workload's files in `/work`,
   `/tmp` and `/dev/shm` and its shared-memory segment, until the hold ended.*

3. **Only a trip the VM contained is held.** The broker sets the hold only when the record's
   `tripped` came from a node's `POST /v1/me/trip`, its first event is of kind `port`, `route`,
   `credential` or `denied`, and that event carried `containment_ms` (the guest's `nft` cut
   succeeded; a cut that failed reports none, `cut` in `trip.rs`). `end_claim` puts
   `contained: true` on the `Tripped` it writes (a new field of `Tripped`,
   `crates/mediatore-proto/src/trip.rs`; absent reads as `false`). A `protocol` or `segment`
   trip, a trip whose cut was not confirmed, and a record that could not be written are never
   held: the VM is destroyed at once as today, since destruction is the only thing that stops a
   workload the VM did not stop itself.

4. **Containment and the claim's end never wait on the hold.** `end_claim` is unchanged in
   order: `tripped`, then the release (entry retracted, record revoked), then the fold. From
   that moment the claim SVID cannot be renewed (its current one lives at most
   `MAX_CLAIM_SVID_TTL`, fifteen minutes, and the broker refuses it anyway), its token is
   refused at `POST /v1/token`, `GET /v1/me` is `404 no_claim`, and a gateway refuses the
   tunnels it asks for. The hold is decided after all of that, by the reconciler, and only
   delays the deletion of the `VirtualMachineClaim`.

   *Amended 2026-12-11: the comparison "exactly as for a destroyed VM" is withdrawn; the
   gateway's answer is the authorizer's decision for a tunnel (TB-13 in the threat model).*

5. **The reconciler holds the claim, then deletes it.** In `fail_tripped`
   (`crates/mediatore-claims/src/sandbox.rs`), when the hold is on, `tripped.contained` is
   true, and fewer than `max_held` sandboxes are held, the reconciler writes
   `status.quarantine: {since, until}` on the `AgentSandbox` (a new status field,
   `QuarantineStatus`, both served versions, written with the rest of the status by the
   broker's ServiceAccount, which alone may write the status:
   `deploy/base/admission/agentsandbox-status.yaml`), sets the condition `Quarantined=True` with
   the `until` time, and requeues at `until` without deleting the claim. `until` is the earlier
   of `tripped.recorded_at + hold_secs` and the claim's banlieue deadline (bound time plus
   `ttlSeconds`): mediatore never extends a claim, so a trip near the end of a claim's lifetime
   gets a short hold or none. At `until` the reconciler deletes the claim as it does today, and
   banlieue destroys the VM. The status write and the delete are each logged at `warn` with the
   claim UID, the sandbox, `since` and `until` (`quarantine started`, `quarantine ended`).
   A `status.quarantine` this build cannot read is read as absent and the claim is deleted:
   an unreadable hold fails towards destruction.

   *Amended 2026-12-04: the hold is decided and ended from the `AgentSandbox` as the API server
   holds it (`ClaimsApi::get_sandbox`, the broker's existing `get` verb; `Watcher::as_written`,
   `crates/mediatore-claims/src/sandbox.rs`), read in `fail_tripped` and in the finalizer when the
   hold is on or the copy names one, never from the controller's cache alone. The cache can be one
   write behind the reconciler's own: a pass handed the copy from before the hold was written
   decided a second one and rewrote `since` (seen on a live run, the two writes 100 to 360 ms apart), and
   passes handed a copy still saying `Quarantined=True` logged `quarantine ended` two or three
   times per hold. Now `since` and `until` are written once and never rewritten, `quarantine
   started` is logged by the pass that wrote the hold, and `quarantine ended` by the pass whose
   status write turned `Quarantined` from `True` to `False`. A hold ended before its `until`, by
   the operator deleting the `VirtualMachineClaim` (decision 7), now says `Quarantined=False`
   (`Released`) at once, where it said `True` until `until`, and it no longer counts against
   `max_held` (decision 6): the count takes a hold whose `until` is ahead and whose
   `Quarantined` is not `False`, so a hold ended early, which keeps its `until` as history,
   frees its slot at once. On v0.5.4 it held the slot until its `until`.*

6. **At most `max_held` at once; past it, destruction.** The count is the reconciler's own
   (it runs on the replica holding the Lease): sandboxes in its reflector with
   `status.quarantine.until` in the future. A trip that finds the count full is destroyed as
   today, logged at `warn` (`quarantine refused: max_held reached`). So a tenant who trips
   deliberately, claim after claim, can hold at most `max_held` pool members, never a pool.

7. **The owner cannot shorten the hold; only the operator can.** Deleting the `AgentSandbox`
   (the owner's RBAC, or `DELETE /v1/claims/{name}`) sets its deletion timestamp, and
   `finalize_sandbox` (`crates/mediatore-claims/src/sandbox.rs`) does not delete a held claim
   before `until`: it requeues, the sandbox stays `Terminating` with `Quarantined=True`, and the
   finalizer holds the owned claim from garbage collection (`blockOwnerDeletion`, `claim_for`).
   The retention sweep's deletion is held the same way. The operator ends a hold early by
   deleting the `VirtualMachineClaim` (banlieue's RBAC, which tenants should not hold: see
   Consequences); the reconciler then finds the claim gone and finishes as `fail_tripped` does.
   No annotation, route or CLI verb ends or extends a hold.

   *Amended 2026-11-30: the retention sweep also leaves a held sandbox alone for
   `HOLD_END_GRACE` (60 s) after `until` (`KubeStore::sweep`,
   `crates/mediatore-claims/src/kubestore.rs`). The reconciler wakes at `until`, deletes the
   claim and logs `quarantine ended`; a sweep that landed in the same second took the claim
   first, by its owner reference, and the operator was never told (seen in CI's kind tier).
   The hold itself ends at `until` as before: only the sandbox and its record stay up to a
   minute longer.*

8. **No new way into the VM.** The image gains no login, no `sshd`, no listener, no inbound
   rule ([no inbound to sandboxes](0010-no-inbound-to-sandboxes.md)); the broker gains no route that reaches a
   VM. Inspection is with the access the operator already has at the host: the provider's
   console and the hypervisor's own tools (a memory dump, a snapshot) where the provider has
   them. Nothing about that access is mediatore's, and this ADR documents it for the runbook,
   no more. The workload's identity is gone (decision 4), and the node's goes too:

9. **The held VM loses its node identity.** Once `LOGS_AFTER_A_TRIP` (60 s) has passed after
   `tripped.recorded_at`, the watcher retracts the member's node entry and declares none for it
   again while its claim's sandbox carries `status.quarantine` (`crates/mediatore-claims/src/watch.rs`,
   beside the node-entry declaration; `nodegc.rs` keeps its node record until the VM is gone, as
   [the node collection](0039-a-node-leaves-the-register-when-its-vm-is-gone.md) says). The node SVID the guest holds then expires at its lifetime (the SPIRE
   server's default for a node entry, since the entry sets none) and cannot be renewed. A held
   VM's root, honest or not, then has no identity the broker, the relay or a gateway accepts.
   banlieue never binds the member again ("Bound once, ever"), so no claim can reach it.

10. **What the owner sees.** `mediatore sandbox get` and `GET /v1/claims/{name}` show
    `quarantined until <time>` after the trip line (`crates/mediatore-client/src/cli.rs`), and
    the docs say plainly that the operator holds the VM, and with it the workload's files, until
    then. The owner's data is held longer than they asked; they are told.


*Amended 2026-12-12 by [ADR-0102](0102-a-released-claims-established-tunnels-are-ended-at-the-gateway.md)
decision 2: in an environment with gateways, decision 3's condition also requires a gateway's
confirmation that the claim's established tunnels are cut (`tripped.gateway_cut`), waited for
at most 30 seconds after the trip is recorded (`GATEWAY_CUT_WAIT`); with none, no hold and
the claim is deleted. A sandbox deleted while that wait runs is not held.*

## Security analysis

| Boundary | Threat | STRIDE | Control |
| --- | --- | --- | --- |
| TB-12 / TB-7 | A held VM's workload goes on acting (a second process, a timer) | T/I/E | Decision 2: nothing of the containment changes; the cut and the kill of every process of the uid come first, the user kept, the tmpfs remounted `noexec` and read-only. Decision 3: a trip the VM did not contain is never held |
| TB-7 / TB-14 | A process that escaped to root before the trip uses the held VM ([the tripwires beyond the sandbox](0070-tripwires-beyond-the-sandbox-a-request-no-honest-build-makes.md)'s actor) | E/I | Root's host table is unchanged (only the broker, the relay and the registry); decision 9 takes the node identity away after 60 s; decision 6 bounds how many such VMs exist; the hold is at most four hours and never past the claim's deadline. The residue is a new accepted risk: a compromised root keeps a VM, its CPU and its host-table reach, for the hold |
| TB-6 | A held VM's guest, or a root impersonating it, calls the node routes | S/E | `claim_of_node_peer` already answers `404 no_claim` for a tripped record; decision 9 removes the identity itself; banlieue never rebinds the member |
| TB-2 | The owner (who may be the attacker) deletes the sandbox to destroy the evidence | T/R | Decision 7: the finalizer holds the claim until `until`; only the operator's delete of the `VirtualMachineClaim` ends it |
| TB-2 | Deliberate trips hold pool members until the pool is full | D | Decision 6 (`max_held`); a held member counts against the pool's `maxReplicas` (banlieue: "Hard ceiling on members of any phase, claimed ones included") |
| TB-2 | A tenant turns quarantine on, or lengthens it, for its own sandbox | E | Decision 1: the broker's configuration only; the status is written by the broker's ServiceAccount alone |
| TB-9 | The hold leaves the workload's files (route data, the owner's repository, the bait) on a live VM longer | I | Read-only and `noexec`; bounded by decision 1 and the claim's deadline; operator access only (decision 8); the owner told (decision 10). The bait is valid nowhere |
| TB-6 | A hold that is never released (a reconciler that stops) | D | banlieue's `ttlSeconds` destroys the member at the claim's deadline whatever mediatore does |

## Consequences

- With the hold off, nothing changes, byte for byte: the guest is handed no `quarantine`, the
  teardown wipes as before, the reconciler deletes at once.
- With it on, a responder has a powered VM whose sandbox filesystem is as the workload left it,
  read-only, for at most `hold_secs` and never past the claim's deadline.
- One more VM per held trip, for the hold, counted in its pool. A pool sized at
  `warmReplicas` plus expected claims with no headroom loses that much capacity.
- Tenants must hold no `delete` on `virtualmachineclaims` in their namespaces, or the owner can
  end a hold (and today can already destroy a running claim's VM behind mediatore). The
  deploying guide is to say so.
- The record gains `tripped.contained`; the status gains `quarantine` and the condition
  `Quarantined`; `GET /v1/me`'s `traps` gains `quarantine`. The CRD schema changes in both
  served versions. A CRD not yet upgraded prunes `status.quarantine`, which this build reads as
  no hold and deletes the claim: the upgrade order is the CRDs, then the broker.
- The rollout order of [the VM tripwires](0069-tripwires-on-the-vm-a-decoy-the-workload-takes-ends-its-sandbox.md) holds (guests first): an older guest wipes the tmpfs whatever
  the broker says, and a hold of such a VM keeps nothing.
- The threat-model pass adds a component behaviour (the guest's frozen tmpfs), an asset (the
  held VM and its contents), rows under TB-2, TB-6, TB-7, TB-9, TB-12 and TB-14, and an
  accepted risk (a compromised root kept running for the hold).

## Alternatives rejected

- **Stopped with its disk** (banlieue's `PoweredOff`): the disk is the image; the claim's
  files are on a tmpfs that a power-off destroys. It would keep the journal and nothing else.
  Also not mediatore's to do: its RBAC has no write on `VirtualMachine`.
- **Suspended** (banlieue's `Suspended`, the RAM kept by the hypervisor): the best evidence of
  all and no running code, but mediatore cannot set it (no verb on `VirtualMachine`, and a pool
  owns its members' spec), and whether each provider implements it for a claimed member is
  banlieue's to state. Revisit when banlieue exposes a hold or a suspend on a claim.
- **A disk or memory snapshot taken by mediatore**: needs a provider API mediatore does not
  call, and a store for the snapshot whose readers would be a new population.
- **The guest copies the tmpfs to the broker**: the bait, the owner's files and anything the
  workload wrote would leave the VM to a new store; [the VM tripwires](0069-tripwires-on-the-vm-a-decoy-the-workload-takes-ends-its-sandbox.md) keeps every draw on the VM.
- **Freezing the jail instead of killing it** (cgroup freezer): [the VM tripwires](0069-tripwires-on-the-vm-a-decoy-the-workload-takes-ends-its-sandbox.md) decision 7 rejected
  it, and nothing here needs a process alive: the files are what is kept.
- **A hold set per sandbox or per policy**: a tenant could set or avoid it.
- **Extending the claim's deadline for the hold**: not possible through banlieue's API, and a
  hold that can outlive its claim's stated lifetime is a hold that can be stretched.

## What must be proven

- Hermetic (`make check`): the configuration's refusals
  (`quarantine_above_the_hard_bound_or_under_off_refuses_the_broker`); `end_claim` writes
  `contained` only for a contained VM kind with `containment_ms`
  (`a_protocol_trip_or_an_unconfirmed_cut_is_never_marked_contained`); the reconciler holds then
  deletes (`a_contained_trip_holds_the_claim_until_the_hold_then_deletes_it`), never past the
  claim's deadline (`the_hold_ends_at_the_claims_deadline_when_that_comes_first`), refuses past
  `max_held` (`a_trip_past_max_held_is_destroyed_at_once`), holds through the owner's delete and
  the retention sweep (`deleting_a_held_sandbox_waits_for_the_hold`), and deletes on an
  unreadable hold (`an_unreadable_quarantine_status_deletes_the_claim`); the guest's teardown
  keeps and freezes the tmpfs only when told (`teardown_after_a_trip_keeps_the_tmpfs_read_only_under_quarantine`,
  `teardown_without_quarantine_is_unchanged_byte_for_byte`); the watcher withholds the node
  entry of a held member after the grace (`a_held_member_gets_no_node_entry_after_the_logs_grace`).
- e2e (`crates/mediatore/tests/e2e_sandbox.rs`): a tripped claim's record is released and its
  token refused at once while the claim object stays; `status.quarantine` and `Quarantined` shown.
- kind (`make kind-e2e-sandbox`): the status field and condition in both served versions; a
  held sandbox whose owner deletes it stays `Terminating` until `until`; the claim deleted then.
- Live, on the build host (`crates/mediatore/tests/jail_exec_live.rs`): after a trip under
  quarantine no process of the uid remains, the tmpfs is mounted read-only and `noexec`, and the
  uid still sends nothing.
- Live on the homelab, before `hold_secs` is set anywhere: a tripped pool VM held, its node
  entry gone after the grace, the operator reading the frozen tmpfs from the host's console, the
  VM destroyed at `until`, the pool refilled.

## Open questions

1. **Is the need real?** [the VM tripwires](0069-tripwires-on-the-vm-a-decoy-the-workload-takes-ends-its-sandbox.md) asked for quarantine only "if a responder's need for a live VM
   proves real". Recommendation: accept this ADR as the design and build it only when an
   operator asks for it after a real `enforce` trip; until then the audit lines and the status
   are the record.
   *Answered 2026-11-28 by the maintainer's acceptance: built now, off by default; no deployment
   sets `hold_secs` until the homelab proof of *What must be proven* has run.*
2. **`hold_secs` hard bound.** Recommendation: four hours, the length of a working session for
   a responder; anything longer is a forensic image, which is the hypervisor's job.
   *Answered 2026-11-28 by the maintainer's acceptance: four hours (`MAX_QUARANTINE_SECS`).*
3. **Should the guest write a manifest of the frozen tmpfs** (paths, sizes, SHA-256, no
   content) to its journal at the start of a hold, so the operator knows what is there before
   opening the console? Recommendation: not now. It adds a walk of a workload-built tree as
   root; revisit with the first real responder's request.
   *Answered 2026-11-28 by the maintainer's acceptance: not now; no walk of the tree is built.*
4. **Suspend instead of running.** Recommendation: ask banlieue for a claim-level suspend (RAM
   kept, no CPU) and switch to it when available; until then, running and cut.
   *Answered 2026-11-28 by the maintainer's acceptance: running and cut until banlieue exposes a
   claim-level suspend; asking banlieue for one is a follow-up, not part of this build.*
5. **`max_held` per subject as well as per broker.** Recommendation: per broker only; a subject
   that trips repeatedly is a finding for the operator, who already reads the audit lines.
   *Answered 2026-11-28 by the maintainer's acceptance: per broker only.*

## As built

Built 2026-11-28 as decided, with these readings and departures, each the maintainer's to
overturn:

- **Decision 1.** `tripwires.quarantine: { hold_secs, max_held }` in `TripwiresSection`
  (`QuarantineSection`, `crates/mediatore/src/config.rs`); unknown keys refused. `hold_secs` above
  `MAX_QUARANTINE_SECS` (14 400), any `hold_secs` but `0` under `policy.traps: off`, and `max_held`
  outside `1..=16` (`MAX_QUARANTINE_HELD`) refuse the start, each naming its key. Under `shadow`
  the setting is accepted: nothing trips, so nothing is held, and the start logs the hold at
  `warn` whenever it is on.
- **Decision 2.** The teardown is a new `supervise::teardown_held(root, user, tripped,
  quarantine)`; `teardown_after` is that with `quarantine` false and so unchanged for its
  callers. `Cleanup::KeepForQuarantine` keeps the cut, the user and the files;
  `sandboxfs::freeze` remounts the root `remount,ro,nosuid,nodev,noexec` and checks the mount
  table says `ro`, `nosuid`, `nodev` and `noexec`. A remount that fails is logged at `error` and
  the tree is wiped as without the hold: nothing writable or executable is kept. A process of
  the uid that survived the kill is logged at `error` and the files are frozen under it. The guest is told by `traps.quarantine: true` in `GET /v1/me`
  (`Tripwires::quarantine`, `crates/mediatore-api/src/tripwires.rs`), set when `hold_secs` is
  above zero; it cannot know whether the broker will hold (a full `max_held`, a cut not
  confirmed), so it keeps the files on every trip under the hold, and a VM not held is destroyed
  with them. After its `warn` line the guest returns as it does after any trip: the unit is
  `Restart=on-failure`, so nothing starts it again, and the VM, not the guest process, is what
  stays up.
- **Decision 3.** `Tripped::of`, the record of a node's own report, sets `contained` from
  `Tripped::contained_by_the_vm` (a `port`, `route`, `credential` or `denied` event with
  `containment_ms`), whether or not the hold is on: the record says what happened. The
  broker's `protocol` trips (`classify.rs`) write `contained: false`. `false` is not
  serialised, so a record without a contained trip is byte for byte what it was.
- **Decision 5.** The decision is `Watcher::held` (`crates/mediatore-claims/src/sandbox.rs`),
  after the release, in `fail_tripped` and in the finalizer. The deadline is the claim's
  `status.expiresAt`, else `status.boundAt` plus `spec.ttlSeconds` (`claim_deadline`); a claim
  that states neither is not held. A hold whose `until` is not after now is not decided. The
  status write of a new hold and the count are one step under `quarantine_lock`. `since` is when
  the reconciler decided. `Quarantined` is `True` (reason `Held`, the `until` in the message)
  while held and `False` (reason `Released`) after; `status.quarantine` stays as history. The
  pass requeues at the earlier of `until` and the end of the node-entry grace, plus a second.
  Unreadable: `status.quarantine` that does not parse reads as absent, and `Quarantined=True`
  with no readable `status.quarantine` (a newer build's value, an older CRD's prune) deletes the
  claim. A hold already on the status stands until its `until` even if the broker was restarted
  with the hold off, but only one the reconciler could have written: a `status.quarantine` that
  begins after now or ends more than four hours after it begins is not honoured, by the
  decision or by the sweep (`QuarantineStatus::is_bounded`), so a principal who can write the
  status (A-11) cannot use it to keep a VM or an ended sandbox longer than a hold would.
- **Decision 6, departure.** The count is not the reflector's cache: it is a listing of every
  `AgentSandbox` through the API (`ClaimsApi::list_sandboxes`, the broker's existing `list`
  verb), taken only when a contained trip asks for a hold, under the lock. A listing that fails
  holds nothing. The cache could miss a hold written a moment earlier on the same replica; the
  listing cannot.
- **Decision 7.** The finalizer applies the same decision (`held_through_deletion`), so an owner's
  delete that comes before the reconciler's trip pass is held as well. The retention sweep
  (`KubeStore::sweep`) skips a sandbox whose `status.quarantine.until` is in the future.
- **Decision 9.** `Watcher::withhold_node_entry` (`crates/mediatore-claims/src/watch.rs`): once
  `HELD_NODE_GRACE` (60 s, held equal to `LOGS_AFTER_A_TRIP` by a test in `config.rs`) has passed
  since `tripped.recorded_at`, the node entry of the node the record names is deleted and its
  key kept in a set this process never declares again. The set is in memory: after a broker
  restart the machine controller may declare the entry again until the held sandbox's first
  pass, which retracts it. That window is seconds, the node SVID it could mint lives its own
  lifetime, and the record behind it is released, so the node routes answer `404 no_claim`.
- **Decision 10.** `ClaimResponse.quarantined_until` (from `status.quarantine.until`), and a
  `quarantined_until=<time>` line after the trip line of `sandbox get`.
- **Not changed:** no route, no listener, no inbound rule, no new RBAC verb, no token shape, no
  SPIFFE ID. The CRD gains `status.quarantine` in both served versions (`make crds`).

Proven 2026-11-28 on the build host: `cargo fmt`, `cargo deny` and the whole test suite green, and clippy clean in every file this ADR touched (the tree's `make check` then still failed on two lints in [the trip attribution](0081-a-trip-names-the-executable-that-took-the-bait.md)'s work in progress);
the hermetic tests named under *What must be proven*, plus
`only_a_contained_trip_with_the_hold_on_is_held`; the e2e
`a_contained_trip_under_quarantine_ends_the_claim_at_once_and_keeps_its_vm`
(`crates/mediatore/tests/e2e_sandbox.rs`); live on the build host in a throwaway namespace
(`teardown_after_a_trip_keeps_the_tmpfs_read_only_under_quarantine`,
`crates/mediatore/tests/jail_exec_live.rs`, with the eleven other tripwire live tests, 12 of 12
PASS: the tmpfs mounted `ro,nosuid,nodev,noexec`, the workload's file kept, no process of the
uid, the cut loaded), and `make kind-e2e-sandbox` and `make kind-e2e-watcher` PASS. The kind tier (`dev/kind/sandbox-e2e.sh`) proves
`status.quarantine` in both served versions, a hold written as the reconciler writes it kept
through the owner's delete and the retention sweep, and the claim deleted at `until`. It does
not prove the reconciler's own decision against a real API server: no banlieue controller binds
a claim in kind, so no deadline exists, and turning the hold on needs `policy.traps`, which
needs a `policy` section the tier's broker does not have. Not proven: anything on a booted VM
(the last item of *What must be proven*).
