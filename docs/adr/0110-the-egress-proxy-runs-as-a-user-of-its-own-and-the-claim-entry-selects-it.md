<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR-0110: The egress proxy runs as a user of its own, and the claim entry selects it

**Status:** Accepted, implemented 2026-12-19 · **Date:** 2026-12-19 · **Amends:** [ADR-0006](0006-registration-entries-as-clusterstaticentry.md) (the claim entry's selector), [ADR-0020](0020-jail-network-nftables-keyed-by-sandbox-uid.md) (the table's uid), [ADR-0025](0025-phantom-token-egress-proxy.md) decision 1 (who the proxy runs as), [ADR-0069](0069-tripwires-on-the-vm-a-decoy-the-workload-takes-ends-its-sandbox.md) decisions 7 and 10 (the trap socket's peer, the cut, the `denied` sets) · **Depends on:** [ADR-0101](0101-the-sandbox-username-carries-96-bits-of-the-subject-hash.md)

## Context

[The egress proxy](0025-phantom-token-egress-proxy.md) is the one holder of a claim's downstream
tokens. The guest starts it outside the jail as the sandbox user, `sb-<24 hex>`
(`crates/mediatore-guest/src/egress.rs`, `spawn`), the same uid the jailed workload runs as. That
uid is also:

- the claim entry's only selector, `unix:user:sb-<24 hex>`
  ([ADR-0006](0006-registration-entries-as-clusterstaticentry.md),
  `crates/mediatore-spire/src/kube.rs`), so any process of the uid can ask the SPIRE agent's
  socket for the claim SVID;
- the owner of the proxy's inputs in the claim's `egress/` directory (the routes, the gateways, the
  phantom: 0400, `write_files`);
- the uid the claim's nftables table keys on ([ADR-0020](0020-jail-network-nftables-keyed-by-sandbox-uid.md),
  `crates/mediatore-guest/src/net.rs`): the uid may reach the broker through the control relay,
  the gateways' data port, the inject port and the proxy's loopback port, because the proxy needs
  the first three and the workload the last;
- the one peer the trap socket admits ([ADR-0069](0069-tripwires-on-the-vm-a-decoy-the-workload-takes-ends-its-sandbox.md)
  decision 7, threat model R-92).

So the jail is the only thing between the workload and everything the proxy holds. The threat
model accepted that (R-16), resting on the jail's PID namespace, its `/proc` subset
([ADR-0036](0036-proc-inside-the-jail-the-workloads-own-processes-only.md)), Landlock's scoping
and Yama's `ptrace_scope` 1. Each of those is a property of the jail. A process of the uid that
leaves it (a mount namespace or Landlock escape that needs no privilege) is a process of the
proxy's uid: it reads the egress files, asks the agent for the claim SVID, calls the broker and
the gateways as the claim, and is admitted on the trap socket. The proxy also sets no
`PR_SET_DUMPABLE`, so the kernel's last per-process check is open to that same uid.

R-16 named the way out as "a second SPIRE entry per claim or a node-issued token". Reading the
code shows neither is needed. The workload has needed no SVID since ADR-0025: the jail has no
Workload API socket and no route to the broker (`jail.rs`, `to_args`), and `mediatore token`,
the role that once ran in the jail with the SVID, has had no socket there since. The claim's one
entry can therefore select the proxy's user instead of the workload's. One entry, one selector,
and the workload's uid matches nothing.

The broker renders the selector and the guest creates the users, in two images rolled on their
own schedules: [ADR-0101](0101-the-sandbox-username-carries-96-bits-of-the-subject-hash.md) met the
same split for the username's width, and its staging (the guest declares, the node record keeps
it, the broker names back) is reused here.

## Decision

1. **A second per-claim user for the proxy: `sp-` and the same 24 hex.** `Subject::proxy_username`
   (`crates/mediatore-proto/src/lib.rs`) is `sp-` followed by the first 24 hex characters of the
   same `sha256(issuer | "|" | id)` that names the sandbox user (27 characters, under Linux's 32;
   the alphabet every rule of ADR-0004 allows). The prefixes differ, so a proxy user is never a
   sandbox user's name, and among proxy users ADR-0101's arithmetic holds unchanged: about 2^96
   work for a chosen collision. There is no 12-hex proxy user: only a guest of this release
   creates one, and it declares the wide name (decision 3).
   - The guest creates it beside the sandbox user (`user::ensure`, `--system --user-group`, so it
     has a group of its own and the sandbox user is not in it), with the same shell and comment.
   - The teardown treats the two as one: it kills every process of both uids
     (`supervise::kill_sandbox_processes`), removes both users when it removes one, and keeps
     both when it keeps one (a survivor, or a trip, whose cut keys on both uids).

2. **The claim entry selects the proxy's user.** Still one entry per claim with one selector:
   `unix:user:sp-<24 hex>` for a node that declared the proxy user (decision 3). The SPIRE agent
   then issues the claim SVID to a process of the proxy's uid and to nothing of the workload's:
   a process of the sandbox uid, inside the jail or out of it, matches no entry. The entries
   admission policy (`deploy/base/admission/clusterstaticentry-mediatore.yaml`) and the entry
   manager's own check (`validate_unix_user`, `crates/mediatore-spire/src/lib.rs`) admit
   `sp-<24 hex>` beside the two sandbox forms ADR-0101 admits, and nothing else.
   [ADR-0095](0095-admission-holds-what-the-broker-reads-back-from-a-sandbox-and-its-entries.md)'s
   rules on what the broker reads back from an entry (its class, its parent, its X.509 bound) are
   unchanged: no rule reads the selector back.

3. **Staged as ADR-0101 staged the width: the guest declares, the record keeps, the broker names
   back.**
   - A guest of this release registers with `proxy_user: true` beside `username_hash_len: 24`
     (`NodeRegistration::proxy_user`). The broker refuses `proxy_user: true` without the wide
     width, `400 invalid_proxy_user`, and nothing is registered. It stores the declaration on the
     node record (`NodeRecord::proxy_user`, `SandboxNode.spec.proxyUser`); the record keeps its
     first registration as it keeps the width (`NodeRecord::registration_conflict` unchanged), so
     a VM registering again changes nothing.
   - At bind the entry selects the proxy user of a node whose record holds the declaration, the
     sandbox user of one whose record does not (`UserScheme::claim_users`, used by
     `Reconciler::bind` and by `GET /v1/me` alike, so the two cannot disagree). A record that
     holds the declaration with a width other than 24 binds nothing.
   - `GET /v1/me` names the user the entry selects as `proxy_user` when it is the proxy's. The
     guest checks it is the subject's `sp-<24 hex>` and that the sandbox user it is handed is the
     wide one (`Me::proxy_username`); anything else refuses the claim. It then runs the proxy as
     that user and the workload as the sandbox user.
   - An answer without `proxy_user` says the entry selects the sandbox user: an older broker, a
     record written before the field, or an API server whose CRD prunes it. The guest then runs
     the proxy as the sandbox user, as every guest did before, and logs a warning naming
     ADR-0110. That is not a fallback the guest chooses: the entry decides who can fetch the SVID,
     and a proxy run as any other user would only fail its claim, with the SVID still open to the
     sandbox uid. A guest that predates the field sends no declaration and keeps the old shape;
     the broker warns at each registration of such a node, with its node key, as for ADR-0101.
   - The release that closes ADR-0101's window closes this one: a registration without
     `proxy_user: true` is refused, the guest refuses an answer without `proxy_user`, and the
     admission policy and `validate_unix_user` take `sp-<24 hex>` alone.

4. **The table keys on both uids, each to what it needs** (`net::Ruleset::with_proxy_uid`). For
   a claim run with the two users:
   - the **sandbox uid** jumps to the chain `sandbox`, which admits the proxy's loopback port and,
     armed, the trap listener its decoys are redirected to; the chaff and the `denied` sets
     ([ADR-0077](0077-chaff-ports-a-probe-of-the-ports-the-jail-admits-is-a-use.md), ADR-0069
     decision 10) stay in it; then it logs and drops. No broker, gateway, inject port, audience
     endpoint or resolver is in it.
   - the **proxy uid** jumps to the chain `proxy`, which admits what the proxy dials: the broker
     (at the control relay), the gateways' data port and each inject port with gateways; the
     broker, the claim's resolved egress and the resolvers without. Then it logs and drops,
     updating no `denied` set: a drop of the proxy's is no longer read as the workload's
     `private_range` (`trip::denied_cause`).
   - every other uid is still dropped at the proxy's port and at the decoys, and the redirect to
     the trap listener is the sandbox uid's alone. The proxy is refused its own port and the
     decoys like any other uid.
   - after a trip the cut drops everything both uids send (`trip::drop_all_ruleset_of`, through
     `trip::start_cutting`).
   With one user (decision 3's older shapes) the script is, byte for byte, what it was.
   `image/host-table` keys on no uid and is unchanged; its comments say which uid dials what.

5. **The proxy's files and memory are its user's alone.** `egress/` is the proxy user's, mode
   0700, and the routes, the gateways and the phantom in it are the proxy user's, mode 0400
   (`sandboxfs::prepare_split`, `egress::write_files`): the sandbox uid cannot list the directory or
   read a file. The proxy keeps nothing else on disk; the trap socket stays in root's 0711
   directory. The proxy's first act, before its seccomp filter and before it reads a file
   (`egress::harden`), is `prctl(PR_SET_DUMPABLE, 0)` (`egress::undumpable`, through
   `nix::sys::prctl::set_dumpable`; `nix` is already in the graph through `nono`, with its
   `process` feature added and no `unsafe` of ours): the private files of its `/proc/<pid>`
   (`mem`, `environ`, `fd`) become root's, and no process of any uid but root may trace it or
   read its memory, environment or descriptors. A refusal stops the proxy, so the claim does not
   start.

6. **Everything that read "the sandbox uid" is read again.**
   - The trap socket admits the proxy's uid alone (`trip::serve_socket`, given the proxy's uid):
     R-92's condition is met, and a process of the sandbox uid is refused like any other peer.
   - Trip attribution ([ADR-0081](0081-a-trip-names-the-executable-that-took-the-bait.md)) keeps
     the sandbox uid: every subject it looks up (a decoy's client, the proxy's client, a socket the
     chain dropped) is a socket of the workload's, and with the `denied` sets in the sandbox
     chain alone none of the proxy's sockets is ever a subject.
   - The planted home, `work/` and `tmp/` stay the sandbox user's; the jail runs as it.
   - The pull listener ([ADR-0043](0043-a-persons-registry-credential-is-placed-at-the-gateway-the-vm-never-sees-it.md))
     is root's client to the proxy and unchanged.

## Consequences

- An escape from the jail that gains no privilege no longer reaches the claim's identity or
  tokens: the SVID is not issued to the sandbox uid, the egress files are not its own, the proxy
  is not dumpable, its table reaches only the proxy, and the trap socket refuses it. What it still
  has is what the workload has: the phantom (useless anywhere but the proxy) and the proxy's port.
- One more user per claim on the VM, created and removed with the first. The pool image needs no
  change; `useradd` already runs.
- The registration, the node record, `SandboxNode` and `GET /v1/me` each gain one optional field.
  The upgrade applies the CRDs and the admission policy with the broker, as one `kubectl apply -k`
  of the overlay does: an older policy refuses every `sp-` entry, so a broker applied before it
  binds no claim on a current image. Then the images roll at the operator's pace; a node still on
  an older image is named by the warning `node registered by a guest that declares no proxy user`
  ([deploying](../guides/deploying.md)).
- `mediatore token` run as the sandbox user gets no SVID. It had no socket in the jail since
  ADR-0025, so nothing that worked stops working.
- Threat model: R-16 is rewritten to what remains (a privilege escalation to root, or to the
  proxy's uid, is outside it), R-92's condition is met, and TB-12, the actors and TB-6 cite the
  controls above.

## STRIDE

| Threat | Control |
|---|---|
| Spoofing: an escaped process of the sandbox uid fetches the claim SVID and acts as the claim at the broker or a gateway | The claim entry selects `unix:user:sp-<24 hex>` (decision 2); the agent issues nothing to the sandbox uid |
| Spoofing: the broker names a proxy user that is not the subject's, so the guest runs the proxy as someone else's user | `Me::proxy_username` refuses a name that is not the subject's `sp-<24 hex>` beside its wide sandbox user (decision 3) |
| Tampering: the workload rewrites the routes or the gateways file to widen what the proxy reaches | `egress/` and its files are the proxy user's, 0700 and 0400 (decision 5) |
| Repudiation: a drop of the proxy's recorded as the workload's use | The `denied` sets are updated in the sandbox uid's chain alone (decision 4) |
| Information disclosure: the escaped uid reads the proxy's memory, environment or descriptors | Another uid, and `PR_SET_DUMPABLE` 0 in the proxy (decision 5); Yama 1 stays as a further line |
| Information disclosure: the escaped uid reads the phantom from `egress/` | Unreadable to it (decision 5); it already holds the phantom in its environment, valid nowhere but the proxy |
| Denial of service: the escaped uid ends the proxy | It cannot signal another uid; it can still end its own claim by exiting or tripping, which it always could |
| Elevation: the escaped uid dials the broker, a gateway or an inject port directly | The sandbox chain admits the proxy's port and the trap listener only (decision 4) |
| Elevation: the escaped uid takes the draw on the trap socket | The socket admits the proxy's uid alone (decision 6) |
| Elevation: a guest on an older image keeps the old shape | Bounded by the release window (decision 3), warned per node, closed in the same release as ADR-0101's |

## Tests

- `crates/mediatore-proto/src/lib.rs`: the proxy username is `sp-` and the sandbox user's 24 hex;
  `UserScheme::claim_users` selects it only for a declaring node at width 24; `Me::proxy_username`
  takes the subject's name, refuses any other and refuses it beside a legacy sandbox user; the wire
  shape of the three fields.
- `crates/mediatore-spire/src/lib.rs`: `validate_unix_user` admits `sp-<24 hex>` and refuses
  `sp-<12 hex>` and other prefixes.
- `crates/mediatore-claims/src/lib.rs`: the entry selects the proxy user on a declaring node and
  the sandbox user otherwise; a declaration at a legacy width binds nothing.
- `crates/mediatore/tests/e2e_dev.rs`: a declaring guest's claim entry selects `sp-`, and
  `GET /v1/me` names both users; an undeclaring guest's entry selects `sb-` and names no proxy
  user; `proxy_user` without the wide width is `400 invalid_proxy_user`.
- `crates/mediatore-guest/src/net.rs`: the two-chain script, the sandbox chain with no broker,
  gateway or inject port, the proxy chain with no proxy port, `denied` in the sandbox chain only,
  and the one-user script unchanged; `trip.rs`: the cut drops both uids, the socket admits the
  proxy uid and refuses the sandbox uid; `egress.rs`, `sandboxfs.rs`: ownership and modes.
- `crates/mediatore/tests/jail_exec_live.rs` (CI job `jail-live`): a process of the sandbox uid
  can neither list `egress/` nor read its files, and the proxy is not dumpable.
- `dev/kind/sandbox-e2e.sh`: the claim entry selects `sp-<24 hex>` through the admission policy,
  and the guest was handed that user; `make kind-e2e-entries`: the policy admits `sp-<24 hex>`.
