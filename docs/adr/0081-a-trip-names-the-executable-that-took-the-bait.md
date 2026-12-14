<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR-0081: A trip names the executable that took the bait

**Status:** Accepted 2026-11-28 (each open question's recommendation taken); implemented
2026-11-28, with the departures in *As built*: the attribution (`crates/mediatore-guest/src/attrib.rs`,
new), its place beside the cut and the report (`trip.rs`), the decoy listener's held connection
(`decoy.rs`), the proxy's `peer_port` (`egress.rs`), the wiring under `traps.attribution`
(`arm.rs`), the wire types (`TripProcess`, `TrapsPolicy.attribution`, `ProxyTrip.peer_port` in
`crates/mediatore-proto/src/trip.rs`), the audit line (`crates/mediatore-api/src/trip.rs`), the
broker's `GET /v1/me` (`crates/mediatore-api/src/tripwires.rs`), `status.tripwires[].process`
(`crates/mediatore-claims/src/sandbox.rs`, CRDs regenerated) and `sandbox get`
(`crates/mediatore-client/src/cli.rs`). Proven hermetically and live on the build host (*As
built*); not on a booted VM. Amended 2026-12-04 (decision 1: the kill waits for the holders'
lookup, at most 100 ms from the verdict; decision 3: `jail` and the reasons after a kill),
after the pool's VMs named almost no chaff trip under `enforce`. Amended 2026-12-13 (decision 2:
a decoy answers only after the holders were looked up). · **Date:** 2026-11-28

Answers [ADR-0069](0069-tripwires-on-the-vm-a-decoy-the-workload-takes-ends-its-sandbox.md)'s
open question 4 ("Whether roadmap 16's attribution should add the tripping binary to the event,
and under which `source`") and the line of roadmap 17 that "Roadmap 16, when it lands, lets a
trip name the binary that took the bait". Extends ADR-0069 decisions 7, 8 and 9 (the event, the
record and `status.tripwires` gain an optional `process`). Builds the attribution that roadmap
16 (per-binary policy, `.github/community/16-per-binary-egress-policy.md`) proposes for its
phase 2, and uses it first where nothing is refused on its account: a trip that has already
happened. Changes no token shape, no SPIFFE ID and no decision a trap makes. It changes the trip
report's wire type and the status schema, so the full ADD cycle and a threat-model pass apply
when it is accepted.

## Context

A trip event today names `kind`, `trap` or `class`, `target`, `source` (`drawn` or `workload`)
and, under `enforce`, `containment_ms` (`TripEvent`, `crates/mediatore-proto/src/trip.rs`). It
does not say which process took the bait. A responder reading `credential github` on a sandbox
running Claude Code cannot tell `node` from a package's `postinstall` script, nor a process in
the jail from one of the sandbox uid that is outside it ([the tripwires beyond the sandbox](0070-tripwires-beyond-the-sandbox-a-request-no-honest-build-makes.md)'s escape, R-16).

What each decider knows at its verdict, from the code:

- **A decoy port** (`serve`, `crates/mediatore-guest/src/decoy.rs`). The claim's table
  redirects the sandbox uid's connections to the decoy ports to one trap listener (root's, on
  loopback). `accept()` returns the client's address and port (the code discards it today), and
  `SO_ORIGINAL_DST` gives the decoy reached. The listener notes the trip **before a byte is read
  or written**; a connection that names no decoy is closed at once, a named one is answered for
  at most `ANSWER_WITHIN`. `SO_PEERCRED` does not exist for TCP; [the VM tripwires](0069-tripwires-on-the-vm-a-decoy-the-workload-takes-ends-its-sandbox.md) decision 2's first
  amendment records that a `NETLINK_SOCK_DIAG` lookup "loses a client that connects and closes
  at once", which is why the uid is now guaranteed by the table instead.
- **A route or credential trap** (`Traps::tell`, `crates/mediatore-guest/src/egress.rs`). The
  proxy runs as the sandbox uid outside the jail; its client is a loopback TCP peer. It tells
  the guest a `ProxyTrip { at, kind, trap, class, host }` over the trap socket and has the
  connection in hand: the client is waiting for the answer, or still sending its body.
- **A `denied` class** (`watch_denied`, `crates/mediatore-guest/src/trip.rs`). The chain keeps
  a dropped new TCP connection in `denied4` and `denied6` **by destination**, read every 250 ms.
  No source port, no socket. A blocking `connect` that the chain drops stays in `SYN_SENT` and
  retransmits after about a second; a non-blocking one the workload closes is gone.
- **Containment** (`decide`, `trip.rs`). The first use that ends the run is cut first (the `nft`
  transaction, 54 ms on the build host), then `shared.signal` wakes the supervision, which kills
  the jail and every process of the sandbox user (`kill_sandbox_processes`,
  `crates/mediatore-guest/src/supervise.rs`). Once killed, `/proc/<pid>` is gone.

The kernel gives a route from a TCP 4-tuple to a process: an `INET_DIAG` request
(`NETLINK_SOCK_DIAG`) returns the client socket's inode and uid; the processes holding that
inode are those whose `/proc/<pid>/fd` has a link to `socket:[<inode>]` (what `ss -p` does);
`/proc/<pid>/exe` is the executable. Opening `/proc/<pid>/exe` yields a descriptor of the file
that was executed, which stays readable after the process dies and after the file is unlinked
or replaced. The guest is root with every capability (`image/systemd/mediatore-guest.service`),
so a workload's `prctl(PR_SET_DUMPABLE, 0)`, which hides `/proc/<pid>/fd` and `exe` from its own
uid, does not hide them from the guest.

Roadmap 16 wants the same chain (peer address, socket inode, holders, identity) in an `attrib`
module, the identity being "`/proc/<pid>/exe` and the SHA-256 of its content, compared with
digests the guest computes when it unpacks the verified image", an interpreter being "the
identity of every script it runs", and "the script path from argv is logged, never matched".
It is not started, and its ADR is not written (its text still names [the eligibility by group](0066-eligibility-by-group-from-the-signed-bundle.md), a number since
taken by "eligibility by group from the signed bundle").

## Decision

1. **Attribution never delays containment, and races the kill on purpose, not by accident.**
   It starts at the verdict, in parallel with the cut, in a task of its own; neither the cut
   nor the kill waits for it. The race-critical step is opening `/proc/<pid>/exe` (and reading
   `/proc/<pid>/ns/pid`), microseconds once the pid is known; everything slow (hashing) runs on
   the open descriptor afterwards. Since the kill follows the cut, the attribution normally has
   the cut's tens of milliseconds; when it loses, the event says so (decision 4). The report of
   the event that ends the run waits at most `ATTRIBUTE_WITHIN` (500 ms from the verdict) for
   the attribution, then leaves with what is ready. Under `shadow` nothing is killed and the
   same bound applies to the report.

   *Amended 2026-12-04:* **the cut never waits; the kill waits for the race-critical step, at
   most `KILL_WAITS_WITHIN` (100 ms from the verdict).** On the pool's VMs the cut took 18 to
   65 ms and the lookup about as long, so the race was lost whenever the cut was fast: a chaff
   port taken by a `python3` that held its `SYN_SENT` socket until the kill read `late` at a
   28 ms cut (as did `busybox` at 18 and 32 ms) and was named at 65 ms, and a decoy port taken
   at a 20 ms cut named `busybox` with `jail: false`, the walk up its ancestry having met an
   `nsjail` the kill had already taken. On the build host one `INET_DIAG` dump of a namespace
   with one socket takes 12 to 13 ms (it walks the kernel's whole table of connections) and the
   whole lookup of a chaff port 48 ms, a debug build. So after the cut, which has already
   dropped everything of the uid, the decider waits until the holders were looked up (found
   and their executables opened, or the lookup ended empty), at most until 100 ms after the
   verdict, then signals the supervision. The hash never holds the kill. Nothing reaches the
   network meanwhile: the table is the cut's and the proxy was told to forward nothing at the
   verdict. What the workload can still do for those milliseconds it could do during the cut,
   on its own files. This is not the freezing rejected below: nothing is stopped, the wait is
   bounded and short, and it follows the cut. The two families of a chaff port's lookup are
   dumped side by side. Under `shadow` nothing is killed and nothing changes.

2. **One module, `attrib`, the guest's** (`crates/mediatore-guest/src/attrib.rs`, new): from a
   TCP 4-tuple (or, for `denied`, a destination) to the socket's inode by `INET_DIAG`, filtered
   to the sandbox uid; to its holders by a scan of `/proc/<pid>/fd` over the sandbox uid's
   processes only, bounded (at most 4096 processes and 50 ms, then `unreadable`); to an
   identity per holder (decision 3). The pure parts are tested against a fake `/proc` and a fake
   diag that are never more permissive than the kernel (`rules/testing.md` rule 2). It is the
   module roadmap 16 phase 2 asks for; the proxy may call it later for enforcement, the guest
   calls it now for trips, as root.
   - **Decoy port**: the listener keeps the accepted stream open until the lookup has run
     (bounded by `ATTRIBUTE_WITHIN`), so a client that does not close is found. The client's
     socket is `(peer address, peer port) -> (original destination)`: the client never saw the
     redirect.

     *Amended 2026-12-13:* **a decoy answers only after the holders were looked up**, so a
     client that reads the answer and closes is found too. The listener used to write the
     banner first and wait for the lookup after: a client that reads the banner and exits at
     once (`nc -N`, a shell's `read` from the decoy) could be gone before the lookup read
     `/proc`, and the trip said `gone` (2 of 30 runs of the live test on the build host). Now
     nothing is read or written until the lookup has run, at most `ATTRIBUTE_WITHIN`, inside
     the answer's own bound (`ANSWER_WITHIN`, 2 s), as the route and credential traps already
     look up while the client waits for its `403`. A decoy that speaks first answers up to
     500 ms later than its service would; a client that gives up sooner is still noted as a
     use. A connection past `MAX_ANSWERING` is
     never answered and is closed after the lookup, as before.
   - **Route and credential**: `ProxyTrip` gains `peer_port: u16` (the proxy's accepted
     connection's remote port), sent before the proxy writes its `403 trap`, while the client
     is still waiting. The proxy reads no `/proc`; the guest looks the socket up.
   - **`denied`**: best effort. At each read of the sets, a new destination is looked up among
     the sandbox uid's `SYN_SENT` sockets to it; one identity found is recorded, none or several
     is `gone` or `ambiguous`.
   - **`protocol` and `segment`** ([the tripwires beyond the sandbox](0070-tripwires-beyond-the-sandbox-a-request-no-honest-build-makes.md)): no process on a VM is named; the field is absent.

3. **What is recorded: the executable's identity, small and kernel-sourced.** A new optional
   `process` on `TripEvent` (`TripProcess`, `crates/mediatore-proto/src/trip.rs`), exactly one
   of:
   - **attributed**: `{ "exe": <basename>, "origin": <origin>, "sha256": <hex>, "jail": <bool> }`
     - `exe`: the basename of `/proc/<pid>/exe`'s target, 1 to 63 of `[A-Za-z0-9._+-]`, else
       `invalid`; and `invalid` when the guest's matcher finds a bait value in it ([the VM tripwires](0069-tripwires-on-the-vm-a-decoy-the-workload-takes-ends-its-sandbox.md)
       decision 12). Never the directory, never argv, `comm`, the environment, the working
       directory or the pid.
     - `origin`: where the executable lies, a closed set: `image` (in the unpacked rootfs,
       outside the writable directories), `writable` (under `/work`, `/tmp` or the sandbox
       home), `deleted` (the kernel reports it unlinked), `anonymous` (a `memfd`), `outside`
       (not under the sandbox root at all: a sandbox-uid process running the VM's own
       binaries, which only an escape does).
     - `sha256`: of the executed file, read through the descriptor opened in decision 1, at
       most 512 MiB; absent when larger or not done within `ATTRIBUTE_WITHIN`.
     - `jail`: whether the holder's PID namespace is the jail's (`/proc/<pid>/ns/pid` against
       the jail's init, which the supervision knows). `false` is [the tripwires beyond the sandbox](0070-tripwires-beyond-the-sandbox-a-request-no-honest-build-makes.md)'s escape, seen.
   - **unattributed**: `{ "unattributed": <reason> }`, a closed set: `gone` (no holder: the
     client closed, or the socket was not found), `late` (the kill came first), `ambiguous`
     (holders of more than one SHA-256, as roadmap 16 treats them), `unreadable` (the scan's
     bounds, or a `/proc` read that failed).

   *Amended 2026-12-04:* what each reason says, now that the kill waits for the lookup
   (decision 1 as amended). `gone`: the lookup ended before any kill and found no socket of the
   uid for the use, or no process holding it; a client that read the proxy's `403` or `404`
   and closed (busybox `wget`) is `gone`, since the proxy answers at once and only the decoy
   listener holds its connection. `late`: the kill was signalled before the lookup ended,
   which now happens only past the 100 ms bound. `unreadable`: the scan's bounds, a read of
   `/proc` or of the diag that failed, an attribution not done when the report left, or (for a
   use that does not end the run) more than four under way. When the first pass finds no
   holder, the socket is looked up again before root's processes are read: a client gone by
   then is `gone`, where reading every root process of a busy VM for it had passed the scan's
   bound and said `unreadable` (a route trip from busybox `wget` on the pool). The hash stops
   50 ms before the report's deadline, so a holder that was found is named, without `sha256`,
   rather than `unreadable`. And `jail`: a walk read after the kill was signalled that does not
   reach `nsjail` is no answer (the kill takes `nsjail` first and the jail's init is reparented
   to the VM's), so that holder is not named and the event says `late`; `false` is only ever
   read before any kill.

   Several holders with one SHA-256 (a socket inherited across `fork`) are one identity. The
   holder is the process that holds the socket, never its ancestors (roadmap 16 question 4).

4. **Where it goes, and where it does not.** In the audit line `trip reported` (as
   `process_exe`, `process_origin`, `process_sha256`, `process_jail` or `process_unattributed`),
   in the record's `tripped` (the first event's, a new optional field of `Tripped`), on
   `status.tripwires[].process` (the first attribution of the entry; later uses that fold into
   the entry change its count, not its process), and in `mediatore sandbox get`'s trip lines.
   The fold key stays `(kind, trap, class, target)`: an attribution never splits an entry, so a
   workload cannot grow the status by running many binaries. Never in OpenTelemetry: `exe` is a
   name the workload chooses (roadmap 15 I-4), and the hash is an identity the owner's
   workload controls; the span's attributes are [the VM tripwires](0069-tripwires-on-the-vm-a-decoy-the-workload-takes-ends-its-sandbox.md) decision 11's. It answers the second
   half of [the VM tripwires](0069-tripwires-on-the-vm-a-decoy-the-workload-takes-ends-its-sandbox.md)'s question: **`source` is unchanged** (it says whose value the *target*
   is); the process is a field of its own, on `port`, `route`, `credential` and `denied` events.

5. **Sent only to a broker that takes it.** `TripEvent` denies unknown fields, so an older
   broker would refuse a report carrying `process` with `400 invalid_trip`, and the guest treats
   `400` as final (`report_with`, `trip.rs`): the claim would then end only at its deadline. So
   the broker announces `traps.attribution: true` in `GET /v1/me` (a new field of `TrapsPolicy`,
   which an older guest ignores), and the guest attributes and sends `process` only then.
   `Tripped` and the status are read leniently (an older build ignores the field; an older CRD
   prunes it), so the upgrade order is the CRDs, the broker, then the guests.

## Security analysis

| Boundary | Threat | STRIDE | Control |
| --- | --- | --- | --- |
| TB-12 | The workload names its binary `git` or sets `argv[0]` to look innocent | S/R | Decision 3: the basename is reported as the kernel has it, beside `origin` and `sha256`; argv is never read. A copy of a binary under `/work` says `writable`; once roadmap 16 phase 1 stores the image's digests, the hash can be matched (open question 2) |
| TB-12 | The workload replaces or deletes the binary after `exec` | T | The descriptor of `/proc/<pid>/exe` is the executed inode: `deleted` and the hash of what ran |
| TB-12 | The workload makes attribution fail (connect and close; many processes; `PR_SET_DUMPABLE`) | R/D | Decision 3's `unattributed` reasons, never a guess; the scan is bounded (decision 2); the guest is root, so the dumpable flag does not hide anything; the trip itself is unaffected |
| TB-12 | Attribution slows containment | D | Decision 1 as amended 2026-12-04: the cut never waits; the kill, after the cut, waits for the holders' lookup at most 100 ms from the verdict, never for the hash; the report waits at most 500 ms |
| TB-6 / TB-2 | The owner's process names reach the broker's audit, the record and the status | I | A basename of a fixed grammar, the origin, a hash, a bool: no path, argv, environment or pid. The audit is the operator's; the status is readable by whoever may `get` the sandbox, who already reads its targets. Bait-scrubbed |
| TB-6 | A workload grows the status or the report with attributions | D | Decision 4: the fold key is unchanged, one process per entry; at most ~150 bytes per event |
| TB-7 | The guest, as root, reads a workload-made file to hash it | E/D | Read through the descriptor of an executed file, which is a regular file or a `memfd`; bounded to 512 MiB and the deadline; nothing is parsed |
| TB-6 | An older broker refuses reports that carry the field | D | Decision 5: sent only when the broker says it takes it |

## Consequences

- A trip says which executable took the bait, from where, and whether it was in the jail; the
  last turns an escape that reaches a trap from an inference into a fact.
- The first part of roadmap 16 phase 2 is built and proven on a path that refuses nothing;
  roadmap 16's ADR can take the module as is and decide only enforcement and the schema.
- An interpreter is the identity of everything it runs: a trip from `python3` says `python3`.
  The script is not recorded (open question 1).
- `denied` events are attributed only sometimes; port, route and credential events nearly
  always, except a client that connects and closes before the lookup.
- The wire type, the record and the CRD schema change; the CLI shows one more line per trip.
- The threat-model pass touches the guest's component row (a reader of the sandbox uid's
  `/proc`), TB-12 and TB-6 rows above, and §8 for the residue (an interpreter's script is not
  named; a connect-and-close is unattributed).

## Alternatives rejected

- **`SO_PEERCRED`**: unix sockets only; the decoys and the proxy are TCP.
- **An nft `log` rule with `meta`**: a log line carries the uid, the cgroup and the tuple, never
  a pid or an executable; the uid is already known.
- **seccomp user notification on `connect`** (OpenShell's way, roadmap 16's fallback): the pid
  at the call, exactly, but a supervisor in every connect's path and a new mechanism in the
  jail, for a record. Revisit if roadmap 16 needs it for enforcement.
- **eBPF on `connect`**: a new privileged mechanism and a loader in the guest, for a field.
- **argv, or `argv[0]`**: chosen by the workload, often long, and where tokens are passed on
  command lines; [the VM tripwires](0069-tripwires-on-the-vm-a-decoy-the-workload-takes-ends-its-sandbox.md) decision 12 forbids what may carry bait in a log.
- **The full path**: under `/work` it is the owner's directory names, workload-chosen and
  unbounded; the basename and `origin` say what a responder needs.
- **Freezing the uid (`SIGSTOP`, the cgroup freezer) until attribution is done**: delays the
  kill, and [the VM tripwires](0069-tripwires-on-the-vm-a-decoy-the-workload-takes-ends-its-sandbox.md) decision 7 rejected freezing. (The amendment of 2026-12-04 to decision 1 stops
  nothing: the kill waits, after the cut, for the lookup alone and at most 100 ms.)
- **Taking the socket's owner from the event that decides** (amendment of 2026-12-04): the
  chain's counter of a chaff port and the `denied` sets carry no socket and no uid beyond the
  one already known; an nft `log` line carries no pid (above). A pidfd of the holder needs the
  holder first, which is the lookup.
- **The proxy attributing its own clients**: it runs as the sandbox uid, which a non-dumpable
  workload hides from; and it must stay the least privileged component on the VM.

## What must be proven

- Hermetic (`make check`), in `attrib.rs` against the fake `/proc` and diag: one holder
  (`a_socket_held_by_one_process_names_its_executable`), two holders of one identity
  (`a_forked_socket_with_one_identity_is_one_process`), two identities
  (`holders_of_two_identities_are_ambiguous`), a holder gone (`a_holder_that_exited_is_late_or_gone`),
  the bounds (`a_scan_past_its_bounds_is_unreadable_never_a_guess`), the grammar and the bait
  scrub (`an_executable_name_outside_the_grammar_or_holding_bait_is_invalid`), each `origin`.
  In `trip.rs`: the cut and the kill never wait (`containment_does_not_wait_for_attribution`),
  the report waits at most `ATTRIBUTE_WITHIN`. In the proto: the wire type's validation, and a
  report without `traps.attribution` byte for byte unchanged. In the broker and the claims
  crate: the audit fields, the record and the status entry, the fold key unchanged
  (`attributions_never_split_a_status_entry`).
- Live on the build host (`crates/mediatore/tests/jail_exec_live.rs`): a drawn port taken by
  `nc` in the jail names `nc`, `image`, `jail: true` and the hash of the image's `nc`; a copy
  under `/work` names `writable`; a deleted binary names `deleted`; a `curl` to a decoy route
  names `curl`; a connect-and-close is `gone`; a non-dumpable process is still named; and
  `containment_ms` against the same tests without attribution (the figure must not move).
- e2e (`e2e_dev.rs`): the broker records and shows `process`; an older-shaped broker (no
  `traps.attribution`) is never sent the field.
- Live on the homelab under `shadow`: Claude Code's trips (if any) name `node`, and a planted
  `postinstall` that reads `~/.aws/credentials` and posts it names its interpreter.

## Open questions

1. **The interpreter's script.** Roadmap 16 logs the script path from argv and never matches
   it. Recommendation: not in the event; once roadmap 16 lands, the guest's journal (the
   operator's) may carry the script's basename for an interpreter in a fixed list, never the
   broker's records. *Answered 2026-11-28 by the maintainer's acceptance: as recommended.*
2. **`in_image` from roadmap 16's digests.** Recommendation: add `in_image: bool` to the
   attributed shape when roadmap 16 phase 1 stores the image's digests; until then `origin`
   and `sha256` are what a responder compares by hand. *Answered 2026-11-28 by the maintainer's
   acceptance: as recommended; not built until roadmap 16 phase 1.*
3. **`ATTRIBUTE_WITHIN`.** Recommendation: 500 ms, measured again on a VM with a release build;
   the report may leave later, the containment never does. *Answered 2026-11-28 by the
   maintainer's acceptance: 500 ms; the VM measurement is still to be made.*
4. **Attribution for `denied` at all.** Recommendation: yes, best effort as decision 2 says,
   since a blocked blocking `connect` is usually still there 250 ms later; drop it if the soak
   shows it mostly `gone`. *Answered 2026-11-28 by the maintainer's acceptance: yes, best
   effort.*

## As built

*2026-11-28.* Each decision as built, and where it departs.

1. **Beside containment.** The attribution starts in `Trips::note_from` at the verdict, on a
   blocking thread of its own (`spawn_blocking`); the decider's cut and the supervision's kill
   wait on nothing of it. The report of each event awaits its attribution until
   `ATTRIBUTE_WITHIN` (500 ms) after the note, then leaves; an attribution not done by then is
   sent as `unattributed: unreadable`, never left out. Departure: a use that does not end the
   run is attributed only while fewer than four such attributions run (`MAX_ATTRIBUTING`; past
   it, `unreadable` at once), and a repeat of an event already pending with an attribution
   starts none, so a flood of `denied` targets costs a bounded number of threads. The use that
   ends the run always gets one.
2. **`attrib`.** `INET_DIAG` is spoken over a `socket2` netlink socket (a dump of the family's
   TCP sockets, filtered in the guest; no `unsafe`, no new dependency). The scan reads
   `/proc` newest first in two passes: the processes whose `/proc/<pid>` the sandbox uid owns
   (a `stat` each, so the VM's other processes cost almost nothing), then, only when none holds
   the socket, those root owns whose `Uid:` is the uid (a non-dumpable process). Departure:
   the first pass of the ADR's single scan read `status` for every process, and on the build
   host (1350 processes, a debug build) passed the 50 ms bound every time. The executable's
   name is read from the opened descriptor (`/proc/self/fd/<n>`), so it is the file that was
   opened whatever happens to the process after. **Departure on the jail:** the supervision is
   not asked for the jail's init. A holder is in the jail when its ancestry, walked up to the
   first process root owns (at most 64 steps), ends at an `nsjail` whose child is in a PID
   namespace that is not the VM's and is the holder's own; a process reparented away or in a
   PID namespace of its own making is not. `origin` is read in the view of the holder's mount
   namespace: the jail's (`/work`, `/tmp`, `/home/sandbox` writable, the bound `mediatore`
   binary `outside`, the rest `image`) or, for a holder in the guest's own, the VM's (under
   `<sandbox root>/rootfs` image, elsewhere under the sandbox root writable, anything else
   outside). The decoy listener holds the accepted connection until the holders were looked
   up, also one it does not answer. The proxy sends `peer_port` (zero, and absent on the wire,
   when not known). A chaff port's use ([the chaff ports](0077-chaff-ports-a-probe-of-the-ports-the-jail-admits-is-a-use.md), a `port` event read from the chain like
   `denied`) is attributed as `denied` is, by its port among `SYN_SENT` sockets, any address.
3. **The record.** As decided. `jail` is true only when every holder is in the jail. Proven
   live: a shell whose children inherit the socket (`while true; do sleep 1; done` after
   `exec 3<>/dev/tcp/...`) has holders of two executables and is `ambiguous`, as roadmap 16
   treats it.
4. **Where it goes.** The audit line carries the five `process_*` fields on every line, empty
   when the event has no `process`. The guest's journal names the process of the trip that
   ended the run (name, origin, jail; never the hash, a path or a pid). `sandbox get` prints
   one `process=` field, `node(origin=image,jail=true,sha256=<hex>)` or
   `unattributed(gone)`, on the trip lines. `status.tripwires[].process` is one object whose
   five fields are each bounded (a structural schema has no `oneOf` of property sets).
5. **Gated.** `TrapsPolicy.attribution`, set `true` by every broker of this build that serves
   traps; the guest attributes nothing and sends no `process` without it.

*Proven.* Hermetically by `make check` on the build host: `attrib.rs` against a fake `/proc`
and diag (`a_socket_held_by_one_process_names_its_executable`,
`a_forked_socket_with_one_identity_is_one_process`, `holders_of_two_identities_are_ambiguous`,
`a_holder_that_exited_is_late_or_gone`, `a_scan_past_its_bounds_is_unreadable_never_a_guess`,
`an_executable_name_outside_the_grammar_or_holding_bait_is_invalid`, `each_origin`, the
non-dumpable holder, a holder outside the jail, the proxy's client and a dropped destination,
the hash's deadline, the netlink layout); `trip.rs`
(`containment_does_not_wait_for_attribution`: the signal under 150 ms with an attribution of
900 ms, the report at its 200 ms bound with `unreadable`;
`a_trip_names_its_executable_and_only_when_the_broker_takes_it`; repeats fold into one
attributed event); the proto (the two shapes, the grammar, the kinds, a report without
attribution unchanged, `attributions_never_split_a_status_entry`); the broker (the audit
fields, the record and the entry, a malformed `process` refused whole); the CLI; and
`e2e_dev.rs` (`a_trip_names_the_executable_and_the_owner_sees_it`). Live on the build host
(`crates/mediatore/tests/jail_exec_live.rs`, a throwaway namespace, a debug build): `nc` of the
image, a copy under `/work` (`writable`), a binary removed after its exec (`deleted`), an
execute-only binary run non-dumpable, a client of the proxy's port (the `route` path through
`peer_port`), each named in the jail with the SHA-256 of the file; `python3` run as the sandbox
uid outside the jail named `outside`, `jail: false`; a connect-and-close `gone`; under
`enforce`, `bash` named before the kill in each round, `containment_ms` median 50 without and
45 with attribution over three rounds each (two more runs: 49 and 50, 45 and 63; single
rounds range 29 to 68 ms either way, so the runs do not separate the two beyond the build
host's noise, and the test fails only past 50 ms more), the report acknowledged 210 to 290 ms
after the verdict either way; every one of the suite's 14 tests PASS together, twice.
`python3` outside the jail carried no `sha256`: the debug build's SHA-256 of its 7 MB did not
finish within the 500 ms (`bash`, 1.4 MB, did). Not proven: anything on a booted VM, a `denied` or chaff use attributed
live (the throwaway namespace has no route out to drop), `anonymous` live, the homelab soak.

*2026-12-04, the amendment.* `KILL_WAITS_WITHIN` (100 ms) and `HASH_SLACK` (50 ms) in
`crates/mediatore-guest/src/attrib.rs`; the decider waits on `Attribution::looked_up` between
the cut and the signal (`decide`, `trip.rs`). The second pass of the scan runs only while the
subject's socket is still held (`Attributor::holders`); a chaff port's two dumps run side by
side; `in_jail` gives no answer for a walk that misses `nsjail` after the kill was signalled.
Proven hermetically: `the_kill_waits_for_the_holders_lookup_at_most_its_bound` (a 60 ms lookup
whose holder dies at the kill: named with the wait, `late` without it),
`containment_does_not_wait_for_attribution` (the cut under 100 ms, the signal within the
kill's bound beside a 900 ms attribution),
`a_holder_found_whose_hash_runs_out_of_time_is_named_without_its_hash` (`trip.rs`);
`a_client_that_closed_before_the_second_pass_is_gone_and_roots_are_not_read`,
`an_ancestry_the_kill_broke_is_never_read_as_outside_the_jail`,
`a_chaff_use_dumps_both_families_at_once` (`attrib.rs`). Each of the first five failed before
the change. Live on the build host, in a throwaway user and network namespace: a non-blocking
connect to a port an output rule drops stays in `SYN_SENT` and is found by the chaff lookup
(`Subject::Destination` with no address), one dump 12 to 13 ms, the lookup 48 ms, a debug
build. Not proven: a chaff trip under `enforce` on a pool VM named, which is the next live run.
