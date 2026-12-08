<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR-0091: The jail's Landlock layer on the `landlock` crate, without `nono`

**Status:** Proposed · **Date:** 2026-12-07 · **Amends:** [ADR-0024](0024-landlock-inside-the-jail.md) decision 3

## Context

[Landlock inside the jail](0024-landlock-inside-the-jail.md) decision 3 applies the jail's
inner layer through the `nono` library rather than the `landlock` crate it wraps. Its
reasons were that nono carries the ABI detection, the hard-requirement checks and the scope
policy, and that the raw crate would mean re-implementing those "for no gain in
dependencies". It also expected nono's capability model to feed a second consumer, the
egress proxy of roadmap 07.

Neither holds at nono 0.82.0:

- **The dependency gain is large now.** The first audit of
  [the small-dependency rule](0090-a-dependency-we-use-less-than-500-lines-of-is-copied-in.md)
  found that `nono` brings 32 crates into the guest on Linux that nothing else in the
  workspace needs (`cargo tree -e normal --target x86_64-unknown-linux-musl -p
  mediatore-guest --prune nono`): eight `sigstore-*` crates, `cms`, `tls_codec`, a second
  `der`/`spki`/`x509-cert` line (0.7 and 0.2, beside the workspace's 0.8 and 0.3), `nix`,
  `globset`, `ignore`, `walkdir`, `regress`, `crossbeam-*` and `serde_json_canonicalizer`.
  They come in because nono's library grew trust verification, undo snapshots and a
  keystore. The jail calls none of it, but every one of those crates is in the binary's
  graph, in the guest image and in the release stream a deployment trusts (threat model
  R-41).
- **The second consumer did not use it.** The egress proxy
  ([ADR-0025](0025-phantom-token-egress-proxy.md)) reads the claim's routes, not a nono
  capability set, and nono's capability model reaches no other part of mediatore.
- **What we use of nono is small to call but not to copy.** The jail builds a capability
  set in about 30 lines (`capability_set`, `crates/mediatore-guest/src/confine.rs`) and makes
  one call, `Sandbox::apply_landlock`. Behind that call nono runs over 1,000 lines with raw
  syscalls in `unsafe`. Under ADR-0090 that is not a copy, and the workspace forbids
  `unsafe` anyway.

The `landlock` crate (MIT OR Apache-2.0, maintained under the Landlock kernel project,
`landlock-lsm/rust-landlock`) has a safe API for everything decision 3 named: per-access
compatibility levels, including a hard requirement that fails instead of narrowing; the ABI
versions; path-beneath rules opened `O_PATH`; network port rules; and scopes. Its
dependencies are `enumflags2`, `libc` and `thiserror`, and the last two are in the graph
already. nono itself builds on it, so the code that reaches the kernel stays the same.

## Decision

1. **`jail-exec` applies Landlock through the `landlock` crate directly.** `nono` leaves the
   workspace. The `landlock` crate is pinned exactly, as nono was (`=0.4.x` in the workspace
   `Cargo.toml`), and moves only by hand: it decides what the workload may touch.

2. **The ruleset enforces at least what nono enforces today, item by item.** This is what
   `nono::Sandbox::apply_landlock` does with the capability set `capability_set` builds, read
   from nono 0.82.0's source (`src/sandbox/linux.rs`, `src/capability.rs`):

   | What | nono 0.82.0 today | The replacement |
   | --- | --- | --- |
   | Filesystem access handled | every right of the kernel's ABI, as a hard requirement | the same: `AccessFs::from_all(abi)` under `CompatLevel::HardRequirement` |
   | Network access handled | every right of the ABI (`BindTcp`, `ConnectTcp`), as a hard requirement; below ABI 4 the apply fails | the same; below ABI 4 `jail-exec` exits 125 (ADR-0024 decision 4) |
   | The readable root | `ReadFile`, `ReadDir`, `Execute` | the same |
   | A writable directory | read, plus `WriteFile`, `Make*` (all seven), `Remove*`, `Refer`, `Truncate`, and `IoctlDev` under `/dev` | the same rights |
   | A writable file | the read-write set narrowed to what applies to a file (`AccessFs::from_file`) | the same |
   | Granted paths | canonicalised; a missing path, or a file where a directory was named (or the reverse), is an error; each rule opened `O_PATH` once and checked through that descriptor | the same: `std::fs::canonicalize`, a type check, then `PathFd` (which opens `O_PATH`) |
   | Ports | `ConnectTcp` on each plan port; no `BindTcp` rule, so every `bind()` is denied | the same |
   | Signals | `Scope::Signal` on ABI 6 and above; on older kernels, nothing | the same |
   | Abstract UNIX sockets | `Scope::AbstractUnixSocket` on ABI 6 and above; on older kernels, nothing | the same |
   | `no_new_privs` | set by `restrict_self` | the same |

   A right or scope nono would add in a later release is not inherited automatically. The pin
   moves by hand, and so does a reading of the kernel's new Landlock rights.

3. **The ABI is the highest one the crate and the kernel share,** read the crate's way
   (`ABI::new_current` and the compatibility level), not probed by our own syscalls. Fail
   closed is unchanged: no Landlock, network rules the kernel cannot enforce, a missing path
   or an empty port list each exit 125.

4. **Parity is tested before nono goes, then the test stays.** The ignored live test
   (`crates/mediatore/tests/jail_exec_live.rs`) covers every row above that the build host's
   kernel can show: a write inside and outside a granted directory, a granted file, a connect
   to a granted port and to another, a `bind()`, a signal to a process outside the jail and
   an abstract UNIX socket to one (both on ABI 6 and above), and a run with no port refused
   with 125. It runs once against nono and once against the replacement on the same kernel,
   with the same results, before the change merges. A unit test pins the access sets of
   decision 2 against the ABI, so a later edit cannot widen a rule silently.

5. **What does not change.** The plan (`Plan`, its arguments, the writable directories, the
   files and the ports), the order (Landlock, then [the seccomp filter](0051-socket-families-and-io-uring-denied-to-the-workload-by-seccomp.md), then the exec), the exit statuses and
   the `confinement applied` line. No change to nsjail, the image or what the workload is
   allowed.

## Consequences

- `nono` and 29 of the 32 crates only it brings leave the guest's graph; `landlock`,
  `enumflags2` and `enumflags2_derive` stay, under `landlock` as a direct dependency. `hex` then leaves `Cargo.lock` entirely,
  since `nono`'s sigstore crates were its last holder
  ([the small-dependency rule](0090-a-dependency-we-use-less-than-500-lines-of-is-copied-in.md),
  decision 7).
- We own the mapping from our plan to Landlock rights, about 100 lines in `confine.rs`. That
  is what ADR-0024 wanted to avoid. Decision 4's tests and the exact pin are what keep it
  honest, and the mapping is a table (decision 2), not logic.
- nono's other platforms (macOS Seatbelt) were never used: `jail-exec` is Linux only and
  refuses elsewhere (ADR-0024 decision 4).
- A Landlock right added by a newer kernel is used only when we add it. With nono it was
  used only when nono added it and we moved the pin, so the review step is the same, one
  layer shorter.
- Rejected: keeping nono and asking upstream to split its library (no commitment, and the
  graph stays as it is meanwhile); copying nono's Linux path under ADR-0090 (over 500 lines
  and `unsafe`); a Landlock layer through raw syscalls of our own (`unsafe`, and the crate
  already exists under the kernel project).

## Post-quantum posture

No cryptography. Removing nono removes a second `der`/`x509-cert` line and the sigstore
verification code from the guest, none of which the jail called.

## Architecture and threat model

Proposed, so not yet modeled. The CALM model names Landlock, not nono, and does not change.
When this is implemented, the threat model's pass checks the jail's Landlock rows against
decision 2's table, and R-41 against the narrower graph.
