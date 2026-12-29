<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR-0058: A `/dev/shm` of the jail's own, on the claim's tmpfs

**Status:** Accepted · **Date:** 2026-12-27 · **Amends:** [ADR-0024](0024-landlock-inside-the-jail.md) decision 2 (a fourth writable directory)

The number was taken on 2026-11-20 by a draft of this decision that never merged. That draft
put a 64 MiB tmpfs of nsjail's at `/dev/shm`. Since then the jail's `/tmp` and home moved onto
the claim's tmpfs ([ADR-0079](0079-a-tripped-vm-held-for-its-operator-running-and-cut-for-a-bounded-time.md)
decision 2, amended 2026-12-04), and this ADR follows them. Everything else that
[ADR-0020](0020-jail-network-nftables-keyed-by-sandbox-uid.md),
[ADR-0021](0021-sandbox-filesystem-tmpfs-and-rootfs-from-the-registry.md), ADR-0024,
[ADR-0036](0036-proc-inside-the-jail-the-workloads-own-processes-only.md) and
[ADR-0109](0109-the-jails-seccomp-policy-is-an-allowlist.md) say about the jail stands.

## Context

The jail has three device nodes and no `/dev` tree (ADR-0021, `DEVICES_IN_JAIL`), so it has
no `/dev/shm`. glibc keeps POSIX shared memory and named semaphores there: `shm_open(3)`
and `sem_open(3)` open a file under `/dev/shm`. Without the directory, or without write on
it, they fail with `ENOENT` or `EACCES`.

Python's `multiprocessing` makes a named semaphore for every lock, queue and pool, so a
`multiprocessing.Pool` fails as soon as it is built:

```
File ".../multiprocessing/synchronize.py", line 57, in __init__
    sl = self._semlock = _multiprocessing.SemLock(
PermissionError: [Errno 13] Permission denied
```

A claim running `make docs` on mediatore's own repository hit this on 2026-11-20. mkdocs'
`git-revision-date-localized` plugin builds a pool to read file dates, so the build fails.
ADR-0109 records the gap: "Python's `multiprocessing` locks already failed (Landlock refuses
`/dev/shm`)". The workload's only way around it is to turn off parallelism in the code it
runs, and a general workload cannot always do that. Other common users of `/dev/shm`:

- Python's `concurrent.futures.ProcessPoolExecutor`;
- PyTorch's data loaders;
- Chromium and Playwright;
- PostgreSQL;
- anything that calls `shm_open` directly.

The calls these need (`openat`, `ftruncate`, `mmap`, `munmap`, `futex`, `unlinkat`,
`fstat`) are on the seccomp allowlist already (`ALLOWED_SYSCALLS`,
`crates/mediatore-guest/src/seccomp.rs`). Only the directory and the Landlock grant are
missing.

## Decision

1. **`/dev/shm` is a directory on the claim's tmpfs, bound into the jail.** The guest makes
   `shm/` under the sandbox root beside `work/` and `tmp/`
   (`sandboxfs::prepare_split`). It belongs to the sandbox user, mode 0700. nsjail binds it
   at `/dev/shm` (`JailSpec::to_args`, `crates/mediatore-guest/src/jail.rs`), as it binds
   `tmp/` at `/tmp`. Never the VM's own `/dev/shm`: the jail's segments start empty and
   belong to the claim, and nothing the guest or the egress proxy keeps in shared memory is
   reachable from the jail.
   - **Never a tmpfs of nsjail's** (the 2026-11-20 draft). On the claim's tmpfs, `/dev/shm`
     carries the same `nosuid,nodev` and shares the size bound that `/work` and `/tmp` share,
     so there is no second size to choose. A held VM freezes it with the rest (ADR-0079
     decision 2), so the operator finds a tripped workload's segments where it left them.
   - The teardown wipes `shm/` with the claim's other directories when there was no mount to
     take them (`WIPED_DIRS`).

2. **Writable through Landlock, like `/tmp`.** `WRITABLE_IN_JAIL` gains `/dev/shm`, so
   `jail-exec` is handed `--writable /dev/shm`. The jail's Landlock set grants it with the
   other three directories (ADR-0024 decision 2). Unchanged:
   - the read-only rest of the jail;
   - the connect set;
   - the seccomp filters (ADR-0051, ADR-0108, ADR-0109).

   The process attribution of the tripwires
   ([ADR-0069](0069-tripwires-on-the-vm-a-decoy-the-workload-takes-ends-its-sandbox.md),
   `attrib.rs`) counts a binary under `/dev/shm` as `writable`, as under `/tmp`, because it
   reads the same constant.

3. **A confinement must grant it too.** When a claim's signed confinement replaces the
   default Landlock grants ([ADR-0106](0106-the-jails-landlock-set-comes-from-the-claims-signed-confinement.md),
   Proposed), `/dev/shm` is one of the grants it replaces. A confinement that leaves it out
   brings back the failure above for that claim, and does so on purpose. ADR-0106's default
   (no confinement) is `WRITABLE_IN_JAIL`, so it includes `/dev/shm`.

4. **No new asset, actor or boundary.** A directory inside the jail on the claim's tmpfs, of
   the same kind as `/tmp`, holding what the workload writes. The threat-model rows that name
   the writable set (TB-12, `docs/security/threat-model.md`) gain `/dev/shm` in the pass that
   follows this ADR.

## Post-quantum posture

None of the rule's triggers apply (`rules/post-quantum-cryptography.md`): no TLS, key, token,
signature, encrypted format or cryptographic dependency is added or changed.

## Consequences

- `crates/mediatore-guest/src/sandboxfs.rs`: `Layout::shm`, a fourth entry in `owners`,
  `shm` in `WIPED_DIRS`. `crates/mediatore-guest/src/jail.rs`: `JailSpec::shm`, the bind,
  the fourth entry of `WRITABLE_IN_JAIL`. `crates/mediatore-guest/src/guest.rs` wires the two.
- Tests:
  - unit tests pin the directory's owner and mode, the wipe, the bind (never a tmpfs, never
    the VM's) and the Landlock grant;
  - the live jail tests (`crates/mediatore/tests/jail_exec_live.rs`, `make jail-live-test`
    on the build host) run a `multiprocessing.Pool` in a real nsjail jail, and read
    `/dev/shm` back from the jail's own mountinfo, on the claim's tmpfs like `/tmp`.
- The guest image is unchanged: nsjail binds a directory as it already does for `/tmp`. The
  pools pick it up when they roll to a guest built from a release that carries this ADR
  (`docs/guides/deploying.md`).
- Live proof on a pool member before this is called proven: a claim that runs a
  `multiprocessing.Pool`, or mediatore's own `make docs`. Done on the v0.6.5 pools on
  2026-12-27 and 2026-12-28, on every host. The segments also last across restarts of the
  workload within the claim, like `/tmp`, and share the claim's one size bound (ENOSPC when
  the tmpfs is full, then `/work` and `/tmp` are full too).
- The hold keeps the segments only since 2026-12-29: until then the guest's unit had a mount
  namespace of its own, and a held VM kept none of the claim's files, `/dev/shm` included
  (ADR-0079 decision 2, amended 2026-12-29). Seen live with the fix on 2026-12-29: a held
  member kept `/dev/shm`'s marker and segment, read-only.
- ADR-0024 is annotated where it lists the writable directories, and ADR-0109's consequence
  that names the gap points here.
- Rejected:
  - **A tmpfs of nsjail's** (the 2026-11-20 draft): a second size to choose, and gone with the
    jail, so a held VM would keep nothing of it (ADR-0079).
  - **Binding the VM's `/dev/shm`:** shared with the guest and the proxy, and it outlives the
    jail's processes.
  - **Leaving it to workloads:** each one would patch its own code, and some cannot.
