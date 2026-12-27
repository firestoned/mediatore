<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR-0109: The jail's seccomp policy is an allowlist

**Status:** Accepted 2026-12-19 · **Date:** 2026-12-19 · **Amends:** [ADR-0051](0051-socket-families-and-io-uring-denied-to-the-workload-by-seccomp.md) decision 2 (its last bullet, "Anything else is allowed") · **Depends on:** [ADR-0108](0108-the-workload-cannot-create-a-user-namespace.md)

## Context

The jail's seccomp policy ([ADR-0051](0051-socket-families-and-io-uring-denied-to-the-workload-by-seccomp.md),
`crates/mediatore-guest/src/seccomp.rs`) is a denylist: argument rules on `socket` and
`socketpair`, nineteen syscalls refused by name, the x32 entry point refused, and everything else
allowed. ADR-0051 chose that on purpose, citing
[Landlock inside the jail](0024-landlock-inside-the-jail.md), which rejected "a seccomp allowlist
per image" as unwritable for an arbitrary workload image.

A denylist bounds what its authors thought of. Every syscall a kernel adds, and every old one
nobody listed, is open to the workload until someone notices: `kcmp`, `name_to_handle_at`, the
new mount API (`fsopen`, `fsmount`, `open_tree`, `move_mount`), `pidfd_getfd`, `syslog`,
`chroot`, the NUMA calls, `modify_ldt`. Most of them need a capability the jail does not have, so
the denylist leans on the capability set the way ADR-0051 set out not to; the rest are kernel
code reachable by any uid, which is where a jail's escapes come from.

What ADR-0024 rejected is a list **per image**: what a particular Node or Go image calls. That is
not the only allowlist there is. Every container runtime ships one list for every image: what
Linux userland needs, with what only a privileged process needs left out. Docker's default profile
(moby `profiles/seccomp/default.json`) has run the world's containers for a decade with it; runc,
containerd, Podman and Kubernetes' `RuntimeDefault` use the same shape. A workload that runs in a
default Docker container runs under it. The jail's workload is less privileged than that container
(no capabilities, no user namespace, Landlock on top), so a list of the same shape, trimmed to what
the jail cannot use anyway, describes what the workload is, as ADR-0051 asks of the policy, not
what one image runs.

The workloads this sandbox runs are agent tools and what they drive: Claude Code (Node), git,
`cargo` and `rustc`, Python, Go builds, a shell and coreutils, `curl` through the egress proxy.

## Decision

1. **The jail's default action is refusal with `EPERM`.** A fourth named filter lists the
   syscalls the workload may make (`ALLOWED_SYSCALLS`, and on `x86_64` also
   `ALLOWED_SYSCALLS_X86_64`); a call not on it fails `EPERM`, the errno a runtime reports as a
   failure instead of a crash. The rules ADR-0051 and ADR-0108 built stay as the filters before
   it, unchanged: the socket families (`EAFNOSUPPORT`), inet streams of TCP only, the namespace
   flags on `clone`, `DENIED_SYSCALLS` (`EPERM`, every name also off the allowlist, so an edit
   of the allowlist cannot open one of them without a test failing), `clone3` (`ENOSYS`) and the
   x32 filter. `socket`, `socketpair`, `clone`, `clone3` and `personality` are on the allowlist
   and judged on their arguments by the filters before it. A unit test proves no two filters with
   different errnos refuse one named call, so the kernel's order between filters never decides an
   errno.

2. **The list is Docker's default profile, trimmed, and names only.** Taken from the
   unconditional allow list of moby's `default.json` (Apache-2.0; a list of syscall names is not
   code, and nothing is copied under [ADR-0090](0090-a-dependency-we-use-less-than-500-lines-of-is-copied-in.md)),
   then:
   - **out**, because they need a capability the jail never has or are a container escape's
     ingredient: `chroot`, `name_to_handle_at` (the half of `open_by_handle_at` that finds a
     handle), `fanotify_mark`, `kcmp`, `pidfd_getfd`, `process_madvise`, `process_mrelease`,
     `memfd_secret`, `remap_file_pages`, `modify_ldt`, `set_thread_area` and `get_thread_area`,
     the old `epoll_ctl_old` and `epoll_wait_old`;
   - **out**, because Docker gates them on a capability: the mount API, `quotactl`, `acct`,
     `swapon`, `reboot`, `sethostname`, `setdomainname`, `settimeofday`, `clock_settime`,
     `syslog`, `vhangup`, `iopl`, `ioperm`, the NUMA calls (`mbind`, `set_mempolicy`,
     `get_mempolicy`, `migrate_pages`, `move_pages`), `bpf`, `perf_event_open`;
   - **out**, because the libc crate gives no number for them on the architectures the guest
     builds for, and a syscall table is upstream data we never copy
     ([rules/small-dependencies.md](https://github.com/firestoned/mediatore/blob/main/.claude/rules/small-dependencies.md)): `io_pgetevents`,
     `cachestat`, `map_shadow_stack`, the futex2 calls, `statmount`, `listmount`, the LSM calls;
     and `mseal`, kept above the bound of decision 3;
   - **in**, unlike a narrower list: `ptrace`, `process_vm_readv` and `process_vm_writev`, as
     ADR-0051 decided for `ptrace` (a debugger on the workload's own children; the PID namespace,
     the `subset=pid` `/proc` and Yama's scope bound whom it reaches); SysV IPC and POSIX message
     queues (the jail has its own IPC namespace); Linux AIO; `seccomp` and the three Landlock
     calls (they only narrow); `personality`, limited to Docker's five values (`PERSONALITIES`).
   - 248 names common to `x86_64` and `aarch64`, and 37 for `x86_64` alone (the calls the generic
     table never had, such as `open`, `stat`, `fork`, `poll`, plus `arch_prctl` and `fchmodat2`,
     which the libc crate numbers for `x86_64` only). Both lists are sorted, and a unit test pins
     their length.

3. **A number above the highest the policy names fails `ENOSYS`.** A last, raw filter
   (`enosys_above`, seven instructions) answers `ENOSYS` for every native number above the highest
   any filter names on the architecture (452, `fchmodat2`, on `x86_64`; 449, `futex_waitv`, on
   `aarch64`). The allowlist alone would answer `EPERM` for a syscall newer than it, and libc,
   which probes a new call and falls back to an older one only on `ENOSYS`, would report the
   failure: a workload image with a newer libc than the list was reviewed against would break. With
   this filter such a call is still refused, with the errno that means "this kernel does not have
   it", as runc does for the numbers a profile does not know. It is installed last because the
   allowlist answers `EPERM` for the same numbers and, among equal actions, the kernel answers with
   the most recently installed filter's errno (`seccomp_run_filters`, `kernel/seccomp.c`; seen on
   the build host's 6.12 on 2026-12-19, and the live test's step 38 proves it on every run). An
   x32 number is left to the x32 filter.

4. **A workload that needs a call off the list fails closed, and the list changes by ADR or
   reviewed pull request, never by configuration.** The call fails `EPERM` (or `ENOSYS`, decision
   3), which the workload reports as an ordinary error; nothing is logged in the guest, as nothing
   is for a Landlock refusal. There is no operator knob and no per-claim extension: a knob would
   make the policy something a claim's author argues with, and the jail's bound would differ by
   cluster. [ADR-0106](0106-the-jails-landlock-set-comes-from-the-claims-signed-confinement.md)
   (Proposed) carries a signed confinement per claim; if it is built, a named syscall group in that
   confinement (for example "debugging" or "numa") is the natural place for a narrow, signed
   extension, and that is a later ADR, not this one.

5. **The egress proxy is not changed.** It runs beside the jail as our own code and keeps the
   family filter alone ([ADR-0049](0049-a-guest-without-a-vtpm-attests-with-x509pop-and-a-certificate-its-host-signs.md) decision 12); the image's sysctl of ADR-0108 decision 4 bounds its
   user namespaces.

6. **Tests.** Unit, in `seccomp.rs`: the allowlist filter's default is `EPERM`; a sample of forty
   calls off the list (the mount API, `chroot`, `kcmp`, the NUMA calls, `syslog`, a made-up name)
   fail `EPERM`; every listed call passes with ordinary arguments, and the calls a shell, git, Node,
   Python, `cargo` and a Go build make that an older list could miss are on it; the lists are
   sorted, disjoint from the refusals and pinned; `personality` passes only its five values; the
   `ENOSYS` program, run by an interpreter of the kernel's classic BPF, allows every number up to
   its bound, refuses every one above it and leaves x32 and other architectures alone; on Linux the
   bound is 452 on `x86_64`. Live, in `crates/mediatore/tests/jail_exec_live.rs` (CI job
   `jail-live`, `make jail-live-test`, as root): `mseal` fails `ENOSYS`, `chroot`, `syslog` and a
   `personality` outside the five fail `EPERM` where root would otherwise succeed, and a second
   test, `ordinary_workloads_run_under_the_seccomp_allowlist`, runs a shell pipeline of dynamically
   linked binaries, `git init` to `git log`, Node with a worker thread, a child process, the file
   system and `crypto`, Python with a thread pool, TLS, `sqlite3` and a child, and `curl` to a
   server on the connect port, each under the whole policy.

## STRIDE

| Threat | STRIDE | Control |
| --- | --- | --- |
| The workload calls a syscall nobody put on the denylist and reaches kernel code the jail never needed | E | Decision 1: off the allowlist means `EPERM` |
| A kernel adds a syscall and the workload reaches it before the list is reviewed | E | Decisions 1 and 3: above the reviewed range is `ENOSYS`, never allowed |
| A workload image's newer libc probes a new syscall, gets `EPERM`, and fails where it would have fallen back | D | Decision 3: `ENOSYS` above the bound, the errno libc falls back on |
| A tool the agent runs needs a call the list leaves out and fails | D | Decision 4: fails closed with an errno the tool reports; the list is changed by review. The live tests run the common tools |
| An operator or a claim widens the policy for one workload | T/E | Decision 4: no configuration and no per-claim input; the list is code |
| An edit to the allowlist reopens a call ADR-0051 refused by name | E | Decision 1: `DENIED_SYSCALLS` stays a filter of its own, and a test proves none of its names is on the allowlist |
| Two filters answer one call with different errnos and the kernel's order picks one | T | Decision 1: a unit test proves the named filters' refusals with different errnos are disjoint; decision 3's overlap with the allowlist is ordered on purpose and proven live |

## Consequences

- What fails in the jail that ran before: `chroot`, `perf`, anything on the NUMA calls (a JVM
  with `-XX:+UseNUMA`, `numactl`), CRIU and other users of `kcmp`, tools on the new mount API,
  Wine (`modify_ldt`), and a glibc that enables CET shadow stacks (`map_shadow_stack`, off by
  default in Debian 13's glibc). Each fails with `EPERM` or `ENOSYS`, not a crash. Python's
  `multiprocessing` locks already failed (Landlock refuses `/dev/shm`), and are not this ADR's
  ([ADR-0058](0058-a-dev-shm-of-the-jails-own.md) gives the jail a `/dev/shm`).
- Checked by hand on the build host (Debian 13, 6.12) under `jail-exec`: `cargo new`, `cargo test`
  (threads, a child, `rustc` and `lld`), a Go binary (`kind version`, the Go runtime's threads and
  signals), a C program with threads built by `cc`, `make`, `tar` with `gzip`, Node, git and curl.
- The policy is six filters on `x86_64` (x32, families, arguments, `clone3`, the allowlist,
  `ENOSYS`) and five on `aarch64`; `seccomp_filters` in the `confinement applied` line says
  which. The kernel's action cache makes an allowed call with no argument rule as cheap as before.
- The list is longer than ADR-0051's and is reviewed like code: a pull request that adds a name says
  why in its body, and the pinned length makes the change visible.
- `aarch64` gets `ENOSYS` for `fchmodat2` (the libc crate does not number it there), so glibc falls
  back to `fchmodat`, as it does on a kernel older than 6.6.

## Post-quantum posture

No cryptography. Nothing is signed, negotiated or encrypted.

## Architecture and threat model

CALM: the jail node's description says the policy is an allowlist
(`docs/architecture/calm/architecture.json`). Threat model: TB-12's seccomp rows and §7's guest
hardening name the allowlist and the `ENOSYS` bound.
