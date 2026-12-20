<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR-0108: The workload cannot create a user namespace

**Status:** Accepted 2026-12-19 · **Date:** 2026-12-19 · **Amends:** [ADR-0051](0051-socket-families-and-io-uring-denied-to-the-workload-by-seccomp.md) decision 2 and its amendment of 2026-11-19 ("Second, user namespaces") · **Narrows:** threat model R-42

## Context

The jail runs the workload as the global sandbox uid with no user namespace of its own
(`--disable_clone_newuser`, `JailSpec::to_args`, `crates/mediatore-guest/src/jail.rs`;
[the jail network](0020-jail-network-nftables-keyed-by-sandbox-uid.md) decision 1 as amended).
That keeps the uid the one the nftables table, the unix attestor and the proxy's gate key on.
It does not stop the workload from making a user namespace itself.

A user namespace gives its creator every capability inside it. With them comes kernel code that
is otherwise root's alone: mount and the file systems mountable in a user namespace, netfilter
and the rest of a new network namespace, namespaced sysctls, `CAP_NET_RAW` sockets inside the
new namespace. Most local privilege escalations published against Linux in the last years start
there, and Debian 13 allows unprivileged user namespaces by default. For the jail it is the
largest kernel surface between the workload and root in the guest, and through root the node
identity.

What refuses it today:

- `unshare` is on `DENIED_SYSCALLS` (ADR-0051 decision 2), whatever its flags.
- `clone` and `clone3` are not refused. ADR-0051's amendment of 2026-11-19 said a rule on
  `clone`'s flags is possible but `clone3` takes its flags in a structure behind a pointer,
  which a seccomp filter cannot read, and put the bound in the image instead:
  `user.max_user_namespaces = 0`, not set until a boot showed `nsjail` and the SPIRE agent still
  start. Threat model R-42 records the gap.

Container runtimes solved the `clone3` half years ago. runc, containerd and Docker answer
`clone3` with `ENOSYS`: glibc (2.34 and later) and the other runtimes that try `clone3` first
take `ENOSYS` as "this kernel does not have it" and fall back to `clone`, whose flags a filter
does read. Nothing is lost: everything `clone3` adds over `clone` (`CLONE_INTO_CGROUP`, a
`set_tid` array, a pidfd without a slot in the flags) is either unused by an agent workload or
reachable through `clone` and `pidfd_open`.

The image half was blocked on a boot. What it needs is that nothing in the sandbox image creates
a user namespace. Checked on the built image (`ghcr.io/firestoned/mediatore-guest`, Debian 13,
systemd 257, 2026-12-19): no unit enabled in it sets `PrivateUsers=` or `DynamicUser=` (the one
unit with `PrivateUsers=yes` is `capsule@.service`, a template nothing instantiates; systemd's
system manager runs every other sandboxing option as root without a user namespace); `nsjail`
runs with `--disable_clone_newuser`; the SPIRE agent, its TPM plugin, `mediatore-guest`, the
egress proxy and the node-certificate units create none. No sandbox user logs in through PAM, so
no `systemd --user` manager runs for one.

## Decision

1. **A `clone` with a namespace flag fails `EPERM`.** The jail's seccomp policy
   (`crates/mediatore-guest/src/seccomp.rs`) gains one rule per flag in its `EPERM` filter:
   `CLONE_NEWUSER`, and with it the other six namespace flags `clone` reads (`CLONE_NEWNS`,
   `CLONE_NEWCGROUP`, `CLONE_NEWUTS`, `CLONE_NEWIPC`, `CLONE_NEWPID`, `CLONE_NEWNET`;
   `CLONE_NAMESPACE_FLAGS`). The six need `CAP_SYS_ADMIN` without a user namespace, which the
   jail does not have; refusing them in the filter makes that independent of the capability set,
   as Docker's default profile does. Each rule compares the low 32 bits of the first argument,
   which is where the flags are on every architecture seccompiler supports and all the kernel
   reads (`lower_32_bits(clone_flags)`). `CLONE_NEWTIME` is not on the list: in `clone`'s flags
   that bit is part of the exit signal. A `fork`, a `vfork`, a thread (glibc's, the Go runtime's)
   carries none of these flags and passes.

2. **`clone3` fails `ENOSYS`.** A third named filter, installed after the `EPERM` one, answers
   `clone3` with `ENOSYS` (`ENOSYS_SYSCALLS`), so libc falls back to `clone` and decision 1 judges
   the flags. Its match is disjoint from the other filters' (`clone3` is not refused by any of
   them), so the errno never depends on the kernel's order between filters; a unit test walks the
   calls the policy names and proves no two filters with different errnos refuse one.

3. **`unshare` and `setns` stay refused outright** (`DENIED_SYSCALLS`), whatever the flags.

4. **The image sets `user.max_user_namespaces = 0`.** In `image/sysctl/99-mediatore.conf`,
   asserted by `image/check.sh` beside the other kernel settings. This bounds every process on
   the VM, not only the jail: the egress proxy (its own user since ADR-0110, outside the jail, only
   the family filter), a process of the uid that got out of the jail, and root's own services. It is the
   layer under decisions 1 to 3, which carry the bound alone if a derived image drops the line.

5. **Tests.** Unit, in `seccomp.rs`: every namespace flag refused alone and beside the flags of
   `fork`, glibc's thread, `posix_spawn` and the Go runtime's thread, which pass; a high bit
   neither hides the flag nor makes one; `clone3` `ENOSYS` whatever its arguments; `unshare`
   `EPERM` whatever its flags; the egress proxy's family filter judges none of it. Live, in
   `crates/mediatore/tests/jail_exec_live.rs` (CI job `jail-live`, `make jail-live-test`, as
   root so a refusal is the filter's and not a missing capability): `unshare(CLONE_NEWUSER)` and
   a raw `clone(CLONE_NEWUSER)` fail `EPERM`, `clone3` fails `ENOSYS`, and Python threads (glibc
   tries `clone3`, falls back) and a child through `subprocess` still start. Against the filter
   before this ADR the raw `clone` step fails, which is the red.

## STRIDE

| Threat | STRIDE | Control |
| --- | --- | --- |
| The workload makes a user namespace with `clone(CLONE_NEWUSER)` and reaches root-only kernel code inside it | E | Decision 1: `EPERM` from the filter's flag rule; decision 4 under it |
| The workload makes one with `clone3`, whose flags the filter cannot read | E | Decision 2: `clone3` is `ENOSYS` whatever its arguments; decision 4 under it |
| The workload makes one with `unshare`, or joins another's with `setns` | E | Decision 3, unchanged from ADR-0051 |
| A process of the sandbox uid outside the jail (the proxy, or one that got out) makes one | E | Decision 4: `user.max_user_namespaces = 0` bounds every process on the VM |
| Refusing `clone3` breaks threads or child processes, and a workload fails in a way that looks like the platform's fault | D | Decision 2: `ENOSYS` is the errno libc falls back on; the live test starts threads and a child under the filter |
| A derived image drops the sysctl line | E | Decisions 1 to 3 carry the bound in the jail alone; `image/check.sh` fails an image without it |

## Consequences

- A workload that needs a user namespace no longer runs in the jail: rootless containers
  (`podman`, `buildah`), `bwrap`, Flatpak, and Chromium's namespace sandbox. Chromium-based
  browsers (Playwright, Puppeteer) then need `--no-sandbox`, which the jail and the VM replace;
  the guide says so. `unshare` was already refused, so most of these failed before this ADR too.
- The jail's policy is five filters on `aarch64` and six on `x86_64` once
  [ADR-0109](0109-the-jails-seccomp-policy-is-an-allowlist.md) lands beside this one;
  `seccomp_filters` in the `confinement applied` line says which.
- The image's sysctl now refuses user namespaces to root too. A later unit that sets
  `PrivateUsers=` or `DynamicUser=` fails to start (systemd exits it with status 224), which is
  a loud failure at the first boot, not a silent widening; such a unit needs this ADR revisited.
- The sysctl has not been proven on a booted pool VM: the inspection above is of the built image,
  not of a running one. The seccomp half is proven on the build host's kernel and in CI.

## Post-quantum posture

No cryptography. Nothing is signed, negotiated or encrypted.

## Architecture and threat model

CALM: the jail node's description names the user-namespace refusal
(`docs/architecture/calm/architecture.json`). Threat model: TB-12 gains the row; R-42 is narrowed
(the filter half by decisions 1 and 2, proven live; the sysctl line by decision 4) and is deleted
once a pool VM booted from an image carrying the line runs a claim to the end.
