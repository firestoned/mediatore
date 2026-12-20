// Copyright (c) 2026 Erick Bourgeois, mediatore
// SPDX-License-Identifier: Apache-2.0

//! The third layer inside the jail (ADR-0051, ADR-0108, ADR-0109): a seccomp-bpf policy
//! applied by `mediatore jail-exec` after Landlock and before the workload's exec. Since
//! ADR-0109 it is an allowlist: a call that is not on [`ALLOWED_SYSCALLS`] fails `EPERM`.
//! On top of it sit the argument rules ADR-0051 built (the *kind* of socket, which neither
//! nftables nor Landlock can name) and ADR-0108's (no namespace from `clone`, `clone3` sent
//! back to libc's fallback with `ENOSYS`). The policy is plain data here, pinned by unit
//! tests on every platform and evaluated by [`verdict`] so the tests need no kernel; on
//! Linux it is compiled with `seccompiler` and installed.

/// `EPERM`, the Linux value on every architecture the guest runs on.
pub const EPERM: i32 = 1;
/// `EAFNOSUPPORT`, what a refused socket family reports.
pub const EAFNOSUPPORT: i32 = 97;
/// `ENOSYS`, what a call the policy hands back to libc's fallback reports: `clone3`
/// ([`ENOSYS_SYSCALLS`]) and every number above the highest the policy names
/// ([`enosys_above`]). libc takes `ENOSYS` as "this kernel does not have it" and uses the
/// older call; `EPERM` it would report as a failure (ADR-0108 decision 2, ADR-0109 decision 3).
pub const ENOSYS: i32 = 38;

/// `AF_UNIX`, `AF_INET`, `AF_INET6`: the only families the workload may open (an allowlist
/// of three, so every family added later is closed).
pub const ALLOWED_FAMILIES: [u64; 3] = [1, 2, 10];
/// The inet families whose sockets must also be streams.
pub const INET_FAMILIES: [u64; 2] = [2, 10];
/// The protocols an inet socket may name: `0` (the family's default for a stream, TCP) and
/// `IPPROTO_TCP`. Anything else on a stream type is another transport behind the same type
/// (MPTCP is protocol 262), which ADR-0051's amendment of 2026-11-19 closes here too.
pub const INET_STREAM_PROTOCOLS: [u64; 2] = [0, 6];
/// `SOCK_STREAM`.
pub const SOCK_STREAM: u64 = 1;
/// `SOCK_TYPE_MASK`: the kernel's own mask, which drops `SOCK_NONBLOCK` and `SOCK_CLOEXEC`.
pub const SOCK_TYPE_MASK: u64 = 0xf;

/// `CLONE_NEWUSER`: the flag ADR-0108 exists for. A user namespace gives its creator every
/// capability inside it, and with them the kernel code (mounts, netfilter, namespaced
/// sysctls) that is otherwise root's alone.
pub const CLONE_NEWUSER: u64 = 0x1000_0000;
/// Every namespace flag `clone` takes: `CLONE_NEWNS`, `CLONE_NEWCGROUP`, `CLONE_NEWUTS`,
/// `CLONE_NEWIPC`, [`CLONE_NEWUSER`], `CLONE_NEWPID`, `CLONE_NEWNET`. A `clone` with any of
/// them fails `EPERM` (ADR-0108 decision 1). Without `CLONE_NEWUSER` the other six need
/// `CAP_SYS_ADMIN`, which the jail does not have; refusing them here makes that independent
/// of the capability set, as Docker's default profile does. `CLONE_NEWTIME` (`0x80`) is not
/// here: in `clone`'s flags that bit is part of the exit signal, and only `unshare` and
/// `clone3` (both refused) read it as a namespace.
pub const CLONE_NAMESPACE_FLAGS: [u64; 7] = [
    0x0002_0000,
    0x0200_0000,
    0x0400_0000,
    0x0800_0000,
    CLONE_NEWUSER,
    0x2000_0000,
    0x4000_0000,
];

/// The `personality` values a call may set, Docker's default profile's set: `PER_LINUX`,
/// `PER_LINUX32`, `UNAME26`, `PER_LINUX32 | UNAME26`, and `0xffffffff`, which only reads the
/// current one. Any other value (`ADDR_NO_RANDOMIZE`, `READ_IMPLIES_EXEC`) fails `EPERM`
/// (ADR-0109 decision 2). The guest unit's `LockPersonality=yes` is the layer outside it.
pub const PERSONALITIES: [u64; 5] = [0x0, 0x8, 0x2_0000, 0x2_0008, 0xffff_ffff];

/// Syscalls refused outright with `EPERM`. Each is already refused by a dropped capability
/// or by Landlock; listing it makes the refusal independent of both (ADR-0051 decision 2).
/// None is on [`ALLOWED_SYSCALLS`] either (ADR-0109): this list keeps each refusal named, so
/// a later edit of the allowlist cannot open one of them without a test failing.
/// `ptrace` is not here: a filter cannot tell the jail's own processes from others, and the
/// `subset=pid` `/proc` (ADR-0036) with Yama's scope carries it. The three key-management
/// calls are here because nothing else refuses them: a key linked to the uid's user keyring
/// outlives the jail, the claim and the user, and the next user given the same uid would find
/// it. No workload in the jail has a use for the kernel keyring. `unshare` refuses every
/// namespace whatever its flags (ADR-0108 decision 1).
pub const DENIED_SYSCALLS: &[&str] = &[
    "io_uring_setup",
    "io_uring_enter",
    "io_uring_register",
    "bpf",
    "userfaultfd",
    "perf_event_open",
    "kexec_load",
    "init_module",
    "finit_module",
    "delete_module",
    "mount",
    "umount2",
    "pivot_root",
    "setns",
    "unshare",
    "open_by_handle_at",
    "add_key",
    "keyctl",
    "request_key",
];

/// Syscalls refused with [`ENOSYS`] rather than `EPERM`. `clone3` takes its flags in a
/// structure behind a pointer, which a seccomp filter cannot read, so the filter cannot tell
/// a thread from a new user namespace; refused with `ENOSYS`, glibc (2.34 and later) and
/// every runtime that tries it first fall back to `clone`, whose flags the filter does read
/// ([`CLONE_NAMESPACE_FLAGS`]). The approach runc, containerd and Docker take (ADR-0108
/// decision 2).
pub const ENOSYS_SYSCALLS: &[&str] = &["clone3"];

/// The allowlist (ADR-0109): every syscall the workload may make on every architecture the
/// guest builds for (`x86_64`, `aarch64`); everything else fails `EPERM`. The names are taken
/// from Docker's default seccomp profile (moby `profiles/seccomp/default.json`, Apache-2.0;
/// names only, no code), trimmed as ADR-0109 decision 2 says: no call that needs a capability
/// the jail lacks, no legacy or other-architecture name, nothing the libc crate cannot number.
/// A name on this list is not refused by the default action; `socket`, `socketpair`, `clone`,
/// `clone3` and `personality` are still judged on their arguments by the filters before it.
/// Kept sorted; a change is an ADR or a reviewed pull request, never configuration.
pub const ALLOWED_SYSCALLS: &[&str] = &[
    "accept",
    "accept4",
    "adjtimex",
    "bind",
    "brk",
    "capget",
    "capset",
    "chdir",
    "clock_adjtime",
    "clock_getres",
    "clock_gettime",
    "clock_nanosleep",
    "clone",
    "clone3",
    "close",
    "close_range",
    "connect",
    "copy_file_range",
    "dup",
    "dup3",
    "epoll_create1",
    "epoll_ctl",
    "epoll_pwait",
    "epoll_pwait2",
    "eventfd2",
    "execve",
    "execveat",
    "exit",
    "exit_group",
    "faccessat",
    "faccessat2",
    "fadvise64",
    "fallocate",
    "fchdir",
    "fchmod",
    "fchmodat",
    "fchown",
    "fchownat",
    "fcntl",
    "fdatasync",
    "fgetxattr",
    "flistxattr",
    "flock",
    "fremovexattr",
    "fsetxattr",
    "fstat",
    "fstatfs",
    "fsync",
    "ftruncate",
    "futex",
    "futex_waitv",
    "get_robust_list",
    "getcpu",
    "getcwd",
    "getdents64",
    "getegid",
    "geteuid",
    "getgid",
    "getgroups",
    "getitimer",
    "getpeername",
    "getpgid",
    "getpid",
    "getppid",
    "getpriority",
    "getrandom",
    "getresgid",
    "getresuid",
    "getrlimit",
    "getrusage",
    "getsid",
    "getsockname",
    "getsockopt",
    "gettid",
    "gettimeofday",
    "getuid",
    "getxattr",
    "inotify_add_watch",
    "inotify_init1",
    "inotify_rm_watch",
    "io_cancel",
    "io_destroy",
    "io_getevents",
    "io_setup",
    "io_submit",
    "ioctl",
    "ioprio_get",
    "ioprio_set",
    "kill",
    "landlock_add_rule",
    "landlock_create_ruleset",
    "landlock_restrict_self",
    "lgetxattr",
    "linkat",
    "listen",
    "listxattr",
    "llistxattr",
    "lremovexattr",
    "lseek",
    "lsetxattr",
    "madvise",
    "membarrier",
    "memfd_create",
    "mincore",
    "mkdirat",
    "mknodat",
    "mlock",
    "mlock2",
    "mlockall",
    "mmap",
    "mprotect",
    "mq_getsetattr",
    "mq_notify",
    "mq_open",
    "mq_timedreceive",
    "mq_timedsend",
    "mq_unlink",
    "mremap",
    "msgctl",
    "msgget",
    "msgrcv",
    "msgsnd",
    "msync",
    "munlock",
    "munlockall",
    "munmap",
    "nanosleep",
    "newfstatat",
    "openat",
    "openat2",
    "personality",
    "pidfd_open",
    "pidfd_send_signal",
    "pipe2",
    "pkey_alloc",
    "pkey_free",
    "pkey_mprotect",
    "ppoll",
    "prctl",
    "pread64",
    "preadv",
    "preadv2",
    "prlimit64",
    "process_vm_readv",
    "process_vm_writev",
    "pselect6",
    "ptrace",
    "pwrite64",
    "pwritev",
    "pwritev2",
    "read",
    "readahead",
    "readlinkat",
    "readv",
    "recvfrom",
    "recvmmsg",
    "recvmsg",
    "removexattr",
    "renameat",
    "renameat2",
    "restart_syscall",
    "rseq",
    "rt_sigaction",
    "rt_sigpending",
    "rt_sigprocmask",
    "rt_sigqueueinfo",
    "rt_sigreturn",
    "rt_sigsuspend",
    "rt_sigtimedwait",
    "rt_tgsigqueueinfo",
    "sched_get_priority_max",
    "sched_get_priority_min",
    "sched_getaffinity",
    "sched_getattr",
    "sched_getparam",
    "sched_getscheduler",
    "sched_rr_get_interval",
    "sched_setaffinity",
    "sched_setattr",
    "sched_setparam",
    "sched_setscheduler",
    "sched_yield",
    "seccomp",
    "semctl",
    "semget",
    "semop",
    "semtimedop",
    "sendfile",
    "sendmmsg",
    "sendmsg",
    "sendto",
    "set_robust_list",
    "set_tid_address",
    "setfsgid",
    "setfsuid",
    "setgid",
    "setgroups",
    "setitimer",
    "setpgid",
    "setpriority",
    "setregid",
    "setresgid",
    "setresuid",
    "setreuid",
    "setrlimit",
    "setsid",
    "setsockopt",
    "setuid",
    "setxattr",
    "shmat",
    "shmctl",
    "shmdt",
    "shmget",
    "shutdown",
    "sigaltstack",
    "signalfd4",
    "socket",
    "socketpair",
    "splice",
    "statfs",
    "statx",
    "symlinkat",
    "sync",
    "sync_file_range",
    "syncfs",
    "sysinfo",
    "tee",
    "tgkill",
    "timer_create",
    "timer_delete",
    "timer_getoverrun",
    "timer_gettime",
    "timer_settime",
    "timerfd_create",
    "timerfd_gettime",
    "timerfd_settime",
    "times",
    "tkill",
    "truncate",
    "umask",
    "uname",
    "unlinkat",
    "utimensat",
    "vmsplice",
    "wait4",
    "waitid",
    "write",
    "writev",
];

/// The allowlist's `x86_64`-only part: the older calls the generic syscall table (`aarch64`)
/// never had (`open`, `stat`, `fork`, `poll`, ...), which an `x86_64` libc or static binary
/// still makes, `arch_prctl` (thread-local storage), and `fchmodat2`, which the libc crate
/// numbers for `x86_64` alone (on `aarch64` it is above [`enosys_above`]'s bound and gets
/// `ENOSYS`, so glibc falls back to `fchmodat`).
pub const ALLOWED_SYSCALLS_X86_64: &[&str] = &[
    "access",
    "alarm",
    "arch_prctl",
    "chmod",
    "chown",
    "creat",
    "dup2",
    "epoll_create",
    "epoll_wait",
    "eventfd",
    "fchmodat2",
    "fork",
    "futimesat",
    "getdents",
    "getpgrp",
    "inotify_init",
    "lchown",
    "link",
    "lstat",
    "mkdir",
    "mknod",
    "open",
    "pause",
    "pipe",
    "poll",
    "readlink",
    "rename",
    "rmdir",
    "select",
    "signalfd",
    "stat",
    "symlink",
    "time",
    "unlink",
    "utime",
    "utimes",
    "vfork",
];

/// The bit that marks a syscall number of the x32 ABI on `x86_64` (`__X32_SYSCALL_BIT`). An
/// x32 call arrives with the `x86_64` audit architecture and its own number with this bit
/// set, so a rule on a plain number never matches it: every number at or above it is
/// refused by a filter of its own ([`x32_filter`]), on a kernel built with x32 or not.
pub const X32_SYSCALL_BIT: u32 = 0x4000_0000;

/// How a syscall argument is compared.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    /// Equal.
    Eq,
    /// Not equal.
    Ne,
    /// `(arg & mask) == value`.
    MaskedEq(u64),
}

/// One argument condition; all of a rule's conditions must hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cond {
    /// Argument index.
    pub arg: u8,
    /// The comparison.
    pub op: Op,
    /// The value compared against (the low 32 bits: these are `int` arguments).
    pub value: u64,
}

/// A syscall and the conditions under which it matches; no condition means always.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    /// The syscall's name.
    pub syscall: &'static str,
    /// All must hold; empty matches every call.
    pub conds: Vec<Cond>,
}

/// What a filter does with the calls its rules match.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Listed {
    /// A matched call fails with the filter's errno; everything else is allowed.
    Refused,
    /// A matched call is allowed; everything else fails with the filter's errno (ADR-0109).
    Allowed,
}

/// A set of rules and the one errno the filter answers with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Filter {
    /// What a refused call returns.
    pub errno: i32,
    /// Whether the rules name what is refused or what is allowed.
    pub listed: Listed,
    /// Any one may match.
    pub rules: Vec<Rule>,
}

impl Filter {
    /// The errno this filter returns for the call, or `None` when it allows it.
    #[must_use]
    pub fn verdict(&self, syscall: &str, args: [u64; 6]) -> Option<i32> {
        let hit = self.rules.iter().any(|r| {
            r.syscall == syscall
                && r.conds.iter().all(|c| {
                    let a = args[usize::from(c.arg)] & 0xffff_ffff;
                    match c.op {
                        Op::Eq => a == c.value,
                        Op::Ne => a != c.value,
                        Op::MaskedEq(m) => a & m == c.value,
                    }
                })
        });
        match self.listed {
            Listed::Refused => hit.then_some(self.errno),
            Listed::Allowed => (!hit).then_some(self.errno),
        }
    }
}

/// The four named filters of the policy, in the order they are installed: the socket
/// families (`EAFNOSUPPORT`), the argument rules and the named refusals (`EPERM`), `clone3`
/// (`ENOSYS`), and the allowlist (`EPERM` for everything not on it). Where two filters with
/// different errnos could refuse one call the kernel would answer with the most recently
/// installed one's, so their matches are kept disjoint instead (a test proves it): a socket
/// call is refused by the family filter only when its family is not allowed and by the
/// second only when the family is inet; `clone3` is on the allowlist, so only the `ENOSYS`
/// filter refuses it. The second and the fourth overlap (a named refusal is also off the
/// allowlist) and agree on `EPERM`.
#[must_use]
pub fn filters() -> [Filter; 4] {
    let cond = |arg, op, value| Cond { arg, op, value };
    // socket() and socketpair(): a domain outside the allowlist, every `Ne` must hold.
    let outside: Vec<Cond> = ALLOWED_FAMILIES
        .iter()
        .map(|f| cond(0, Op::Ne, *f))
        .collect();
    let mut family = Vec::new();
    for syscall in ["socket", "socketpair"] {
        family.push(Rule {
            syscall,
            conds: outside.clone(),
        });
    }
    // socket() on an inet family whose type (after the kernel's own mask) is not a stream:
    // one rule per other type value, as a masked comparison has no "not equal".
    let mut rest = Vec::new();
    for domain in INET_FAMILIES {
        for ty in (0..=SOCK_TYPE_MASK).filter(|t| *t != SOCK_STREAM) {
            rest.push(Rule {
                syscall: "socket",
                conds: vec![
                    cond(0, Op::Eq, domain),
                    cond(1, Op::MaskedEq(SOCK_TYPE_MASK), ty),
                ],
            });
        }
    }
    // socket() on an inet family whose protocol is none of the allowed ones, every `Ne` must
    // hold: one rule per family, whatever the type (a type that is not a stream is refused
    // above with the same errno).
    for domain in INET_FAMILIES {
        let mut conds = vec![cond(0, Op::Eq, domain)];
        conds.extend(INET_STREAM_PROTOCOLS.iter().map(|p| cond(2, Op::Ne, *p)));
        rest.push(Rule {
            syscall: "socket",
            conds,
        });
    }
    // clone() with any namespace flag (ADR-0108): one rule per flag, as a masked comparison
    // has no "not zero". The flags are the first argument on every architecture seccompiler
    // supports (`x86_64`, `aarch64`, `riscv64`).
    for flag in CLONE_NAMESPACE_FLAGS {
        rest.push(Rule {
            syscall: "clone",
            conds: vec![cond(0, Op::MaskedEq(flag), flag)],
        });
    }
    // personality() with a value outside the allowed ones, every `Ne` must hold.
    rest.push(Rule {
        syscall: "personality",
        conds: PERSONALITIES.iter().map(|p| cond(0, Op::Ne, *p)).collect(),
    });
    rest.extend(DENIED_SYSCALLS.iter().map(|syscall| Rule {
        syscall,
        conds: vec![],
    }));
    let enosys = ENOSYS_SYSCALLS
        .iter()
        .map(|syscall| Rule {
            syscall,
            conds: vec![],
        })
        .collect();
    let allowed = allowed_syscalls()
        .map(|syscall| Rule {
            syscall,
            conds: vec![],
        })
        .collect();
    [
        Filter {
            errno: EAFNOSUPPORT,
            listed: Listed::Refused,
            rules: family,
        },
        Filter {
            errno: EPERM,
            listed: Listed::Refused,
            rules: rest,
        },
        Filter {
            errno: ENOSYS,
            listed: Listed::Refused,
            rules: enosys,
        },
        Filter {
            errno: EPERM,
            listed: Listed::Allowed,
            rules: allowed,
        },
    ]
}

/// The allowlist for the architecture this is built for: [`ALLOWED_SYSCALLS`], and on
/// `x86_64` [`ALLOWED_SYSCALLS_X86_64`] too.
pub fn allowed_syscalls() -> impl Iterator<Item = &'static str> {
    let x86: &[&str] = if cfg!(target_arch = "x86_64") {
        ALLOWED_SYSCALLS_X86_64
    } else {
        &[]
    };
    ALLOWED_SYSCALLS.iter().chain(x86).copied()
}

/// The family filter alone: `socket` and `socketpair` on a family outside
/// [`ALLOWED_FAMILIES`] fail `EAFNOSUPPORT`, and nothing else is refused. For a process of
/// mediatore's own that runs beside the jail as the sandbox user and reads what the workload
/// sends (the egress proxy): it needs unix sockets (the Workload API) and inet ones of both
/// types (TCP, and UDP for a resolver on a pool without gateways), so the jail's type and
/// protocol rules do not fit it, and the families nftables and Landlock cannot name
/// (`AF_VSOCK` to the hypervisor's host, `AF_NETLINK`, `AF_PACKET`) are closed to it exactly
/// as they are to the workload.
#[must_use]
pub fn family_filter() -> Filter {
    let [family, ..] = filters();
    family
}

/// What the combined named policy answers for a call. The kernel runs every filter and, among
/// equal actions, answers with the most recently installed one's errno, so this walks them
/// newest first. [`enosys_above`], installed last, judges numbers no name reaches and is
/// pinned by its own tests.
#[must_use]
pub fn verdict(syscall: &str, args: [u64; 6]) -> Option<i32> {
    filters()
        .iter()
        .rev()
        .find_map(|f| f.verdict(syscall, args))
}

/// The syscall number of a name in the policy, for the architecture this is built for.
#[cfg(target_os = "linux")]
#[allow(clippy::too_many_lines)] // a lookup table: one arm per syscall the policy names
fn syscall_nr(name: &str) -> Option<i64> {
    Some(match name {
        "io_uring_setup" => libc::SYS_io_uring_setup,
        "io_uring_enter" => libc::SYS_io_uring_enter,
        "io_uring_register" => libc::SYS_io_uring_register,
        "bpf" => libc::SYS_bpf,
        "userfaultfd" => libc::SYS_userfaultfd,
        "perf_event_open" => libc::SYS_perf_event_open,
        "kexec_load" => libc::SYS_kexec_load,
        "init_module" => libc::SYS_init_module,
        "finit_module" => libc::SYS_finit_module,
        "delete_module" => libc::SYS_delete_module,
        "mount" => libc::SYS_mount,
        "umount2" => libc::SYS_umount2,
        "pivot_root" => libc::SYS_pivot_root,
        "setns" => libc::SYS_setns,
        "unshare" => libc::SYS_unshare,
        "open_by_handle_at" => libc::SYS_open_by_handle_at,
        "add_key" => libc::SYS_add_key,
        "keyctl" => libc::SYS_keyctl,
        "request_key" => libc::SYS_request_key,
        "accept" => libc::SYS_accept,
        "accept4" => libc::SYS_accept4,
        "adjtimex" => libc::SYS_adjtimex,
        "bind" => libc::SYS_bind,
        "brk" => libc::SYS_brk,
        "capget" => libc::SYS_capget,
        "capset" => libc::SYS_capset,
        "chdir" => libc::SYS_chdir,
        "clock_adjtime" => libc::SYS_clock_adjtime,
        "clock_getres" => libc::SYS_clock_getres,
        "clock_gettime" => libc::SYS_clock_gettime,
        "clock_nanosleep" => libc::SYS_clock_nanosleep,
        "clone" => libc::SYS_clone,
        "clone3" => libc::SYS_clone3,
        "close" => libc::SYS_close,
        "close_range" => libc::SYS_close_range,
        "connect" => libc::SYS_connect,
        "copy_file_range" => libc::SYS_copy_file_range,
        "dup" => libc::SYS_dup,
        "dup3" => libc::SYS_dup3,
        "epoll_create1" => libc::SYS_epoll_create1,
        "epoll_ctl" => libc::SYS_epoll_ctl,
        "epoll_pwait" => libc::SYS_epoll_pwait,
        "epoll_pwait2" => libc::SYS_epoll_pwait2,
        "eventfd2" => libc::SYS_eventfd2,
        "execve" => libc::SYS_execve,
        "execveat" => libc::SYS_execveat,
        "exit" => libc::SYS_exit,
        "exit_group" => libc::SYS_exit_group,
        "faccessat" => libc::SYS_faccessat,
        "faccessat2" => libc::SYS_faccessat2,
        "fadvise64" => libc::SYS_fadvise64,
        "fallocate" => libc::SYS_fallocate,
        "fchdir" => libc::SYS_fchdir,
        "fchmod" => libc::SYS_fchmod,
        "fchmodat" => libc::SYS_fchmodat,
        "fchown" => libc::SYS_fchown,
        "fchownat" => libc::SYS_fchownat,
        "fcntl" => libc::SYS_fcntl,
        "fdatasync" => libc::SYS_fdatasync,
        "fgetxattr" => libc::SYS_fgetxattr,
        "flistxattr" => libc::SYS_flistxattr,
        "flock" => libc::SYS_flock,
        "fremovexattr" => libc::SYS_fremovexattr,
        "fsetxattr" => libc::SYS_fsetxattr,
        "fstat" => libc::SYS_fstat,
        "fstatfs" => libc::SYS_fstatfs,
        "fsync" => libc::SYS_fsync,
        "ftruncate" => libc::SYS_ftruncate,
        "futex" => libc::SYS_futex,
        "futex_waitv" => libc::SYS_futex_waitv,
        "get_robust_list" => libc::SYS_get_robust_list,
        "getcpu" => libc::SYS_getcpu,
        "getcwd" => libc::SYS_getcwd,
        "getdents64" => libc::SYS_getdents64,
        "getegid" => libc::SYS_getegid,
        "geteuid" => libc::SYS_geteuid,
        "getgid" => libc::SYS_getgid,
        "getgroups" => libc::SYS_getgroups,
        "getitimer" => libc::SYS_getitimer,
        "getpeername" => libc::SYS_getpeername,
        "getpgid" => libc::SYS_getpgid,
        "getpid" => libc::SYS_getpid,
        "getppid" => libc::SYS_getppid,
        "getpriority" => libc::SYS_getpriority,
        "getrandom" => libc::SYS_getrandom,
        "getresgid" => libc::SYS_getresgid,
        "getresuid" => libc::SYS_getresuid,
        "getrlimit" => libc::SYS_getrlimit,
        "getrusage" => libc::SYS_getrusage,
        "getsid" => libc::SYS_getsid,
        "getsockname" => libc::SYS_getsockname,
        "getsockopt" => libc::SYS_getsockopt,
        "gettid" => libc::SYS_gettid,
        "gettimeofday" => libc::SYS_gettimeofday,
        "getuid" => libc::SYS_getuid,
        "getxattr" => libc::SYS_getxattr,
        "inotify_add_watch" => libc::SYS_inotify_add_watch,
        "inotify_init1" => libc::SYS_inotify_init1,
        "inotify_rm_watch" => libc::SYS_inotify_rm_watch,
        "io_cancel" => libc::SYS_io_cancel,
        "io_destroy" => libc::SYS_io_destroy,
        "io_getevents" => libc::SYS_io_getevents,
        "io_setup" => libc::SYS_io_setup,
        "io_submit" => libc::SYS_io_submit,
        "ioctl" => libc::SYS_ioctl,
        "ioprio_get" => libc::SYS_ioprio_get,
        "ioprio_set" => libc::SYS_ioprio_set,
        "kill" => libc::SYS_kill,
        "landlock_add_rule" => libc::SYS_landlock_add_rule,
        "landlock_create_ruleset" => libc::SYS_landlock_create_ruleset,
        "landlock_restrict_self" => libc::SYS_landlock_restrict_self,
        "lgetxattr" => libc::SYS_lgetxattr,
        "linkat" => libc::SYS_linkat,
        "listen" => libc::SYS_listen,
        "listxattr" => libc::SYS_listxattr,
        "llistxattr" => libc::SYS_llistxattr,
        "lremovexattr" => libc::SYS_lremovexattr,
        "lseek" => libc::SYS_lseek,
        "lsetxattr" => libc::SYS_lsetxattr,
        "madvise" => libc::SYS_madvise,
        "membarrier" => libc::SYS_membarrier,
        "memfd_create" => libc::SYS_memfd_create,
        "mincore" => libc::SYS_mincore,
        "mkdirat" => libc::SYS_mkdirat,
        "mknodat" => libc::SYS_mknodat,
        "mlock" => libc::SYS_mlock,
        "mlock2" => libc::SYS_mlock2,
        "mlockall" => libc::SYS_mlockall,
        "mmap" => libc::SYS_mmap,
        "mprotect" => libc::SYS_mprotect,
        "mq_getsetattr" => libc::SYS_mq_getsetattr,
        "mq_notify" => libc::SYS_mq_notify,
        "mq_open" => libc::SYS_mq_open,
        "mq_timedreceive" => libc::SYS_mq_timedreceive,
        "mq_timedsend" => libc::SYS_mq_timedsend,
        "mq_unlink" => libc::SYS_mq_unlink,
        "mremap" => libc::SYS_mremap,
        "msgctl" => libc::SYS_msgctl,
        "msgget" => libc::SYS_msgget,
        "msgrcv" => libc::SYS_msgrcv,
        "msgsnd" => libc::SYS_msgsnd,
        "msync" => libc::SYS_msync,
        "munlock" => libc::SYS_munlock,
        "munlockall" => libc::SYS_munlockall,
        "munmap" => libc::SYS_munmap,
        "nanosleep" => libc::SYS_nanosleep,
        "newfstatat" => libc::SYS_newfstatat,
        "openat" => libc::SYS_openat,
        "openat2" => libc::SYS_openat2,
        "personality" => libc::SYS_personality,
        "pidfd_open" => libc::SYS_pidfd_open,
        "pidfd_send_signal" => libc::SYS_pidfd_send_signal,
        "pipe2" => libc::SYS_pipe2,
        "pkey_alloc" => libc::SYS_pkey_alloc,
        "pkey_free" => libc::SYS_pkey_free,
        "pkey_mprotect" => libc::SYS_pkey_mprotect,
        "ppoll" => libc::SYS_ppoll,
        "prctl" => libc::SYS_prctl,
        "pread64" => libc::SYS_pread64,
        "preadv" => libc::SYS_preadv,
        "preadv2" => libc::SYS_preadv2,
        "prlimit64" => libc::SYS_prlimit64,
        "process_vm_readv" => libc::SYS_process_vm_readv,
        "process_vm_writev" => libc::SYS_process_vm_writev,
        "pselect6" => libc::SYS_pselect6,
        "ptrace" => libc::SYS_ptrace,
        "pwrite64" => libc::SYS_pwrite64,
        "pwritev" => libc::SYS_pwritev,
        "pwritev2" => libc::SYS_pwritev2,
        "read" => libc::SYS_read,
        "readahead" => libc::SYS_readahead,
        "readlinkat" => libc::SYS_readlinkat,
        "readv" => libc::SYS_readv,
        "recvfrom" => libc::SYS_recvfrom,
        "recvmmsg" => libc::SYS_recvmmsg,
        "recvmsg" => libc::SYS_recvmsg,
        "removexattr" => libc::SYS_removexattr,
        "renameat" => libc::SYS_renameat,
        "renameat2" => libc::SYS_renameat2,
        "restart_syscall" => libc::SYS_restart_syscall,
        "rseq" => libc::SYS_rseq,
        "rt_sigaction" => libc::SYS_rt_sigaction,
        "rt_sigpending" => libc::SYS_rt_sigpending,
        "rt_sigprocmask" => libc::SYS_rt_sigprocmask,
        "rt_sigqueueinfo" => libc::SYS_rt_sigqueueinfo,
        "rt_sigreturn" => libc::SYS_rt_sigreturn,
        "rt_sigsuspend" => libc::SYS_rt_sigsuspend,
        "rt_sigtimedwait" => libc::SYS_rt_sigtimedwait,
        "rt_tgsigqueueinfo" => libc::SYS_rt_tgsigqueueinfo,
        "sched_get_priority_max" => libc::SYS_sched_get_priority_max,
        "sched_get_priority_min" => libc::SYS_sched_get_priority_min,
        "sched_getaffinity" => libc::SYS_sched_getaffinity,
        "sched_getattr" => libc::SYS_sched_getattr,
        "sched_getparam" => libc::SYS_sched_getparam,
        "sched_getscheduler" => libc::SYS_sched_getscheduler,
        "sched_rr_get_interval" => libc::SYS_sched_rr_get_interval,
        "sched_setaffinity" => libc::SYS_sched_setaffinity,
        "sched_setattr" => libc::SYS_sched_setattr,
        "sched_setparam" => libc::SYS_sched_setparam,
        "sched_setscheduler" => libc::SYS_sched_setscheduler,
        "sched_yield" => libc::SYS_sched_yield,
        "seccomp" => libc::SYS_seccomp,
        "semctl" => libc::SYS_semctl,
        "semget" => libc::SYS_semget,
        "semop" => libc::SYS_semop,
        "semtimedop" => libc::SYS_semtimedop,
        "sendfile" => libc::SYS_sendfile,
        "sendmmsg" => libc::SYS_sendmmsg,
        "sendmsg" => libc::SYS_sendmsg,
        "sendto" => libc::SYS_sendto,
        "set_robust_list" => libc::SYS_set_robust_list,
        "set_tid_address" => libc::SYS_set_tid_address,
        "setfsgid" => libc::SYS_setfsgid,
        "setfsuid" => libc::SYS_setfsuid,
        "setgid" => libc::SYS_setgid,
        "setgroups" => libc::SYS_setgroups,
        "setitimer" => libc::SYS_setitimer,
        "setpgid" => libc::SYS_setpgid,
        "setpriority" => libc::SYS_setpriority,
        "setregid" => libc::SYS_setregid,
        "setresgid" => libc::SYS_setresgid,
        "setresuid" => libc::SYS_setresuid,
        "setreuid" => libc::SYS_setreuid,
        "setrlimit" => libc::SYS_setrlimit,
        "setsid" => libc::SYS_setsid,
        "setsockopt" => libc::SYS_setsockopt,
        "setuid" => libc::SYS_setuid,
        "setxattr" => libc::SYS_setxattr,
        "shmat" => libc::SYS_shmat,
        "shmctl" => libc::SYS_shmctl,
        "shmdt" => libc::SYS_shmdt,
        "shmget" => libc::SYS_shmget,
        "shutdown" => libc::SYS_shutdown,
        "sigaltstack" => libc::SYS_sigaltstack,
        "signalfd4" => libc::SYS_signalfd4,
        "socket" => libc::SYS_socket,
        "socketpair" => libc::SYS_socketpair,
        "splice" => libc::SYS_splice,
        "statfs" => libc::SYS_statfs,
        "statx" => libc::SYS_statx,
        "symlinkat" => libc::SYS_symlinkat,
        "sync" => libc::SYS_sync,
        "sync_file_range" => libc::SYS_sync_file_range,
        "syncfs" => libc::SYS_syncfs,
        "sysinfo" => libc::SYS_sysinfo,
        "tee" => libc::SYS_tee,
        "tgkill" => libc::SYS_tgkill,
        "timer_create" => libc::SYS_timer_create,
        "timer_delete" => libc::SYS_timer_delete,
        "timer_getoverrun" => libc::SYS_timer_getoverrun,
        "timer_gettime" => libc::SYS_timer_gettime,
        "timer_settime" => libc::SYS_timer_settime,
        "timerfd_create" => libc::SYS_timerfd_create,
        "timerfd_gettime" => libc::SYS_timerfd_gettime,
        "timerfd_settime" => libc::SYS_timerfd_settime,
        "times" => libc::SYS_times,
        "tkill" => libc::SYS_tkill,
        "truncate" => libc::SYS_truncate,
        "umask" => libc::SYS_umask,
        "uname" => libc::SYS_uname,
        "unlinkat" => libc::SYS_unlinkat,
        "utimensat" => libc::SYS_utimensat,
        "vmsplice" => libc::SYS_vmsplice,
        "wait4" => libc::SYS_wait4,
        "waitid" => libc::SYS_waitid,
        "write" => libc::SYS_write,
        "writev" => libc::SYS_writev,
        _ => return x86_64_nr(name),
    })
}

/// The numbers of [`ALLOWED_SYSCALLS_X86_64`], which the libc crate defines for `x86_64` alone.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn x86_64_nr(name: &str) -> Option<i64> {
    Some(match name {
        "access" => libc::SYS_access,
        "alarm" => libc::SYS_alarm,
        "arch_prctl" => libc::SYS_arch_prctl,
        "chmod" => libc::SYS_chmod,
        "chown" => libc::SYS_chown,
        "creat" => libc::SYS_creat,
        "dup2" => libc::SYS_dup2,
        "epoll_create" => libc::SYS_epoll_create,
        "epoll_wait" => libc::SYS_epoll_wait,
        "eventfd" => libc::SYS_eventfd,
        "fchmodat2" => libc::SYS_fchmodat2,
        "fork" => libc::SYS_fork,
        "futimesat" => libc::SYS_futimesat,
        "getdents" => libc::SYS_getdents,
        "getpgrp" => libc::SYS_getpgrp,
        "inotify_init" => libc::SYS_inotify_init,
        "lchown" => libc::SYS_lchown,
        "link" => libc::SYS_link,
        "lstat" => libc::SYS_lstat,
        "mkdir" => libc::SYS_mkdir,
        "mknod" => libc::SYS_mknod,
        "open" => libc::SYS_open,
        "pause" => libc::SYS_pause,
        "pipe" => libc::SYS_pipe,
        "poll" => libc::SYS_poll,
        "readlink" => libc::SYS_readlink,
        "rename" => libc::SYS_rename,
        "rmdir" => libc::SYS_rmdir,
        "select" => libc::SYS_select,
        "signalfd" => libc::SYS_signalfd,
        "stat" => libc::SYS_stat,
        "symlink" => libc::SYS_symlink,
        "time" => libc::SYS_time,
        "unlink" => libc::SYS_unlink,
        "utime" => libc::SYS_utime,
        "utimes" => libc::SYS_utimes,
        "vfork" => libc::SYS_vfork,
        _ => return None,
    })
}

/// Not `x86_64`: no name of its own.
#[cfg(all(target_os = "linux", not(target_arch = "x86_64")))]
fn x86_64_nr(_name: &str) -> Option<i64> {
    None
}

/// Compile one filter of the policy for this architecture.
#[cfg(target_os = "linux")]
fn compile(filter: &Filter) -> anyhow::Result<seccompiler::BpfProgram> {
    use anyhow::Context as _;
    use seccompiler::{
        SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter, SeccompRule,
    };
    use std::collections::BTreeMap;

    let mut by_nr: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
    for rule in &filter.rules {
        let nr = syscall_nr(rule.syscall)
            .with_context(|| format!("no syscall number for {}", rule.syscall))?;
        let mut conds = Vec::new();
        for c in &rule.conds {
            let op = match c.op {
                Op::Eq => SeccompCmpOp::Eq,
                Op::Ne => SeccompCmpOp::Ne,
                Op::MaskedEq(m) => SeccompCmpOp::MaskedEq(m),
            };
            conds.push(SeccompCondition::new(
                c.arg,
                SeccompCmpArgLen::Dword,
                op,
                c.value,
            )?);
        }
        // seccompiler refuses a rule with no conditions; an empty rule list for the syscall
        // is how it spells "every call".
        let rules = by_nr.entry(nr).or_default();
        if !conds.is_empty() {
            rules.push(SeccompRule::new(conds)?);
        }
    }
    let arch = std::env::consts::ARCH
        .try_into()
        .map_err(|e| anyhow::anyhow!("seccomp does not support {}: {e}", std::env::consts::ARCH))?;
    let errno = SeccompAction::Errno(u32::try_from(filter.errno)?);
    // seccompiler's arguments: the action for a call no rule matches, then for one that does.
    let (mismatch, matched) = match filter.listed {
        Listed::Refused => (SeccompAction::Allow, errno),
        Listed::Allowed => (errno, SeccompAction::Allow),
    };
    let program: seccompiler::BpfProgram =
        SeccompFilter::new(by_nr, mismatch, matched, arch)?.try_into()?;
    Ok(program)
}

/// `AUDIT_ARCH_X86_64`, what `seccomp_data.arch` holds for a native and for an x32 call.
const AUDIT_ARCH_X86_64: u32 = 0x3e | 0x8000_0000 | 0x4000_0000;
/// `AUDIT_ARCH_AARCH64` (`EM_AARCH64`, 183, 64-bit, little-endian).
const AUDIT_ARCH_AARCH64: u32 = 0xb7 | 0x8000_0000 | 0x4000_0000;
/// `SECCOMP_RET_ERRNO`, the action whose low 16 bits are the errno.
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
/// `SECCOMP_RET_ALLOW`.
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;

/// One classic BPF instruction as plain numbers, the shape `struct sock_filter` has, so the
/// x32 and `ENOSYS` programs are data the tests read on every platform.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Insn {
    /// The opcode.
    pub code: u16,
    /// Jump offset when the test holds.
    pub jt: u8,
    /// Jump offset when it does not.
    pub jf: u8,
    /// The operand.
    pub k: u32,
}

/// The filter that refuses every x32 syscall with `EPERM` (ADR-0051 decision 2: a rule is
/// on the call, not on a number the caller picks). Six instructions: load the architecture;
/// anything but `x86_64` is the other filters' to judge (seccompiler's own architecture
/// check ends it); load the number; at or above [`X32_SYSCALL_BIT`] return `EPERM`; else
/// allow. Built for every architecture as data; installed on `x86_64` alone.
#[must_use]
pub fn x32_filter() -> [Insn; 6] {
    // BPF_LD | BPF_W | BPF_ABS, BPF_JMP | BPF_JEQ | BPF_K, BPF_JMP | BPF_JGE | BPF_K, BPF_RET | BPF_K.
    const LD_ABS: u16 = 0x20;
    const JEQ: u16 = 0x15;
    const JGE: u16 = 0x35;
    const RET: u16 = 0x06;
    // Offsets into `struct seccomp_data`: `nr` at 0, `arch` at 4.
    const NR: u32 = 0;
    const ARCH: u32 = 4;
    let errno = SECCOMP_RET_ERRNO | EPERM.unsigned_abs();
    [
        Insn {
            code: LD_ABS,
            jt: 0,
            jf: 0,
            k: ARCH,
        },
        Insn {
            code: JEQ,
            jt: 0,
            jf: 3,
            k: AUDIT_ARCH_X86_64,
        },
        Insn {
            code: LD_ABS,
            jt: 0,
            jf: 0,
            k: NR,
        },
        Insn {
            code: JGE,
            jt: 0,
            jf: 1,
            k: X32_SYSCALL_BIT,
        },
        Insn {
            code: RET,
            jt: 0,
            jf: 0,
            k: errno,
        },
        Insn {
            code: RET,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        },
    ]
}

/// [`x32_filter`] as the kernel takes it; `None` off `x86_64`, where there is no x32 ABI.
#[cfg(target_os = "linux")]
fn x32_program() -> Option<seccompiler::BpfProgram> {
    cfg!(target_arch = "x86_64").then(|| {
        x32_filter()
            .iter()
            .map(|i| seccompiler::sock_filter {
                code: i.code,
                jt: i.jt,
                jf: i.jf,
                k: i.k,
            })
            .collect()
    })
}

/// The filter that answers `ENOSYS` for every number above `highest`, the highest the
/// policy names on this architecture (ADR-0109 decision 3). The allowlist alone would answer
/// `EPERM` for a syscall newer than it, and libc, which probes a new call and falls back to
/// an older one only on `ENOSYS`, would report the failure instead: a workload image with a
/// newer libc than the list was reviewed against breaks. With this filter such a call is
/// still refused, with the errno that means "this kernel does not have it", as runc does for
/// a profile's unknown numbers. Seven instructions: load the architecture; anything but
/// `audit_arch` is allowed (seccompiler's own architecture check in the other filters ends
/// it); load the number; an x32 number is [`x32_filter`]'s; above `highest` return `ENOSYS`;
/// else allow. Installed last: for a number above `highest` the allowlist answers `EPERM` too,
/// and among equal actions the kernel answers with the most recently installed filter's
/// errno (`seccomp_run_filters`, `kernel/seccomp.c`; seen on the build host's 6.12,
/// 2026-12-19, and proven by the live test). Built for every architecture as data.
#[must_use]
pub fn enosys_above(audit_arch: u32, highest: u32) -> [Insn; 7] {
    // BPF_LD | BPF_W | BPF_ABS, and BPF_JMP with JEQ, JGE and JGT on a constant, BPF_RET | BPF_K.
    const LD_ABS: u16 = 0x20;
    const JEQ: u16 = 0x15;
    const JGE: u16 = 0x35;
    const JGT: u16 = 0x25;
    const RET: u16 = 0x06;
    const NR: u32 = 0;
    const ARCH: u32 = 4;
    let insn = |code, jt, jf, k| Insn { code, jt, jf, k };
    [
        insn(LD_ABS, 0, 0, ARCH),
        insn(JEQ, 0, 4, audit_arch),
        insn(LD_ABS, 0, 0, NR),
        insn(JGE, 2, 0, X32_SYSCALL_BIT),
        insn(JGT, 0, 1, highest),
        insn(RET, 0, 0, SECCOMP_RET_ERRNO | ENOSYS.unsigned_abs()),
        insn(RET, 0, 0, SECCOMP_RET_ALLOW),
    ]
}

/// The audit architecture `seccomp_data.arch` holds for a native call on this build.
#[cfg(target_os = "linux")]
fn native_audit_arch() -> anyhow::Result<u32> {
    if cfg!(target_arch = "x86_64") {
        Ok(AUDIT_ARCH_X86_64)
    } else if cfg!(target_arch = "aarch64") {
        Ok(AUDIT_ARCH_AARCH64)
    } else {
        anyhow::bail!(
            "no ENOSYS bound for {}: the guest builds for x86_64 and aarch64",
            std::env::consts::ARCH
        )
    }
}

/// The highest syscall number any filter of [`filters`] names on this architecture: the bound
/// [`enosys_above`] starts from.
///
/// # Errors
///
/// A name has no number here (the same error [`compile`] would give).
#[cfg(target_os = "linux")]
fn highest_named() -> anyhow::Result<u32> {
    let mut highest = 0;
    for filter in &filters() {
        for rule in &filter.rules {
            let nr = syscall_nr(rule.syscall)
                .ok_or_else(|| anyhow::anyhow!("no syscall number for {}", rule.syscall))?;
            highest = highest.max(u32::try_from(nr)?);
        }
    }
    Ok(highest)
}

/// [`enosys_above`] for this architecture, as the kernel takes it.
#[cfg(target_os = "linux")]
fn enosys_program() -> anyhow::Result<seccompiler::BpfProgram> {
    Ok(enosys_above(native_audit_arch()?, highest_named()?)
        .iter()
        .map(|i| seccompiler::sock_filter {
            code: i.code,
            jt: i.jt,
            jf: i.jf,
            k: i.k,
        })
        .collect())
}

/// Install the policy on this process and everything it will exec or fork (irreversible),
/// returning how many filters are now installed (the caller logs it, so an operator can see
/// from the guest's journal that the layer is on): six on `x86_64` ([`x32_filter`], the four
/// of [`filters`] and [`enosys_above`]), five elsewhere. `apply_filter` sets `no_new_privs`
/// itself. A filter that cannot be compiled or loaded is an error the caller turns into a
/// refusal (ADR-0051 decision 4). The allowlist leaves `seccomp` and `prctl` open, so the
/// filters after it still load.
///
/// # Errors
///
/// The architecture is unsupported, or the kernel refused the filter.
#[cfg(target_os = "linux")]
pub fn apply() -> anyhow::Result<usize> {
    use anyhow::Context as _;

    // Everything compiled before the first filter loads, so a name with no number fails here
    // and not halfway through.
    let programs = filters()
        .iter()
        .map(|f| compile(f).map(|p| (f.errno, p)))
        .collect::<anyhow::Result<Vec<_>>>()?;
    let enosys = enosys_program()?;
    let mut installed = 0;
    if let Some(program) = x32_program() {
        seccompiler::apply_filter(&program).context("loading the x32 seccomp filter")?;
        installed += 1;
    }
    for (errno, program) in &programs {
        seccompiler::apply_filter(program)
            .with_context(|| format!("loading the seccomp filter for errno {errno}"))?;
        installed += 1;
    }
    seccompiler::apply_filter(&enosys).context("loading the seccomp ENOSYS bound")?;
    installed += 1;
    Ok(installed)
}

/// Not Linux: no seccomp, no substitute (ADR-0051 decision 4).
///
/// # Errors
///
/// Always.
#[cfg(not(target_os = "linux"))]
pub fn apply() -> anyhow::Result<usize> {
    anyhow::bail!("seccomp needs Linux, not {}", std::env::consts::OS)
}

/// Install [`family_filter`], behind [`x32_filter`] on `x86_64`, on every thread of this
/// process (irreversible, inherited by anything it starts), then prove it is in force by asking for two sockets it must refuse:
/// a filter that loaded and does not answer is not one to run behind. Sets `no_new_privs`.
///
/// # Errors
///
/// The architecture is unsupported, the kernel refused the filter, or a socket of a closed
/// family was not refused with `EAFNOSUPPORT`. The caller does not start.
#[cfg(target_os = "linux")]
pub fn restrict_families() -> anyhow::Result<()> {
    use anyhow::Context as _;

    if let Some(program) = x32_program() {
        seccompiler::apply_filter_all_threads(&program)
            .context("loading the x32 seccomp filter")?;
    }
    let program = compile(&family_filter())?;
    seccompiler::apply_filter_all_threads(&program)
        .context("loading the address-family seccomp filter")?;
    // A netlink socket is one every kernel gives an unconfined process, so its refusal is
    // the filter's and not a missing module's; the vsock one is the family that matters.
    for (name, domain, ty) in [
        ("AF_NETLINK", libc::AF_NETLINK, socket2::Type::RAW),
        ("AF_VSOCK", libc::AF_VSOCK, socket2::Type::STREAM),
    ] {
        match socket2::Socket::new(socket2::Domain::from(domain), ty, None) {
            Err(e) if e.raw_os_error() == Some(EAFNOSUPPORT) => {}
            Err(e) => anyhow::bail!(
                "the address-family filter is not in force: an {name} socket failed with {e}, not EAFNOSUPPORT"
            ),
            Ok(_) => anyhow::bail!(
                "the address-family filter is not in force: an {name} socket was opened"
            ),
        }
    }
    Ok(())
}

/// Not Linux: no seccomp, no substitute.
///
/// # Errors
///
/// Always.
#[cfg(not(target_os = "linux"))]
pub fn restrict_families() -> anyhow::Result<()> {
    anyhow::bail!("seccomp needs Linux, not {}", std::env::consts::OS)
}

#[cfg(test)]
mod tests {
    use super::*;

    const AF_UNIX: u64 = 1;
    const AF_INET: u64 = 2;
    const AF_INET6: u64 = 10;
    const AF_NETLINK: u64 = 16;
    const AF_PACKET: u64 = 17;
    const AF_VSOCK: u64 = 40;
    const SOCK_DGRAM: u64 = 2;
    const SOCK_RAW: u64 = 3;
    const SOCK_NONBLOCK: u64 = 0o4000;
    const SOCK_CLOEXEC: u64 = 0o2_000_000;

    const IPPROTO_TCP: u64 = 6;
    const IPPROTO_UDP: u64 = 17;
    const IPPROTO_MPTCP: u64 = 262;

    /// `fork()` in glibc: `CLONE_CHILD_SETTID | CLONE_CHILD_CLEARTID | SIGCHLD`.
    const CLONE_FORK: u64 = 0x0120_0011;
    /// `pthread_create` in glibc when it falls back from `clone3`: `CLONE_VM | CLONE_FS |
    /// CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD | CLONE_SYSVSEM | CLONE_SETTLS |
    /// CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID`.
    const CLONE_THREAD_GLIBC: u64 = 0x003d_0f00;
    /// `posix_spawn` in glibc: `CLONE_VM | CLONE_VFORK | SIGCHLD`.
    const CLONE_VFORK_SPAWN: u64 = 0x4111;
    /// The Go runtime's `newosproc`: `CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND |
    /// CLONE_SYSVSEM | CLONE_THREAD`.
    const CLONE_THREAD_GO: u64 = 0x0005_0f00;

    /// Calls a container runtime's default profile refuses, or that need a capability, and a
    /// few the jail has no use for: none is on the allowlist, every one fails `EPERM`.
    const NOT_ALLOWED: &[&str] = &[
        "acct",
        "chroot",
        "clock_settime",
        "fanotify_init",
        "fsconfig",
        "fsmount",
        "fsopen",
        "fspick",
        "get_mempolicy",
        "iopl",
        "ioperm",
        "kcmp",
        "kexec_file_load",
        "lookup_dcookie",
        "mbind",
        "memfd_secret",
        "migrate_pages",
        "modify_ldt",
        "mount_setattr",
        "move_mount",
        "move_pages",
        "name_to_handle_at",
        "nfsservctl",
        "open_tree",
        "pidfd_getfd",
        "process_madvise",
        "quotactl",
        "quotactl_fd",
        "reboot",
        "set_mempolicy",
        "setdomainname",
        "sethostname",
        "settimeofday",
        "swapoff",
        "swapon",
        "syslog",
        "uselib",
        "ustat",
        "vhangup",
        "not_a_syscall",
    ];

    fn socket(domain: u64, ty: u64) -> Option<i32> {
        verdict("socket", [domain, ty, 0, 0, 0, 0])
    }

    fn socket_with(domain: u64, ty: u64, protocol: u64) -> Option<i32> {
        verdict("socket", [domain, ty, protocol, 0, 0, 0])
    }

    #[test]
    fn unix_and_inet_streams_are_allowed_with_the_flags_a_runtime_uses() {
        for flags in [0, SOCK_NONBLOCK, SOCK_CLOEXEC, SOCK_NONBLOCK | SOCK_CLOEXEC] {
            for domain in [AF_UNIX, AF_INET, AF_INET6] {
                assert_eq!(
                    socket(domain, SOCK_STREAM | flags),
                    None,
                    "{domain} {flags}"
                );
            }
        }
        assert_eq!(
            socket(AF_UNIX, SOCK_DGRAM),
            None,
            "local datagrams stay (logging, IPC)"
        );
        assert_eq!(
            verdict("socketpair", [AF_UNIX, SOCK_STREAM, 0, 0, 0, 0]),
            None
        );
        assert_eq!(verdict("read", [0; 6]), None, "read is on the allowlist");
    }

    #[test]
    fn every_other_family_is_refused_with_eafnosupport() {
        for domain in [AF_VSOCK, AF_NETLINK, AF_PACKET, 0, 3, 38, 44, 45, 255] {
            assert_eq!(
                socket(domain, SOCK_STREAM),
                Some(EAFNOSUPPORT),
                "family {domain}"
            );
            assert_eq!(
                verdict("socketpair", [domain, SOCK_STREAM, 0, 0, 0, 0]),
                Some(EAFNOSUPPORT)
            );
        }
    }

    #[test]
    fn an_inet_socket_that_is_not_a_stream_is_refused_with_eperm_whatever_the_flags() {
        for domain in [AF_INET, AF_INET6] {
            for flags in [0, SOCK_NONBLOCK | SOCK_CLOEXEC] {
                for ty in 0..=15u64 {
                    let want = (ty != SOCK_STREAM).then_some(EPERM);
                    assert_eq!(
                        socket(domain, ty | flags),
                        want,
                        "{domain} type {ty} {flags}"
                    );
                }
            }
            assert_eq!(socket(domain, SOCK_DGRAM), Some(EPERM));
            assert_eq!(socket(domain, SOCK_RAW), Some(EPERM));
        }
    }

    #[test]
    fn an_inet_stream_socket_whose_protocol_is_not_tcp_is_refused_with_eperm() {
        assert_eq!(INET_STREAM_PROTOCOLS, [0, IPPROTO_TCP]);
        for flags in [0, SOCK_NONBLOCK, SOCK_CLOEXEC, SOCK_NONBLOCK | SOCK_CLOEXEC] {
            let ty = SOCK_STREAM | flags;
            for domain in [AF_INET, AF_INET6] {
                for protocol in INET_STREAM_PROTOCOLS {
                    assert_eq!(
                        socket_with(domain, ty, protocol),
                        None,
                        "{domain} {flags} protocol {protocol}"
                    );
                }
                for protocol in [IPPROTO_MPTCP, 1, IPPROTO_UDP, 132, 255, 0xffff_ffff] {
                    assert_eq!(
                        socket_with(domain, ty, protocol),
                        Some(EPERM),
                        "{domain} {flags} protocol {protocol}"
                    );
                }
                // The protocol is an `int`: the kernel reads the low half of the register,
                // and so does the filter.
                assert_eq!(socket_with(domain, ty, IPPROTO_TCP | (1 << 32)), None);
                assert_eq!(
                    socket_with(domain, ty, IPPROTO_MPTCP | (1 << 32)),
                    Some(EPERM)
                );
            }
            // A local socket's protocol is not this rule's to judge.
            for protocol in [0, 1, IPPROTO_TCP, IPPROTO_MPTCP] {
                assert_eq!(
                    socket_with(AF_UNIX, ty, protocol),
                    None,
                    "unix {flags} protocol {protocol}"
                );
                assert_eq!(socket_with(AF_UNIX, SOCK_DGRAM | flags, protocol), None);
            }
        }
        // The errnos of the other rules are unchanged by a protocol.
        assert_eq!(
            socket_with(AF_VSOCK, SOCK_STREAM, IPPROTO_MPTCP),
            Some(EAFNOSUPPORT)
        );
        assert_eq!(socket_with(AF_INET, SOCK_DGRAM, IPPROTO_UDP), Some(EPERM));
        assert_eq!(
            verdict("socketpair", [AF_UNIX, SOCK_STREAM, IPPROTO_MPTCP, 0, 0, 0]),
            None,
            "the rule is on socket() alone"
        );
    }

    #[test]
    fn io_uring_and_the_listed_syscalls_are_refused_with_eperm() {
        for name in DENIED_SYSCALLS {
            assert_eq!(verdict(name, [0; 6]), Some(EPERM), "{name}");
        }
        for name in ["io_uring_setup", "io_uring_enter", "io_uring_register"] {
            assert!(DENIED_SYSCALLS.contains(&name));
        }
        assert_eq!(
            verdict("ptrace", [0; 6]),
            None,
            "left to the pid namespace and Yama"
        );
    }

    #[test]
    fn the_kernel_keyring_calls_are_refused_with_eperm() {
        for name in ["add_key", "keyctl", "request_key"] {
            assert!(DENIED_SYSCALLS.contains(&name), "{name}");
            assert_eq!(verdict(name, [0; 6]), Some(EPERM), "{name}");
        }
        // Not the proxy's: it runs beside the jail and is refused the families alone.
        assert_eq!(family_filter().verdict("keyctl", [0; 6]), None);
    }

    /// The x32 program run as the kernel runs it: see [`run`].
    fn run_x32(arch: u32, nr: u32) -> u32 {
        run(&x32_filter(), arch, nr)
    }

    /// A raw program run as the kernel runs a classic BPF filter over `seccomp_data`, for the
    /// five instructions the two raw programs use: what it returns for this architecture and
    /// number.
    fn run(program: &[Insn], arch: u32, nr: u32) -> u32 {
        let (mut pc, mut acc) = (0usize, 0u32);
        loop {
            let i = program[pc];
            match i.code {
                0x20 => {
                    acc = match i.k {
                        0 => nr,
                        4 => arch,
                        k => panic!("load at offset {k}"),
                    };
                    pc += 1;
                }
                0x15 | 0x35 | 0x25 => {
                    let hit = match i.code {
                        0x15 => acc == i.k,
                        0x35 => acc >= i.k,
                        _ => acc > i.k,
                    };
                    pc += 1 + usize::from(if hit { i.jt } else { i.jf });
                }
                0x06 => return i.k,
                code => panic!("opcode {code:#x}"),
            }
        }
    }

    #[test]
    fn every_x32_syscall_is_refused_with_eperm_and_nothing_native_is_touched() {
        let refused = SECCOMP_RET_ERRNO + 1;
        for nr in [0, 1, 39, 41, 248, 250, 425, 547, 0x3fff_ffff] {
            assert_eq!(
                run_x32(AUDIT_ARCH_X86_64, nr),
                SECCOMP_RET_ALLOW,
                "native {nr}"
            );
            assert_eq!(
                run_x32(AUDIT_ARCH_X86_64, X32_SYSCALL_BIT | (nr & 0x3fff_ffff)),
                refused,
                "x32 {nr}"
            );
        }
        assert_eq!(run_x32(AUDIT_ARCH_X86_64, u32::MAX), refused);
        // Another architecture (i386 through int 0x80) is not this filter's: seccompiler's
        // own architecture check in the other filters ends it.
        let i386 = 0x03 | 0x4000_0000;
        assert_eq!(run_x32(i386, X32_SYSCALL_BIT + 41), SECCOMP_RET_ALLOW);
        // The first instruction loads the architecture, so no number is judged before it.
        assert_eq!(x32_filter()[0].k, 4);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_x32_constants_are_the_kernels() {
        assert_eq!(SECCOMP_RET_ERRNO, libc::SECCOMP_RET_ERRNO);
        assert_eq!(SECCOMP_RET_ALLOW, libc::SECCOMP_RET_ALLOW);
        // EM_X86_64 (62), 64-bit, little-endian: linux/audit.h.
        assert_eq!(AUDIT_ARCH_X86_64, 0xc000_003e);
        assert_eq!(
            x32_program().map(|p| p.len()),
            cfg!(target_arch = "x86_64").then_some(6)
        );
    }

    /// Every call the tests below name, with the arguments that matter to some filter.
    fn sample_calls() -> Vec<(&'static str, [u64; 6])> {
        let mut calls = Vec::new();
        for domain in 0..=64u64 {
            for ty in 0..=15u64 {
                for protocol in [0, IPPROTO_TCP, IPPROTO_UDP, IPPROTO_MPTCP] {
                    for call in ["socket", "socketpair"] {
                        calls.push((call, [domain, ty, protocol, 0, 0, 0]));
                    }
                }
            }
        }
        for flags in [
            CLONE_FORK,
            CLONE_THREAD_GLIBC,
            CLONE_VFORK_SPAWN,
            CLONE_THREAD_GO,
        ]
        .into_iter()
        .chain(CLONE_NAMESPACE_FLAGS)
        {
            for call in ["clone", "clone3", "unshare"] {
                calls.push((call, [flags, 0, 0, 0, 0, 0]));
            }
        }
        for value in PERSONALITIES
            .into_iter()
            .chain([0x0040_0000, 0x0400_0000, 1])
        {
            calls.push(("personality", [value, 0, 0, 0, 0, 0]));
        }
        for name in allowed_syscalls()
            .chain(DENIED_SYSCALLS.iter().copied())
            .chain(ENOSYS_SYSCALLS.iter().copied())
            .chain(NOT_ALLOWED.iter().copied())
        {
            calls.push((name, [0; 6]));
        }
        calls
    }

    #[test]
    fn no_two_filters_with_different_errnos_refuse_the_same_call() {
        // The kernel would answer such a call with the newest filter's errno, an order this
        // policy never leans on for the named filters.
        let all = filters();
        for (call, args) in sample_calls() {
            let refusing: Vec<i32> = all.iter().filter_map(|f| f.verdict(call, args)).collect();
            assert!(
                refusing.windows(2).all(|w| w[0] == w[1]),
                "{call} {args:?}: {refusing:?}"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn every_rule_resolves_to_a_syscall_number_and_compiles_for_this_architecture() {
        for filter in &filters() {
            for rule in &filter.rules {
                assert!(syscall_nr(rule.syscall).is_some(), "{}", rule.syscall);
            }
            let program = compile(filter).unwrap();
            assert_ne!(program.len(), 0, "a compiled filter has instructions");
        }
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn without_linux_applying_the_policy_is_an_error() {
        assert!(apply().is_err());
    }

    #[test]
    fn the_family_filter_alone_closes_every_other_family_and_nothing_of_the_three_allowed() {
        // What the egress proxy runs behind: the families, and none of the jail's other
        // rules, since the proxy resolves names (UDP) on a pool without gateways.
        let f = family_filter();
        let socket = |domain: u64, ty: u64, protocol: u64| {
            f.verdict("socket", [domain, ty, protocol, 0, 0, 0])
        };
        for domain in [AF_VSOCK, AF_NETLINK, AF_PACKET, 0, 3, 38, 44, 45, 255] {
            for ty in [
                SOCK_STREAM,
                SOCK_DGRAM,
                SOCK_RAW,
                SOCK_STREAM | SOCK_CLOEXEC,
            ] {
                assert_eq!(socket(domain, ty, 0), Some(EAFNOSUPPORT));
                assert_eq!(
                    f.verdict("socketpair", [domain, ty, 0, 0, 0, 0]),
                    Some(EAFNOSUPPORT)
                );
            }
        }
        for domain in [AF_UNIX, AF_INET, AF_INET6] {
            for ty in [SOCK_STREAM, SOCK_DGRAM, SOCK_STREAM | SOCK_NONBLOCK] {
                assert_eq!(socket(domain, ty, 0), None);
            }
        }
        // Nothing but the two socket calls is this filter's.
        for syscall in DENIED_SYSCALLS {
            assert_eq!(f.verdict(syscall, [0; 6]), None);
        }
        assert!(
            f.rules
                .iter()
                .all(|r| r.syscall == "socket" || r.syscall == "socketpair")
        );
        assert_eq!(f.errno, EAFNOSUPPORT);
        // Nor any rule of ADR-0108 or ADR-0109: the proxy is our own code, not the workload.
        for syscall in ["clone3", "chroot", "kcmp", "not_a_syscall"] {
            assert_eq!(f.verdict(syscall, [0; 6]), None, "{syscall}");
        }
        assert_eq!(f.verdict("clone", [CLONE_NEWUSER, 0, 0, 0, 0, 0]), None);
    }

    #[test]
    fn the_default_action_is_eperm_for_every_call_off_the_allowlist() {
        let [.., allowlist] = filters();
        assert_eq!(allowlist.listed, Listed::Allowed);
        assert_eq!(allowlist.errno, EPERM);
        for name in NOT_ALLOWED {
            assert!(!allowed_syscalls().any(|a| a == *name), "{name} is allowed");
            assert_eq!(verdict(name, [0; 6]), Some(EPERM), "{name}");
        }
        for name in DENIED_SYSCALLS {
            assert!(!allowed_syscalls().any(|a| a == *name), "{name} is allowed");
            assert_eq!(allowlist.verdict(name, [0; 6]), Some(EPERM), "{name}");
        }
    }

    #[test]
    fn every_allowed_call_passes_with_the_arguments_a_runtime_uses() {
        let judged = ["socket", "socketpair", "clone", "clone3", "personality"];
        for name in allowed_syscalls().filter(|n| !judged.contains(n)) {
            assert_eq!(verdict(name, [0; 6]), None, "{name}");
        }
        assert_eq!(socket_with(AF_INET, SOCK_STREAM, IPPROTO_TCP), None);
        assert_eq!(
            verdict("socketpair", [AF_UNIX, SOCK_STREAM, 0, 0, 0, 0]),
            None
        );
        assert_eq!(verdict("personality", [0xffff_ffff, 0, 0, 0, 0, 0]), None);
        for flags in [
            CLONE_FORK,
            CLONE_THREAD_GLIBC,
            CLONE_VFORK_SPAWN,
            CLONE_THREAD_GO,
        ] {
            assert_eq!(verdict("clone", [flags, 0, 0, 0, 0, 0]), None, "{flags:#x}");
        }
        // What a shell, git, node, python, cargo and a Go build make that an older list could
        // miss: each is on it.
        for name in [
            "rseq",
            "statx",
            "getrandom",
            "pidfd_open",
            "close_range",
            "faccessat2",
            "epoll_pwait2",
            "membarrier",
            "memfd_create",
            "copy_file_range",
            "sched_getaffinity",
            "prlimit64",
            "set_robust_list",
            "landlock_restrict_self",
            "seccomp",
            "prctl",
            "ptrace",
        ] {
            assert!(allowed_syscalls().any(|a| a == name), "{name}");
        }
    }

    #[test]
    fn the_lists_are_sorted_unique_disjoint_and_pinned() {
        for list in [ALLOWED_SYSCALLS, ALLOWED_SYSCALLS_X86_64] {
            assert!(list.windows(2).all(|w| w[0] < w[1]), "sorted, no duplicate");
        }
        for name in ALLOWED_SYSCALLS_X86_64 {
            assert!(!ALLOWED_SYSCALLS.contains(name), "{name} twice");
        }
        for name in DENIED_SYSCALLS.iter().chain(ENOSYS_SYSCALLS) {
            assert!(!ALLOWED_SYSCALLS_X86_64.contains(name), "{name}");
        }
        for name in DENIED_SYSCALLS {
            assert!(!ALLOWED_SYSCALLS.contains(name), "{name}");
        }
        // A change to either list changes a count here: an ADR or a reviewed pull request,
        // never a side effect (ADR-0109 decision 4).
        assert_eq!(ALLOWED_SYSCALLS.len(), 248);
        assert_eq!(ALLOWED_SYSCALLS_X86_64.len(), 37);
        assert_eq!(ENOSYS_SYSCALLS, ["clone3"]);
    }

    #[test]
    fn clone_with_any_namespace_flag_is_refused_with_eperm() {
        assert!(CLONE_NAMESPACE_FLAGS.contains(&CLONE_NEWUSER));
        for flag in CLONE_NAMESPACE_FLAGS {
            assert_eq!(flag.count_ones(), 1, "{flag:#x}");
            for base in [0, CLONE_FORK, CLONE_THREAD_GLIBC, CLONE_VFORK_SPAWN] {
                assert_eq!(
                    verdict("clone", [base | flag, 0, 0, 0, 0, 0]),
                    Some(EPERM),
                    "{:#x}",
                    base | flag
                );
            }
        }
        assert_eq!(
            verdict("clone", [CLONE_NAMESPACE_FLAGS.iter().sum(), 0, 0, 0, 0, 0]),
            Some(EPERM)
        );
        // The kernel reads the low half of the register (`lower_32_bits`), and so does the
        // filter: a high bit neither hides the flag nor makes one.
        assert_eq!(
            verdict("clone", [CLONE_NEWUSER | (1 << 32), 0, 0, 0, 0, 0]),
            Some(EPERM)
        );
        assert_eq!(
            verdict("clone", [CLONE_FORK | (CLONE_NEWUSER << 32), 0, 0, 0, 0, 0]),
            None
        );
        // The flag is judged in clone's first argument and nowhere else.
        assert_eq!(
            verdict("clone", [CLONE_FORK, CLONE_NEWUSER, CLONE_NEWUSER, 0, 0, 0]),
            None
        );
    }

    #[test]
    fn clone3_goes_back_to_libc_with_enosys_and_unshare_is_refused_whatever_its_flags() {
        for flags in [0, CLONE_NEWUSER, CLONE_THREAD_GLIBC] {
            assert_eq!(verdict("clone3", [flags, 88, 0, 0, 0, 0]), Some(ENOSYS));
            assert_eq!(verdict("unshare", [flags, 0, 0, 0, 0, 0]), Some(EPERM));
        }
        assert_eq!(verdict("setns", [0; 6]), Some(EPERM));
        assert!(
            allowed_syscalls().any(|a| a == "clone3"),
            "on the allowlist, so only the ENOSYS filter answers it"
        );
    }

    #[test]
    fn personality_may_set_only_the_allowed_values() {
        for value in PERSONALITIES {
            assert_eq!(verdict("personality", [value, 0, 0, 0, 0, 0]), None);
        }
        // ADDR_NO_RANDOMIZE, READ_IMPLIES_EXEC, PER_SVR4.
        for value in [0x0004_0000, 0x0040_0000, 0x0010_0000 | 1] {
            assert_eq!(
                verdict("personality", [value, 0, 0, 0, 0, 0]),
                Some(EPERM),
                "{value:#x}"
            );
        }
    }

    #[test]
    fn the_enosys_bound_refuses_every_number_above_the_highest_named_and_nothing_else() {
        let enosys = SECCOMP_RET_ERRNO | ENOSYS.unsigned_abs();
        for arch in [AUDIT_ARCH_X86_64, AUDIT_ARCH_AARCH64] {
            let program = enosys_above(arch, 452);
            assert_eq!(program[0].k, 4, "the architecture is loaded first");
            for nr in [0, 1, 56, 435, 451, 452] {
                assert_eq!(run(&program, arch, nr), SECCOMP_RET_ALLOW, "{nr}");
            }
            for nr in [453, 462, 463, 600, X32_SYSCALL_BIT - 1] {
                assert_eq!(run(&program, arch, nr), enosys, "{nr}");
            }
            // An x32 number is the x32 filter's, which answers EPERM.
            assert_eq!(
                run(&program, arch, X32_SYSCALL_BIT | 0x27),
                SECCOMP_RET_ALLOW
            );
            assert_eq!(run(&program, arch, u32::MAX), SECCOMP_RET_ALLOW);
        }
        // Another architecture is not this filter's: seccompiler's own check ends it.
        let i386 = 0x03 | 0x4000_0000;
        assert_eq!(
            run(&enosys_above(AUDIT_ARCH_X86_64, 452), i386, 500),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(ENOSYS, 38);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_enosys_bound_starts_above_the_highest_name_on_this_architecture() {
        // x86_64: fchmodat2 (452, Linux 6.6), so map_shadow_stack, the futex2 calls,
        // statmount, listmount, the LSM calls, mseal and everything later get ENOSYS.
        // aarch64: futex_waitv (449), as the libc crate numbers no later generic call there.
        let want = if cfg!(target_arch = "x86_64") {
            452
        } else {
            449
        };
        assert_eq!(highest_named().unwrap(), want);
        assert_eq!(enosys_program().unwrap().len(), 7);
        assert_eq!(AUDIT_ARCH_AARCH64, 0xc000_00b7);
        assert_eq!(libc::ENOSYS, ENOSYS);
        assert_eq!(libc::EPERM, EPERM);
        for name in allowed_syscalls() {
            assert!(syscall_nr(name).is_some(), "{name}");
        }
    }
}
