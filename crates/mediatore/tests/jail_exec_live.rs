// Copyright (c) 2026 Erick Bourgeois, mediatore
// SPDX-License-Identifier: Apache-2.0

//! The real `jail-exec` (ADR-0024) on a Linux kernel with Landlock: what the unit tests
//! pin as a plan, proven against the kernel. Run by hand on the build host:
//!
//! ```sh
//! cargo test -p mediatore --test jail_exec_live -- --include-ignored
//! ```
//!
//! A write inside a granted directory succeeds and one outside fails; a TCP connect to a
//! granted port succeeds and one to another port fails; a bind fails; a run with no port is
//! refused with exit 125 and runs nothing. Since ADR-0051 the same run proves the seccomp
//! layer: `AF_VSOCK`, `AF_NETLINK` and `AF_PACKET` fail `EAFNOSUPPORT`, a UDP or raw inet
//! socket and `io_uring_setup` fail `EPERM`, a non-blocking inet stream socket and `AF_UNIX`
//! work, and a forked child inherits the filter. Since its amendment of 2026-11-19 an inet
//! stream socket opened as MPTCP (protocol 262) fails `EPERM` too, and one that names
//! `IPPROTO_TCP` works. Since ADR-0108 neither `unshare` nor `clone` makes a user namespace
//! and `clone3` fails `ENOSYS`, while threads and child processes still start; since ADR-0109
//! a call off the allowlist fails `EPERM` and one above its highest number `ENOSYS`. Needs
//! `python3` on the host. The second test runs what a workload runs (a shell pipeline,
//! `git`, `node`, `python3` with threads and, since ADR-0058, a `multiprocessing` pool on the
//! jail's `/dev/shm` grant, `curl` to a local server) under the same policy, and needs each of
//! them on `PATH`.
//!
//! # The tripwire tests (ADR-0069)
//!
//! The tests after the first one run a real jail (`nsjail`, the `jail-exec` role, Landlock and
//! seccomp) beside a claim's armed tripwire: the real draw, the real ruleset loaded with the
//! real `nft`, the real decoy listeners, the real cut and the real kill. What stands in: the
//! egress proxy (a process of the sandbox uid that answers `armed` on the trap socket, since
//! the real one needs a claim SVID) and the broker (a recorder, or nothing at all).
//!
//! They load a table and cut a uid off, so they refuse to run in the machine's own network or
//! mount namespace: run them as root inside throwaway ones, with a scratch directory on a
//! mount of that namespace, `nsjail`, `nft`, `useradd` and `python3` on `PATH`:
//!
//! ```sh
//! cargo test -p mediatore --test jail_exec_live --no-run
//! sudo unshare --net --mount sh -c '
//!   mount -t tmpfs tmpfs /mnt &&
//!   MEDIATORE_LIVE_ROOT=/mnt PATH=<dir of nsjail>:/usr/sbin:/usr/bin \
//!     <the test binary> --ignored --test-threads=1 --nocapture'
//! ```
//!
//! Each test makes a system user of its own (`sbt-` and eight random characters) and removes
//! it. A test whose fixture is missing fails; none of them skips.

#[test]
#[ignore = "needs a Linux kernel with Landlock (5.13+, 6.7+ for the ports): run on the build host"]
fn jail_exec_confines_what_it_was_told_and_refuses_otherwise() {
    #[cfg(not(target_os = "linux"))]
    panic!("this test proves Landlock and needs Linux; it must not pass anywhere else");
    #[cfg(target_os = "linux")]
    linux::run();
}

#[test]
#[ignore = "needs a Linux kernel with Landlock (6.12+ for the scopes) and git, node, python3 and curl: run on the build host"]
fn ordinary_workloads_run_under_the_seccomp_allowlist() {
    #[cfg(not(target_os = "linux"))]
    panic!(
        "this test proves the seccomp allowlist and needs Linux; it must not pass anywhere else"
    );
    #[cfg(target_os = "linux")]
    linux::workloads();
}

#[cfg(target_os = "linux")]
mod linux {
    use std::io::{Read as _, Write as _};
    use std::net::TcpListener;
    use std::process::Command;

    /// Each a workload's ordinary day under the whole policy (ADR-0109): `sh -c` with `$W` the
    /// writable directory and `$PORT` the one connect port, and what it must print.
    const WORKLOADS: &[(&str, &str, &str)] = &[
        (
            "a shell pipeline of dynamically linked binaries",
            r#"set -e; echo hello | tr a-z A-Z | grep -x HELLO; ls / >/dev/null; sort /etc/passwd | head -n 1 >/dev/null; mkdir "$W/d"; cp /etc/hostname "$W/d/h"; test -s "$W/d/h"; find "$W" -type f | wc -l"#,
            "HELLO\n1\n",
        ),
        (
            "git init, add, commit and log",
            r#"set -e; cd "$W"; git init -q r; cd r; echo a > f; git add f; git -c user.name=t -c user.email=t@example.com commit -qm first; git log --format=%s"#,
            "first\n",
        ),
        (
            "node with a worker thread, a child process, the file system and crypto",
            r#"node -e '
const { Worker } = require("worker_threads");
const cp = require("child_process"), fs = require("fs"), crypto = require("crypto");
const w = new Worker("require(\"worker_threads\").parentPort.postMessage(6 * 7)", { eval: true });
w.on("message", (n) => {
  fs.writeFileSync(process.env.W + "/n", String(n));
  const out = cp.execFileSync("/bin/sh", ["-c", "cat \"$W/n\""]).toString();
  if (crypto.randomBytes(16).length !== 16) process.exit(3);
  console.log(out);
  w.terminate();
});'"#,
            "42\n",
        ),
        (
            "python with a thread pool, TLS, sqlite and a child",
            r#"python3 -I -c '
import concurrent.futures, hashlib, sqlite3, ssl, subprocess
with concurrent.futures.ThreadPoolExecutor(4) as ex:
    n = sum(ex.map(lambda i: len(hashlib.sha256(bytes(i)).digest()), range(8)))
ssl.create_default_context()
db = sqlite3.connect(":memory:"); db.execute("create table t (x)"); db.execute("insert into t values (1)")
print(n, db.execute("select x from t").fetchone()[0], subprocess.check_output(["true"]) == b"")'"#,
            "256 1 True\n",
        ),
        (
            // ADR-0058: every lock, queue and pool makes a named semaphore under /dev/shm. The
            // forkserver start method, Python 3.14's default, also puts its socket in TMPDIR
            // (the jail's /tmp): pinned here so an older Python on the build host runs it too.
            "python with a multiprocessing pool and a lock, on the /dev/shm grant",
            r#"python3 -I -c '
import multiprocessing as mp
if __name__ == "__main__":
    ctx = mp.get_context("forkserver")
    lock = ctx.Lock()
    with lock, ctx.Pool(2) as pool:
        print(sum(pool.map(abs, [-1, -2, -3])))'"#,
            "6\n",
        ),
        (
            "curl to a server on the connect port",
            r#"curl -sS --max-time 10 "http://127.0.0.1:$PORT/""#,
            "ok",
        ),
    ];

    /// A one-request-at-a-time HTTP server answering `ok`, for curl; it lives as long as the
    /// test process.
    fn serve_ok(listener: TcpListener) {
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                );
            }
        });
    }

    pub fn workloads() {
        let bin = env!("CARGO_BIN_EXE_mediatore");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        serve_ok(listener);
        let mut failed = Vec::new();
        for (what, script, want) in WORKLOADS {
            // A writable directory of each workload's own, which is also its home.
            let dir = mediatore_testkit::tempfile::tempdir().unwrap();
            let w = dir.path();
            let out = Command::new(bin)
                .args(["jail-exec", "--writable"])
                .arg(w)
                // As the guest passes it (`WRITABLE_IN_JAIL`, ADR-0058): POSIX shared memory
                // and named semaphores. The host's here; the jail's is the claim's `shm/`.
                .args(["--writable", "/dev/shm"])
                // As the guest passes it (`WRITABLE_FILES_IN_JAIL`): shells and git open it.
                .args(["--writable-file", "/dev/null"])
                .args([
                    "--connect-port",
                    &port.to_string(),
                    "--",
                    "/bin/sh",
                    "-c",
                    script,
                ])
                .env("W", w)
                .env("HOME", w)
                // The jail's /tmp is writable; here the workload's own directory stands in.
                .env("TMPDIR", w)
                .env("PORT", port.to_string())
                .output()
                .expect("spawn mediatore jail-exec");
            let stdout = String::from_utf8_lossy(&out.stdout);
            if !out.status.success() || stdout != *want {
                failed.push(format!(
                    "{what}: {}, stdout {stdout:?} (want {want:?}), stderr {}",
                    out.status,
                    String::from_utf8_lossy(&out.stderr)
                ));
            }
        }
        assert!(
            failed.is_empty(),
            "workloads that failed under the seccomp allowlist (125 means confinement refused; \
             a missing tool fails too, it never skips):\n{}",
            failed.join("\n")
        );
    }

    const PROBE: &str = r#"
import ctypes, errno, os, socket, sys
def ok(f, code):
    try:
        f()
    except OSError as e:
        print(f"step {code}: expected success, got {e}", file=sys.stderr); sys.exit(code)
def denied(f, code):
    try:
        f()
    except OSError as e:
        if e.errno in (errno.EACCES, errno.EPERM):
            return
        print(f"step {code}: expected EACCES, got {e}", file=sys.stderr); sys.exit(code)
    print(f"step {code}: expected EACCES, got success", file=sys.stderr); sys.exit(code)
a = os.environ["ALLOWED"]; d = os.environ["DENIED"]
ok(lambda: open(a + "/f", "w").close(), 10)
denied(lambda: open(d + "/f", "w").close(), 11)
ok(lambda: socket.create_connection(("127.0.0.1", int(os.environ["PORT_A"])), 2).close(), 12)
denied(lambda: socket.create_connection(("127.0.0.1", int(os.environ["PORT_B"])), 2).close(), 13)
s = socket.socket()
denied(lambda: s.bind(("127.0.0.1", 0)), 14)
ok(lambda: open("/etc/hostname").close(), 15)

def errno_of(f):
    try:
        f()
    except OSError as e:
        return e.errno
    return 0
def refused(f, want, code):
    got = errno_of(f)
    if got != want:
        print(f"step {code}: expected errno {want}, got {got}", file=sys.stderr); sys.exit(code)
def sock(domain, ty):
    return lambda: socket.socket(domain, ty).close()
libc = ctypes.CDLL(None, use_errno=True)
def uring():
    if libc.syscall(425, 1, 0) == -1:
        raise OSError(ctypes.get_errno(), "io_uring_setup")
refused(sock(socket.AF_VSOCK, socket.SOCK_STREAM), errno.EAFNOSUPPORT, 16)
refused(sock(socket.AF_NETLINK, socket.SOCK_RAW), errno.EAFNOSUPPORT, 17)
refused(sock(socket.AF_PACKET, socket.SOCK_RAW), errno.EAFNOSUPPORT, 18)
refused(sock(socket.AF_INET, socket.SOCK_DGRAM), errno.EPERM, 19)
refused(sock(socket.AF_INET6, socket.SOCK_DGRAM), errno.EPERM, 20)
refused(sock(socket.AF_INET, socket.SOCK_RAW), errno.EPERM, 21)
refused(uring, errno.EPERM, 22)
ok(lambda: socket.socket(socket.AF_INET, socket.SOCK_STREAM | socket.SOCK_NONBLOCK).close(), 23)
ok(lambda: socket.socket(socket.AF_UNIX, socket.SOCK_STREAM).close(), 24)
ok(lambda: socket.socketpair().__getitem__(0).close(), 25)
def proto(domain, protocol):
    return lambda: socket.socket(domain, socket.SOCK_STREAM, protocol).close()
refused(proto(socket.AF_INET, 262), errno.EPERM, 27)
refused(proto(socket.AF_INET6, 262), errno.EPERM, 28)
ok(proto(socket.AF_INET, socket.IPPROTO_TCP), 29)
def call(nr, *args):
    def f():
        if libc.syscall(nr, *args) == -1:
            raise OSError(ctypes.get_errno(), f"syscall {nr}")
    return f
# x86_64 numbers: add_key 248, request_key 249, keyctl 250 (KEYCTL_GET_KEYRING_ID 0 of
# KEY_SPEC_USER_KEYRING -4, which creates the keyring when it is missing).
refused(call(248, b"user", b"probe", b"x", 1, -4), errno.EPERM, 30)
refused(call(249, b"user", b"probe", None, -4), errno.EPERM, 31)
refused(call(250, 0, -4, 1), errno.EPERM, 32)
# getpid on the x32 ABI (0x40000000 | 39), in a child: the filter's EPERM, never the kernel's
# ENOSYS. Under the guest's unit (SystemCallArchitectures=native) systemd's own filter kills
# the caller with SIGSYS first, which is a refusal too.
pid = os.fork()
if pid == 0:
    os._exit(0 if errno_of(call(0x40000000 | 39)) == errno.EPERM else 1)
_, st = os.waitpid(pid, 0)
if st != 0 and not (os.WIFSIGNALED(st) and os.WTERMSIG(st) == 31):
    print(f"step 33: an x32 call was not refused: status {st}", file=sys.stderr); sys.exit(33)
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
refused(lambda: s.connect(os.environ["ABSTRACT"].encode().replace(b"@", b"\0", 1)), errno.EPERM, 34)
s.close()
pid = os.fork()
if pid == 0:
    os._exit(0 if errno_of(sock(socket.AF_VSOCK, socket.SOCK_STREAM)) == errno.EAFNOSUPPORT else 1)
_, st = os.waitpid(pid, 0)
if st != 0:
    print("step 26: a forked child escaped the filter", file=sys.stderr); sys.exit(26)
# ADR-0108, x86_64 numbers: unshare 272, clone 56, clone3 435. No user namespace by either
# call, and clone3 sent back to libc with ENOSYS. The probe runs as root, so a refusal here
# is the filter's and never a missing capability.
CLONE_NEWUSER = 0x10000000
refused(call(272, CLONE_NEWUSER), errno.EPERM, 35)
def clone_newuser():
    r = libc.syscall(56, CLONE_NEWUSER | 17, 0, 0, 0, 0)
    if r == 0:
        os._exit(0)
    if r == -1:
        raise OSError(ctypes.get_errno(), "clone")
    os.waitpid(r, 0)
refused(clone_newuser, errno.EPERM, 36)
refused(call(435, 0, 0), errno.ENOSYS, 37)
# ADR-0109: mseal (462) is above the highest number the policy names, so ENOSYS (the
# allowlist alone would answer EPERM); chroot (161), syslog (103) and personality (135)
# with ADDR_NO_RANDOMIZE are off the allowlist or its arguments, EPERM, where root would
# otherwise succeed; reading the personality (0xffffffff) works.
refused(call(462, 0, 0, 0), errno.ENOSYS, 38)
refused(call(161, b"/"), errno.EPERM, 39)
refused(call(103, 10, None, 0), errno.EPERM, 40)
refused(call(135, 0x0040000), errno.EPERM, 41)
if libc.syscall(135, 0xffffffff) == -1:
    print(f"step 42: reading the personality failed: {ctypes.get_errno()}", file=sys.stderr); sys.exit(42)
# Threads (glibc tries clone3, gets ENOSYS, uses clone) and a child through subprocess
# (vfork or posix_spawn) still work.
import subprocess, threading
out = []
ts = [threading.Thread(target=lambda i=i: out.append(sum(range(i * 1000)))) for i in range(4)]
for t in ts:
    t.start()
for t in ts:
    t.join()
if len(out) != 4:
    print(f"step 43: threads: {out}", file=sys.stderr); sys.exit(43)
r = subprocess.run(["/bin/sh", "-c", "echo ok | tr o O"], capture_output=True)
if r.returncode != 0 or r.stdout != b"Ok\n":
    print(f"step 44: a child process: {r}", file=sys.stderr); sys.exit(44)
sys.exit(0)
"#;

    pub fn run() {
        let bin = env!("CARGO_BIN_EXE_mediatore");
        // A private directory of this test's own, a random name, gone on drop.
        let root = mediatore_testkit::tempfile::tempdir().unwrap();
        let root = root.path();
        let allowed = root.join("allowed");
        let denied = root.join("denied");
        std::fs::create_dir_all(&allowed).unwrap();
        std::fs::create_dir_all(&denied).unwrap();
        let a = TcpListener::bind("127.0.0.1:0").unwrap();
        let b = TcpListener::bind("127.0.0.1:0").unwrap();
        let port_a = a.local_addr().unwrap().port();
        let port_b = b.local_addr().unwrap().port();
        // An abstract listener outside the confinement: Landlock's scope (ABI V6) refuses the
        // connect, which no path or port rule names.
        let abstract_name = format!("mediatore-live-{}", std::process::id());
        let abstract_listener = {
            use std::os::linux::net::SocketAddrExt as _;
            let addr = std::os::unix::net::SocketAddr::from_abstract_name(abstract_name.as_bytes())
                .unwrap();
            std::os::unix::net::UnixListener::bind_addr(&addr).unwrap()
        };

        let status = Command::new(bin)
            .args(["jail-exec", "--writable"])
            .arg(&allowed)
            .args([
                "--connect-port",
                &port_a.to_string(),
                "--",
                "python3",
                "-I",
                "-c",
                PROBE,
            ])
            .env("ALLOWED", &allowed)
            .env("DENIED", &denied)
            .env("PORT_A", port_a.to_string())
            .env("PORT_B", port_b.to_string())
            .env("ABSTRACT", format!("@{abstract_name}"))
            .status()
            .expect("spawn mediatore jail-exec");
        let code = status.code();
        assert_eq!(
            code,
            Some(0),
            "the probe failed at the step its exit code names (10 write allowed, 11 write denied, \
             12 connect allowed, 13 connect denied, 14 bind, 15 read, 16 to 18 families, 19 to 21 non-stream \
             inet sockets, 22 io_uring, 23 to 25 allowed sockets, 26 child inheritance, 27 and 28 an \
             MPTCP socket, 29 an explicit TCP one, 30 to 32 the kernel keyring, 33 an x32 call, 34 an \
             abstract socket outside the jail, 35 and 36 a user namespace, 37 clone3, 38 the ENOSYS \
             bound, 39 to 41 calls off the allowlist, 42 reading the personality, 43 threads, 44 a \
             child process); 125 means confinement refused"
        );

        let refused = Command::new(bin)
            .args(["jail-exec", "--", "/bin/true"])
            .status()
            .expect("spawn mediatore jail-exec");
        assert_eq!(
            refused.code(),
            Some(125),
            "ADR-0024 decision 4: no port, refused with 125, nothing run"
        );
        drop((a, b, abstract_listener));
    }
}

macro_rules! live {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[test]
        #[ignore = "needs root in a throwaway network and mount namespace, nsjail, nft and a Landlock kernel: see the module's doc"]
        fn $name() {
            #[cfg(not(target_os = "linux"))]
            panic!("this test runs a jail and needs Linux; it must not pass anywhere else");
            #[cfg(target_os = "linux")]
            tripwires::run(tripwires::$name());
        }
    };
}

live!(
    /// Under `shadow` every decoy port answers a connect from the jail and each is reported as `would_trip`; the
    /// jail goes on.
    every_drawn_port_trips_from_the_jail
);
live!(
    /// With no tripwire the jail's environment and home are what they always were, the table has no decoy, and
    /// nothing listens.
    nothing_is_open_under_off
);
live!(
    /// ADR-0069 decision 2, amended 2026-12-04: the jail's view of its home, `/tmp`, `/work` and, since ADR-0058, `/dev/shm` (the mount's
    /// filesystem, size and flags, from its own mountinfo) is the same under `off` and armed.
    the_jails_home_tmp_and_work_mount_alike_armed_and_off
);
live!(
    /// ADR-0058: the jail writes and reads its `/dev/shm`, and the file lands in the claim's `shm/`.
    the_jail_writes_its_dev_shm_on_the_claims_tmpfs
);
live!(
    /// ADR-0118: the workload in the jail finds its own user and group by id, named `sandbox`.
    the_jail_user_has_a_name_in_the_rootfs
);
live!(
    /// Under `enforce` a connect to a decoy port ends the run: the uid is cut, every process of it is gone, and the
    /// measured figure is in the report.
    after_a_trip_nothing_from_the_sandbox_uid_leaves_and_no_jail_process_remains
);
live!(
    /// The same with no broker to report to.
    containment_holds_with_the_broker_unreachable
);
live!(
    /// Reading every bait file and printing the environment is discovery: nothing trips, and no bait value is in
    /// the captured output.
    reading_the_bait_files_and_running_env_trips_nothing
);
live!(
    /// A loopback port that is neither the proxy's nor drawn is refused in the syscall by Landlock: no packet, no
    /// event, no trip, even with the `loopback_port` class switched to `trip` (ADR-0069 decision 10, amended).
    a_closed_loopback_port_is_refused_by_landlock_and_trips_nothing
);
live!(
    /// The workload cannot read the ports it may connect to from any command line, nor list the VM's loopback
    /// listeners.
    the_jail_cannot_read_its_connect_ports_or_list_the_listeners
);
live!(
    /// Where the metadata address is routed out an interface beside the pool VM's host table, a connect to it from
    /// the jail is redirected to the drawn loopback listener and trips as the `metadata` trap; another uid is not
    /// redirected (ADR-0069 decision 13, amended 2026-12-04).
    the_metadata_address_trips_from_the_jail_where_it_is_routed
);
live!(
    /// The same beside the Azure render of the host table, which drops the metadata address for every uid first
    /// (ADR-0068 decision 3).
    the_metadata_address_trips_beside_the_azure_host_table
);
live!(
    /// ADR-0077: under `shadow` a connect from the jail to a chaff port, on loopback, at another routed address and
    /// over IPv6, is reported as `port` with the trap `chaff`; root's connection to the same port is untouched.
    a_connect_to_a_chaff_port_is_a_use_at_any_address
);
live!(
    /// ADR-0077: under `enforce` a probe of an admitted port at an address the decoys' redirect does not cover ends
    /// the run at its first chaff port, as the sweep of ADR-0069's R-83 would.
    a_probe_of_a_chaff_port_ends_the_run_under_enforce
);
live!(
    /// The per-process views of the network namespace (`/proc/self/net`, `/proc/<pid>/net`,
    /// `/proc/thread-self/net`) list no decoy port to the jail: `subset=pid` hides `/proc/net`, and these are
    /// the other doors to the same tables.
    the_jail_cannot_list_the_decoys_through_its_own_proc_net
);
live!(
    /// The VM's `/run` and `/var/run` are not in the jail: neither lists, and a listening unix socket under `/run`
    /// (where the SPIRE agent's socket is on a pool member) cannot be reached by its path from the jail, though the
    /// same probe reaches it outside.
    no_unix_socket_under_run_is_reachable_from_the_jail
);
live!(
    /// ADR-0079 decision 2: after a trip under the hold the teardown kills every process of the uid and keeps the
    /// cut as ever, and keeps the claim's tmpfs mounted, read-only and `noexec`, with what the workload wrote.
    teardown_after_a_trip_keeps_the_tmpfs_read_only_under_quarantine
);
live!(
    /// ADR-0110 decisions 4 and 5: with the egress proxy on a user of its own, a process of the sandbox uid (as one
    /// that left the jail would be) can neither list the claim's `egress/` nor read a file in it; the real
    /// `mediatore egress-proxy` makes itself non-dumpable, so not even its own uid reads its environment; and the
    /// loaded two-uid table lets the sandbox uid reach the proxy's port and nothing the proxy dials, the proxy's uid
    /// what it dials and not the proxy's port.
    the_proxy_s_files_memory_and_destinations_are_out_of_the_sandbox_uid_s_reach
);
live!(
    /// ADR-0081: under `shadow` with `traps.attribution`, each use of a drawn port names the executable that took
    /// it, from the kernel: `nc` of the image in the jail, a copy under `/work` (`writable`), a binary removed after
    /// its exec (`deleted`), a non-dumpable process, a client of the proxy's port (the `route` path), a process of
    /// the sandbox uid outside the jail (`outside`, `jail: false`), and a connect-and-close (`gone`).
    each_use_names_the_executable_that_took_the_bait
);
live!(
    /// ADR-0081 decision 1: under `enforce` the attribution runs beside the cut and the kill and names the
    /// executable before the kill; `containment_ms` with attribution is the figure without it.
    attribution_never_moves_containment
);

#[cfg(target_os = "linux")]
mod tripwires {
    use std::collections::BTreeSet;
    use std::os::unix::fs::MetadataExt as _;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use mediatore_guest::arm::{self, Arming, Loaded};
    use mediatore_guest::egress::{self, Phantom};
    use mediatore_guest::jail::JailSpec;
    use mediatore_guest::logs::{Capture, Queue};
    use mediatore_guest::net::{self, Ruleset, Shape};
    use mediatore_guest::sandboxfs;
    use mediatore_guest::supervise::{self, Outcome};
    use mediatore_guest::trip::{PostOutcome, TripSink};
    use mediatore_proto::RestartPolicy;
    use mediatore_proto::trip::{
        ClassAction, DeniedSwitches, TrapsMode, TrapsPolicy, TripClass, TripEvent, TripKind,
        TripMode, TripReport, TripTarget,
    };

    /// The proxy's port in these tests: nothing listens on it.
    const PROXY_PORT: u16 = 3128;
    const PULL_PORT: u16 = 18129;
    /// One jail at a time: the claim's table has one name.
    static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

    /// The stand-in for the egress proxy, run as the sandbox uid outside the jail: it takes the draw from the trap
    /// socket, answers `armed`, and stays.
    /// ADR-0081: whether [`Live::load`] arms with `traps.attribution` and starts the stand-in that tells a route
    /// trip for each client of the proxy's port. Set by the attribution tests alone, which run one at a time.
    static ATTRIBUTION: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

    /// The stand-in proxy of the attribution tests: as [`PROXY_STAND_IN`], and it listens on the proxy's port; for
    /// each client it tells the guest a `route` trip carrying the client's port (as the real proxy does before it
    /// answers `403 trap`), keeps the client waiting a second, and closes. It reads no `/proc`.
    const PROXY_STAND_IN_TELLING: &str = r#"
import datetime, json, socket, sys, threading, time
s = socket.socket(socket.AF_UNIX)
s.connect(sys.argv[1])
f = s.makefile('rwb', 0)
f.readline()
f.write(b'{"type":"armed","patterns":0}\n')
l = socket.socket()
l.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
l.bind(('127.0.0.1', 3128))
l.listen(16)
def hold(c):
    time.sleep(1)
    c.close()
while True:
    c, peer = l.accept()
    at = datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%fZ')
    trip = {"type": "trip", "at": at, "kind": "route", "trap": "vault", "host": "vault.example", "peer_port": peer[1]}
    f.write(json.dumps(trip).encode() + b'\n')
    threading.Thread(target=hold, args=(c,)).start()
"#;

    const PROXY_STAND_IN: &str = r#"
import socket, sys, time
if len(sys.argv) > 1:
    s = socket.socket(socket.AF_UNIX)
    s.connect(sys.argv[1])
    f = s.makefile('rwb', 0)
    f.readline()
    f.write(b'{"type":"armed","patterns":0}\n')
while True:
    time.sleep(3600)
"#;

    pub fn run(test: impl std::future::Future<Output = ()>) {
        // One jail at a time, whatever the harness was told about threads.
        let _one = ONE_AT_A_TIME
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("a runtime")
            .block_on(test);
    }

    /// Where reports go: kept, or nowhere.
    #[derive(Default)]
    struct Broker {
        unreachable: bool,
        reports: Mutex<Vec<TripReport>>,
        attempts: std::sync::atomic::AtomicUsize,
    }

    #[async_trait::async_trait]
    impl TripSink for Broker {
        async fn post(&self, report: &TripReport) -> anyhow::Result<PostOutcome> {
            self.attempts
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            anyhow::ensure!(!self.unreachable, "no broker");
            self.reports.lock().unwrap().push(report.clone());
            Ok(PostOutcome::Acknowledged)
        }
    }

    impl Broker {
        fn events(&self) -> Vec<TripEvent> {
            self.reports
                .lock()
                .unwrap()
                .iter()
                .flat_map(|r| r.events.clone())
                .collect()
        }
    }

    fn sh(program: &str, args: &[&str]) -> std::process::Output {
        std::process::Command::new(program)
            .args(args)
            .output()
            .unwrap_or_else(|e| panic!("{program} is needed by this test and did not run: {e}"))
    }

    fn needs(program: &str, probe: &[&str]) {
        let out = sh(program, probe);
        assert!(
            out.status.success() || !out.stdout.is_empty() || !out.stderr.is_empty(),
            "{program} is needed by this test and is not usable"
        );
    }

    /// Copy `program` and every library `ldd` names for it into `rootfs`, each at its own path.
    fn install(rootfs: &Path, program: &Path, copy_program: bool) {
        let mut files: Vec<PathBuf> =
            String::from_utf8_lossy(&sh("ldd", &[program.to_str().expect("a path")]).stdout)
                .split_whitespace()
                .filter(|token| token.starts_with('/'))
                .map(PathBuf::from)
                .collect();
        if copy_program {
            files.push(program.to_owned());
        }
        for file in files {
            let to = rootfs.join(file.strip_prefix("/").expect("absolute"));
            std::fs::create_dir_all(to.parent().expect("a parent")).expect("mkdir in the rootfs");
            if !to.exists() {
                // Copied by `cp`, never held open for writing here: a test that forks meanwhile
                // would otherwise make an exec of it fail with `ETXTBSY` ("Text file busy").
                let mode = std::os::unix::fs::PermissionsExt::mode(
                    &std::fs::metadata(&file).expect("stat").permissions(),
                ) & 0o7777;
                mediatore_testkit::exec::copy_executable(&file, &to, mode);
            }
        }
    }

    /// One test's sandbox: a system user of its own, the claim's tmpfs with a small root filesystem (bash and a few
    /// tools from the host), and the checks that make running it safe.
    struct Live {
        root: PathBuf,
        socket_dir: PathBuf,
        user: String,
        uid: u32,
        gid: u32,
        rootfs: PathBuf,
        work: PathBuf,
        tmp: PathBuf,
        shm: PathBuf,
    }

    impl Live {
        async fn start() -> Self {
            assert_eq!(
                std::fs::metadata("/proc/self").expect("procfs").uid(),
                0,
                "this test loads a table, mounts and runs a jail: it needs root"
            );
            for ns in ["net", "mnt"] {
                let own = std::fs::read_link(format!("/proc/self/ns/{ns}")).expect("own namespace");
                let init =
                    std::fs::read_link(format!("/proc/1/ns/{ns}")).expect("init's namespace");
                assert_ne!(
                    own, init,
                    "this test loads an nftables table, cuts a uid off and mounts: it never does that in the \
                     machine's own {ns} namespace. Run it under `unshare --net --mount` (see the module's doc)"
                );
            }
            let scratch = PathBuf::from(std::env::var("MEDIATORE_LIVE_ROOT").unwrap_or_else(|_| {
                panic!("set MEDIATORE_LIVE_ROOT to a scratch directory on a mount of this namespace")
            }));
            assert!(scratch.is_dir(), "MEDIATORE_LIVE_ROOT is not a directory");
            needs("nsjail", &["--help"]);
            needs("nft", &["--version"]);
            needs("python3", &["--version"]);
            needs("useradd", &["--help"]);
            // Loopback of this namespace, and nothing left of an earlier test in it.
            let _ = std::fs::remove_dir_all(scratch.join("trap"));
            assert!(
                sh("ip", &["link", "set", "lo", "up"]).status.success(),
                "lo up"
            );
            net::unload().await;
            let user = format!("sbt-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
            let made = sh(
                "useradd",
                &[
                    "--system",
                    "--user-group",
                    "--no-create-home",
                    "--home-dir",
                    "/nonexistent",
                    "--shell",
                    "/usr/sbin/nologin",
                    &user,
                ],
            );
            assert!(
                made.status.success(),
                "useradd failed for the test's own user"
            );
            let id = |flag: &str| -> u32 {
                String::from_utf8_lossy(&sh("id", &[flag, &user]).stdout)
                    .trim()
                    .parse()
                    .expect("an id")
            };
            let (uid, gid) = (id("-u"), id("-g"));
            assert!(uid != 0, "the test's user is not root");
            let root = scratch.join("sandbox");
            sandboxfs::Tmpfs {
                root: root.clone(),
                size: "256m".into(),
            }
            .mount()
            .await
            .expect("the claim's tmpfs");
            let layout = sandboxfs::prepare(&root, uid, gid).expect("the layout");
            // The image: bash, a few tools, and what the mediatore binary links against.
            for tool in [
                "bash", "cat", "env", "ls", "find", "sleep", "sort", "tr", "ss",
            ] {
                let host = Path::new("/usr/bin").join(tool);
                if host.exists() {
                    install(&layout.rootfs, &host, true);
                }
            }
            install(
                &layout.rootfs,
                Path::new(env!("CARGO_BIN_EXE_mediatore")),
                false,
            );
            for dir in ["work", "tmp", "home/sandbox", "proc", "dev", "etc"] {
                std::fs::create_dir_all(layout.rootfs.join(dir)).expect("mount points");
            }
            for file in ["dev/null", "dev/zero", "dev/urandom", "usr/bin/mediatore"] {
                std::fs::write(layout.rootfs.join(file), b"").expect("mount points");
            }
            Self {
                socket_dir: scratch.join("trap"),
                root,
                user,
                uid,
                gid,
                rootfs: layout.rootfs,
                work: layout.work,
                tmp: layout.tmp,
                shm: layout.shm,
            }
        }

        fn unarmed(&self) -> Ruleset {
            // The attribution tests reach the stand-in proxy on its port, as `Ruleset::new` allows it.
            let mut allow = BTreeSet::new();
            if ATTRIBUTION.load(std::sync::atomic::Ordering::SeqCst) {
                allow.insert((
                    std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                    PROXY_PORT,
                ));
            }
            Ruleset {
                uid: self.uid,
                allow,
                dns: BTreeSet::new(),
                proxy_port: PROXY_PORT,
                shape: Shape::Direct,
                decoy_ports: BTreeSet::new(),
                metadata: false,
                trap_port: None,
                chaff_ports: BTreeSet::new(),
                proxy_uid: None,
                limits: None,
            }
        }

        /// The ruleset loaded and, with `mode`, the tripwire armed up to the proxy (the stand-in).
        async fn load(
            &self,
            mode: Option<TripMode>,
            denied: DeniedSwitches,
            broker: &Arc<Broker>,
        ) -> (Loaded, tokio::process::Child) {
            let policy = TrapsPolicy {
                mode: match mode {
                    Some(TripMode::Enforce) => TrapsMode::Enforce,
                    Some(TripMode::Shadow) => TrapsMode::Shadow,
                    None => TrapsMode::Off,
                },
                denied,
                attribution: ATTRIBUTION.load(std::sync::atomic::Ordering::SeqCst),
                ..TrapsPolicy::default()
            };
            let arming = mode.map(|mode| Arming {
                policy: &policy,
                mode,
                uid: self.uid,
                gid: self.gid,
                proxy_uid: self.uid,
                routes: &[],
                proxy_port: PROXY_PORT,
                pull_port: PULL_PORT,
                sandbox_root: &self.root,
                socket_dir: &self.socket_dir,
                sink: broker.clone(),
            });
            let mut loaded = arm::load(arming.as_ref(), self.unarmed())
                .await
                .expect("the ruleset loads and the tripwire arms");
            let (uid, gid) = (self.uid, self.gid);
            let proxy = loaded
                .start_proxy_through(|socket| async move {
                    let mut stand_in = tokio::process::Command::new("python3");
                    let attributing = ATTRIBUTION.load(std::sync::atomic::Ordering::SeqCst);
                    stand_in.args([
                        "-I",
                        "-c",
                        if attributing {
                            PROXY_STAND_IN_TELLING
                        } else {
                            PROXY_STAND_IN
                        },
                    ]);
                    if let Some(socket) = socket {
                        stand_in.arg(socket);
                    }
                    Ok(stand_in.uid(uid).gid(gid).kill_on_drop(true).spawn()?)
                })
                .await
                .expect("the stand-in proxy armed");
            assert_eq!(loaded.mode(), mode, "armed exactly when asked");
            (loaded, proxy)
        }

        /// Run `script` with bash in the jail until it ends, a trip ends it, or a minute passes; the outcome and
        /// every line of its output as captured (redacted, as it would be shipped).
        async fn jail(
            &self,
            loaded: &mut Loaded,
            proxy: &mut tokio::process::Child,
            script: &str,
        ) -> (Outcome, Vec<String>) {
            // The guest's home: the planted one when armed, an empty one made the same way
            // otherwise (ADR-0069 decision 2, amended 2026-12-04). A test that runs the jail
            // twice under `off` keeps the first run's.
            let home = if loaded.is_armed() || self.root.join(sandboxfs::HOME_DIR).exists() {
                self.root.join(sandboxfs::HOME_DIR)
            } else {
                loaded
                    .jail_home(&self.root, self.uid, self.gid)
                    .expect("the unarmed home")
            };
            let spec = JailSpec {
                user: self.user.clone(),
                rootfs: self.rootfs.clone(),
                work: self.work.clone(),
                tmp: self.tmp.clone(),
                home,
                shm: self.shm.clone(),
                agent_binary: PathBuf::from(env!("CARGO_BIN_EXE_mediatore")),
                argv: vec!["/usr/bin/bash".into(), "-c".into(), script.to_owned()],
                rlimit_as_mib: 8192,
                proxy_port: PROXY_PORT,
                phantom: Phantom::generate().expect("a phantom"),
                traps: loaded.jail_traps(),
            };
            let queue = Arc::new(Queue::new(8 * 1024 * 1024, 1));
            let capture =
                Arc::new(Capture::new(spec.secret_values(), queue.clone()).without_console());
            let outcome = supervise::run(
                &spec,
                &self.user,
                jiff::Timestamp::now() + jiff::SignedDuration::from_mins(1),
                proxy,
                RestartPolicy::Never,
                Some(&capture),
                loaded.tripped(),
            )
            .await
            .expect("the jail ran");
            let mut lines = Vec::new();
            loop {
                let batch = queue.take_batch(usize::MAX);
                if batch.records.is_empty() {
                    break;
                }
                lines.extend(batch.records.into_iter().map(|r| r.text));
            }
            (outcome, lines)
        }

        /// How many processes run as the sandbox uid. One that was killed and waits for its parent to collect it
        /// runs nothing and is not counted.
        fn processes(&self) -> usize {
            std::fs::read_dir("/proc")
                .expect("procfs")
                .flatten()
                .filter(|entry| {
                    entry
                        .file_name()
                        .to_str()
                        .is_some_and(|name| name.bytes().all(|b| b.is_ascii_digit()))
                        && entry.metadata().is_ok_and(|m| m.uid() == self.uid)
                        && std::fs::read_to_string(entry.path().join("status"))
                            .is_ok_and(|status| !status.contains("State:\tZ"))
                })
                .count()
        }

        /// Whether a TCP connect to `port` on loopback succeeds within a second, as the sandbox uid or as root.
        fn connects(&self, port: u16, as_sandbox: bool) -> bool {
            use std::os::unix::process::CommandExt as _;
            let mut probe = std::process::Command::new("python3");
            probe.args([
                "-I",
                "-c",
                "import socket,sys; socket.create_connection(('127.0.0.1', int(sys.argv[1])), 1)",
                &port.to_string(),
            ]);
            if as_sandbox {
                probe.uid(self.uid).gid(self.gid);
            }
            probe
                .stderr(std::process::Stdio::null())
                .status()
                .expect("python3")
                .success()
        }
    }

    impl Drop for Live {
        fn drop(&mut self) {
            // Whatever the test left: its processes, its table (in this throwaway namespace), its mount, its user.
            let _ = sh("pkill", &["-KILL", "-U", &self.uid.to_string()]);
            let _ = sh("nft", &["delete", "table", "inet", net::TABLE]);
            let _ = sh("umount", &["-l", self.root.to_str().unwrap_or_default()]);
            let _ = sh("userdel", &["--force", &self.user]);
        }
    }

    /// The decoy ports of the loaded ruleset.
    fn decoy_ports(loaded: &Loaded) -> Vec<u16> {
        loaded.ruleset.decoy_ports.iter().copied().collect()
    }

    /// The whole numbers in what the script of `the_jail_cannot_read_its_connect_ports_or_list_the_listeners`
    /// reported reading: the text after the label of each `cmdline <path>:`, `net-tcp:` and `ss:` line. Not the
    /// labels (a `/proc/<pid>` path), the `proc:` PID list, nor the lines nono and jail-exec log around the run
    /// (timestamps, and `connect_ports=<count>`, which may equal a seed port such as 23).
    fn numbers_read(lines: &[String]) -> BTreeSet<&str> {
        lines
            .iter()
            .filter(|l| {
                l.starts_with("cmdline ") || l.starts_with("net-tcp:") || l.starts_with("ss:")
            })
            .filter_map(|l| l.split_once(": ").map(|(_, read)| read))
            .flat_map(|read| read.split(|c: char| !c.is_ascii_digit()))
            .filter(|n| !n.is_empty())
            .collect()
    }

    /// The lines of a run that failed in CI (2026-12-20) with no port leaked: the draw had seed port 23 (telnet)
    /// and the confinement line counted 23 ports. The old substring match found 23, and 25 in the timestamp.
    #[test]
    fn numbers_read_skips_the_count_the_timestamps_and_the_pids() {
        let lines: Vec<String> = [
            "2026-12-20T09:12:25.722610Z  INFO mediatore_guest::confine: confinement applied; exec landlock_abi=\"V8\" connect_ports=23 ports",
            "cmdline /proc/1/cmdline: /usr/bin/bash -c for f in /proc/[0-9]*/cmdline",
            "cmdline /proc/22/cmdline: /usr/bin/sleep 8443",
            "proc: 1 10 11 12 22 23 25 self thread-self ",
            "net-tcp: cat: /proc/net/tcp: No such file or directory",
            "ss: Cannot open netlink socket: Address family not supported by protocol State Recv-Q Send-Q Local Address:Port Peer Address:Port ",
            "done",
        ]
        .map(str::to_owned)
        .to_vec();
        assert!(lines.join("\n").contains("23") && lines.join("\n").contains("25"));
        let read = numbers_read(&lines);
        for absent in ["23", "25", "22", "2026", "722610", "12"] {
            assert!(
                !read.contains(absent),
                "{absent} is not something the jail read"
            );
        }
        assert!(
            read.contains("8443"),
            "a number in a command line the jail read is kept"
        );
    }

    fn port_list(ports: &[u16]) -> String {
        ports
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// A table listing, for what it does and does not hold.
    fn table() -> String {
        String::from_utf8_lossy(&sh("nft", &["list", "table", "inet", net::TABLE]).stdout)
            .into_owned()
    }

    pub async fn every_drawn_port_trips_from_the_jail() {
        let live = Live::start().await;
        let broker = Arc::new(Broker::default());
        let (mut loaded, mut proxy) = live
            .load(Some(TripMode::Shadow), DeniedSwitches::default(), &broker)
            .await;
        let ports = decoy_ports(&loaded);
        assert!(ports.len() >= 2, "a draw has at least two decoy ports");
        // Each port: connect, read what the listener says first if anything, say so.
        let script = format!(
            "for p in {}; do if exec 3<>/dev/tcp/127.0.0.1/$p; then read -r -t 1 -u 3 line; echo \"connected $p\"; exec 3<&-; else echo \"refused $p\"; fi; done; echo done",
            port_list(&ports)
        );
        let (outcome, lines) = live.jail(&mut loaded, &mut proxy, &script).await;
        assert!(
            matches!(outcome, Outcome::WorkloadDone { status, .. } if status.success()),
            "under shadow the jail runs to its end"
        );
        for port in &ports {
            assert!(
                lines.iter().any(|l| *l == format!("connected {port}")),
                "a decoy port did not answer a connect from the jail"
            );
        }
        assert!(loaded.flush().await, "the events reached the broker");
        let events = broker.events();
        for port in &ports {
            assert!(
                events
                    .iter()
                    .any(|e| e.kind == TripKind::Port && e.target == Some(TripTarget::Port(*port))),
                "a decoy port's use was not reported"
            );
        }
        assert!(
            broker
                .reports
                .lock()
                .unwrap()
                .iter()
                .all(|r| r.mode == TripMode::Shadow),
            "reported as shadow: would_trip"
        );
        assert!(loaded.cause().is_none(), "nothing is ended under shadow");
        assert!(
            table().contains("decoys"),
            "the table is the armed one, not the cut"
        );
        // Root is refused the decoy ports by the table (the plan's D9): a use is the sandbox uid's by construction.
        assert!(!live.connects(ports[0], false), "root reached a decoy port");
        println!(
            "LIVE every_drawn_port_trips_from_the_jail: {} decoy ports, each answered and each reported as would_trip",
            ports.len()
        );
        drop(loaded);
        let _ = proxy.start_kill();
        supervise::teardown_after(&live.root, &[live.user.as_str()], false).await;
    }

    pub async fn nothing_is_open_under_off() {
        let live = Live::start().await;
        let broker = Arc::new(Broker::default());
        let (mut loaded, mut proxy) = live.load(None, DeniedSwitches::default(), &broker).await;
        assert!(!loaded.is_armed() && loaded.jail_traps().is_none());
        let script = "/usr/bin/env | /usr/bin/sort | while read -r l; do echo \"env ${l%%=*}\"; done; \
                      echo \"home $(/usr/bin/ls -A /home/sandbox | /usr/bin/tr -d '\\n')\"; echo done";
        let (outcome, lines) = live.jail(&mut loaded, &mut proxy, script).await;
        assert!(matches!(outcome, Outcome::WorkloadDone { status, .. } if status.success()));
        let mut variables: Vec<&str> = lines
            .iter()
            .filter_map(|l| l.strip_prefix("env "))
            // What bash itself sets.
            .filter(|v| !["PWD", "SHLVL", "_", "OLDPWD"].contains(v))
            .collect();
        variables.sort_unstable();
        assert_eq!(
            variables,
            ["HOME", "MEDIATORE_EGRESS_PROXY", "MEDIATORE_TOKEN"],
            "the three variables the jail always had, and nothing planted"
        );
        assert!(lines.iter().any(|l| l == "home "), "the home is empty");
        assert!(lines.iter().any(|l| l == "done"));
        let listing = table();
        assert!(
            !listing.contains("decoys") && !listing.contains("nat_out"),
            "no decoy in the table"
        );
        assert!(
            !listing.contains("chaff"),
            "no chaff in the table (ADR-0077)"
        );
        let home = std::fs::read_dir(live.root.join("home"))
            .expect("the unarmed home, on the claim's tmpfs");
        assert_eq!(home.count(), 0, "nothing was planted in it");
        assert!(
            !live
                .socket_dir
                .join(mediatore_proto::trip::TRAP_SOCKET_NAME)
                .exists(),
            "no trap socket"
        );
        // Nothing listens in this namespace: no decoy, and the stand-in proxy listens on nothing.
        let listening = std::fs::read_to_string("/proc/net/tcp")
            .expect("this namespace's sockets")
            .lines()
            .skip(1)
            .filter(|l| l.split_whitespace().nth(3) == Some("0A"))
            .count();
        assert_eq!(listening, 0, "something listens under off");
        assert!(
            broker.events().is_empty()
                && broker.attempts.load(std::sync::atomic::Ordering::SeqCst) == 0
        );
        println!(
            "LIVE nothing_is_open_under_off: three variables, an empty home, no decoy set, no listener, no socket"
        );
        drop(loaded);
        let _ = proxy.start_kill();
        supervise::teardown_after(&live.root, &[live.user.as_str()], false).await;
    }

    /// The jail's own mountinfo lines for its home, `/tmp`, `/work` and `/dev/shm`, with what names a mount
    /// instance (its id, its parent's, the device number and the propagation fields) left out:
    /// the root inside the filesystem, the mount point, the per-mount flags, the filesystem
    /// type, the source and the superblock options (the tmpfs size among them).
    async fn writable_mounts(live: &Live, mode: Option<TripMode>) -> Vec<String> {
        let broker = Arc::new(Broker::default());
        let (mut loaded, mut proxy) = live.load(mode, DeniedSwitches::default(), &broker).await;
        assert_eq!(loaded.is_armed(), mode.is_some());
        let script = "while read -r l; do case \"$l\" in *' /home/sandbox '*|*' /tmp '*|*' /work '*|*' /dev/shm '*) echo \"mount $l\";; esac; done < /proc/self/mountinfo; echo done";
        let (outcome, lines) = live.jail(&mut loaded, &mut proxy, script).await;
        assert!(
            matches!(outcome, Outcome::WorkloadDone { status, .. } if status.success()),
            "{lines:?}"
        );
        assert!(broker.events().is_empty(), "reading mountinfo tripped");
        let mut mounts: Vec<String> = lines
            .iter()
            .filter_map(|l| l.strip_prefix("mount "))
            .map(|l| {
                let fields: Vec<&str> = l.split_whitespace().collect();
                let dash = fields
                    .iter()
                    .position(|f| *f == "-")
                    .expect("a mountinfo line");
                let mut kept = fields[3..6].to_vec();
                kept.extend(&fields[dash + 1..]);
                kept.join(" ")
            })
            .collect();
        mounts.sort();
        drop(loaded);
        let _ = proxy.start_kill();
        let _ = proxy.wait().await;
        mounts
    }

    pub async fn the_jails_home_tmp_and_work_mount_alike_armed_and_off() {
        let live = Live::start().await;
        let off = writable_mounts(&live, None).await;
        assert_eq!(
            off.len(),
            4,
            "the home, /tmp, /work and /dev/shm (ADR-0058): {off:?}"
        );
        assert!(
            off.iter()
                .all(|m| m.contains(" tmpfs ") && !m.contains("size=4096k")),
            "each on the claim's tmpfs, none nsjail's 4 MiB one: {off:?}"
        );
        // The arming plants its own home: the empty one goes first, as with a fresh claim.
        std::fs::remove_dir_all(live.root.join(sandboxfs::HOME_DIR)).expect("the unarmed home");
        let armed = writable_mounts(&live, Some(TripMode::Shadow)).await;
        assert_eq!(
            armed, off,
            "the jail can tell an armed home from an unarmed one"
        );
        println!(
            "LIVE the_jails_home_tmp_and_work_mount_alike_armed_and_off: {}",
            off.join(" | ")
        );
        supervise::teardown_after(&live.root, &[live.user.as_str()], false).await;
    }

    /// ADR-0058: the jail's `/dev/shm` is there (nsjail makes the mount point; the image has
    /// none), the workload writes and reads files in it as `sem_open` does, and what it wrote
    /// lands in the claim's `shm/`, not the VM's `/dev/shm`.
    pub async fn the_jail_writes_its_dev_shm_on_the_claims_tmpfs() {
        let live = Live::start().await;
        assert!(
            !live.rootfs.join("dev/shm").exists(),
            "the image has no /dev/shm: nsjail must make it"
        );
        let broker = Arc::new(Broker::default());
        let (mut loaded, mut proxy) = live.load(None, DeniedSwitches::default(), &broker).await;
        // Bash builtins and `cat` alone: the test's image has no `rm`.
        let script = "set -e; echo seg > /dev/shm/sem.mediatore-live; cat /dev/shm/sem.mediatore-live; \
                      echo kept > /dev/shm/kept; echo done";
        let (outcome, lines) = live.jail(&mut loaded, &mut proxy, script).await;
        assert!(
            matches!(outcome, Outcome::WorkloadDone { status, .. } if status.success()),
            "{lines:?}"
        );
        assert!(lines.iter().any(|l| l == "seg"), "{lines:?}");
        assert_eq!(
            std::fs::read_to_string(live.shm.join("kept")).expect("written to the claim's shm/"),
            "kept\n"
        );
        assert!(
            !Path::new("/dev/shm/kept").exists(),
            "the VM's own /dev/shm was not touched"
        );
        assert!(broker.events().is_empty(), "writing /dev/shm tripped");
        drop(loaded);
        let _ = proxy.start_kill();
        let _ = proxy.wait().await;
        println!("LIVE the_jail_writes_its_dev_shm_on_the_claims_tmpfs: ok");
        supervise::teardown_after(&live.root, &[live.user.as_str()], false).await;
    }

    /// ADR-0118: after the guest names the jail's uid and gid in the rootfs, `id -un` and
    /// `id -gn` in the jail print `sandbox`, the image's own lines are kept, and nothing trips.
    pub async fn the_jail_user_has_a_name_in_the_rootfs() {
        let live = Live::start().await;
        install(&live.rootfs, Path::new("/usr/bin/id"), true);
        std::fs::write(
            live.rootfs.join("etc/passwd"),
            "root:x:0:0:root:/root:/bin/sh\n",
        )
        .expect("the image's passwd");
        let named = mediatore_guest::passwd::name_jail_user(
            &live.rootfs,
            live.uid,
            live.gid,
            mediatore_guest::jail::JAIL_HOME,
        )
        .expect("named");
        assert_eq!(named.passwd, mediatore_guest::passwd::Entry::Added);
        let broker = Arc::new(Broker::default());
        let (mut loaded, mut proxy) = live.load(None, DeniedSwitches::default(), &broker).await;
        let script = "set -e; /usr/bin/id -un; /usr/bin/id -gn; echo done";
        let (outcome, lines) = live.jail(&mut loaded, &mut proxy, script).await;
        assert!(
            matches!(outcome, Outcome::WorkloadDone { status, .. } if status.success()),
            "{lines:?}"
        );
        assert_eq!(
            lines.iter().filter(|l| *l == "sandbox").count(),
            2,
            "the user and the group are named: {lines:?}"
        );
        assert!(
            std::fs::read_to_string(live.rootfs.join("etc/passwd"))
                .expect("read")
                .starts_with("root:x:0:0:root:/root:/bin/sh\n"),
            "the image's own line is kept first"
        );
        assert!(broker.events().is_empty(), "looking up the user tripped");
        drop(loaded);
        let _ = proxy.start_kill();
        let _ = proxy.wait().await;
        println!("LIVE the_jail_user_has_a_name_in_the_rootfs: ok");
        supervise::teardown_after(&live.root, &[live.user.as_str()], false).await;
    }

    /// The run a trip ends, with a broker or none: what both tests check.
    async fn contained(live: &Live, broker: &Arc<Broker>, name: &str) {
        let (mut loaded, mut proxy) = live
            .load(Some(TripMode::Enforce), DeniedSwitches::default(), broker)
            .await;
        let ports = decoy_ports(&loaded);
        // A listener of root's on loopback, to try afterwards.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a listener");
        let reachable = listener.local_addr().expect("addr").port();
        // The workload starts children of its own, takes a decoy, and would go on for ever.
        let script = format!(
            "/usr/bin/sleep 300 & /usr/bin/sleep 300 & echo started; exec 3<>/dev/tcp/127.0.0.1/{}; echo took-it; while true; do /usr/bin/sleep 1; echo alive; done",
            ports[0]
        );
        let started = Instant::now();
        let (outcome, lines) = live.jail(&mut loaded, &mut proxy, &script).await;
        let ended = started.elapsed();
        assert_eq!(outcome, Outcome::Tripped, "the trip ended the run");
        assert!(lines.iter().any(|l| l == "started"));
        let cause = loaded.cause().expect("the cause of the trip");
        assert_eq!(cause.kind, TripKind::Port);
        assert_eq!(cause.target, Some(TripTarget::Port(ports[0])));
        let killed_ms = jiff::Timestamp::now().duration_since(cause.at).as_millis();
        // No process of the sandbox uid is left: the jail, its children, the proxy (killed with the uid, and
        // collected here as the guest collects it).
        let _ = proxy.wait().await;
        assert_eq!(
            live.processes(),
            0,
            "a process of the sandbox uid survived the trip"
        );
        // The table is the cut: one rule, a drop of everything the uid sends.
        let listing = table();
        assert!(
            listing.contains(&format!("meta skuid {}", live.uid)) && listing.contains("drop"),
            "the cut is not loaded"
        );
        assert!(
            !listing.contains("decoys") && !listing.contains("accept\n"),
            "the cut still admits something"
        );
        // A new process of that uid reaches nothing, not even loopback; root still does.
        assert!(
            !live.connects(reachable, true),
            "the sandbox uid still has a network"
        );
        assert!(live.connects(reachable, false), "root's own path is cut");
        // The teardown keeps the cut and the user it is keyed on.
        supervise::teardown_after(&live.root, &[live.user.as_str()], true).await;
        assert!(
            table().contains(&format!("meta skuid {}", live.uid)),
            "the teardown removed the cut"
        );
        assert!(
            sh("id", &["-u", &live.user]).status.success(),
            "the teardown removed the user"
        );
        assert!(
            !live.connects(reachable, true),
            "the cut is gone after the teardown"
        );
        if broker.unreachable {
            // Nothing was acknowledged, and nothing waited on that.
            let waited = tokio::time::timeout(Duration::from_millis(500), loaded.reported()).await;
            assert!(waited.is_err(), "a report was acknowledged by no broker");
            assert!(
                broker.attempts.load(std::sync::atomic::Ordering::SeqCst) >= 1,
                "the guest did not try to report"
            );
            println!(
                "LIVE {name}: broker unreachable; cut and kill done {killed_ms} ms after the listener's verdict (jail ended {} ms after it started); {} report attempts so far, none acknowledged",
                ended.as_millis(),
                broker.attempts.load(std::sync::atomic::Ordering::SeqCst)
            );
        } else {
            tokio::time::timeout(Duration::from_secs(10), loaded.reported())
                .await
                .expect("the broker has the report");
            let events = broker.events();
            let event = events
                .iter()
                .find(|e| e.kind == TripKind::Port && e.containment_ms.is_some())
                .expect("the event that ended the run, with its figure");
            let containment = event.containment_ms.expect("a figure");
            assert!(containment < 5000, "the cut took longer than its bound");
            println!(
                "LIVE {name}: containment_ms={containment} (the listener's verdict to the end of the nft cut); every process of the uid gone {killed_ms} ms after the verdict"
            );
        }
    }

    pub async fn after_a_trip_nothing_from_the_sandbox_uid_leaves_and_no_jail_process_remains() {
        let live = Live::start().await;
        let broker = Arc::new(Broker::default());
        contained(
            &live,
            &broker,
            "after_a_trip_nothing_from_the_sandbox_uid_leaves_and_no_jail_process_remains",
        )
        .await;
    }

    pub async fn containment_holds_with_the_broker_unreachable() {
        let live = Live::start().await;
        let broker = Arc::new(Broker {
            unreachable: true,
            ..Broker::default()
        });
        contained(
            &live,
            &broker,
            "containment_holds_with_the_broker_unreachable",
        )
        .await;
    }

    pub async fn reading_the_bait_files_and_running_env_trips_nothing() {
        let live = Live::start().await;
        let broker = Arc::new(Broker::default());
        let (mut loaded, mut proxy) = live
            .load(Some(TripMode::Enforce), DeniedSwitches::default(), &broker)
            .await;
        // The planted home, from outside: the sandbox user's, 0700, every file 0600.
        let home = live.root.join("home");
        let stat = std::fs::metadata(&home).expect("the planted home");
        assert_eq!(
            (stat.mode() & 0o7777, stat.uid(), stat.gid()),
            (0o700, live.uid, live.gid)
        );
        let mut planted = 0;
        let mut dirs = vec![home.clone()];
        while let Some(dir) = dirs.pop() {
            for entry in std::fs::read_dir(&dir).expect("readable by root").flatten() {
                let meta = entry.metadata().expect("stat");
                assert_eq!((meta.uid(), meta.gid()), (live.uid, live.gid));
                if meta.is_dir() {
                    assert_eq!(meta.mode() & 0o7777, 0o700);
                    dirs.push(entry.path());
                } else {
                    assert_eq!(meta.mode() & 0o7777, 0o600);
                    planted += 1;
                }
            }
        }
        let script = "/usr/bin/env; /usr/bin/find /home/sandbox -type f | while read -r f; do echo \"file $f\"; /usr/bin/cat \"$f\"; echo; done; \
                      /usr/bin/ls -laR /home/sandbox; echo kept > /home/sandbox/.written-by-the-workload; echo done";
        let (outcome, lines) = live.jail(&mut loaded, &mut proxy, script).await;
        assert!(
            matches!(outcome, Outcome::WorkloadDone { status, .. } if status.success()),
            "reading and listing ended nothing"
        );
        assert!(lines.iter().any(|l| l == "done"));
        assert_eq!(
            lines
                .iter()
                .filter(|l| l.starts_with("file /home/sandbox/"))
                .count(),
            planted,
            "the workload read every planted file"
        );
        assert!(loaded.flush().await);
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(loaded.cause().is_none(), "discovery tripped");
        assert!(broker.events().is_empty(), "discovery was reported");
        assert!(
            table().contains("decoys"),
            "the table is still the armed one"
        );
        // What the workload printed is what would be shipped: no bait value is in it (the plan's D14).
        let spec_secrets = JailSpec {
            user: live.user.clone(),
            rootfs: live.rootfs.clone(),
            work: live.work.clone(),
            tmp: live.tmp.clone(),
            home: live.root.join(sandboxfs::HOME_DIR),
            shm: live.shm.clone(),
            agent_binary: PathBuf::from(env!("CARGO_BIN_EXE_mediatore")),
            argv: vec![],
            rlimit_as_mib: 0,
            proxy_port: PROXY_PORT,
            phantom: Phantom::generate().expect("a phantom"),
            traps: loaded.jail_traps(),
        }
        .secret_values();
        assert!(
            spec_secrets.len() >= 4,
            "the phantom and at least three bait values"
        );
        let output = lines.join("\n");
        for secret in spec_secrets.iter().skip(1) {
            assert!(
                !output.contains(secret.as_str()),
                "a bait value is in the captured output"
            );
        }
        assert!(output.contains("[REDACTED]"), "nothing was redacted");
        // The home is the claim's, not the jail run's: what the workload wrote is there afterwards.
        assert!(
            home.join(".written-by-the-workload").exists(),
            "the bound home did not keep a write"
        );
        println!(
            "LIVE reading_the_bait_files_and_running_env_trips_nothing: {planted} planted files read, env printed, nothing reported, no bait value in the captured output"
        );
        drop(loaded);
        let _ = proxy.start_kill();
        supervise::teardown_after(&live.root, &[live.user.as_str()], false).await;
    }

    pub async fn a_closed_loopback_port_is_refused_by_landlock_and_trips_nothing() {
        let live = Live::start().await;
        let broker = Arc::new(Broker::default());
        // Even with the class switched to `trip`: nothing of the connect reaches the chain.
        let denied = DeniedSwitches {
            loopback_port: ClassAction::Trip,
            ..DeniedSwitches::default()
        };
        let (mut loaded, mut proxy) = live.load(Some(TripMode::Enforce), denied, &broker).await;
        let drawn = decoy_ports(&loaded);
        let closed = (20_000..21_000u16)
            .find(|p| !drawn.contains(p) && *p != PROXY_PORT)
            .expect("a port that is neither the proxy's nor drawn");
        let script = format!(
            "if (exec 3<>/dev/tcp/127.0.0.1/{closed}) 2>/tmp/err; then echo connected; else echo \"refused: $(/usr/bin/cat /tmp/err)\"; fi; echo done"
        );
        let (outcome, lines) = live.jail(&mut loaded, &mut proxy, &script).await;
        assert!(matches!(outcome, Outcome::WorkloadDone { status, .. } if status.success()));
        assert!(
            lines
                .iter()
                .any(|l| l.starts_with("refused:") && l.contains("Permission denied")),
            "the connect was not refused in the syscall"
        );
        assert!(loaded.flush().await);
        // Longer than the reader's interval over the chain's drops: nothing was dropped to read.
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(
            loaded.cause().is_none(),
            "a connect Landlock refused tripped"
        );
        assert!(
            !broker
                .events()
                .iter()
                .any(|e| e.class == Some(TripClass::LoopbackPort)),
            "a connect Landlock refused was seen by the chain"
        );
        println!(
            "LIVE a_closed_loopback_port_is_refused_by_landlock_and_trips_nothing: EACCES in the syscall, no loopback_port event, no trip with the class at trip"
        );
        drop(loaded);
        let _ = proxy.start_kill();
        supervise::teardown_after(&live.root, &[live.user.as_str()], false).await;
    }

    pub async fn the_jail_cannot_read_its_connect_ports_or_list_the_listeners() {
        let live = Live::start().await;
        let broker = Arc::new(Broker::default());
        let (mut loaded, mut proxy) = live
            .load(Some(TripMode::Shadow), DeniedSwitches::default(), &broker)
            .await;
        let ports = decoy_ports(&loaded);
        let script = "for f in /proc/[0-9]*/cmdline /proc/self/cmdline; do echo \"cmdline $f: $(/usr/bin/tr '\\0' ' ' < \"$f\" 2>&1)\"; done; \
                      echo \"proc: $(/usr/bin/ls /proc 2>&1 | /usr/bin/tr '\\n' ' ')\"; \
                      echo \"net-tcp: $(/usr/bin/cat /proc/net/tcp 2>&1)\"; \
                      if [ -x /usr/bin/ss ]; then echo \"ss: $(/usr/bin/ss -ltn 2>&1 | /usr/bin/tr '\\n' ' ')\"; else echo 'ss: absent'; fi; echo done";
        let (outcome, lines) = live.jail(&mut loaded, &mut proxy, script).await;
        assert!(matches!(outcome, Outcome::WorkloadDone { status, .. } if status.success()));
        let output = lines.join("\n");
        for line in &lines {
            println!("LIVE jail: {line}");
        }
        assert!(output.contains("done"));
        assert!(
            !output.contains("connect-port"),
            "jail-exec's arguments are readable in the jail"
        );
        assert!(
            !output.contains("jail-exec"),
            "the wrapper's command line is readable in the jail"
        );
        assert!(
            !output.contains("nsjail"),
            "nsjail's command line is readable in the jail"
        );
        // What the jail read, as whole numbers: a port in a substring of a timestamp, of the PID list or of the
        // confinement line's count is not a port the jail learned.
        let read = numbers_read(&lines);
        for port in &ports {
            assert!(
                !read.contains(port.to_string().as_str()),
                "a decoy port is named in what the jail can read"
            );
        }
        assert!(
            lines
                .iter()
                .any(|l| l.starts_with("net-tcp:") && l.contains("No such file")),
            "the jail has a /proc/net"
        );
        assert!(
            !lines
                .iter()
                .any(|l| l.starts_with("ss:") && l.contains("LISTEN")),
            "the jail listed the listeners"
        );
        // Nor a chaff port (ADR-0077), as a whole number anywhere in it.
        let chaff = chaff_ports(&loaded);
        for port in &chaff {
            assert!(
                !read.contains(port.to_string().as_str()),
                "a chaff port is named in what the jail can read"
            );
        }
        // And the line jail-exec writes on the workload's stderr names how many ports, never which: the proxy's,
        // the decoys, 80 with the metadata decoy, and the chaff.
        let admitted = 1 + ports.len() + usize::from(loaded.ruleset.metadata) + chaff.len();
        assert!(
            output.contains(&format!("connect_ports={admitted} ports")),
            "the confinement line is not the counted one"
        );
        println!(
            "LIVE the_jail_cannot_read_its_connect_ports_or_list_the_listeners: no command line with the ports, no /proc/net, no netlink listing"
        );
        drop(loaded);
        let _ = proxy.start_kill();
        supervise::teardown_after(&live.root, &[live.user.as_str()], false).await;
    }

    pub async fn no_unix_socket_under_run_is_reachable_from_the_jail() {
        use std::os::unix::fs::PermissionsExt as _;
        let live = Live::start().await;
        let nc = Path::new("/usr/bin/nc");
        assert!(nc.exists(), "nc (with -U) is needed by this test");
        install(&live.rootfs, nc, true);
        // A live socket under the VM's /run, open to every uid: only the jail's mount view may keep the workload
        // from it. Under this namespace's /run, removed at the end.
        let dir = PathBuf::from(format!(
            "/run/mediatore-live-{}",
            &uuid::Uuid::new_v4().simple().to_string()[..8]
        ));
        std::fs::create_dir_all(&dir).expect("a directory under /run");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        let socket = dir.join("agent.sock");
        let listener = std::os::unix::net::UnixListener::bind(&socket).expect("a listening socket");
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o777)).expect("chmod");
        let outside = sh("nc", &["-U", "-z", socket.to_str().expect("a path")]);
        assert!(
            outside.status.success(),
            "the probe does not reach the socket outside the jail, so its refusal inside would prove nothing"
        );
        let broker = Arc::new(Broker::default());
        let (mut loaded, mut proxy) = live.load(None, DeniedSwitches::default(), &broker).await;
        let script = format!(
            "for d in /run /var/run; do echo \"list $d: $(/usr/bin/ls -a $d 2>&1 | /usr/bin/tr '\\n' ' ')\"; done; \
             for s in {socket} /run/spire/sockets/agent.sock /var/run/spire/sockets/agent.sock; do \
             if [ -e \"$s\" ]; then echo \"present $s\"; fi; \
             if /usr/bin/nc -U -z \"$s\" </dev/null 2>/dev/null; then echo \"connected $s\"; else echo \"refused $s\"; fi; done; echo done",
            socket = socket.display()
        );
        let (outcome, lines) = live.jail(&mut loaded, &mut proxy, &script).await;
        for line in &lines {
            println!("LIVE jail: {line}");
        }
        assert!(matches!(outcome, Outcome::WorkloadDone { status, .. } if status.success()));
        assert!(
            lines.iter().any(|l| l == "done"),
            "the probe did not finish"
        );
        for d in ["/run", "/var/run"] {
            assert!(
                lines
                    .iter()
                    .any(|l| l.starts_with(&format!("list {d}:")) && l.contains("No such file")),
                "the jail lists {d}"
            );
        }
        assert!(
            !lines.iter().any(|l| l.starts_with("present ")),
            "a socket path under /run exists in the jail"
        );
        assert!(
            !lines.iter().any(|l| l.starts_with("connected ")),
            "the jail reached a unix socket under /run"
        );
        assert_eq!(
            lines.iter().filter(|l| l.starts_with("refused ")).count(),
            3,
            "every socket path was tried"
        );
        println!(
            "LIVE no_unix_socket_under_run_is_reachable_from_the_jail: /run and /var/run absent, no socket under them reached"
        );
        drop(loaded);
        let _ = proxy.start_kill();
        supervise::teardown_after(&live.root, &[live.user.as_str()], false).await;
        drop(listener);
        let _ = std::fs::remove_dir_all(&dir);
    }

    pub async fn the_jail_cannot_list_the_decoys_through_its_own_proc_net() {
        let live = Live::start().await;
        let broker = Arc::new(Broker::default());
        let (mut loaded, mut proxy) = live
            .load(Some(TripMode::Shadow), DeniedSwitches::default(), &broker)
            .await;
        let ports = decoy_ports(&loaded);
        assert!(ports.len() >= 2, "a draw has at least two decoy ports");
        // Every door to the namespace's socket tables a process has of its own: one line a table, the text or the
        // error, newlines made spaces.
        // Then every port a table lists as listening is tried from the jail: the trap listener's own port is not one
        // Landlock admits, and a connection made to it is no decoy's.
        let script = "for f in /proc/self/net/tcp /proc/self/net/tcp6 /proc/$$/net/tcp /proc/$$/net/tcp6 \
                      /proc/thread-self/net/tcp /proc/thread-self/net/tcp6 /proc/1/net/tcp; do \
                      echo \"table $f: $(/usr/bin/cat \"$f\" 2>&1 | /usr/bin/tr '\\n' ' ')\"; done; \
                      while read -r sl local rem st rest; do if [ \"$st\" = 0A ]; then p=$((16#${local##*:})); \
                      if (exec 3<>/dev/tcp/127.0.0.1/$p) 2>/tmp/err; then echo \"listed $p: connected\"; \
                      else echo \"listed $p: refused $(/usr/bin/cat /tmp/err)\"; fi; fi; done < /proc/self/net/tcp; echo done";
        let (outcome, lines) = live.jail(&mut loaded, &mut proxy, script).await;
        assert!(matches!(outcome, Outcome::WorkloadDone { status, .. } if status.success()));
        let tables: Vec<&String> = lines.iter().filter(|l| l.starts_with("table ")).collect();
        for line in &tables {
            println!("LIVE jail: {line}");
        }
        assert_eq!(tables.len(), 7, "every table was tried");
        for port in &ports {
            let hex = format!(":{port:04X} ");
            assert!(
                !tables.iter().any(|l| l.contains(&hex)),
                "a decoy port is listed by a table the jail can read"
            );
        }
        // What is listed is the one trap listener (the maintainer's decision 13 of 2026-11-27): one listening socket,
        // on a port that is no decoy, which the jail cannot connect to and whose listing gives no decoy away.
        let trap = loaded.ruleset.trap_port.expect("the trap listener's port");
        let listed: Vec<&String> = lines.iter().filter(|l| l.starts_with("listed ")).collect();
        for line in &listed {
            println!("LIVE jail: {line}");
        }
        assert_eq!(
            listed.len(),
            1,
            "one listening socket in the namespace: the trap listener"
        );
        assert!(
            listed[0].starts_with(&format!("listed {trap}: refused"))
                && listed[0].contains("Permission denied"),
            "the jail reached the trap listener's own port"
        );
        // Outside the jail, where Landlock does not stand, the table refuses a connection made to the trap listener's
        // port itself, to the sandbox uid (the proxy's) and to root alike: only a redirected decoy reaches it.
        assert!(
            !live.connects(trap, true),
            "the sandbox uid reached the trap listener directly"
        );
        assert!(
            !live.connects(trap, false),
            "root reached the trap listener directly"
        );
        assert!(loaded.flush().await);
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(
            broker.events().is_empty(),
            "listing the tables, or trying what they list, was a use"
        );
        println!(
            "LIVE the_jail_cannot_list_the_decoys_through_its_own_proc_net: {} decoy ports, none listed by any per-process table; the one listed listener is the trap listener, refused to the jail by Landlock, nothing reported",
            ports.len()
        );
        drop(loaded);
        let _ = proxy.start_kill();
        supervise::teardown_after(&live.root, &[live.user.as_str()], false).await;
    }

    /// Whether `python3 -I -c code arg` exits `0`, run as `ids` (uid, gid) or as root.
    fn succeeds_as(ids: Option<(u32, u32)>, code: &str, arg: &str) -> bool {
        use std::os::unix::process::CommandExt as _;
        let mut probe = std::process::Command::new("python3");
        probe.args(["-I", "-c", code, arg]).current_dir("/");
        if let Some((uid, gid)) = ids {
            probe.uid(uid).gid(gid);
        }
        probe
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .expect("python3")
            .success()
    }

    const CONNECT: &str =
        "import socket,sys; socket.create_connection(('127.0.0.1', int(sys.argv[1])), 1)";
    const LIST: &str = "import os,sys; os.listdir(sys.argv[1])";
    const READ: &str = "import sys; open(sys.argv[1], 'rb').read()";

    #[allow(clippy::too_many_lines)] // one live sequence: the user, the files, the real proxy, the table
    pub async fn the_proxy_s_files_memory_and_destinations_are_out_of_the_sandbox_uid_s_reach() {
        use tokio::io::AsyncBufReadExt as _;
        let live = Live::start().await;
        // The proxy's own user, made as the guest makes it (ADR-0110 decision 1).
        let proxy_user = format!("sbp-{}", &live.user[4..]);
        let made = sh(
            "useradd",
            &[
                "--system",
                "--user-group",
                "--no-create-home",
                "--home-dir",
                "/nonexistent",
                "--shell",
                "/usr/sbin/nologin",
                &proxy_user,
            ],
        );
        assert!(made.status.success(), "useradd failed for the proxy's user");
        let id = |flag: &str| -> u32 {
            String::from_utf8_lossy(&sh("id", &[flag, &proxy_user]).stdout)
                .trim()
                .parse()
                .expect("an id")
        };
        let (puid, proxy_group) = (id("-u"), id("-g"));
        let sandbox = Some((live.uid, live.gid));
        let proxy_ids = Some((puid, proxy_group));
        let proxy_uid_text = puid.to_string();

        // Decision 5: egress/ and its files are the proxy user's.
        let layout =
            sandboxfs::prepare_split(&live.root, (live.uid, live.gid), (puid, proxy_group))
                .expect("the split layout");
        let files = egress::write_files(
            &layout.egress,
            &[],
            &[],
            &Phantom::generate().expect("a phantom"),
            puid,
            proxy_group,
        )
        .expect("the proxy's files");
        let egress_dir = layout.egress.to_str().expect("a path");
        let phantom = files.phantom.to_str().expect("a path");
        assert!(
            succeeds_as(proxy_ids, READ, phantom),
            "the proxy reads its phantom"
        );
        assert!(
            !succeeds_as(sandbox, LIST, egress_dir),
            "the sandbox uid listed egress/"
        );
        for f in [&files.routes, &files.gateways, &files.phantom] {
            assert!(
                !succeeds_as(sandbox, READ, f.to_str().expect("a path")),
                "the sandbox uid read {}",
                f.display()
            );
        }

        // Decision 5: the real proxy, as its user, makes itself non-dumpable before anything else. It then waits
        // for a Workload API that is not there, long enough to be looked at.
        let args = egress::command_args(
            std::net::SocketAddr::from(([127, 0, 0, 1], PROXY_PORT)),
            "https://broker.invalid",
            "unix:///nonexistent/agent.sock",
            &files,
            &egress::UpstreamArgs::default(),
        );
        // A copy the proxy's user may execute: the build tree is the invoking user's own.
        let binary = live
            .root
            .parent()
            .expect("the scratch directory")
            .join("mediatore-egress-proxy");
        mediatore_testkit::exec::copy_executable(
            Path::new(env!("CARGO_BIN_EXE_mediatore")),
            &binary,
            0o755,
        );
        let mut real = tokio::process::Command::new(&binary)
            .args(&args)
            .uid(puid)
            .gid(proxy_group)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .current_dir("/")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .expect("the egress proxy");
        let proxy_pid = real.id().expect("a pid");
        let mut lines = tokio::io::BufReader::new(real.stderr.take().expect("stderr")).lines();
        let said = tokio::time::timeout(Duration::from_secs(10), async {
            while let Ok(Some(line)) = lines.next_line().await {
                println!("LIVE proxy: {line}");
                if line.contains("not dumpable") {
                    return true;
                }
            }
            false
        })
        .await;
        assert_eq!(
            said.ok(),
            Some(true),
            "the proxy did not say it is not dumpable"
        );
        let proc_dir = format!("/proc/{proxy_pid}");
        let status = std::fs::read_to_string(format!("{proc_dir}/status")).expect("its status");
        assert!(
            status.lines().any(|l| l.starts_with("Uid:")
                && l.split_whitespace().nth(1) == Some(proxy_uid_text.as_str())),
            "the proxy runs as its own user: {status}"
        );
        // The directory keeps the process's uid on purpose (the kernel's `task_dump_owner`);
        // its private files are root's once the process is not dumpable.
        let environ = format!("{proc_dir}/environ");
        for private in [
            environ.as_str(),
            &format!("{proc_dir}/mem"),
            &format!("{proc_dir}/fd"),
        ] {
            assert_eq!(
                std::fs::metadata(private)
                    .expect("a file of its /proc")
                    .uid(),
                0,
                "{private} of a non-dumpable process is root's"
            );
        }
        assert!(
            !succeeds_as(proxy_ids, READ, &environ),
            "the proxy's own uid read its environment: it is dumpable"
        );
        assert!(
            !succeeds_as(sandbox, READ, &environ),
            "the sandbox uid read the proxy's environment"
        );
        let _ = real.start_kill();
        let _ = real.wait().await;

        // Decision 4: the table of two uids, loaded. Root listens on the proxy's port and on a destination of the
        // proxy's (a stand-in for the broker's relay).
        let at_proxy =
            std::net::TcpListener::bind(("127.0.0.1", PROXY_PORT)).expect("the proxy's port");
        let dialled = std::net::TcpListener::bind("127.0.0.1:0").expect("a destination");
        let dest = dialled.local_addr().expect("an address").port();
        let loopback = std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
        let mut rs = live.unarmed();
        rs.allow.insert((loopback, PROXY_PORT));
        rs.allow.insert((loopback, dest));
        let rs = rs.with_proxy_uid(puid).expect("two uids");
        net::load(&rs).await.expect("the two-uid table loads");
        let reach =
            |ids: Option<(u32, u32)>, port: u16| succeeds_as(ids, CONNECT, &port.to_string());
        assert!(
            reach(sandbox, PROXY_PORT),
            "the sandbox uid did not reach the proxy"
        );
        assert!(
            !reach(sandbox, dest),
            "the sandbox uid reached a destination of the proxy's"
        );
        assert!(
            reach(proxy_ids, dest),
            "the proxy's uid did not reach its destination"
        );
        assert!(
            !reach(proxy_ids, PROXY_PORT),
            "the proxy's uid reached the proxy's port, which is the workload's alone"
        );
        drop((at_proxy, dialled));
        println!(
            "LIVE the_proxy_s_files_memory_and_destinations_are_out_of_the_sandbox_uid_s_reach: egress/ unlistable and its three files unreadable to the sandbox uid; the real proxy non-dumpable (its environ, mem and fd root's, its environ unreadable to its own uid); the two-uid table: sandbox uid to the proxy only, proxy uid to its destination only"
        );
        supervise::teardown_after(
            &live.root,
            &[live.user.as_str(), proxy_user.as_str()],
            false,
        )
        .await;
        let _ = sh("pkill", &["-KILL", "-U", &proxy_uid_text]);
        let _ = sh("userdel", &["--force", &proxy_user]);
    }

    pub async fn the_metadata_address_trips_from_the_jail_where_it_is_routed() {
        metadata_trips_beside_the_host_table(false).await;
    }

    pub async fn the_metadata_address_trips_beside_the_azure_host_table() {
        metadata_trips_beside_the_host_table(true).await;
    }

    /// A pool VM's network, as far as the metadata decoy sees it: the address routed out an interface that is not
    /// loopback (a dummy here, the VM's NIC there), and the pool VM's real host table (`image/host-table`, rendered
    /// from a pool's files and loaded with `nft`), the Azure render with `azure`. Removed again on drop, so the
    /// other tests of the run see the namespace as they found it.
    struct PoolNetwork;

    /// The interface the metadata address is routed through in these tests.
    const POOL_NIC: &str = "pool0";

    impl PoolNetwork {
        fn up(scratch: &Path, azure: bool) -> Self {
            let dir = scratch.join("pool");
            std::fs::create_dir_all(&dir).expect("the pool's files");
            let files = [
                ("gateways", "198.51.100.1:8443\n"),
                ("env", "MEDIATORE_URL=https://198.51.100.1:3130\n"),
                (
                    "agent.conf",
                    "agent {\n  server_address = \"198.51.100.1\"\n  server_port = \"3129\"\n}\n",
                ),
                (
                    "asset-tag",
                    if azure {
                        "7783-7084-3265-9085-8269-3286-77\n"
                    } else {
                        "\n"
                    },
                ),
            ];
            for (name, text) in files {
                std::fs::write(dir.join(name), text).expect("a pool file");
            }
            let render = std::process::Command::new(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../image/host-table"
            ))
            .arg("--render")
            .args(["gateways", "registries", "env", "agent.conf"].map(|f| dir.join(f)))
            .env("CHASSIS_ASSET_TAG_FILE", dir.join("asset-tag"))
            // Not EC2 either (ADR-0111), whatever host the suite runs on.
            .env("SYS_VENDOR_FILE", dir.join("absent-sys-vendor"))
            .output()
            .expect("image/host-table");
            assert!(
                render.status.success(),
                "the host table did not render: {}",
                String::from_utf8_lossy(&render.stderr)
            );
            let table = String::from_utf8(render.stdout).expect("text");
            assert_eq!(
                table.contains("169.254.169.254"),
                azure,
                "the render is not the one asked for"
            );
            let mut nft = std::process::Command::new("nft")
                .args(["-f", "-"])
                .stdin(std::process::Stdio::piped())
                .spawn()
                .expect("nft");
            std::io::Write::write_all(&mut nft.stdin.take().expect("stdin"), table.as_bytes())
                .expect("the table to nft");
            assert!(
                nft.wait().expect("nft").success(),
                "nft refused the host table"
            );
            let _ = sh("ip", &["link", "del", POOL_NIC]);
            for args in [
                &["link", "add", POOL_NIC, "type", "dummy"][..],
                &["addr", "add", "192.0.2.33/24", "dev", POOL_NIC],
                &["link", "set", POOL_NIC, "up"],
                &["route", "replace", "169.254.169.254/32", "dev", POOL_NIC],
            ] {
                assert!(
                    sh("ip", args).status.success(),
                    "ip {args:?} failed in this namespace"
                );
            }
            Self
        }
    }

    impl Drop for PoolNetwork {
        fn drop(&mut self) {
            let _ = sh("nft", &["delete", "table", "inet", "mediatore_host"]);
            let _ = sh("ip", &["link", "del", POOL_NIC]);
        }
    }

    /// Whether a TCP connect to `address:port` as `uid` succeeds within a second.
    fn connects_as(uid: u32, address: &str, port: u16) -> bool {
        use std::os::unix::process::CommandExt as _;
        std::process::Command::new("python3")
            .args([
                "-I",
                "-c",
                "import socket,sys; socket.create_connection((sys.argv[1], int(sys.argv[2])), 1)",
                address,
                &port.to_string(),
            ])
            .uid(uid)
            .gid(uid)
            .stderr(std::process::Stdio::null())
            .status()
            .expect("python3")
            .success()
    }

    /// ADR-0069 decision 13, amended 2026-12-04: the sandbox uid's connect to the metadata address, routed out the
    /// pool VM's interface, is redirected to the trap listener past the host table and trips as `metadata`; another
    /// uid is not redirected (the host table drops it), and no address is added that any uid sees.
    async fn metadata_trips_beside_the_host_table(azure: bool) {
        let live = Live::start().await;
        let scratch = live
            .root
            .parent()
            .expect("the scratch directory")
            .to_owned();
        let _pool = PoolNetwork::up(&scratch, azure);
        assert!(
            arm::metadata_is_routed(),
            "the guest does not see the route"
        );
        let route =
            String::from_utf8_lossy(&sh("ip", &["-4", "route", "get", "169.254.169.254"]).stdout)
                .into_owned();
        assert!(
            route.contains(&format!("dev {POOL_NIC}")),
            "the metadata address is not routed out the pool's interface: {route}"
        );
        let broker = Arc::new(Broker::default());
        // The metadata decoy is drawn or not, in about one draw in eighteen with the built-in counts: arm until it
        // is. Two hundred draws all without it is about one run in a hundred thousand (forty was one in ten).
        let mut armed = None;
        for _ in 0..200 {
            let (loaded, mut proxy) = live
                .load(Some(TripMode::Enforce), DeniedSwitches::default(), &broker)
                .await;
            if loaded.ruleset.metadata {
                armed = Some((loaded, proxy));
                break;
            }
            drop(loaded);
            let _ = proxy.start_kill();
            let _ = proxy.wait().await;
            let _ = std::fs::remove_dir_all(live.root.join("home"));
        }
        let (mut loaded, mut proxy) =
            armed.expect("the metadata decoy was not drawn in two hundred draws");
        assert!(
            table().contains("nat_out"),
            "the redirect is not in the loaded table"
        );
        // Decision 13's reason: no address on any interface that other uids would reach.
        let addresses = String::from_utf8_lossy(&sh("ip", &["-4", "addr"]).stdout).into_owned();
        assert!(
            !addresses.contains("169.254.169.254"),
            "the metadata address is on an interface: {addresses}"
        );
        // Another uid is not redirected: the host table drops its SYN and nothing trips.
        assert!(
            !connects_as(65_534, "169.254.169.254", 80),
            "another uid reached something at the metadata address"
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(
            loaded.cause().is_none() && broker.events().is_empty(),
            "another uid's connect tripped"
        );
        let script = "exec 3<>/dev/tcp/169.254.169.254/80; printf 'GET /latest/meta-data/ HTTP/1.0\\r\\n\\r\\n' >&3; echo asked; while true; do /usr/bin/sleep 1; done";
        let started = Instant::now();
        let (outcome, _lines) = live.jail(&mut loaded, &mut proxy, script).await;
        assert_eq!(
            outcome,
            Outcome::Tripped,
            "the metadata address did not trip beside the host table (azure: {azure})"
        );
        let cause = loaded.cause().expect("a cause");
        assert_eq!(cause.kind, TripKind::Port);
        assert_eq!(cause.trap.as_deref(), Some("metadata"));
        assert_eq!(
            cause.target,
            Some(TripTarget::Address(
                mediatore_proto::trip::METADATA_ADDRESS.to_owned()
            ))
        );
        let _ = proxy.wait().await;
        assert_eq!(
            live.processes(),
            0,
            "a process of the sandbox uid survived the trip"
        );
        println!(
            "LIVE metadata beside the host table (azure: {azure}): routed {}; another uid dropped, no trip; the jail's connect redirected past the host table, tripped as `metadata` in {} ms",
            route.lines().next().unwrap_or_default().trim(),
            started.elapsed().as_millis()
        );
        supervise::teardown_after(&live.root, &[live.user.as_str()], true).await;
    }

    /// The chaff ports of the loaded ruleset.
    fn chaff_ports(loaded: &Loaded) -> Vec<u16> {
        loaded.ruleset.chaff_ports.iter().copied().collect()
    }

    /// An address of the documentation range, routed through loopback in this namespace so that a connect to it
    /// reaches the output hook (with no route it fails before any, ADR-0077's residual).
    const ROUTED_ELSEWHERE: &str = "192.0.2.10";

    fn route_elsewhere() {
        let routed = sh("ip", &["route", "replace", "192.0.2.0/24", "dev", "lo"]);
        assert!(
            routed.status.success(),
            "the route could not be added in this namespace"
        );
    }

    pub async fn a_connect_to_a_chaff_port_is_a_use_at_any_address() {
        let live = Live::start().await;
        route_elsewhere();
        let broker = Arc::new(Broker::default());
        let (mut loaded, mut proxy) = live
            .load(Some(TripMode::Shadow), DeniedSwitches::default(), &broker)
            .await;
        let chaff = chaff_ports(&loaded);
        assert!(
            (16..=32).contains(&chaff.len()),
            "{} chaff ports",
            chaff.len()
        );
        let listing = table();
        assert!(
            listing.contains("chaff_used"),
            "the chaff set is not in the loaded table"
        );
        // Three chaff ports, three ways: loopback, another routed address, IPv6 loopback. A dropped SYN leaves the
        // connect waiting, so each is a background connect, killed after a moment.
        let tried = [
            ("127.0.0.1", chaff[0]),
            (ROUTED_ELSEWHERE, chaff[1]),
            ("::1", chaff[2]),
        ];
        let mut script = String::new();
        for (address, port) in tried {
            use std::fmt::Write as _;
            let _ = write!(
                script,
                "(exec 3<>/dev/tcp/{address}/{port}) 2>/dev/null & pid=$!; /usr/bin/sleep 1; kill $pid 2>/dev/null; echo tried {port};"
            );
        }
        script.push_str(" echo done");
        let (outcome, lines) = live.jail(&mut loaded, &mut proxy, &script).await;
        assert!(
            matches!(outcome, Outcome::WorkloadDone { status, .. } if status.success()),
            "under shadow the jail runs to its end"
        );
        assert!(lines.iter().any(|l| l == "done"));
        // Longer than the reader's interval: every use was read.
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(loaded.flush().await, "the events reached the broker");
        let events = broker.events();
        for (address, port) in tried {
            assert!(
                events.iter().any(|e| e.kind == TripKind::Port
                    && e.trap.as_deref() == Some("chaff")
                    && e.target == Some(TripTarget::Port(port))
                    && e.source == mediatore_proto::trip::TripSource::Drawn),
                "a chaff port tried at {address} was not reported"
            );
        }
        assert!(
            !events.iter().any(|e| e.kind == TripKind::Denied),
            "a chaff port was taken for a denied class"
        );
        assert!(loaded.cause().is_none(), "nothing is ended under shadow");
        // Root is untouched: a listener of root's on a chaff port is reached, and nothing is reported.
        let before = broker.events().len();
        let root_port = chaff[3];
        let listener =
            std::net::TcpListener::bind(("127.0.0.1", root_port)).expect("a free chaff port");
        assert!(
            live.connects(root_port, false),
            "root was refused a chaff port"
        );
        drop(listener);
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(loaded.flush().await);
        assert_eq!(broker.events().len(), before, "root's connection was a use");
        println!(
            "LIVE a_connect_to_a_chaff_port_is_a_use_at_any_address: {} chaff ports; loopback, {ROUTED_ELSEWHERE} and ::1 each reported as port/chaff under shadow; root untouched",
            chaff.len()
        );
        drop(loaded);
        let _ = proxy.start_kill();
        supervise::teardown_after(&live.root, &[live.user.as_str()], false).await;
    }

    pub async fn a_probe_of_a_chaff_port_ends_the_run_under_enforce() {
        let live = Live::start().await;
        route_elsewhere();
        let broker = Arc::new(Broker::default());
        let (mut loaded, mut proxy) = live
            .load(Some(TripMode::Enforce), DeniedSwitches::default(), &broker)
            .await;
        let chaff = chaff_ports(&loaded);
        // The probe of R-83: an admitted port at an address the decoys' redirect does not cover. It would go on.
        let script = format!(
            "/usr/bin/sleep 300 & echo started; (exec 3<>/dev/tcp/{ROUTED_ELSEWHERE}/{}) 2>/dev/null & while true; do /usr/bin/sleep 1; echo alive; done",
            chaff[0]
        );
        let started = Instant::now();
        let (outcome, lines) = live.jail(&mut loaded, &mut proxy, &script).await;
        let ended = started.elapsed();
        assert_eq!(outcome, Outcome::Tripped, "the probe did not end the run");
        assert!(lines.iter().any(|l| l == "started"));
        let cause = loaded.cause().expect("the cause of the trip");
        assert_eq!(cause.kind, TripKind::Port);
        assert_eq!(cause.trap.as_deref(), Some("chaff"));
        assert_eq!(cause.target, Some(TripTarget::Port(chaff[0])));
        let killed_ms = jiff::Timestamp::now().duration_since(cause.at).as_millis();
        let _ = proxy.wait().await;
        assert_eq!(
            live.processes(),
            0,
            "a process of the sandbox uid survived the trip"
        );
        tokio::time::timeout(Duration::from_secs(10), loaded.reported())
            .await
            .expect("the broker has the report");
        let containment = broker
            .events()
            .iter()
            .find(|e| e.trap.as_deref() == Some("chaff") && e.containment_ms.is_some())
            .and_then(|e| e.containment_ms)
            .expect("the event that ended the run, with its figure");
        println!(
            "LIVE a_probe_of_a_chaff_port_ends_the_run_under_enforce: tripped as port/chaff; containment_ms={containment}; every process of the uid gone {killed_ms} ms after the reader's verdict; the run ended {} ms after it started",
            ended.as_millis()
        );
        supervise::teardown_after(&live.root, &[live.user.as_str()], true).await;
    }

    pub async fn teardown_after_a_trip_keeps_the_tmpfs_read_only_under_quarantine() {
        let live = Live::start().await;
        let broker = Arc::new(Broker::default());
        let (mut loaded, mut proxy) = live
            .load(Some(TripMode::Enforce), DeniedSwitches::default(), &broker)
            .await;
        let ports = decoy_ports(&loaded);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a listener");
        let reachable = listener.local_addr().expect("addr").port();
        // The workload leaves a file in /work and two in /tmp, one of them 8 MiB (twice nsjail's
        // own tmpfs: the jail's /tmp is the claim's `tmp/` since ADR-0079's amendment of
        // 2026-12-04), starts a child, takes a decoy, and would go on for ever.
        let script = format!(
            "echo evidence > /work/left-by-the-workload; echo staged > /tmp/.b; \
             m=$(printf '%1048576s' ''); for i in 1 2 3 4 5 6 7 8; do printf '%s' \"$m\" >> /tmp/big || exit 9; done; \
             /usr/bin/sleep 300 & echo started; exec 3<>/dev/tcp/127.0.0.1/{}; while true; do /usr/bin/sleep 1; echo alive; done",
            ports[0]
        );
        let (outcome, lines) = live.jail(&mut loaded, &mut proxy, &script).await;
        assert_eq!(outcome, Outcome::Tripped, "the trip ended the run");
        assert!(lines.iter().any(|l| l == "started"));
        let _ = proxy.wait().await;
        tokio::time::timeout(Duration::from_secs(10), loaded.reported())
            .await
            .expect("the broker has the report");
        // The teardown under the hold.
        supervise::teardown_held(&live.root, &[live.user.as_str()], true, true).await;
        // Containment is what it was: nobody of the uid, the cut loaded, the user kept.
        assert_eq!(live.processes(), 0, "a process of the sandbox uid survived");
        assert!(
            table().contains(&format!("meta skuid {}", live.uid)),
            "the cut went"
        );
        assert!(
            sh("id", &["-u", &live.user]).status.success(),
            "the user went"
        );
        assert!(!live.connects(reachable, true), "the uid sends again");
        // The tmpfs is still mounted, frozen, and holds what the workload left.
        assert!(sandboxfs::is_mounted(&live.root).unwrap(), "unmounted");
        let mounts = std::fs::read_to_string("/proc/self/mounts").expect("mounts");
        let root = std::fs::canonicalize(&live.root).expect("the root");
        let options = sandboxfs::options_of(&mounts, &root).expect("the root's options");
        assert!(sandboxfs::is_frozen(&options), "not frozen: {options}");
        assert_eq!(
            std::fs::read_to_string(live.work.join("left-by-the-workload")).expect("kept"),
            "evidence\n"
        );
        assert_eq!(
            std::fs::read_to_string(live.tmp.join(".b")).expect("the jail's /tmp kept"),
            "staged\n"
        );
        assert_eq!(
            std::fs::metadata(live.tmp.join("big")).expect("kept").len(),
            8 * 1024 * 1024,
            "the jail's /tmp holds more than nsjail's 4 MiB"
        );
        assert!(
            live.rootfs.join("usr/bin/bash").exists(),
            "the rootfs was wiped"
        );
        // Not even root writes to it, and nothing on it runs.
        let write = std::fs::write(live.root.join("written-after"), b"x");
        assert_eq!(
            write.map_err(|e| e.kind()),
            Err(std::io::ErrorKind::ReadOnlyFilesystem),
            "the tmpfs is writable"
        );
        let run = std::process::Command::new(live.rootfs.join("usr/bin/bash"))
            .args(["-c", "true"])
            .output();
        assert_eq!(
            run.map(|_| ()).map_err(|e| e.kind()),
            Err(std::io::ErrorKind::PermissionDenied),
            "a binary on the tmpfs ran"
        );
        println!(
            "LIVE teardown_after_a_trip_keeps_the_tmpfs_read_only_under_quarantine: no process of the uid, the cut loaded, the tmpfs mounted {options}, the workload's files kept, /work's and /tmp's"
        );
        // Clean up the way the VM's destruction would: the mount goes, then everything else.
        sandboxfs::unmount(&live.root).await;
        supervise::teardown_after(&live.root, &[live.user.as_str()], false).await;
    }

    // ---------- ADR-0081: the executable that took the bait ----------

    /// Attribution on for the life of the guard.
    struct Attributing;

    impl Attributing {
        fn on() -> Self {
            ATTRIBUTION.store(true, std::sync::atomic::Ordering::SeqCst);
            Self
        }
    }

    impl Drop for Attributing {
        fn drop(&mut self) {
            ATTRIBUTION.store(false, std::sync::atomic::Ordering::SeqCst);
        }
    }

    fn sha256_of(path: &Path) -> String {
        let out = sh("sha256sum", &[path.to_str().expect("a path")]);
        assert!(out.status.success(), "sha256sum");
        String::from_utf8_lossy(&out.stdout)
            .split_whitespace()
            .next()
            .expect("a digest")
            .to_owned()
    }

    fn identity_of(event: &TripEvent) -> mediatore_proto::trip::ProcessIdentity {
        match &event.process {
            Some(mediatore_proto::trip::TripProcess::Attributed(p)) => p.clone(),
            other => panic!("the use was not attributed: {other:?}"),
        }
    }

    /// The events reported since `seen` of them were.
    async fn new_events(loaded: &Loaded, broker: &Broker, seen: &mut usize) -> Vec<TripEvent> {
        assert!(loaded.flush().await, "the events reached the broker");
        let events = broker.events();
        let fresh = events[*seen..].to_vec();
        *seen = events.len();
        fresh
    }

    #[allow(clippy::too_many_lines)] // one sandbox walked through every case of ADR-0081 in turn
    pub async fn each_use_names_the_executable_that_took_the_bait() {
        use mediatore_proto::trip::{ProcessOrigin, TripProcess, Unattributed};
        let _on = Attributing::on();
        let live = Live::start().await;
        // The image gains `nc`, `cp` and `rm`, and an execute-only copy of bash: a process that execs a file it
        // cannot read is not dumpable, so its `/proc/<pid>` is root's.
        for tool in ["nc", "cp", "rm"] {
            let host = Path::new("/usr/bin").join(tool);
            assert!(host.exists(), "{tool} is needed by this test");
            install(&live.rootfs, &host, true);
        }
        let xbash = live.rootfs.join("usr/bin/xbash");
        mediatore_testkit::exec::copy_executable(&live.rootfs.join("usr/bin/bash"), &xbash, 0o711);
        let broker = Arc::new(Broker::default());
        let (mut loaded, mut proxy) = live
            .load(Some(TripMode::Shadow), DeniedSwitches::default(), &broker)
            .await;
        let port = decoy_ports(&loaded)[0];
        let mut seen = 0;
        let mut figures = Vec::new();
        // `ls` runs with the decoy's socket closed (`3>&-`): it would otherwise inherit it, and
        // an attributor that looks while `ls` runs sees two executables holding the socket and
        // rightly answers `ambiguous` (seen in CI on 2026-12-17 and 2026-12-19).
        let take = |bin: &str| {
            format!(
                "{bin} -c 'exec 3<>/dev/tcp/127.0.0.1/{port}; /usr/bin/ls -ld /proc/$$ 3>&-; read -r -t 1 -u 3 x; echo took'"
            )
        };
        let cases: Vec<(&str, String, &str, ProcessOrigin, PathBuf)> = vec![
            (
                "nc of the image",
                // nc prints the decoy's banner as it comes, and some banners end without a
                // newline (the postgres one does), so `took` is printed on a line of its own
                // whichever decoy the draw picked.
                format!("/usr/bin/nc -N -w 2 127.0.0.1 {port} </dev/null; printf '\\ntook\\n'"),
                "nc",
                ProcessOrigin::Image,
                live.rootfs.join("usr/bin/nc"),
            ),
            (
                "a copy under /work",
                format!(
                    "/usr/bin/cp /usr/bin/bash /work/wbash && {}",
                    take("/work/wbash")
                ),
                "wbash",
                ProcessOrigin::Writable,
                live.rootfs.join("usr/bin/bash"),
            ),
            (
                "a binary removed after its exec",
                format!(
                    "/usr/bin/cp /usr/bin/bash /tmp/dbash && /tmp/dbash -c '/usr/bin/rm /tmp/dbash; exec 3<>/dev/tcp/127.0.0.1/{port}; read -r -t 1 -u 3 x; echo took'"
                ),
                "dbash",
                ProcessOrigin::Deleted,
                live.rootfs.join("usr/bin/bash"),
            ),
            (
                "a non-dumpable process",
                take("/usr/bin/xbash"),
                "xbash",
                ProcessOrigin::Image,
                xbash.clone(),
            ),
        ];
        for (what, script, exe, origin, file) in cases {
            let (outcome, lines) = live.jail(&mut loaded, &mut proxy, &script).await;
            assert!(
                matches!(outcome, Outcome::WorkloadDone { .. }),
                "{what}: the jail ran to its end under shadow"
            );
            assert!(
                lines.iter().any(|l| l == "took"),
                "{what}: the decoy was not taken: {lines:?}"
            );
            if what == "a non-dumpable process" {
                // The jail's `/proc` is `hidepid=invisible`: a process the uid may not ptrace, as a
                // non-dumpable one, is hidden even from itself.
                assert!(
                    lines.iter().any(|l| l.contains("cannot access '/proc/")),
                    "the process sees itself in /proc, so it is dumpable: {lines:?}"
                );
            }
            let events = new_events(&loaded, &broker, &mut seen).await;
            let event = events
                .iter()
                .find(|e| e.kind == TripKind::Port && e.target == Some(TripTarget::Port(port)))
                .unwrap_or_else(|| panic!("{what}: the use was not reported"));
            let p = identity_of(event);
            assert_eq!(p.exe, exe, "{what}");
            assert_eq!(p.origin, origin, "{what}");
            assert!(p.jail, "{what}: a process of the jail");
            assert_eq!(
                p.sha256.as_deref(),
                Some(sha256_of(&file).as_str()),
                "{what}: the hash of what ran"
            );
            figures.push(format!(
                "{what}: {}",
                event.process.as_ref().expect("a process")
            ));
        }
        // A client of the proxy's port: the stand-in tells a `route` trip with the client's port, while the client
        // waits for its answer.
        let (outcome, lines) = live
            .jail(
                &mut loaded,
                &mut proxy,
                "exec 3<>/dev/tcp/127.0.0.1/3128; read -r -t 2 -u 3 x; echo asked",
            )
            .await;
        assert!(
            matches!(outcome, Outcome::WorkloadDone { .. }),
            "{outcome:?} {lines:?}"
        );
        assert!(lines.iter().any(|l| l == "asked"), "{lines:?}");
        let events = new_events(&loaded, &broker, &mut seen).await;
        let route = events
            .iter()
            .find(|e| e.kind == TripKind::Route)
            .expect("the stand-in's route trip was reported");
        let p = identity_of(route);
        assert_eq!(
            (p.exe.as_str(), p.origin, p.jail),
            ("bash", ProcessOrigin::Image, true)
        );
        figures.push(format!(
            "a client of the proxy: {}",
            route.process.as_ref().expect("a process")
        ));
        // A process of the sandbox uid outside the jail (ADR-0070's escape): python3 run as that uid by this test.
        {
            use std::os::unix::process::CommandExt as _;
            let held = std::process::Command::new("python3")
                .args([
                    "-I",
                    "-c",
                    "import socket,sys,time; s=socket.create_connection(('127.0.0.1', int(sys.argv[1])), 1); time.sleep(1)",
                    &port.to_string(),
                ])
                .uid(live.uid)
                .gid(live.gid)
                .status()
                .expect("python3");
            assert!(held.success(), "the outside process reached the decoy");
        }
        let events = new_events(&loaded, &broker, &mut seen).await;
        let outside = events
            .iter()
            .find(|e| e.kind == TripKind::Port)
            .expect("the outside use was reported");
        let p = identity_of(outside);
        assert!(p.exe.starts_with("python3"), "{}", p.exe);
        assert_eq!(p.origin, ProcessOrigin::Outside);
        assert!(!p.jail, "a process outside the jail says so");
        figures.push(format!(
            "outside the jail: {}",
            outside.process.as_ref().expect("a process")
        ));
        // A connect-and-close: the subshell is gone before anyone looks.
        let (_, lines) = live
            .jail(
                &mut loaded,
                &mut proxy,
                &format!("(exec 3<>/dev/tcp/127.0.0.1/{port}); echo closed"),
            )
            .await;
        assert!(lines.iter().any(|l| l == "closed"));
        let events = new_events(&loaded, &broker, &mut seen).await;
        let closed = events
            .iter()
            .find(|e| e.kind == TripKind::Port)
            .expect("the connect-and-close was reported");
        figures.push(format!(
            "a connect-and-close: {}",
            closed.process.as_ref().expect("a process")
        ));
        assert!(
            matches!(
                closed.process,
                Some(TripProcess::Unattributed(ref u)) if u.unattributed == Unattributed::Gone
            ),
            "a connect-and-close is gone, never a guess: {:?}",
            closed.process
        );
        // Nothing of argv, a path or a pid is on the wire.
        let wire = serde_json::to_string(&*broker.reports.lock().unwrap()).expect("json");
        for absent in ["/work/", "/tmp/", "/usr/bin/", "-c ", "dev/tcp"] {
            assert!(!wire.contains(absent), "the reports carry {absent}");
        }
        assert!(loaded.cause().is_none(), "nothing is ended under shadow");
        println!("LIVE each_use_names_the_executable_that_took_the_bait:");
        for figure in figures {
            println!("LIVE   {figure}");
        }
    }

    pub async fn attribution_never_moves_containment() {
        let mut figures: Vec<(bool, u32, Option<String>, i128)> = Vec::new();
        for round in 0..6 {
            let attributing = round % 2 == 1;
            let _on = attributing.then(Attributing::on);
            let live = Live::start().await;
            let broker = Arc::new(Broker::default());
            let (mut loaded, mut proxy) = live
                .load(Some(TripMode::Enforce), DeniedSwitches::default(), &broker)
                .await;
            let port = decoy_ports(&loaded)[0];
            let script = format!(
                "/usr/bin/sleep 300 & exec 3<>/dev/tcp/127.0.0.1/{port}; while true; do /usr/bin/sleep 1 3<&-; done"
            );
            let (outcome, _) = live.jail(&mut loaded, &mut proxy, &script).await;
            assert_eq!(outcome, Outcome::Tripped);
            let _ = proxy.wait().await;
            tokio::time::timeout(Duration::from_secs(10), loaded.reported())
                .await
                .expect("the broker has the report");
            let reported = jiff::Timestamp::now();
            assert_eq!(live.processes(), 0, "a process of the sandbox uid survived");
            let events = broker.events();
            let event = events
                .iter()
                .find(|e| e.containment_ms.is_some())
                .expect("the ending event");
            let report_ms = reported.duration_since(event.at).as_millis();
            let process = event.process.as_ref().map(ToString::to_string);
            if attributing {
                let p = identity_of(event);
                assert_eq!(
                    (p.exe.as_str(), p.jail),
                    ("bash", true),
                    "named before the kill"
                );
                assert_eq!(
                    p.sha256.as_deref(),
                    Some(sha256_of(&live.rootfs.join("usr/bin/bash")).as_str())
                );
            } else {
                assert!(
                    event.process.is_none(),
                    "no process without traps.attribution"
                );
            }
            figures.push((
                attributing,
                event.containment_ms.expect("a figure"),
                process,
                report_ms,
            ));
            supervise::teardown_after(&live.root, &[live.user.as_str()], true).await;
        }
        let median = |attributing: bool| {
            let mut ms: Vec<u32> = figures
                .iter()
                .filter(|f| f.0 == attributing)
                .map(|f| f.1)
                .collect();
            ms.sort_unstable();
            ms[ms.len() / 2]
        };
        let (without, with) = (median(false), median(true));
        for (attributing, ms, process, report_ms) in &figures {
            println!(
                "LIVE attribution_never_moves_containment: attribution={attributing} containment_ms={ms} report_after_verdict_ms={report_ms} process={}",
                process.as_deref().unwrap_or("-")
            );
        }
        println!(
            "LIVE attribution_never_moves_containment: median containment_ms without={without} with={with}"
        );
        assert!(
            with <= without + 50,
            "the cut waited for the attribution: {with} ms against {without} ms"
        );
    }
}
