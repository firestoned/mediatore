// Copyright (c) 2026 Erick Bourgeois, mediatore
// SPDX-License-Identifier: Apache-2.0

//! Which executable took the bait (ADR-0081): from a TCP connection to the process that holds
//! its client socket, and from that process to a small, kernel-sourced identity.
//!
//! The chain, run by the guest as root:
//!
//! 1. **The socket.** An `INET_DIAG` dump (`NETLINK_SOCK_DIAG`) of the VM's TCP sockets,
//!    filtered to the sandbox uid and to the [`Subject`]: the client's side of a connection a
//!    decoy listener or the egress proxy accepted (its port and where it connected to: the
//!    client never saw the redirect), or, for a connection the chain dropped, the sockets in
//!    `SYN_SENT` to that destination.
//! 2. **The holders.** A scan of `/proc/<pid>/fd` over the sandbox uid's processes only: first
//!    those whose `/proc/<pid>` the uid owns, then, if none holds the socket, those root owns
//!    whose `Uid:` in `/proc/<pid>/status` is the uid (a non-dumpable process, which hides
//!    nothing from root). Bounded by [`MAX_SCANNED`] processes and [`SCAN_WITHIN`]; past either the answer is
//!    `unreadable`, never a guess.
//! 3. **The race-critical step.** The moment a holder is found its `/proc/<pid>/exe` is
//!    opened, and its PID and mount namespaces read: microseconds. The descriptor is the
//!    executed file, readable after the process dies and after the file is unlinked; everything
//!    slow (the hash) runs on it afterwards.
//! 4. **The identity** ([`ProcessIdentity`]): the executable's basename (a fixed grammar, and
//!    `invalid` when the bait matcher finds a value in it), its origin (`image`, `writable`,
//!    `deleted`, `anonymous`, `outside`), the SHA-256 of what ran (at most
//!    [`MAX_HASHED_BYTES`], within the deadline), and whether the holder is in the jail's PID
//!    namespace. Holders of one executable (a socket inherited across `fork`) are one identity;
//!    holders of two are `ambiguous`.
//!
//! Never read or kept: argv, `comm` of the sandbox uid's processes, the environment, the
//! working directory, the pid in anything that leaves this module, or the executable's
//! directory. Nothing here logs.
//!
//! A holder is in the jail when its ancestry, walked up to the first process root owns, ends at
//! an `nsjail` whose child (the jail's init) is in a PID namespace that is not the VM's and is
//! the holder's own: the supervision starts each jail that way. A process of the sandbox uid
//! reparented away from the jail, or in a PID namespace of its own making, is outside it.

use std::collections::HashMap;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use mediatore_proto::trip::{
    PROCESS_EXE_INVALID, ProcessIdentity, ProcessOrigin, TripProcess, Unattributed, exe_ok,
};
use sha2::{Digest as _, Sha256};

use crate::jail::{JAIL_BINARY, WRITABLE_IN_JAIL};
use crate::trapmatch::Matcher;

/// How long after the verdict the report of a trip waits for its attribution (ADR-0081
/// decision 1 and open question 3): the report may leave later than without it, the
/// containment never does.
pub const ATTRIBUTE_WITHIN: Duration = Duration::from_millis(500);
/// How long after the verdict the kill of the run's end waits for the race-critical step: the
/// socket's holders found and their executables opened (ADR-0081 decision 1, amended
/// 2026-12-04). The cut never waits, and the hash never holds the kill. Past it the kill goes
/// ahead and a holder it takes is `late`.
pub const KILL_WAITS_WITHIN: Duration = Duration::from_millis(100);
/// How long before the report's deadline the hash gives up, so that an identity whose holder
/// was found is ready when the report leaves (named without `sha256`, never `unreadable`).
pub const HASH_SLACK: Duration = Duration::from_millis(50);
/// The most processes of the sandbox uid one scan looks at.
pub const MAX_SCANNED: usize = 4096;
/// How long one scan of `/proc` may take.
pub const SCAN_WITHIN: Duration = Duration::from_millis(50);
/// The largest executable hashed.
pub const MAX_HASHED_BYTES: u64 = 512 * 1024 * 1024;
/// How long one `INET_DIAG` dump may take to answer.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const DIAG_WITHIN: Duration = Duration::from_millis(100);
/// The name of the jail's supervisor process, as root runs it.
const NSJAIL: &str = "nsjail";
/// The most parents walked to find a holder's jail.
const MAX_ANCESTRY: usize = 64;

/// What a trip's socket is known by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Subject {
    /// The client's side of a connection a decoy listener accepted: the client's own address
    /// (the peer the listener saw) and where it connected to (the original destination).
    Connection {
        /// The client's address and port.
        local: SocketAddr,
        /// Where the client connected to.
        remote: SocketAddr,
    },
    /// A client of the egress proxy on loopback, by the port it connected from.
    ProxyClient {
        /// The client's port.
        peer_port: u16,
    },
    /// A connection the chain dropped: the sandbox uid's sockets in `SYN_SENT` to `port`, at
    /// `address` when it is known.
    Destination {
        /// The destination's address; any when `None` (a chaff port's use names no address).
        address: Option<IpAddr>,
        /// The destination's port.
        port: u16,
    },
}

/// One TCP socket as `INET_DIAG` reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiagSocket {
    /// The socket's own address.
    pub local: SocketAddr,
    /// Its peer.
    pub remote: SocketAddr,
    /// The TCP state (`TCP_ESTABLISHED` is 1, `TCP_SYN_SENT` 2).
    pub state: u8,
    /// The owner's uid.
    pub uid: u32,
    /// The socket's inode; zero for a socket no descriptor holds any more.
    pub inode: u64,
}

/// `TCP_SYN_SENT`.
pub const TCP_SYN_SENT: u8 = 2;
/// The states a connection's client socket can be in while a process holds it: everything
/// but `LISTEN` and `TIME_WAIT` (which has no inode).
const CONNECTED_STATES: u32 = 0xfff & !(1 << 10) & !(1 << 6);

/// The VM's TCP sockets, by `INET_DIAG`.
pub trait Diag: Send + Sync {
    /// Every TCP socket of `v6` or IPv4 in one of `states` (a bit per TCP state).
    ///
    /// # Errors
    /// The dump could not be made or read.
    fn tcp(&self, v6: bool, states: u32) -> std::io::Result<Vec<DiagSocket>>;
}

/// What the scan reads of `/proc/<pid>/status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcStatus {
    /// `Name:`, read only for root's processes (to find `nsjail`).
    pub name: String,
    /// `PPid:`.
    pub ppid: u32,
    /// The real and effective uids.
    pub uids: [u32; 2],
}

/// An executable opened through `/proc/<pid>/exe`: the descriptor's own path (the kernel's,
/// with ` (deleted)` for an unlinked file and `/memfd:` for an anonymous one), the file's
/// identity, and a reader of its content.
pub struct OpenedExe {
    /// What the kernel says the descriptor is: never logged or kept, only its basename.
    pub path: String,
    /// The file's device and inode: one key per executed file.
    pub key: (u64, u64),
    /// Its content.
    pub reader: Box<dyn Read + Send>,
}

impl std::fmt::Debug for OpenedExe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenedExe").finish_non_exhaustive()
    }
}

/// The reads of `/proc` the scan makes.
pub trait Proc: Send + Sync {
    /// Every process id.
    ///
    /// # Errors
    /// `/proc` cannot be listed.
    fn pids(&self) -> std::io::Result<Vec<u32>>;
    /// The owner of `/proc/<pid>`: the process's effective uid, or root's when it is not
    /// dumpable.
    ///
    /// # Errors
    /// The process is gone.
    fn owner(&self, pid: u32) -> std::io::Result<u32>;
    /// `/proc/<pid>/status`.
    ///
    /// # Errors
    /// The process is gone.
    fn status(&self, pid: u32) -> std::io::Result<ProcStatus>;
    /// The inodes of the sockets `pid` holds, read until `until`.
    ///
    /// # Errors
    /// The process is gone, or `until` passed (`TimedOut`).
    fn sockets(&self, pid: u32, until: Instant) -> std::io::Result<Vec<u64>>;
    /// Open `/proc/<pid>/exe`.
    ///
    /// # Errors
    /// The process is gone, or has no executable (a kernel thread).
    fn exe(&self, pid: u32) -> std::io::Result<OpenedExe>;
    /// The inode of namespace `kind` (`pid` or `mnt`) of `pid`, or of the guest itself.
    ///
    /// # Errors
    /// The process is gone.
    fn ns(&self, pid: Option<u32>, kind: &str) -> std::io::Result<u64>;
}

/// The jail's layout as the VM sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layout {
    /// The claim's tmpfs: everything of the sandbox's lives under it.
    pub sandbox_root: PathBuf,
    /// The unpacked image, the jail's root.
    pub rootfs: PathBuf,
}

impl Layout {
    /// The layout under `sandbox_root`, as [`crate::sandboxfs::prepare`] makes it.
    #[must_use]
    pub fn under(sandbox_root: &Path) -> Self {
        Self {
            sandbox_root: sandbox_root.to_owned(),
            rootfs: sandbox_root.join("rootfs"),
        }
    }
}

/// One process holding the socket, its executable already open.
#[derive(Debug)]
pub struct Holder {
    exe: OpenedExe,
    mnt_ns: u64,
    jail: bool,
}

/// What the race-critical step found: the holders, and what tells the jail from the VM.
#[derive(Debug)]
pub struct Found {
    holders: Vec<Holder>,
    /// The guest's own mount namespace: a holder in it names its executable as the VM sees it.
    own_mnt_ns: u64,
}

/// How a claim's trips are attributed: the sandbox uid, where its proxy listens, its layout,
/// the bait matcher, and the reads of the kernel.
pub struct Attributor {
    uid: u32,
    proxy_port: u16,
    layout: Layout,
    matcher: Option<Arc<Matcher>>,
    diag: Arc<dyn Diag>,
    procfs: Arc<dyn Proc>,
    within: Duration,
    kill_within: Duration,
    scan_within: Duration,
    max_scanned: usize,
}

impl std::fmt::Debug for Attributor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Attributor")
            .field("uid", &self.uid)
            .finish_non_exhaustive()
    }
}

impl Attributor {
    /// The attributor of the sandbox `uid`, whose proxy listens on loopback `proxy_port`,
    /// whose files live under `sandbox_root`, and whose bait `matcher` scrubs a name: the
    /// VM's own `INET_DIAG` and `/proc`.
    #[must_use]
    pub fn system(
        uid: u32,
        proxy_port: u16,
        sandbox_root: &Path,
        matcher: Option<Arc<Matcher>>,
    ) -> Self {
        Self::with(
            uid,
            proxy_port,
            Layout::under(sandbox_root),
            matcher,
            Arc::new(SystemDiag),
            Arc::new(SystemProc::new("/proc")),
        )
    }

    /// [`Self::system`] with the reads of the kernel given.
    #[must_use]
    pub fn with(
        uid: u32,
        proxy_port: u16,
        layout: Layout,
        matcher: Option<Arc<Matcher>>,
        diag: Arc<dyn Diag>,
        procfs: Arc<dyn Proc>,
    ) -> Self {
        Self {
            uid,
            proxy_port,
            layout,
            matcher,
            diag,
            procfs,
            within: ATTRIBUTE_WITHIN,
            kill_within: KILL_WAITS_WITHIN,
            scan_within: SCAN_WITHIN,
            max_scanned: MAX_SCANNED,
        }
    }

    /// The same, with another deadline from the verdict.
    #[must_use]
    pub fn within(mut self, within: Duration) -> Self {
        self.within = within;
        self
    }

    /// The same, with another bound on how long the kill waits for the holders' lookup.
    #[must_use]
    pub fn kill_waits(mut self, within: Duration) -> Self {
        self.kill_within = within;
        self
    }

    /// The same, with other scan bounds.
    #[must_use]
    pub fn scan_bounds(mut self, scanned: usize, within: Duration) -> Self {
        self.max_scanned = scanned;
        self.scan_within = within;
        self
    }

    /// How long after the verdict the report waits for an attribution.
    #[must_use]
    pub fn deadline(&self) -> Duration {
        self.within
    }

    /// How long after the verdict the kill of the run's end waits for the holders' lookup.
    #[must_use]
    pub fn kill_wait(&self) -> Duration {
        self.kill_within
    }

    /// The race-critical step (blocking): the subject's socket, its holders, and each
    /// holder's executable opened. `killed` says whether the supervision was told to kill the
    /// sandbox uid: a holder missing after that is `late`, before it `gone`. The kill of the
    /// run's end waits for this step ([`KILL_WAITS_WITHIN`]), so `late` is a lookup that
    /// outlasted that bound, and `gone` one that finished before any kill and found nothing.
    ///
    /// # Errors
    /// Why no process can be named.
    pub fn look(&self, subject: Subject, killed: &dyn Fn() -> bool) -> Result<Found, Unattributed> {
        let inodes = self.sockets_of(subject)?;
        if inodes.is_empty() {
            return Err(if killed() {
                Unattributed::Late
            } else {
                Unattributed::Gone
            });
        }
        self.holders(subject, &inodes, killed)
    }

    /// The inodes of the subject's sockets of the sandbox uid.
    fn sockets_of(&self, subject: Subject) -> Result<Vec<u64>, Unattributed> {
        let dump = |v6: bool, states: u32| {
            self.diag
                .tcp(v6, states)
                .map_err(|_| Unattributed::Unreadable)
        };
        let uid = self.uid;
        let mut inodes: Vec<u64> = match subject {
            Subject::Connection { local, remote } => dump(remote.is_ipv6(), CONNECTED_STATES)?
                .into_iter()
                .filter(|s| {
                    s.uid == uid && s.local.port() == local.port() && same(s.remote, remote)
                })
                .map(|s| s.inode)
                .collect(),
            Subject::ProxyClient { peer_port } => {
                let proxy = SocketAddr::from((Ipv4Addr::LOCALHOST, self.proxy_port));
                dump(false, CONNECTED_STATES)?
                    .into_iter()
                    .filter(|s| s.uid == uid && s.local.port() == peer_port && s.remote == proxy)
                    .map(|s| s.inode)
                    .collect()
            }
            Subject::Destination { address, port } => {
                let sockets = if let Some(a) = address {
                    dump(a.is_ipv6(), 1 << TCP_SYN_SENT)?
                } else {
                    // Any address, so both families. Each dump walks the kernel's whole table
                    // of connections, so the two run side by side: the kill waits for this.
                    let (v4, v6) = std::thread::scope(|scope| {
                        let v6 = scope.spawn(|| dump(true, 1 << TCP_SYN_SENT));
                        let v4 = dump(false, 1 << TCP_SYN_SENT);
                        (v4, v6.join())
                    });
                    let mut both = v4?;
                    both.extend(v6.map_err(|_| Unattributed::Unreadable)??);
                    both
                };
                sockets
                    .into_iter()
                    .filter(|s| {
                        s.uid == uid
                            && s.state == TCP_SYN_SENT
                            && s.remote.port() == port
                            && address.is_none_or(|a| same_ip(s.remote.ip(), a))
                    })
                    .map(|s| s.inode)
                    .collect()
            }
        };
        inodes.retain(|i| *i != 0);
        inodes.sort_unstable();
        inodes.dedup();
        Ok(inodes)
    }

    /// The scan, newest process first, in two passes. The first looks only at processes whose
    /// `/proc/<pid>` the sandbox uid owns (a `stat` each, so the VM's other processes cost
    /// nearly nothing); the second, only when the first found no holder and the subject's
    /// socket is still held (looked up again: a client that read its answer and closed is
    /// gone, and reading every root process for it would pass the bound), at those root owns,
    /// which is how a non-dumpable process of the uid shows, telling them by `Uid:`. Each
    /// holder's executable is opened the moment it is found, then its namespaces and its
    /// ancestry read.
    fn holders(
        &self,
        subject: Subject,
        inodes: &[u64],
        killed: &dyn Fn() -> bool,
    ) -> Result<Found, Unattributed> {
        let until = Instant::now() + self.scan_within;
        let procfs = self.procfs.as_ref();
        let own_mnt_ns = procfs
            .ns(None, "mnt")
            .map_err(|_| Unattributed::Unreadable)?;
        let own_pid_ns = procfs
            .ns(None, "pid")
            .map_err(|_| Unattributed::Unreadable)?;
        let mut pids = procfs.pids().map_err(|_| Unattributed::Unreadable)?;
        pids.sort_unstable_by(|a, b| b.cmp(a));
        let mut scanned = 0_usize;
        let mut holders = Vec::new();
        for hidden in [false, true] {
            if hidden {
                let still = self.sockets_of(subject)?;
                if !still
                    .iter()
                    .any(|inode| inodes.binary_search(inode).is_ok())
                {
                    break;
                }
            }
            for &pid in &pids {
                if Instant::now() > until {
                    return Err(Unattributed::Unreadable);
                }
                let Ok(owner) = procfs.owner(pid) else {
                    continue;
                };
                if hidden {
                    // Root's: a non-dumpable process of the uid, or anybody else's.
                    let ours = owner == 0
                        && procfs
                            .status(pid)
                            .is_ok_and(|status| status.uids.contains(&self.uid));
                    if !ours {
                        continue;
                    }
                } else if owner != self.uid {
                    continue;
                }
                scanned += 1;
                if scanned > self.max_scanned {
                    return Err(Unattributed::Unreadable);
                }
                let held = match procfs.sockets(pid, until) {
                    Ok(held) => held,
                    Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
                        return Err(Unattributed::Unreadable);
                    }
                    // Gone between the listing and the read.
                    Err(_) => continue,
                };
                if !held.iter().any(|inode| inodes.binary_search(inode).is_ok()) {
                    continue;
                }
                // The race-critical step: the executable first, then the namespaces and the
                // ancestry. A holder that exits on the way is no holder.
                let opened = procfs.exe(pid).and_then(|exe| {
                    let pid_ns = procfs.ns(Some(pid), "pid")?;
                    Ok(Holder {
                        exe,
                        mnt_ns: procfs.ns(Some(pid), "mnt")?,
                        jail: self.in_jail(pid, pid_ns, own_pid_ns, killed)?,
                    })
                });
                if let Ok(holder) = opened {
                    holders.push(holder);
                }
            }
            if !holders.is_empty() {
                break;
            }
        }
        if holders.is_empty() {
            // The socket was there, and nobody of the uid holds it any more.
            return Err(if killed() {
                Unattributed::Late
            } else {
                Unattributed::Gone
            });
        }
        Ok(Found {
            holders,
            own_mnt_ns,
        })
    }

    /// Whether `pid` (in PID namespace `pid_ns`) is in a jail: its ancestry, walked up to the
    /// first process root owns, ends at an `nsjail` whose child (the jail's init) is in a PID
    /// namespace that is not the VM's and is `pid_ns`. A process reparented away from the jail,
    /// or one in a PID namespace of its own making, is not.
    ///
    /// The kill takes `nsjail` first, and the jail's init is reparented to the VM's init
    /// while its children still run: after the supervision was told to kill (`killed`), a
    /// walk that does not reach `nsjail` is the kill's doing as much as an escape, so it is no
    /// answer, never `false`.
    ///
    /// # Errors
    /// A process of the ancestry exited during the walk, or the kill may have broken it.
    fn in_jail(
        &self,
        pid: u32,
        pid_ns: u64,
        own_pid_ns: u64,
        killed: &dyn Fn() -> bool,
    ) -> std::io::Result<bool> {
        let jail = self.walk_to_jail(pid, pid_ns, own_pid_ns)?;
        if !jail && killed() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "the ancestry was read while the jail was being killed",
            ));
        }
        Ok(jail)
    }

    /// The walk of [`Self::in_jail`].
    fn walk_to_jail(&self, pid: u32, pid_ns: u64, own_pid_ns: u64) -> std::io::Result<bool> {
        let procfs = self.procfs.as_ref();
        let mut child = pid;
        for _ in 0..MAX_ANCESTRY {
            let parent = procfs.status(child)?.ppid;
            if parent <= 1 {
                return Ok(false);
            }
            let above = procfs.status(parent)?;
            if above.uids == [0, 0] {
                let init_ns = procfs.ns(Some(child), "pid")?;
                return Ok(above.name == NSJAIL && init_ns != own_pid_ns && init_ns == pid_ns);
            }
            child = parent;
        }
        Ok(false)
    }

    /// The identity of what [`Self::look`] found (blocking): hashed until `deadline`.
    #[must_use]
    pub fn identify(&self, found: Found, deadline: Instant) -> TripProcess {
        let Found {
            holders,
            own_mnt_ns,
        } = found;
        // One executed file, one group, whatever forked.
        let mut groups: Vec<Vec<Holder>> = Vec::new();
        let mut by_key: HashMap<(u64, u64), usize> = HashMap::new();
        for holder in holders {
            if let Some(&i) = by_key.get(&holder.exe.key) {
                groups[i].push(holder);
            } else {
                by_key.insert(holder.exe.key, groups.len());
                groups.push(vec![holder]);
            }
        }
        let mut hashes: Vec<Option<String>> = Vec::with_capacity(groups.len());
        for group in &mut groups {
            hashes.push(hash(group[0].exe.reader.as_mut(), deadline));
        }
        if groups.len() > 1 {
            let first = hashes[0].as_ref();
            let one = first.is_some() && hashes.iter().all(|h| h.as_ref() == first);
            if !one {
                return TripProcess::unattributed(Unattributed::Ambiguous);
            }
        }
        let jail = groups.iter().flatten().all(|h| h.jail);
        let first = &groups[0][0];
        let vm_view = first.mnt_ns == own_mnt_ns;
        let (origin, name) = origin_of(&first.exe.path, vm_view, &self.layout);
        TripProcess::Attributed(ProcessIdentity {
            exe: self.scrubbed(name),
            origin,
            sha256: hashes.swap_remove(0),
            jail,
        })
    }

    /// The name as a report may carry it: `invalid` outside the grammar or with a bait value
    /// in it (ADR-0069 decision 12).
    fn scrubbed(&self, name: &str) -> String {
        let bait = self
            .matcher
            .as_ref()
            .is_some_and(|m| m.in_name(name.as_bytes()).is_some());
        if exe_ok(name) && !bait {
            name.to_owned()
        } else {
            PROCESS_EXE_INVALID.to_owned()
        }
    }
}

/// Two socket addresses, an IPv4-mapped IPv6 address equal to its IPv4 one.
fn same(a: SocketAddr, b: SocketAddr) -> bool {
    a.port() == b.port() && same_ip(a.ip(), b.ip())
}

fn same_ip(a: IpAddr, b: IpAddr) -> bool {
    a.to_canonical() == b.to_canonical()
}

/// What the kernel's path of an executable says of its origin, and its basename. `vm_view`:
/// the path is as the VM sees it (the holder shares the guest's mount namespace); otherwise as
/// the jail sees it.
fn origin_of<'a>(path: &'a str, vm_view: bool, layout: &Layout) -> (ProcessOrigin, &'a str) {
    const DELETED: &str = " (deleted)";
    const MEMFD: &str = "/memfd:";
    if let Some(name) = path.strip_prefix(MEMFD) {
        return (
            ProcessOrigin::Anonymous,
            name.strip_suffix(DELETED).unwrap_or(name),
        );
    }
    let (deleted, path) = match path.strip_suffix(DELETED) {
        Some(kept) => (true, kept),
        None => (false, path),
    };
    let name = path.rsplit('/').next().unwrap_or(path);
    if deleted {
        return (ProcessOrigin::Deleted, name);
    }
    let file = Path::new(path);
    let origin = if vm_view {
        if file.starts_with(&layout.rootfs) {
            ProcessOrigin::Image
        } else if file.starts_with(&layout.sandbox_root) {
            ProcessOrigin::Writable
        } else {
            ProcessOrigin::Outside
        }
    } else if file == Path::new(JAIL_BINARY) {
        // The VM's own binary, bound into the jail for its inner layer.
        ProcessOrigin::Outside
    } else if WRITABLE_IN_JAIL.iter().any(|w| file.starts_with(w)) {
        ProcessOrigin::Writable
    } else {
        ProcessOrigin::Image
    };
    (origin, name)
}

/// The SHA-256 of `reader`, lower-case hex: `None` past [`MAX_HASHED_BYTES`], past
/// `deadline`, or on a failed read.
fn hash(reader: &mut dyn Read, deadline: Instant) -> Option<String> {
    let mut digest = Sha256::new();
    let mut buffer = vec![0_u8; 1 << 20];
    let mut total: u64 = 0;
    loop {
        if Instant::now() >= deadline {
            return None;
        }
        let n = reader.read(&mut buffer).ok()?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        if total > MAX_HASHED_BYTES {
            return None;
        }
        digest.update(&buffer[..n]);
    }
    Some(mediatore_proto::hex::encode(digest.finalize()))
}

// ---------- NETLINK_SOCK_DIAG ----------

const NLMSG_HDR: usize = 16;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const SOCK_DIAG_BY_FAMILY: u16 = 20;
const NLM_F_REQUEST: u16 = 1;
const NLM_F_DUMP: u16 = 0x300;
const AF_INET: u8 = 2;
const AF_INET6: u8 = 10;
const IPPROTO_TCP: u8 = 6;
/// `struct inet_diag_msg`: four bytes, the 48 of `inet_diag_sockid`, then expires, the two
/// queues, the uid and the inode.
const DIAG_MSG: usize = 72;

/// A dump request of every TCP socket of a family in `states`: `nlmsghdr` and
/// `inet_diag_req_v2`, in the host's byte order but for the socket id's (none here).
#[must_use]
pub fn diag_request(v6: bool, states: u32, seq: u32) -> Vec<u8> {
    let mut m = Vec::with_capacity(NLMSG_HDR + 56);
    let len = u32::try_from(NLMSG_HDR + 56).unwrap_or_default();
    m.extend_from_slice(&len.to_ne_bytes());
    m.extend_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
    m.extend_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
    m.extend_from_slice(&seq.to_ne_bytes());
    m.extend_from_slice(&0_u32.to_ne_bytes());
    m.push(if v6 { AF_INET6 } else { AF_INET });
    m.push(IPPROTO_TCP);
    m.push(0);
    m.push(0);
    m.extend_from_slice(&states.to_ne_bytes());
    // The socket id: zero, a dump.
    m.extend_from_slice(&[0_u8; 48]);
    m
}

/// What one datagram of the answer held.
#[derive(Debug, PartialEq, Eq)]
pub enum DiagPart {
    /// More datagrams follow.
    More,
    /// The dump is complete.
    Done,
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_ne_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn address_at(b: &[u8], at: usize, family: u8, port: u16) -> Option<SocketAddr> {
    let ip = if family == AF_INET6 {
        let octets: [u8; 16] = b.get(at..at + 16)?.try_into().ok()?;
        IpAddr::V6(Ipv6Addr::from(octets))
    } else {
        let octets: [u8; 4] = b.get(at..at + 4)?.try_into().ok()?;
        IpAddr::V4(Ipv4Addr::from(octets))
    };
    Some(SocketAddr::new(ip, port))
}

/// Parse one datagram of a dump's answer into `out`.
///
/// # Errors
/// A message cut short, or the kernel's error.
pub fn parse_diag(datagram: &[u8], out: &mut Vec<DiagSocket>) -> std::io::Result<DiagPart> {
    let bad = || std::io::Error::new(std::io::ErrorKind::InvalidData, "a diag message cut short");
    let mut at = 0;
    while at + NLMSG_HDR <= datagram.len() {
        let len = usize::try_from(u32_at(datagram, at).ok_or_else(bad)?).map_err(|_| bad())?;
        let kind = u16_at(datagram, at + 4).ok_or_else(bad)?;
        if len < NLMSG_HDR || at + len > datagram.len() {
            return Err(bad());
        }
        let body = &datagram[at + NLMSG_HDR..at + len];
        match kind {
            NLMSG_DONE => return Ok(DiagPart::Done),
            NLMSG_ERROR => {
                let code = u32_at(body, 0).ok_or_else(bad)?;
                let code = i32::from_ne_bytes(code.to_ne_bytes());
                if code == 0 {
                    return Ok(DiagPart::Done);
                }
                return Err(std::io::Error::from_raw_os_error(-code));
            }
            SOCK_DIAG_BY_FAMILY => {
                if body.len() < DIAG_MSG {
                    return Err(bad());
                }
                let family = body[0];
                let state = body[1];
                let sport = u16::from_be_bytes([body[4], body[5]]);
                let dport = u16::from_be_bytes([body[6], body[7]]);
                let local = address_at(body, 8, family, sport).ok_or_else(bad)?;
                let remote = address_at(body, 24, family, dport).ok_or_else(bad)?;
                let uid = u32_at(body, 64).ok_or_else(bad)?;
                let inode = u32_at(body, 68).ok_or_else(bad)?;
                out.push(DiagSocket {
                    local,
                    remote,
                    state,
                    uid,
                    inode: u64::from(inode),
                });
            }
            _ => {}
        }
        at += (len + 3) & !3;
    }
    Ok(DiagPart::More)
}

/// The VM's own `INET_DIAG`.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemDiag;

#[cfg(target_os = "linux")]
impl Diag for SystemDiag {
    fn tcp(&self, v6: bool, states: u32) -> std::io::Result<Vec<DiagSocket>> {
        use socket2::{Domain, Protocol, Socket, Type};
        let socket = Socket::new(
            Domain::from(libc::AF_NETLINK),
            Type::RAW,
            Some(Protocol::from(libc::NETLINK_SOCK_DIAG)),
        )?;
        socket.set_read_timeout(Some(DIAG_WITHIN))?;
        let request = diag_request(v6, states, 1);
        socket.send(&request)?;
        let until = Instant::now() + DIAG_WITHIN;
        let mut buffer = vec![0_u8; 64 * 1024];
        let mut out = Vec::new();
        loop {
            if Instant::now() > until {
                return Err(std::io::ErrorKind::TimedOut.into());
            }
            let n = (&socket).read(&mut buffer)?;
            if parse_diag(&buffer[..n], &mut out)? == DiagPart::Done {
                return Ok(out);
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
impl Diag for SystemDiag {
    fn tcp(&self, _v6: bool, _states: u32) -> std::io::Result<Vec<DiagSocket>> {
        Err(std::io::ErrorKind::Unsupported.into())
    }
}

// ---------- /proc ----------

/// The VM's own `/proc`.
#[derive(Debug, Clone)]
pub struct SystemProc {
    root: PathBuf,
}

impl SystemProc {
    /// `/proc` at `root`.
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }
}

/// `pid:[4026531836]` to its inode.
fn ns_inode(link: &str) -> Option<u64> {
    link.split_once(":[")?.1.strip_suffix(']')?.parse().ok()
}

/// `socket:[12345]` to its inode.
fn socket_inode(link: &std::ffi::OsStr) -> Option<u64> {
    link.to_str()?
        .strip_prefix("socket:[")?
        .strip_suffix(']')?
        .parse()
        .ok()
}

/// The fields of `/proc/<pid>/status` the scan reads.
fn parse_status(text: &str) -> Option<ProcStatus> {
    let mut name = None;
    let mut ppid = None;
    let mut uids = None;
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("Name:") {
            name = Some(v.trim().to_owned());
        } else if let Some(v) = line.strip_prefix("PPid:") {
            ppid = v.trim().parse().ok();
        } else if let Some(v) = line.strip_prefix("Uid:") {
            let mut ids = v.split_whitespace().map(str::parse::<u32>);
            let real = ids.next()?.ok()?;
            let effective = ids.next()?.ok()?;
            uids = Some([real, effective]);
        }
    }
    Some(ProcStatus {
        name: name?,
        ppid: ppid?,
        uids: uids?,
    })
}

impl Proc for SystemProc {
    fn pids(&self) -> std::io::Result<Vec<u32>> {
        Ok(std::fs::read_dir(&self.root)?
            .flatten()
            .filter_map(|e| e.file_name().to_str()?.parse().ok())
            .collect())
    }

    fn owner(&self, pid: u32) -> std::io::Result<u32> {
        use std::os::unix::fs::MetadataExt as _;
        Ok(std::fs::metadata(self.root.join(pid.to_string()))?.uid())
    }

    fn status(&self, pid: u32) -> std::io::Result<ProcStatus> {
        let text = std::fs::read_to_string(self.root.join(pid.to_string()).join("status"))?;
        parse_status(&text).ok_or_else(|| std::io::ErrorKind::InvalidData.into())
    }

    fn sockets(&self, pid: u32, until: Instant) -> std::io::Result<Vec<u64>> {
        let mut out = Vec::new();
        for entry in std::fs::read_dir(self.root.join(pid.to_string()).join("fd"))? {
            if Instant::now() > until {
                return Err(std::io::ErrorKind::TimedOut.into());
            }
            let Ok(entry) = entry else { continue };
            if let Ok(link) = std::fs::read_link(entry.path())
                && let Some(inode) = socket_inode(link.as_os_str())
            {
                out.push(inode);
            }
        }
        Ok(out)
    }

    fn exe(&self, pid: u32) -> std::io::Result<OpenedExe> {
        use std::os::unix::fs::MetadataExt as _;
        let file = std::fs::File::open(self.root.join(pid.to_string()).join("exe"))?;
        // The descriptor's own path: the same text `/proc/<pid>/exe` reads, with no race left
        // once the file is open.
        let path = descriptor_path(&self.root, &file)?;
        let meta = file.metadata()?;
        Ok(OpenedExe {
            path,
            key: (meta.dev(), meta.ino()),
            reader: Box::new(file),
        })
    }

    fn ns(&self, pid: Option<u32>, kind: &str) -> std::io::Result<u64> {
        let process = pid.map_or_else(|| "self".to_owned(), |p| p.to_string());
        let link = std::fs::read_link(self.root.join(process).join("ns").join(kind))?;
        link.to_str()
            .and_then(ns_inode)
            .ok_or_else(|| std::io::ErrorKind::InvalidData.into())
    }
}

/// What the kernel says an open descriptor is.
#[cfg(unix)]
fn descriptor_path(root: &Path, file: &std::fs::File) -> std::io::Result<String> {
    use std::os::fd::AsRawFd as _;
    let link = std::fs::read_link(
        root.join("self")
            .join("fd")
            .join(file.as_raw_fd().to_string()),
    )?;
    Ok(link.to_string_lossy().into_owned())
}

/// The fakes the decoy listener's tests and the tripwire's share: one client of the sandbox uid
/// holding the decoy's client socket. Never more permissive than the kernel: a socket closed is
/// not listed, and a process gone has no descriptor to read (`rules/testing.md` rule 2).
#[cfg(test)]
pub(crate) mod testing {
    use super::{Attributor, Diag, DiagSocket, Layout, OpenedExe, Proc, ProcStatus};
    use std::net::SocketAddr;
    use std::path::Path;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    /// The sandbox uid of these fakes.
    pub(crate) const UID: u32 = 1234;
    /// The inode of the client's socket.
    const INODE: u64 = 777;

    /// A diag that takes `.0` to answer with the decoy's client socket, `127.0.0.1:40000` to
    /// `127.0.0.1:6379`, held by inode 777.
    pub(crate) struct DecoyDiag(pub(crate) Duration);

    impl Diag for DecoyDiag {
        fn tcp(&self, v6: bool, _states: u32) -> std::io::Result<Vec<DiagSocket>> {
            std::thread::sleep(self.0);
            Ok(if v6 {
                vec![]
            } else {
                vec![socket(
                    "127.0.0.1:40000".parse().unwrap(),
                    "127.0.0.1:6379".parse().unwrap(),
                )]
            })
        }
    }

    fn socket(local: SocketAddr, remote: SocketAddr) -> DiagSocket {
        DiagSocket {
            local,
            remote,
            state: 1,
            uid: UID,
            inode: INODE,
        }
    }

    /// One process of the sandbox uid, `/usr/bin/nc` in the jail, holding inode 777.
    pub(crate) struct OneProcess;

    impl Proc for OneProcess {
        fn pids(&self) -> std::io::Result<Vec<u32>> {
            Ok(vec![4242])
        }
        fn owner(&self, _pid: u32) -> std::io::Result<u32> {
            Ok(UID)
        }
        fn status(&self, _pid: u32) -> std::io::Result<ProcStatus> {
            Ok(ProcStatus {
                name: "nc".into(),
                ppid: 1,
                uids: [UID, UID],
            })
        }
        fn sockets(&self, _pid: u32, _until: Instant) -> std::io::Result<Vec<u64>> {
            Ok(vec![INODE])
        }
        fn exe(&self, _pid: u32) -> std::io::Result<OpenedExe> {
            Ok(OpenedExe {
                path: "/usr/bin/nc".into(),
                key: (1, 2),
                reader: Box::new(std::io::Cursor::new(b"nc".to_vec())),
            })
        }
        fn ns(&self, pid: Option<u32>, _kind: &str) -> std::io::Result<u64> {
            Ok(if pid.is_some() { 2 } else { 1 })
        }
    }

    /// An attributor of [`UID`] over [`DecoyDiag`] taking `delay` and [`OneProcess`], with the
    /// report's deadline `within`.
    pub(crate) fn attributor(delay: Duration, within: Duration) -> Attributor {
        over(Arc::new(DecoyDiag(delay)), Arc::new(OneProcess)).within(within)
    }

    /// An attributor of [`UID`] over these reads of the kernel.
    pub(crate) fn over(diag: Arc<dyn Diag>, procfs: Arc<dyn Proc>) -> Attributor {
        Attributor::with(
            UID,
            3128,
            Layout::under(Path::new("/mnt/sandbox")),
            None,
            diag,
            procfs,
        )
    }

    /// A real client, as the kernel shows it: [`OneProcess`] holding a socket from `local` to
    /// `remote` (where it connected: it never saw the redirect) until it closes and exits.
    /// Then the dump lists nothing of it and its `/proc/<pid>` is gone. Each dump takes `delay`
    /// and reads the client as it is at its end.
    pub(crate) struct Client {
        delay: Duration,
        holds: Mutex<Option<(SocketAddr, SocketAddr)>>,
    }

    impl Client {
        pub(crate) fn new(delay: Duration) -> Arc<Self> {
            Arc::new(Self {
                delay,
                holds: Mutex::new(None),
            })
        }

        /// The client holds a socket from `local` to `remote`.
        pub(crate) fn connects(&self, local: SocketAddr, remote: SocketAddr) {
            *self.holds.lock().unwrap() = Some((local, remote));
        }

        /// The client closed its socket and exited.
        pub(crate) fn exits(&self) {
            *self.holds.lock().unwrap() = None;
        }

        fn held(&self) -> Option<(SocketAddr, SocketAddr)> {
            *self.holds.lock().unwrap()
        }

        fn gone() -> std::io::Error {
            std::io::ErrorKind::NotFound.into()
        }
    }

    impl Diag for Client {
        fn tcp(&self, v6: bool, _states: u32) -> std::io::Result<Vec<DiagSocket>> {
            std::thread::sleep(self.delay);
            Ok(self
                .held()
                .filter(|(_, remote)| remote.is_ipv6() == v6)
                .map(|(local, remote)| socket(local, remote))
                .into_iter()
                .collect())
        }
    }

    impl Proc for Client {
        fn pids(&self) -> std::io::Result<Vec<u32>> {
            Ok(if self.held().is_some() {
                vec![4242]
            } else {
                vec![]
            })
        }
        fn owner(&self, pid: u32) -> std::io::Result<u32> {
            self.held().ok_or_else(Self::gone)?;
            OneProcess.owner(pid)
        }
        fn status(&self, pid: u32) -> std::io::Result<ProcStatus> {
            self.held().ok_or_else(Self::gone)?;
            OneProcess.status(pid)
        }
        fn sockets(&self, pid: u32, until: Instant) -> std::io::Result<Vec<u64>> {
            self.held().ok_or_else(Self::gone)?;
            OneProcess.sockets(pid, until)
        }
        fn exe(&self, pid: u32) -> std::io::Result<OpenedExe> {
            self.held().ok_or_else(Self::gone)?;
            OneProcess.exe(pid)
        }
        fn ns(&self, pid: Option<u32>, kind: &str) -> std::io::Result<u64> {
            if pid.is_some() {
                self.held().ok_or_else(Self::gone)?;
            }
            OneProcess.ns(pid, kind)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    const UID: u32 = 1500;
    const OWN_MNT: u64 = 4_026_531_841;
    const OWN_PID: u64 = 4_026_531_836;
    const JAIL_MNT: u64 = 4_026_532_900;
    const JAIL_PID: u64 = 4_026_532_901;

    /// One process of the fake `/proc`: never more than the kernel would show root.
    #[derive(Clone)]
    struct FakeProcess {
        uids: [u32; 2],
        name: &'static str,
        ppid: u32,
        dumpable: bool,
        sockets: Vec<u64>,
        exe: Option<(&'static str, (u64, u64), Vec<u8>)>,
        pid_ns: u64,
        mnt_ns: u64,
    }

    impl FakeProcess {
        fn sandbox(exe: &'static str, inode: (u64, u64), content: &[u8], sockets: &[u64]) -> Self {
            Self {
                uids: [UID, UID],
                name: "ignored",
                ppid: 11,
                dumpable: true,
                sockets: sockets.to_vec(),
                exe: Some((exe, inode, content.to_vec())),
                pid_ns: JAIL_PID,
                mnt_ns: JAIL_MNT,
            }
        }
    }

    #[derive(Default)]
    struct FakeProc {
        processes: Mutex<HashMap<u32, FakeProcess>>,
        /// Processes that exit the moment their descriptors were read.
        exits_after_read: Vec<u32>,
        /// Reads of a process of another uid's descriptors: never.
        foreign_reads: Mutex<u32>,
        /// How long a read of a root process's `status` takes: a busy VM.
        root_status: Duration,
        /// Reads of a root process's `status`.
        root_status_reads: Mutex<u32>,
    }

    impl FakeProc {
        fn with(processes: &[(u32, FakeProcess)]) -> Self {
            let mut all: HashMap<u32, FakeProcess> = processes.iter().cloned().collect();
            // The jail: a root nsjail (pid 10) and its init (pid 11), in the jail's namespaces.
            all.insert(
                10,
                FakeProcess {
                    uids: [0, 0],
                    name: NSJAIL,
                    ppid: 1,
                    dumpable: true,
                    sockets: vec![],
                    exe: None,
                    pid_ns: OWN_PID,
                    mnt_ns: OWN_MNT,
                },
            );
            all.insert(
                11,
                FakeProcess {
                    ppid: 10,
                    ..FakeProcess::sandbox("/usr/bin/mediatore", (1, 1), b"", &[])
                },
            );
            // Someone else's process holding the same inode: never looked at.
            all.insert(
                12,
                FakeProcess {
                    uids: [1000, 1000],
                    ..FakeProcess::sandbox("/usr/bin/other", (9, 9), b"", &[777, 778, 779])
                },
            );
            Self {
                processes: Mutex::new(all),
                ..Self::default()
            }
        }

        fn gone() -> std::io::Error {
            std::io::ErrorKind::NotFound.into()
        }
    }

    impl Proc for FakeProc {
        fn pids(&self) -> std::io::Result<Vec<u32>> {
            Ok(self.processes.lock().unwrap().keys().copied().collect())
        }

        fn owner(&self, pid: u32) -> std::io::Result<u32> {
            let all = self.processes.lock().unwrap();
            let p = all.get(&pid).ok_or_else(Self::gone)?;
            // As the kernel: a process that is not dumpable shows root as the owner.
            Ok(if p.dumpable { p.uids[1] } else { 0 })
        }

        fn status(&self, pid: u32) -> std::io::Result<ProcStatus> {
            let all = self.processes.lock().unwrap();
            let p = all.get(&pid).ok_or_else(Self::gone)?;
            if p.uids == [0, 0] {
                *self.root_status_reads.lock().unwrap() += 1;
                std::thread::sleep(self.root_status);
            }
            Ok(ProcStatus {
                name: p.name.to_owned(),
                ppid: p.ppid,
                uids: p.uids,
            })
        }

        fn sockets(&self, pid: u32, until: Instant) -> std::io::Result<Vec<u64>> {
            if Instant::now() > until {
                return Err(std::io::ErrorKind::TimedOut.into());
            }
            let mut all = self.processes.lock().unwrap();
            let p = all.get(&pid).ok_or_else(Self::gone)?.clone();
            if !p.uids.contains(&UID) {
                *self.foreign_reads.lock().unwrap() += 1;
            }
            if self.exits_after_read.contains(&pid) {
                all.remove(&pid);
            }
            Ok(p.sockets)
        }

        fn exe(&self, pid: u32) -> std::io::Result<OpenedExe> {
            let all = self.processes.lock().unwrap();
            let p = all.get(&pid).ok_or_else(Self::gone)?;
            let (path, key, content) = p.exe.clone().ok_or_else(Self::gone)?;
            Ok(OpenedExe {
                path: path.to_owned(),
                key,
                reader: Box::new(std::io::Cursor::new(content)),
            })
        }

        fn ns(&self, pid: Option<u32>, kind: &str) -> std::io::Result<u64> {
            let Some(pid) = pid else {
                return Ok(if kind == "mnt" { OWN_MNT } else { OWN_PID });
            };
            let all = self.processes.lock().unwrap();
            let p = all.get(&pid).ok_or_else(Self::gone)?;
            Ok(if kind == "mnt" { p.mnt_ns } else { p.pid_ns })
        }
    }

    /// A fake diag: the sockets as given, never another uid's filtered for the caller.
    struct FakeDiag(Vec<DiagSocket>, bool);

    impl Diag for FakeDiag {
        fn tcp(&self, v6: bool, states: u32) -> std::io::Result<Vec<DiagSocket>> {
            if self.1 {
                return Err(std::io::ErrorKind::PermissionDenied.into());
            }
            Ok(self
                .0
                .iter()
                .filter(|s| s.remote.is_ipv6() == v6 && states & (1 << s.state) != 0)
                .copied()
                .collect())
        }
    }

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    /// The client's socket of a decoy connection: 127.0.0.1:40000 to 127.0.0.1:6379, held as
    /// inode 777.
    fn decoy_socket(uid: u32) -> DiagSocket {
        DiagSocket {
            local: addr("127.0.0.1:40000"),
            remote: addr("127.0.0.1:6379"),
            state: 1,
            uid,
            inode: 777,
        }
    }

    fn decoy() -> Subject {
        Subject::Connection {
            local: addr("127.0.0.1:40000"),
            remote: addr("127.0.0.1:6379"),
        }
    }

    fn attributor(procfs: FakeProc, sockets: Vec<DiagSocket>) -> Attributor {
        shared(Arc::new(procfs), sockets)
    }

    fn shared(procfs: Arc<FakeProc>, sockets: Vec<DiagSocket>) -> Attributor {
        Attributor::with(
            UID,
            3128,
            Layout::under(Path::new("/mnt/sandbox")),
            Some(Arc::new(Matcher::new(&[
                mediatore_proto::trip::ProxyBait {
                    name: "aws".into(),
                    values: vec![mediatore_proto::Secret("AKIAIOSFODNN7EXAMPLE".into())],
                },
            ]))),
            Arc::new(FakeDiag(sockets, false)),
            procfs,
        )
    }

    fn attribute(a: &Attributor, subject: Subject, killed: bool) -> TripProcess {
        match a.look(subject, &|| killed) {
            Ok(found) => a.identify(found, Instant::now() + Duration::from_secs(5)),
            Err(reason) => TripProcess::unattributed(reason),
        }
    }

    fn sha(content: &[u8]) -> String {
        mediatore_proto::hex::encode(Sha256::digest(content))
    }

    fn named(exe: &str, origin: ProcessOrigin, content: &[u8], jail: bool) -> TripProcess {
        TripProcess::Attributed(ProcessIdentity {
            exe: exe.into(),
            origin,
            sha256: Some(sha(content)),
            jail,
        })
    }

    #[test]
    fn a_socket_held_by_one_process_names_its_executable() {
        let procfs = FakeProc::with(&[(
            4242,
            FakeProcess::sandbox("/usr/bin/nc", (5, 100), b"nc's bytes", &[3, 777]),
        )]);
        let a = attributor(procfs, vec![decoy_socket(UID)]);
        assert_eq!(
            attribute(&a, decoy(), false),
            named("nc", ProcessOrigin::Image, b"nc's bytes", true)
        );
        // Another uid's socket on the same tuple is no one's: nothing is found.
        let procfs = FakeProc::with(&[(
            4242,
            FakeProcess::sandbox("/usr/bin/nc", (5, 100), b"nc", &[777]),
        )]);
        let a = attributor(procfs, vec![decoy_socket(1000)]);
        assert_eq!(
            attribute(&a, decoy(), false),
            TripProcess::unattributed(Unattributed::Gone)
        );
    }

    #[test]
    fn the_scan_reads_no_other_uids_descriptors_and_finds_a_non_dumpable_holder() {
        let procfs = Arc::new(FakeProc::with(&[(
            4242,
            FakeProcess {
                dumpable: false,
                ..FakeProcess::sandbox("/usr/bin/node", (5, 100), b"node", &[777])
            },
        )]));
        let a = shared(procfs.clone(), vec![decoy_socket(UID)]);
        let process = attribute(&a, decoy(), false);
        assert_eq!(
            process,
            named("node", ProcessOrigin::Image, b"node", true),
            "PR_SET_DUMPABLE hides nothing from root"
        );
        assert_eq!(
            *procfs.foreign_reads.lock().unwrap(),
            0,
            "another uid's process holding the same inode is never looked into"
        );
    }

    #[test]
    fn a_forked_socket_with_one_identity_is_one_process() {
        // A parent and its child hold the inherited socket: one executed file.
        let procfs = FakeProc::with(&[
            (
                4242,
                FakeProcess::sandbox("/usr/bin/bash", (5, 100), b"bash", &[777]),
            ),
            (
                4243,
                FakeProcess::sandbox("/usr/bin/bash", (5, 100), b"bash", &[777]),
            ),
        ]);
        let a = attributor(procfs, vec![decoy_socket(UID)]);
        assert_eq!(
            attribute(&a, decoy(), false),
            named("bash", ProcessOrigin::Image, b"bash", true)
        );
        // Two files with one content (a copy) are one identity too: the hash decides.
        let procfs = FakeProc::with(&[
            (
                4242,
                FakeProcess::sandbox("/usr/bin/bash", (5, 100), b"bash", &[777]),
            ),
            (
                4243,
                FakeProcess::sandbox("/usr/bin/sh", (5, 101), b"bash", &[777]),
            ),
        ]);
        let a = attributor(procfs, vec![decoy_socket(UID)]);
        assert!(matches!(
            attribute(&a, decoy(), false),
            TripProcess::Attributed(ProcessIdentity { ref sha256, .. }) if *sha256 == Some(sha(b"bash"))
        ));
    }

    #[test]
    fn holders_of_two_identities_are_ambiguous() {
        let procfs = FakeProc::with(&[
            (
                4242,
                FakeProcess::sandbox("/usr/bin/bash", (5, 100), b"bash", &[777]),
            ),
            (
                4243,
                FakeProcess::sandbox("/work/agent", (6, 7), b"something else", &[777]),
            ),
        ]);
        let a = attributor(procfs, vec![decoy_socket(UID)]);
        assert_eq!(
            attribute(&a, decoy(), false),
            TripProcess::unattributed(Unattributed::Ambiguous)
        );
    }

    #[test]
    fn a_holder_that_exited_is_late_or_gone() {
        // The socket is listed, then its only holder exits before its executable is opened.
        let mut procfs = FakeProc::with(&[(
            4242,
            FakeProcess::sandbox("/usr/bin/nc", (5, 100), b"nc", &[777]),
        )]);
        procfs.exits_after_read = vec![4242];
        let a = attributor(procfs, vec![decoy_socket(UID)]);
        assert_eq!(
            attribute(&a, decoy(), false),
            TripProcess::unattributed(Unattributed::Gone),
            "before the kill: the client went"
        );
        let mut procfs = FakeProc::with(&[(
            4242,
            FakeProcess::sandbox("/usr/bin/nc", (5, 100), b"nc", &[777]),
        )]);
        procfs.exits_after_read = vec![4242];
        let a = attributor(procfs, vec![decoy_socket(UID)]);
        assert_eq!(
            attribute(&a, decoy(), true),
            TripProcess::unattributed(Unattributed::Late),
            "after the kill: the kill came first"
        );
        // No socket at all: the client connected and closed.
        let a = attributor(FakeProc::with(&[]), vec![]);
        assert_eq!(
            attribute(&a, decoy(), false),
            TripProcess::unattributed(Unattributed::Gone)
        );
        // A socket no descriptor holds any more (inode zero) is no socket.
        let mut orphan = decoy_socket(UID);
        orphan.inode = 0;
        let a = attributor(FakeProc::with(&[]), vec![orphan]);
        assert_eq!(
            attribute(&a, decoy(), false),
            TripProcess::unattributed(Unattributed::Gone)
        );
    }

    #[test]
    fn a_scan_past_its_bounds_is_unreadable_never_a_guess() {
        let mut many: Vec<(u32, FakeProcess)> = (100..200)
            .map(|pid| {
                (
                    pid,
                    FakeProcess::sandbox("/usr/bin/sleep", (5, 200), b"sleep", &[]),
                )
            })
            .collect();
        many.push((
            50,
            FakeProcess::sandbox("/usr/bin/nc", (5, 100), b"nc", &[777]),
        ));
        let a = attributor(FakeProc::with(&many), vec![decoy_socket(UID)])
            .scan_bounds(64, Duration::from_secs(5));
        assert_eq!(
            attribute(&a, decoy(), false),
            TripProcess::unattributed(Unattributed::Unreadable),
            "past the process bound"
        );
        let a = attributor(FakeProc::with(&many), vec![decoy_socket(UID)])
            .scan_bounds(4096, Duration::ZERO);
        assert_eq!(
            attribute(&a, decoy(), false),
            TripProcess::unattributed(Unattributed::Unreadable),
            "past the time bound"
        );
        // A diag that cannot be read.
        let a = Attributor::with(
            UID,
            3128,
            Layout::under(Path::new("/mnt/sandbox")),
            None,
            Arc::new(FakeDiag(vec![], true)),
            Arc::new(FakeProc::with(&[])),
        );
        assert_eq!(
            attribute(&a, decoy(), false),
            TripProcess::unattributed(Unattributed::Unreadable)
        );
        // And within the bounds the same scan names it.
        let a = attributor(FakeProc::with(&many), vec![decoy_socket(UID)]);
        assert_eq!(
            attribute(&a, decoy(), false),
            named("nc", ProcessOrigin::Image, b"nc", true)
        );
    }

    #[test]
    fn an_executable_name_outside_the_grammar_or_holding_bait_is_invalid() {
        for (path, expected) in [
            ("/work/a b", "invalid"),
            ("/work/caf\u{e9}", "invalid"),
            ("/work/AKIAIOSFODNN7EXAMPLE", "invalid"),
            ("/work/x-akiaiosfodnn7example.sh", "invalid"),
            ("/tmp/agent_v2.1+dev", "agent_v2.1+dev"),
        ] {
            let procfs =
                FakeProc::with(&[(4242, FakeProcess::sandbox(path, (5, 100), b"x", &[777]))]);
            let a = attributor(procfs, vec![decoy_socket(UID)]);
            match attribute(&a, decoy(), false) {
                TripProcess::Attributed(p) => assert_eq!(p.exe, expected, "{path}"),
                other @ TripProcess::Unattributed(_) => panic!("{path}: {other:?}"),
            }
        }
        let long = format!("/work/{}", "a".repeat(64));
        assert_eq!(
            attributor(FakeProc::with(&[]), vec![]).scrubbed(long.rsplit('/').next().unwrap()),
            "invalid"
        );
    }

    #[test]
    fn each_origin() {
        fn o(path: &str, vm: bool) -> (ProcessOrigin, &str) {
            origin_of(path, vm, &Layout::under(Path::new("/mnt/sandbox")))
        }
        // As the jail sees it.
        assert_eq!(o("/usr/bin/node", false), (ProcessOrigin::Image, "node"));
        assert_eq!(
            o("/work/bin/agent", false),
            (ProcessOrigin::Writable, "agent")
        );
        assert_eq!(o("/tmp/x", false), (ProcessOrigin::Writable, "x"));
        assert_eq!(
            o("/home/sandbox/.local/bin/y", false),
            (ProcessOrigin::Writable, "y")
        );
        assert_eq!(
            o("/workdir/z", false),
            (ProcessOrigin::Image, "z"),
            "a prefix is no directory"
        );
        assert_eq!(o(JAIL_BINARY, false), (ProcessOrigin::Outside, "mediatore"));
        assert_eq!(
            o("/work/gone (deleted)", false),
            (ProcessOrigin::Deleted, "gone")
        );
        assert_eq!(
            o("/memfd:payload (deleted)", false),
            (ProcessOrigin::Anonymous, "payload")
        );
        assert_eq!(
            o("/memfd: (deleted)", false),
            (ProcessOrigin::Anonymous, "")
        );
        // As the VM sees it: a holder in the guest's own mount namespace.
        assert_eq!(
            o("/mnt/sandbox/rootfs/usr/bin/nc", true),
            (ProcessOrigin::Image, "nc")
        );
        assert_eq!(
            o("/mnt/sandbox/work/agent", true),
            (ProcessOrigin::Writable, "agent")
        );
        assert_eq!(
            o("/mnt/sandbox/home/x", true),
            (ProcessOrigin::Writable, "x")
        );
        assert_eq!(
            o("/usr/bin/mediatore", true),
            (ProcessOrigin::Outside, "mediatore")
        );
        assert_eq!(
            o("/usr/bin/python3", true),
            (ProcessOrigin::Outside, "python3")
        );
    }

    /// A diag whose answers change: each dump takes `delay`, then answers the next of
    /// `answers` (the last one from then on), as the kernel does while a client closes.
    struct ChangingDiag {
        answers: Mutex<std::collections::VecDeque<Vec<DiagSocket>>>,
        delay: Duration,
    }

    impl ChangingDiag {
        fn new(answers: Vec<Vec<DiagSocket>>, delay: Duration) -> Self {
            Self {
                answers: Mutex::new(answers.into()),
                delay,
            }
        }
    }

    impl Diag for ChangingDiag {
        fn tcp(&self, v6: bool, states: u32) -> std::io::Result<Vec<DiagSocket>> {
            std::thread::sleep(self.delay);
            let mut answers = self.answers.lock().unwrap();
            let answer = if answers.len() > 1 {
                answers.pop_front().unwrap_or_default()
            } else {
                answers.front().cloned().unwrap_or_default()
            };
            Ok(answer
                .into_iter()
                .filter(|s| s.remote.is_ipv6() == v6 && states & (1 << s.state) != 0)
                .collect())
        }
    }

    #[test]
    fn a_client_that_closed_before_the_second_pass_is_gone_and_roots_are_not_read() {
        // The proxy's client (busybox wget) reads its 403 and closes between the dump and the
        // scan: the first pass finds no holder, and the socket is no longer anyone's. Reading
        // every root process of a busy VM after that passed the scan's bound and said
        // `unreadable`; the socket is looked at again first.
        let client = DiagSocket {
            local: addr("127.0.0.1:51000"),
            remote: addr("127.0.0.1:3128"),
            state: 1,
            uid: UID,
            inode: 778,
        };
        let mut all: Vec<(u32, FakeProcess)> = (300..400)
            .map(|pid| {
                (
                    pid,
                    FakeProcess {
                        uids: [0, 0],
                        name: "kworker",
                        ppid: 2,
                        ..FakeProcess::sandbox("/usr/sbin/x", (8, 8), b"", &[])
                    },
                )
            })
            .collect();
        all.push((
            4242,
            FakeProcess::sandbox("/usr/bin/sleep", (5, 200), b"sleep", &[]),
        ));
        let procfs = Arc::new(FakeProc {
            root_status: Duration::from_millis(2),
            ..FakeProc::with(&all)
        });
        let a = Attributor::with(
            UID,
            3128,
            Layout::under(Path::new("/mnt/sandbox")),
            None,
            Arc::new(ChangingDiag::new(
                vec![vec![client], vec![]],
                Duration::ZERO,
            )),
            procfs.clone(),
        );
        let subject = Subject::ProxyClient { peer_port: 51_000 };
        assert_eq!(
            attribute(&a, subject, false),
            TripProcess::unattributed(Unattributed::Gone)
        );
        assert_eq!(
            *procfs.root_status_reads.lock().unwrap(),
            0,
            "no root process is read for a socket nobody holds"
        );
        // Still held (a non-dumpable client): the second pass runs and finds it.
        let hidden = FakeProcess {
            dumpable: false,
            ..FakeProcess::sandbox("/usr/bin/wget", (5, 300), b"wget", &[778])
        };
        let a = Attributor::with(
            UID,
            3128,
            Layout::under(Path::new("/mnt/sandbox")),
            None,
            Arc::new(ChangingDiag::new(vec![vec![client]], Duration::ZERO)),
            Arc::new(FakeProc::with(&[(4243, hidden)])),
        );
        assert_eq!(
            attribute(&a, subject, false),
            named("wget", ProcessOrigin::Image, b"wget", true)
        );
    }

    #[test]
    fn an_ancestry_the_kill_broke_is_never_read_as_outside_the_jail() {
        // The kill took nsjail first: the jail's init (11) is reparented to the VM's init while
        // its children still run. After the kill that is no evidence of an escape.
        let reparented = || {
            let procfs = FakeProc::with(&[(
                4242,
                FakeProcess::sandbox("/bin/busybox", (5, 100), b"bb", &[777]),
            )]);
            procfs.processes.lock().unwrap().get_mut(&11).unwrap().ppid = 1;
            procfs.processes.lock().unwrap().remove(&10);
            procfs
        };
        let a = attributor(reparented(), vec![decoy_socket(UID)]);
        assert_eq!(
            attribute(&a, decoy(), true),
            TripProcess::unattributed(Unattributed::Late),
            "after the kill a broken ancestry is the kill's doing, never `jail: false`"
        );
        // Before any kill the same ancestry is a process reparented away from the jail.
        let a = attributor(reparented(), vec![decoy_socket(UID)]);
        assert_eq!(
            attribute(&a, decoy(), false),
            named("busybox", ProcessOrigin::Image, b"bb", false)
        );
        // An ancestry that reaches nsjail is the jail's, whenever it is read.
        let a = attributor(
            FakeProc::with(&[(
                4242,
                FakeProcess::sandbox("/bin/busybox", (5, 100), b"bb", &[777]),
            )]),
            vec![decoy_socket(UID)],
        );
        assert_eq!(
            attribute(&a, decoy(), true),
            named("busybox", ProcessOrigin::Image, b"bb", true)
        );
    }

    #[test]
    fn a_chaff_use_dumps_both_families_at_once() {
        // A chaff port names no address, so both families are dumped: side by side, so the
        // lookup costs one dump's time, not two (each walks the whole established hash).
        let syn = DiagSocket {
            local: addr("127.0.0.1:52000"),
            remote: addr("127.0.0.1:63019"),
            state: TCP_SYN_SENT,
            uid: UID,
            inode: 779,
        };
        let a = Attributor::with(
            UID,
            3128,
            Layout::under(Path::new("/mnt/sandbox")),
            None,
            Arc::new(ChangingDiag::new(
                vec![vec![syn]],
                Duration::from_millis(150),
            )),
            Arc::new(FakeProc::with(&[(
                4242,
                FakeProcess::sandbox("/usr/bin/python3", (5, 100), b"py", &[779]),
            )])),
        );
        let started = Instant::now();
        let process = attribute(
            &a,
            Subject::Destination {
                address: None,
                port: 63_019,
            },
            false,
        );
        let took = started.elapsed();
        assert_eq!(process, named("python3", ProcessOrigin::Image, b"py", true));
        assert!(
            took < Duration::from_millis(280),
            "the two dumps ran one after the other: {took:?}"
        );
    }

    #[test]
    fn a_holder_outside_the_jail_says_so() {
        // A process of the sandbox uid in the VM's own namespaces: the escape of ADR-0070.
        let procfs = FakeProc::with(&[(
            4242,
            FakeProcess {
                pid_ns: OWN_PID,
                mnt_ns: OWN_MNT,
                ..FakeProcess::sandbox("/usr/bin/python3", (5, 100), b"py", &[777])
            },
        )]);
        let a = attributor(procfs, vec![decoy_socket(UID)]);
        assert_eq!(
            attribute(&a, decoy(), false),
            named("python3", ProcessOrigin::Outside, b"py", false)
        );
        // In a PID namespace of its own making: still not the jail's.
        let procfs = FakeProc::with(&[(
            4242,
            FakeProcess {
                pid_ns: 4_026_533_000,
                ..FakeProcess::sandbox("/usr/bin/nc", (5, 100), b"nc", &[777])
            },
        )]);
        let a = attributor(procfs, vec![decoy_socket(UID)]);
        assert!(matches!(
            attribute(&a, decoy(), false),
            TripProcess::Attributed(ProcessIdentity { jail: false, .. })
        ));
    }

    #[test]
    fn the_proxys_client_and_a_dropped_destination_are_looked_up_by_their_own_keys() {
        let client = DiagSocket {
            local: addr("127.0.0.1:51000"),
            remote: addr("127.0.0.1:3128"),
            state: 1,
            uid: UID,
            inode: 778,
        };
        let syn = DiagSocket {
            local: addr("192.0.2.5:52000"),
            remote: addr("198.51.100.9:22"),
            state: TCP_SYN_SENT,
            uid: UID,
            inode: 779,
        };
        let procfs = || {
            FakeProc::with(&[
                (
                    4242,
                    FakeProcess::sandbox("/usr/bin/curl", (5, 100), b"curl", &[778]),
                ),
                (
                    4243,
                    FakeProcess::sandbox("/usr/bin/ssh", (5, 101), b"ssh", &[779]),
                ),
            ])
        };
        let a = attributor(procfs(), vec![client, syn]);
        assert_eq!(
            attribute(&a, Subject::ProxyClient { peer_port: 51000 }, false),
            named("curl", ProcessOrigin::Image, b"curl", true)
        );
        assert_eq!(
            attribute(&a, Subject::ProxyClient { peer_port: 51001 }, false),
            TripProcess::unattributed(Unattributed::Gone)
        );
        let a = attributor(procfs(), vec![client, syn]);
        assert_eq!(
            attribute(
                &a,
                Subject::Destination {
                    address: Some("198.51.100.9".parse().unwrap()),
                    port: 22
                },
                false
            ),
            named("ssh", ProcessOrigin::Image, b"ssh", true)
        );
        // A chaff port's use names no address: any SYN_SENT to the port.
        let a = attributor(procfs(), vec![client, syn]);
        assert_eq!(
            attribute(
                &a,
                Subject::Destination {
                    address: None,
                    port: 22
                },
                false
            ),
            named("ssh", ProcessOrigin::Image, b"ssh", true)
        );
        // An established connection to the destination is not a dropped one.
        let mut done = syn;
        done.state = 1;
        let a = attributor(procfs(), vec![done]);
        assert_eq!(
            attribute(
                &a,
                Subject::Destination {
                    address: Some("198.51.100.9".parse().unwrap()),
                    port: 22
                },
                false
            ),
            TripProcess::unattributed(Unattributed::Gone)
        );
    }

    #[test]
    fn a_hash_is_bounded_by_its_deadline() {
        let procfs = FakeProc::with(&[(
            4242,
            FakeProcess::sandbox("/usr/bin/nc", (5, 100), b"nc", &[777]),
        )]);
        let a = attributor(procfs, vec![decoy_socket(UID)]);
        let found = a.look(decoy(), &|| false).unwrap();
        assert_eq!(
            a.identify(found, Instant::now()),
            TripProcess::Attributed(ProcessIdentity {
                exe: "nc".into(),
                origin: ProcessOrigin::Image,
                sha256: None,
                jail: true,
            }),
            "past the deadline: the identity, without the hash"
        );
    }

    #[test]
    fn the_diag_request_and_answer_are_the_kernels_layout() {
        let request = diag_request(false, 1 << TCP_SYN_SENT, 7);
        assert_eq!(request.len(), 72);
        assert_eq!(u32_at(&request, 0), Some(72));
        assert_eq!(u16_at(&request, 4), Some(SOCK_DIAG_BY_FAMILY));
        assert_eq!(u16_at(&request, 6), Some(NLM_F_REQUEST | NLM_F_DUMP));
        assert_eq!(u32_at(&request, 8), Some(7));
        assert_eq!(&request[16..18], &[AF_INET, IPPROTO_TCP]);
        assert_eq!(u32_at(&request, 20), Some(1 << TCP_SYN_SENT));
        assert!(request[24..].iter().all(|b| *b == 0));
        assert_eq!(diag_request(true, 0, 0)[16], AF_INET6);

        // One message: 127.0.0.1:40000 -> 127.0.0.1:6379, established, uid 1500, inode 777.
        let mut msg = Vec::new();
        msg.extend_from_slice(&u32::try_from(NLMSG_HDR + DIAG_MSG).unwrap().to_ne_bytes());
        msg.extend_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
        msg.extend_from_slice(&[0; 10]);
        let mut body = vec![AF_INET, 1, 0, 0];
        body.extend_from_slice(&40000_u16.to_be_bytes());
        body.extend_from_slice(&6379_u16.to_be_bytes());
        let mut src = [0_u8; 16];
        src[..4].copy_from_slice(&[127, 0, 0, 1]);
        body.extend_from_slice(&src);
        body.extend_from_slice(&src);
        body.extend_from_slice(&[0; 12]); // if, cookie
        body.extend_from_slice(&[0; 12]); // expires, rqueue, wqueue
        body.extend_from_slice(&UID.to_ne_bytes());
        body.extend_from_slice(&777_u32.to_ne_bytes());
        msg.extend_from_slice(&body);
        let mut done = Vec::new();
        done.extend_from_slice(&20_u32.to_ne_bytes());
        done.extend_from_slice(&NLMSG_DONE.to_ne_bytes());
        done.extend_from_slice(&[0; 14]);
        let mut out = Vec::new();
        assert_eq!(parse_diag(&msg, &mut out).unwrap(), DiagPart::More);
        assert_eq!(out, vec![decoy_socket(UID)]);
        assert_eq!(parse_diag(&done, &mut out).unwrap(), DiagPart::Done);
        // A message cut short is an error, never a socket.
        assert!(parse_diag(&msg[..40], &mut Vec::new()).is_err());
        // The kernel's error.
        let mut error = Vec::new();
        error.extend_from_slice(&20_u32.to_ne_bytes());
        error.extend_from_slice(&NLMSG_ERROR.to_ne_bytes());
        error.extend_from_slice(&[0; 10]);
        error.extend_from_slice(&(-13_i32).to_ne_bytes());
        assert_eq!(
            parse_diag(&error, &mut Vec::new())
                .unwrap_err()
                .raw_os_error(),
            Some(13)
        );
    }

    #[test]
    fn proc_texts_parse() {
        assert_eq!(ns_inode("pid:[4026531836]"), Some(4_026_531_836));
        assert_eq!(ns_inode("pid:4026531836"), None);
        assert_eq!(
            socket_inode(std::ffi::OsStr::new("socket:[777]")),
            Some(777)
        );
        assert_eq!(socket_inode(std::ffi::OsStr::new("pipe:[777]")), None);
        let status =
            "Name:\tnsjail\nUmask:\t0022\nState:\tS (sleeping)\nPPid:\t1\nUid:\t0\t0\t0\t0\n";
        assert_eq!(
            parse_status(status),
            Some(ProcStatus {
                name: "nsjail".into(),
                ppid: 1,
                uids: [0, 0]
            })
        );
        assert_eq!(parse_status("Name:\tx\n"), None);
    }

    #[test]
    fn this_process_reads_as_itself_where_proc_exists() {
        // On Linux the system reads find this test's own executable; elsewhere they fail.
        let procfs = SystemProc::new("/proc");
        let me = std::process::id();
        if Path::new("/proc/self/exe").exists() {
            let exe = procfs.exe(me).unwrap();
            assert!(exe.path.starts_with('/'));
            assert!(procfs.ns(None, "pid").is_ok());
            assert_eq!(
                procfs.ns(Some(me), "mnt").unwrap(),
                procfs.ns(None, "mnt").unwrap()
            );
        } else {
            assert!(procfs.exe(me).is_err());
        }
    }
}
