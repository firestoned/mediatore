// Copyright (c) 2026 Erick Bourgeois, mediatore
// SPDX-License-Identifier: Apache-2.0

//! The sandbox filesystem: a fresh tmpfs per claim at the sandbox root, `nosuid,nodev`,
//! mode 0711 (root's, traversable, listable by nobody else), size-bounded, with the rootfs
//! root's and `work/`, `tmp/` and `egress/` the sandbox user's (ADR-0021 decision 1,
//! ADR-0025, ADR-0079 amended 2026-12-04). One `umount` at teardown takes the whole tree with
//! it.

use anyhow::Context as _;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

/// The tmpfs size the guest mounts without `--sandbox-size`: the kernel's own default.
pub const DEFAULT_SIZE: &str = "50%";

/// The tmpfs under the sandbox root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tmpfs {
    /// The mount point, the sandbox root.
    pub root: PathBuf,
    /// The kernel's `size=` value: bytes with an optional `k`, `m` or `g`, or a percentage
    /// of RAM.
    pub size: String,
}

/// `size` is a number with an optional `k`, `m`, `g` or `%` suffix and nothing else: what
/// the kernel takes, and nothing that could carry a second mount option.
#[must_use]
pub fn size_is_valid(size: &str) -> bool {
    let digits = size.trim_end_matches(['k', 'K', 'm', 'M', 'g', 'G', '%']);
    !digits.is_empty()
        && digits.bytes().all(|b| b.is_ascii_digit())
        && size.len() - digits.len() <= 1
}

impl Tmpfs {
    /// The `mount` argument vector. Kept as data so it is testable and reviewable: the
    /// hardening options come after the size, so nothing in the size can undo them.
    ///
    /// # Panics
    /// When the size is not a size (`size_is_valid`); callers validate at the command line.
    #[must_use]
    pub fn mount_args(&self) -> Vec<String> {
        assert!(
            size_is_valid(&self.size),
            "tmpfs size {:?} validated earlier",
            self.size
        );
        vec![
            "-t".into(),
            "tmpfs".into(),
            "-o".into(),
            format!("size={},nosuid,nodev,mode=0711", self.size),
            "tmpfs".into(),
            self.root.display().to_string(),
        ]
    }

    /// Mount the tmpfs. Anything mounted at the root from an earlier attempt is unmounted
    /// first; the mount point is created if missing.
    pub async fn mount(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            size_is_valid(&self.size),
            "sandbox size {:?} is not a size",
            self.size
        );
        tokio::fs::create_dir_all(&self.root)
            .await
            .with_context(|| format!("creating the sandbox root {}", self.root.display()))?;
        if is_mounted(&self.root)? {
            tracing::warn!(root = %self.root.display(), "sandbox root still mounted; unmounting");
            unmount(&self.root).await;
            anyhow::ensure!(
                !is_mounted(&self.root)?,
                "sandbox root {} could not be unmounted",
                self.root.display()
            );
        }
        let out = tokio::process::Command::new("mount")
            .args(self.mount_args())
            .output()
            .await?;
        anyhow::ensure!(
            out.status.success(),
            "mount tmpfs at {} failed: {}",
            self.root.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        );
        Ok(())
    }
}

/// The size of the egress proxy's own tmpfs at `egress/` (ADR-0117 decision 1): the routes, the
/// gateways and the phantom, with room for a claim's routes that carry CAs.
pub const EGRESS_SIZE: &str = "4m";
/// The inodes of that tmpfs: the directory, its three files, and nothing like a flood of empty
/// ones.
pub const EGRESS_INODES: u32 = 64;

/// The egress proxy's own tmpfs at the layout's `egress/` (ADR-0117 decision 1): size- and
/// inode-bounded, `nosuid,nodev,noexec`, mode 0700 and the proxy user's, so nothing the
/// workload writes in the claim's tmpfs takes its space and nothing written there grows past
/// it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressTmpfs {
    /// The mount point, the layout's `egress/`.
    pub dir: PathBuf,
    /// The proxy user's uid and gid, the owner of the mount's root.
    pub owner: (u32, u32),
}

impl EgressTmpfs {
    /// The `mount` argument vector, as data so it is testable.
    #[must_use]
    pub fn mount_args(&self) -> Vec<String> {
        let (uid, gid) = self.owner;
        vec![
            "-t".into(),
            "tmpfs".into(),
            "-o".into(),
            format!(
                "size={EGRESS_SIZE},nr_inodes={EGRESS_INODES},nosuid,nodev,noexec,mode=0700,uid={uid},gid={gid}"
            ),
            "tmpfs".into(),
            self.dir.display().to_string(),
        ]
    }

    /// Mount it over the (empty, freshly prepared) directory.
    ///
    /// # Errors
    /// `mount` failed: the claim does not start, its proxy would have no bounded place for
    /// its files.
    pub async fn mount(&self) -> anyhow::Result<()> {
        let out = tokio::process::Command::new("mount")
            .args(self.mount_args())
            .output()
            .await?;
        anyhow::ensure!(
            out.status.success(),
            "mount the egress proxy's tmpfs at {} failed: {} (ADR-0117 decision 1)",
            self.dir.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        );
        Ok(())
    }
}

/// The egress proxy's mount point under a sandbox root (ADR-0117 decision 2).
#[must_use]
pub fn egress_dir(root: &Path) -> PathBuf {
    root.join("egress")
}

/// Whether `root` is a mount point, read from `/proc/self/mounts`. Not a mount point when
/// there is no such file (not Linux).
pub fn is_mounted(root: &Path) -> anyhow::Result<bool> {
    let mounts = match std::fs::read_to_string("/proc/self/mounts") {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e.into()),
    };
    // The kernel lists the canonical path; a root given through a symlink or `..` is not.
    let root = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    Ok(mounts_contain(&mounts, &root))
}

/// The mount-point field of each line, with the kernel's octal escapes (`\040` for a
/// space) decoded, compared to `root`.
fn mounts_contain(mounts: &str, root: &Path) -> bool {
    let want = root.display().to_string();
    mounts
        .lines()
        .filter_map(|l| l.split_whitespace().nth(1))
        .any(|m| unescape(m) == want)
}

fn unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' {
            let code: String = chars.by_ref().take(3).collect();
            if let Ok(b) = u8::from_str_radix(&code, 8) {
                out.push(b as char);
                continue;
            }
            out.push('\\');
            out.push_str(&code);
        } else {
            out.push(c);
        }
    }
    out
}

/// Unmount `root`, lazily if it is busy. Best effort: failures are logged, the member is
/// about to be destroyed anyway.
pub async fn unmount(root: &Path) {
    for args in [vec![], vec!["-l"]] {
        let out = tokio::process::Command::new("umount")
            .args(&args)
            .arg(root)
            .output()
            .await;
        match out {
            Ok(o) if o.status.success() => return,
            Ok(o) => tracing::warn!(
                root = %root.display(),
                lazy = !args.is_empty(),
                error = %String::from_utf8_lossy(&o.stderr).trim(),
                "umount failed"
            ),
            Err(e) => {
                tracing::warn!(root = %root.display(), error = %e, "umount could not run");
                return;
            }
        }
    }
}

/// The options the sandbox tmpfs is remounted with when its VM is held after a trip
/// (ADR-0079 decision 2): read-only, and nothing on it runs, setuid or not, as a device.
pub const FROZEN_OPTIONS: &str = "remount,ro,nosuid,nodev,noexec";

/// The `mount` argument vector of [`freeze`]: the options, then the mount point. Kept as data
/// so it is testable; the size and mode of the mount stay as they were.
#[must_use]
pub fn freeze_args(root: &Path) -> Vec<String> {
    vec![
        "-o".into(),
        FROZEN_OPTIONS.into(),
        root.display().to_string(),
    ]
}

/// Remount the sandbox tmpfs at `root` read-only, `nosuid,nodev,noexec` (ADR-0079 decision 2,
/// `sandboxfs::freeze`), and check that the kernel says so.
///
/// # Errors
/// The root is not a mount point, `mount` failed, or the mount table does not show the
/// options afterwards: the caller wipes the tree as it would without the hold.
pub async fn freeze(root: &Path) -> anyhow::Result<()> {
    anyhow::ensure!(
        is_mounted(root)?,
        "sandbox root {} is not mounted; nothing to freeze",
        root.display()
    );
    let out = tokio::process::Command::new("mount")
        .args(freeze_args(root))
        .output()
        .await?;
    anyhow::ensure!(
        out.status.success(),
        "remount of {} read-only failed: {}",
        root.display(),
        String::from_utf8_lossy(&out.stderr).trim()
    );
    let mounts = std::fs::read_to_string("/proc/self/mounts")?;
    let canonical = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    anyhow::ensure!(
        options_of(&mounts, &canonical).is_some_and(|o| is_frozen(&o)),
        "sandbox root {} is not read-only and noexec after the remount",
        root.display()
    );
    // The proxy's own tmpfs is a mount of its own: frozen with the rest (ADR-0117 decision 2).
    let egress = egress_dir(root);
    if is_mounted(&egress)? {
        let out = tokio::process::Command::new("mount")
            .args(freeze_args(&egress))
            .output()
            .await?;
        anyhow::ensure!(
            out.status.success(),
            "remount of {} read-only failed: {}",
            egress.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

/// The options field of the last line of `mounts` whose mount point is `root` (the mount on
/// top), escapes decoded as [`is_mounted`] does.
#[must_use]
pub fn options_of(mounts: &str, root: &Path) -> Option<String> {
    let want = root.display().to_string();
    mounts.lines().rev().find_map(|l| {
        let mut fields = l.split_whitespace();
        let point = fields.nth(1)?;
        fields.next()?;
        let options = fields.next()?;
        (unescape(point) == want).then(|| options.to_owned())
    })
}

/// Whether a mount's options say read-only, `nosuid`, `nodev` and `noexec`.
#[must_use]
pub fn is_frozen(options: &str) -> bool {
    let set: Vec<&str> = options.split(',').collect();
    ["ro", "nosuid", "nodev", "noexec"]
        .iter()
        .all(|o| set.contains(o))
}

/// The directories under the sandbox root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layout {
    /// The workload's chroot, root's, mode 0755.
    pub rootfs: PathBuf,
    /// Bound at `/work`, the sandbox user's, mode 0700.
    pub work: PathBuf,
    /// Where layers are staged while they are hashed, root's, mode 0700.
    pub layers: PathBuf,
    /// The egress proxy's files (the routes, the phantom; ADR-0025), the proxy's user's,
    /// mode 0700, outside the jail's mounts: the sandbox user cannot list it when the proxy
    /// runs as a user of its own (ADR-0110 decision 5). The guest mounts [`EgressTmpfs`] over
    /// it before writing them (ADR-0117 decision 1).
    pub egress: PathBuf,
    /// Bound at `/tmp`, the sandbox user's, mode 0700: on the claim's tmpfs, so it shares
    /// the claim's size bound with `/work`, and a held VM freezes it with the rest (ADR-0079
    /// decision 2, amended 2026-12-04). It was `nsjail`'s own `--tmpfsmount`, 4 MiB and
    /// private to the jail's mount namespace.
    pub tmp: PathBuf,
    /// Bound at `/dev/shm`, the sandbox user's, mode 0700 (ADR-0058): POSIX shared memory and
    /// named semaphores, on the claim's tmpfs like [`Self::tmp`], so they share its size bound
    /// and a held VM freezes them with the rest.
    pub shm: PathBuf,
}

/// Every directory of the claim's under the sandbox root: [`prepare`]'s and the planted
/// home. The teardown removes each when there was no mount to take them.
pub const WIPED_DIRS: [&str; 7] = ["work", "layers", "rootfs", "egress", "tmp", "shm", HOME_DIR];

/// Create the layout under `root` for the sandbox user `uid`:`gid`, the egress proxy running
/// as the same user (a claim whose guest predates ADR-0110's split, and the tests).
pub fn prepare(root: &Path, uid: u32, gid: u32) -> anyhow::Result<Layout> {
    prepare_split(root, (uid, gid), (uid, gid))
}

/// Who owns each of the layout's directories that is not root's (ADR-0021, ADR-0110 decision
/// 5): `work/`, `tmp/` and `shm/` (ADR-0058) the sandbox user, `egress/` the proxy's user.
#[must_use]
pub fn owners(sandbox: (u32, u32), proxy: (u32, u32)) -> [(&'static str, (u32, u32)); 4] {
    [
        ("work", sandbox),
        ("tmp", sandbox),
        ("shm", sandbox),
        ("egress", proxy),
    ]
}

/// Create the layout under `root` for the sandbox user `sandbox` (uid, gid) and the egress
/// proxy's user `proxy` ([`owners`]): the proxy's files are then out of the sandbox user's
/// reach, the directory mode 0700 and someone else's.
pub fn prepare_split(
    root: &Path,
    sandbox: (u32, u32),
    proxy: (u32, u32),
) -> anyhow::Result<Layout> {
    let layout = Layout {
        rootfs: root.join("rootfs"),
        work: root.join("work"),
        layers: root.join("layers"),
        egress: root.join("egress"),
        tmp: root.join("tmp"),
        shm: root.join("shm"),
    };
    for (dir, mode) in [
        (&layout.rootfs, 0o755),
        (&layout.work, 0o700),
        (&layout.layers, 0o700),
        (&layout.egress, 0o700),
        (&layout.tmp, 0o700),
        (&layout.shm, 0o700),
    ] {
        std::fs::create_dir_all(dir)?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode))?;
    }
    for (name, (uid, gid)) in owners(sandbox, proxy) {
        std::os::unix::fs::chown(root.join(name), Some(uid), Some(gid))?;
    }
    Ok(layout)
}

/// The name of the planted home under the sandbox root, beside `work/` and never inside it.
pub const HOME_DIR: &str = "home";

/// Prepare the jail's home under `root` (ADR-0069 decision 2, amended 2026-12-04: in every
/// mode, with no file under `off`): a fresh
/// directory `home/`, the sandbox user's, mode 0700, with each of `files` (a path relative to
/// the home, and its content) written mode 0600 under parent directories of mode 0700, all
/// the sandbox user's. The jail gets it bound at its home in place of a tmpfs. It is on the
/// claim's tmpfs, so it goes with the claim; unlike the tmpfs home it lasts across restarts of
/// the workload within the claim.
///
/// Armed, it is called before anything runs as the sandbox user. Unarmed, it is called once
/// the egress proxy (a process of the sandbox uid) is running, with no file to plant: the
/// sandbox root is root's, mode 0711, so the proxy cannot put a link at `home/`, and the
/// directory is root's until its last step hands it over. Either way a home that already
/// exists, link or not, is an error, never followed.
///
/// # Errors
/// The home already exists (a claim's tmpfs is fresh, so something is wrong), a path that is
/// absolute, empty or leaves the home, or any filesystem failure: the tripwire is not armed.
/// No error names a file or a content.
pub fn plant_home(
    root: &Path,
    uid: u32,
    gid: u32,
    files: &[(&str, &[u8])],
) -> anyhow::Result<PathBuf> {
    use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
    use std::path::Component;

    let home = root.join(HOME_DIR);
    let own = |path: &Path| std::os::unix::fs::chown(path, Some(uid), Some(gid));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&home)
        .context("creating the planted home (ADR-0069 decision 2)")?;
    std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o700))?;
    own(&home)?;
    for (relative, content) in files {
        let relative = Path::new(relative);
        let inside = relative.file_name().is_some()
            && relative
                .components()
                .all(|c| matches!(c, Component::Normal(_)));
        anyhow::ensure!(
            inside,
            "a file to plant is not a path inside the home (ADR-0069 decision 2)"
        );
        let mut dir = home.clone();
        if let Some(parent) = relative.parent() {
            for part in parent.components() {
                dir.push(part);
                match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
                    Ok(()) => {
                        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
                        own(&dir)?;
                    }
                    // A directory two planted files share.
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && dir.is_dir() => {}
                    Err(_) => anyhow::bail!("a directory of the planted home could not be made"),
                }
            }
        }
        let path = home.join(relative);
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .map_err(|_| anyhow::anyhow!("a file of the planted home could not be made"))?;
        std::io::Write::write_all(&mut file, content)
            .map_err(|_| anyhow::anyhow!("a file of the planted home could not be written"))?;
        drop(file);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        own(&path)?;
    }
    Ok(home)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::MetadataExt;

    use super::*;

    #[test]
    fn the_tmpfs_is_mounted_nosuid_nodev_traverse_only_and_size_bounded() {
        let t = Tmpfs {
            root: "/mnt/sandbox".into(),
            size: "4g".into(),
        };
        assert_eq!(
            t.mount_args(),
            [
                "-t",
                "tmpfs",
                "-o",
                "size=4g,nosuid,nodev,mode=0711",
                "tmpfs",
                "/mnt/sandbox"
            ],
            "ADR-0021 decision 1 (amended): root's, traversable by the sandbox user on its way \
             to the egress files the proxy reads, listable by nobody else"
        );
    }

    #[test]
    fn the_egress_tmpfs_is_the_proxy_user_s_bounded_in_size_and_inodes_and_runs_nothing() {
        let t = EgressTmpfs {
            dir: egress_dir(Path::new("/mnt/sandbox")),
            owner: (1235, 1235),
        };
        assert_eq!(
            t.mount_args(),
            [
                "-t",
                "tmpfs",
                "-o",
                "size=4m,nr_inodes=64,nosuid,nodev,noexec,mode=0700,uid=1235,gid=1235",
                "tmpfs",
                "/mnt/sandbox/egress"
            ],
            "ADR-0117 decision 1: 4 MiB and 64 inodes of its own, the proxy user's, 0700"
        );
        assert!(size_is_valid(EGRESS_SIZE));
    }

    #[test]
    fn a_size_is_a_number_with_one_unit_and_nothing_that_smuggles_an_option() {
        for ok in ["50%", "4g", "512m", "1048576", "2G", "100k"] {
            assert!(size_is_valid(ok), "{ok}");
        }
        for bad in [
            "",
            "g",
            "4g,suid",
            "4g mode=0777",
            "50%%",
            "4gb",
            "-1",
            "4.5g",
        ] {
            assert!(!size_is_valid(bad), "{bad}");
        }
    }

    #[test]
    fn the_layout_gives_the_workload_its_work_dir_only() {
        let root = mediatore_testkit::tempdir();
        let me = std::fs::metadata(&root).unwrap();
        let (uid, gid) = (me.uid(), me.gid());
        let l = prepare(&root, uid, gid).unwrap();
        assert_eq!(l.rootfs, root.join("rootfs"));
        assert_eq!(l.work, root.join("work"));
        assert_eq!(l.layers, root.join("layers"));
        assert_eq!(l.egress, root.join("egress"));
        assert_eq!(l.tmp, root.join("tmp"));
        assert_eq!(l.shm, root.join("shm"));
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode(&l.rootfs), 0o755);
        assert_eq!(mode(&l.work), 0o700);
        assert_eq!(mode(&l.layers), 0o700);
        assert_eq!(mode(&l.egress), 0o700);
        assert_eq!(mode(&l.tmp), 0o700);
        assert_eq!(mode(&l.shm), 0o700);
        let work = std::fs::metadata(&l.work).unwrap();
        assert_eq!((work.uid(), work.gid()), (uid, gid));
        let tmp = std::fs::metadata(&l.tmp).unwrap();
        assert_eq!(
            (tmp.uid(), tmp.gid()),
            (uid, gid),
            "the jail's /tmp is the sandbox user's, on the claim's tmpfs (ADR-0079, amended 2026-12-04)"
        );
        let shm = std::fs::metadata(&l.shm).unwrap();
        assert_eq!(
            (shm.uid(), shm.gid()),
            (uid, gid),
            "the jail's /dev/shm is the sandbox user's, on the claim's tmpfs (ADR-0058)"
        );
        let egress = std::fs::metadata(&l.egress).unwrap();
        assert_eq!(
            (egress.uid(), egress.gid()),
            (uid, gid),
            "one user: the proxy runs as the sandbox user and reads its files there (ADR-0025)"
        );
        // Idempotent: a second call keeps the tree.
        std::fs::write(l.work.join("kept"), b"x").unwrap();
        prepare(&root, uid, gid).unwrap();
        assert!(l.work.join("kept").exists());
    }

    #[test]
    fn the_proxy_s_directory_is_its_own_user_s_and_the_workload_s_are_the_sandbox_user_s() {
        // ADR-0110 decision 5: the sandbox user is given work/, tmp/ and shm/ (ADR-0058), never
        // egress/.
        let plan = owners((1001, 1001), (1002, 1003));
        assert_eq!(
            plan,
            [
                ("work", (1001, 1001)),
                ("tmp", (1001, 1001)),
                ("shm", (1001, 1001)),
                ("egress", (1002, 1003))
            ]
        );
        // Not root here, so a chown to another uid is refused: the plan is what is proven,
        // and the root test below proves the tree.
    }

    #[tokio::test]
    #[ignore = "needs root to chown to other uids: run by make jail-live-test"]
    async fn the_split_layout_gives_egress_to_the_proxy_user_alone() {
        use std::os::unix::fs::MetadataExt as _;
        assert_eq!(
            std::fs::metadata("/proc/self").unwrap().uid(),
            0,
            "this test chowns to other uids: it needs root"
        );
        let root = mediatore_testkit::tempdir();
        let l = prepare_split(&root, (64_001, 64_001), (64_002, 64_003)).unwrap();
        let owner = |p: &Path| {
            let m = std::fs::metadata(p).unwrap();
            (m.uid(), m.gid(), m.permissions().mode() & 0o7777)
        };
        assert_eq!(owner(&l.work), (64_001, 64_001, 0o700));
        assert_eq!(owner(&l.tmp), (64_001, 64_001, 0o700));
        assert_eq!(owner(&l.shm), (64_001, 64_001, 0o700));
        assert_eq!(owner(&l.egress), (64_002, 64_003, 0o700));
        assert_eq!(owner(&l.rootfs), (0, 0, 0o755));
        assert_eq!(owner(&l.layers), (0, 0, 0o700));
    }

    #[test]
    fn every_directory_the_layout_or_the_planted_home_makes_is_wiped_at_teardown() {
        // A directory of the claim's left out of the wipe outlives the claim when there was no
        // mount to take it: the jail's /tmp is one since it moved onto the claim's tmpfs.
        let root = mediatore_testkit::tempdir();
        let me = std::fs::metadata(&root).unwrap();
        let l = prepare(&root, me.uid(), me.gid()).unwrap();
        for dir in [&l.rootfs, &l.work, &l.layers, &l.egress, &l.tmp, &l.shm] {
            let name = dir.file_name().unwrap().to_str().unwrap();
            assert!(WIPED_DIRS.contains(&name), "{name} is not wiped");
        }
        assert!(WIPED_DIRS.contains(&HOME_DIR));
        let made: Vec<String> = std::fs::read_dir(&root)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(
            made.len(),
            WIPED_DIRS.len() - 1,
            "only the home is not made by prepare: {made:?}"
        );
    }

    #[test]
    fn an_unarmed_home_is_made_as_a_planted_one_is_and_left_empty() {
        // ADR-0069 decision 2, amended 2026-12-04: under `off` the jail's home is the same
        // directory on the claim's tmpfs, the sandbox user's, mode 0700, with nothing in it.
        let root = mediatore_testkit::tempdir();
        let me = std::fs::metadata(&root).unwrap();
        let (uid, gid) = (me.uid(), me.gid());
        prepare(&root, uid, gid).unwrap();
        let home = plant_home(&root, uid, gid, &[]).unwrap();
        assert_eq!(home, root.join(HOME_DIR));
        let stat = std::fs::symlink_metadata(&home).unwrap();
        assert!(stat.is_dir());
        assert_eq!(stat.permissions().mode() & 0o7777, 0o700);
        assert_eq!((stat.uid(), stat.gid()), (uid, gid));
        assert_eq!(
            std::fs::read_dir(&home).unwrap().count(),
            0,
            "no bait under off"
        );
        assert!(
            plant_home(&root, uid, gid, &[]).is_err(),
            "never laid over an existing home"
        );
    }

    #[test]
    fn the_planted_home_is_the_sandbox_users_0700_with_its_files_0600_and_never_under_work() {
        // ADR-0069 decision 2 and the plan's D11.
        let root = mediatore_testkit::tempdir();
        let me = std::fs::metadata(&root).unwrap();
        let (uid, gid) = (me.uid(), me.gid());
        let layout = prepare(&root, uid, gid).unwrap();
        let home = plant_home(
            &root,
            uid,
            gid,
            &[
                (".aws/credentials", b"one".as_slice()),
                (".aws/config", b"two".as_slice()),
                (".config/gh/hosts.yml", b"three".as_slice()),
                (".netrc", b"four".as_slice()),
            ],
        )
        .unwrap();
        assert_eq!(home, root.join("home"));
        assert!(!home.starts_with(&layout.work), "never under the work dir");
        let stat = |p: &Path| {
            let m = std::fs::metadata(p).unwrap();
            (m.permissions().mode() & 0o7777, m.uid(), m.gid())
        };
        for dir in [
            home.clone(),
            home.join(".aws"),
            home.join(".config"),
            home.join(".config/gh"),
        ] {
            assert_eq!(stat(&dir), (0o700, uid, gid));
        }
        for (file, content) in [
            (".aws/credentials", "one"),
            (".aws/config", "two"),
            (".config/gh/hosts.yml", "three"),
            (".netrc", "four"),
        ] {
            assert_eq!(stat(&home.join(file)), (0o600, uid, gid));
            assert_eq!(std::fs::read_to_string(home.join(file)).unwrap(), content);
        }
        // A second claim's home is never laid over a first: the tmpfs is fresh per claim.
        assert!(plant_home(&root, uid, gid, &[]).is_err());
    }

    #[test]
    fn a_file_to_plant_that_leaves_the_home_is_refused_and_named_in_no_error() {
        for bad in ["/etc/passwd", "../work/x", "a/../../x", "", ".", "a/.."] {
            let root = mediatore_testkit::tempdir();
            let me = std::fs::metadata(&root).unwrap();
            let err = plant_home(
                &root,
                me.uid(),
                me.gid(),
                &[(bad, b"secret-content".as_slice())],
            )
            .unwrap_err();
            let text = format!("{err:#}");
            assert!(
                text.contains("not a path inside the home"),
                "refused for another reason"
            );
            assert!(!text.contains("secret-content"));
            assert!(!root.join("work").exists() && !root.join("x").exists());
        }
    }

    #[test]
    fn a_mount_point_is_found_by_its_decoded_path() {
        let mounts = "tmpfs /run tmpfs rw,nosuid 0 0\ntmpfs /mnt/sand\\040box tmpfs rw 0 0\ntmpfs /mnt/sandbox tmpfs rw,nosuid,nodev,mode=700 0 0\n";
        assert!(mounts_contain(mounts, Path::new("/mnt/sandbox")));
        assert!(mounts_contain(mounts, Path::new("/mnt/sand box")));
        assert!(!mounts_contain(mounts, Path::new("/mnt")));
        assert!(!mounts_contain(mounts, Path::new("/mnt/sandbox/rootfs")));
    }

    #[test]
    fn freezing_remounts_the_root_read_only_noexec_and_reads_the_top_mount_back() {
        // ADR-0079 decision 2: the options after `remount`, then the root, nothing else.
        assert_eq!(
            freeze_args(Path::new("/var/lib/mediatore/sandbox")),
            [
                "-o",
                "remount,ro,nosuid,nodev,noexec",
                "/var/lib/mediatore/sandbox"
            ]
        );
        let mounts = "tmpfs /mnt/sandbox tmpfs rw,nosuid,nodev,size=1024k,mode=711 0 0\n\
                      tmpfs /mnt/sandbox tmpfs ro,nosuid,nodev,noexec,size=1024k,mode=711 0 0\n\
                      tmpfs /mnt/other tmpfs ro,nosuid,nodev,noexec 0 0\n";
        let top = options_of(mounts, Path::new("/mnt/sandbox")).expect("mounted");
        assert!(is_frozen(&top), "the mount on top is the one that counts");
        let first = "tmpfs /mnt/sandbox tmpfs rw,nosuid,nodev,size=1024k,mode=711 0 0\n";
        assert!(!is_frozen(
            &options_of(first, Path::new("/mnt/sandbox")).unwrap()
        ));
        assert_eq!(options_of(mounts, Path::new("/mnt")), None);
        // Each of the four is needed; a word that only contains one is not it.
        for missing in [
            "rw,nosuid,nodev,noexec",
            "ro,nodev,noexec",
            "ro,nosuid,noexec",
            "ro,nosuid,nodev",
            "ro,nosuid,nodev,noexecx",
        ] {
            assert!(!is_frozen(missing), "{missing}");
        }
    }

    /// Mounts the tmpfs for real and reads the options back from the kernel. Set
    /// `MEDIATORE_SUDO` to a command that runs `mount` and `umount` as root (`sudo`); the
    /// test fails, never skips, without it.
    #[tokio::test]
    #[ignore = "needs root for mount: MEDIATORE_SUDO=sudo"]
    async fn the_tmpfs_mounts_with_the_options_pinned() {
        let sudo = std::env::var("MEDIATORE_SUDO").unwrap_or_else(|_| {
            panic!("set MEDIATORE_SUDO to a command that runs mount as root, e.g. sudo")
        });
        let root = std::fs::canonicalize(mediatore_testkit::tempdir()).unwrap();
        let t = Tmpfs {
            root: root.clone(),
            size: "16m".into(),
        };
        let out = tokio::process::Command::new(&sudo)
            .arg("mount")
            .args(t.mount_args())
            .output()
            .await
            .expect("run mount");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let mounts = std::fs::read_to_string("/proc/self/mounts").unwrap();
        let line = mounts
            .lines()
            .find(|l| l.split_whitespace().nth(1) == Some(root.to_str().unwrap()))
            .expect("the mount is listed");
        let opts = line.split_whitespace().nth(3).unwrap();
        assert!(is_mounted(&root).unwrap());
        for want in ["nosuid", "nodev", "size=16384k", "mode=711"] {
            assert!(opts.split(',').any(|o| o == want), "{want} in {opts}");
        }
        let out = tokio::process::Command::new(&sudo)
            .args(["umount", root.to_str().unwrap()])
            .output()
            .await
            .expect("run umount");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!is_mounted(&root).unwrap());
    }
}
