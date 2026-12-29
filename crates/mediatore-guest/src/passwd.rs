// Copyright (c) 2026 Erick Bourgeois, mediatore
// SPDX-License-Identifier: Apache-2.0

//! The jail's user named in the workload's own rootfs (ADR-0118).
//!
//! The image's `/etc/passwd` and `/etc/group` know nothing of the sandbox uid the guest
//! allocates per claim, so a program that looks up its own user (`getpwuid`) fails in the jail.
//! After the pull, the guest appends one line to each, `sandbox` for that uid and gid, unless the
//! image already lists the id. The guest is root and the image chose what is at those paths: it
//! writes only a regular file inside the rootfs, never through a link.

use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

/// The jail user's name in the rootfs: fixed, never the VM's `sb-` username (ADR-0118
/// decision 1).
pub const JAIL_USER_NAME: &str = "sandbox";

/// The shell field of the entry: one the workload can already run, so it grants nothing.
pub const JAIL_USER_SHELL: &str = "/bin/sh";

/// The largest `passwd` or `group` the guest reads (ADR-0118 decision 3).
pub const MAX_FILE_BYTES: u64 = 1 << 20;

/// What became of one file's entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Entry {
    /// The guest appended the line.
    Added,
    /// The image already listed the id; the file is unchanged.
    Present,
}

/// What became of both files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Named {
    /// `/etc/passwd`.
    pub passwd: Entry,
    /// `/etc/group`.
    pub group: Entry,
}

/// Name `uid` and `gid` in `rootfs`'s `/etc/passwd` and `/etc/group`, with `home` as the
/// home directory.
///
/// # Errors
///
/// When `etc` is not a directory, a file is not a regular file or is a link, a file is over
/// [`MAX_FILE_BYTES`], or the I/O fails. Nothing outside `rootfs` is read or written in any
/// case; the caller logs the error and runs the claim without the entry.
pub fn name_jail_user(rootfs: &Path, uid: u32, gid: u32, home: &str) -> io::Result<Named> {
    let etc = rootfs.join("etc");
    match fs::symlink_metadata(&etc) {
        Ok(meta) if meta.file_type().is_dir() => {}
        Ok(_) => return Err(refused("the image's /etc is not a directory")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            fs::create_dir(&etc)?;
            fs::set_permissions(&etc, fs::Permissions::from_mode(0o755))?;
        }
        Err(e) => return Err(e),
    }
    let passwd = add_line(
        &etc.join("passwd"),
        uid,
        &format!("{JAIL_USER_NAME}:x:{uid}:{gid}:mediatore sandbox:{home}:{JAIL_USER_SHELL}"),
    )?;
    let group = add_line(
        &etc.join("group"),
        gid,
        &format!("{JAIL_USER_NAME}:x:{gid}:"),
    )?;
    Ok(Named { passwd, group })
}

fn refused(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what.to_owned())
}

/// Append `line` to the `passwd`-shaped file at `path` unless a line's third field is `id`.
fn add_line(path: &Path, id: u32, line: &str) -> io::Result<Entry> {
    // Looked at without following a link first: only a regular file is opened, so a device or
    // a FIFO the image left here is never opened by root.
    let exists = match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_file() => {
            if meta.len() > MAX_FILE_BYTES {
                return Err(refused("the image's file is over the size the guest reads"));
            }
            true
        }
        Ok(_) => return Err(refused("the image's file is not a regular file")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
        Err(e) => return Err(e),
    };
    let mut options = OpenOptions::new();
    options
        .read(true)
        .append(true)
        .custom_flags(libc::O_NOFOLLOW);
    if !exists {
        options.create_new(true).mode(0o644);
    }
    let mut file = options.open(path)?;
    let mut text = Vec::new();
    // Bounded even if the file grew since the check.
    (&mut file)
        .take(MAX_FILE_BYTES + 1)
        .read_to_end(&mut text)?;
    if u64::try_from(text.len()).unwrap_or(u64::MAX) > MAX_FILE_BYTES {
        return Err(refused("the image's file is over the size the guest reads"));
    }
    let wanted = id.to_string();
    let listed = text
        .split(|b| *b == b'\n')
        .any(|l| l.split(|b| *b == b':').nth(2) == Some(wanted.as_bytes()));
    if listed {
        return Ok(Entry::Present);
    }
    let mut out = Vec::with_capacity(line.len() + 2);
    if text.last().is_some_and(|b| *b != b'\n') {
        out.push(b'\n');
    }
    out.extend_from_slice(line.as_bytes());
    out.push(b'\n');
    file.write_all(&out)?;
    file.sync_all()?;
    Ok(Entry::Added)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt, symlink};

    const HOME: &str = "/home/sandbox";

    fn rootfs() -> mediatore_testkit::tempfile::TempDir {
        mediatore_testkit::tempfile::tempdir().expect("a temporary rootfs")
    }

    fn write(path: &Path, text: &str) {
        fs::create_dir_all(path.parent().expect("a parent")).expect("mkdir");
        fs::write(path, text).expect("write");
    }

    fn read(path: &Path) -> String {
        fs::read_to_string(path).expect("read")
    }

    #[test]
    fn the_entries_are_appended_after_the_images_own_lines() {
        let r = rootfs();
        write(
            &r.path().join("etc/passwd"),
            "root:x:0:0:root:/root:/bin/bash\n",
        );
        write(&r.path().join("etc/group"), "root:x:0:");
        let named = name_jail_user(r.path(), 101, 989, HOME).expect("named");
        assert_eq!(
            named,
            Named {
                passwd: Entry::Added,
                group: Entry::Added
            }
        );
        assert_eq!(
            read(&r.path().join("etc/passwd")),
            "root:x:0:0:root:/root:/bin/bash\nsandbox:x:101:989:mediatore sandbox:/home/sandbox:/bin/sh\n"
        );
        // A file without a final newline gets one before the line, never a joined line.
        assert_eq!(
            read(&r.path().join("etc/group")),
            "root:x:0:\nsandbox:x:989:\n"
        );
    }

    #[test]
    fn an_entry_the_image_has_for_the_id_is_kept_byte_for_byte() {
        let r = rootfs();
        let passwd = "postgres:x:101:101:PostgreSQL:/var/lib/postgresql:/bin/bash\n";
        let group = "staff:x:989:postgres\n";
        write(&r.path().join("etc/passwd"), passwd);
        write(&r.path().join("etc/group"), group);
        let named = name_jail_user(r.path(), 101, 989, HOME).expect("named");
        assert_eq!(
            named,
            Named {
                passwd: Entry::Present,
                group: Entry::Present
            }
        );
        assert_eq!(read(&r.path().join("etc/passwd")), passwd);
        assert_eq!(read(&r.path().join("etc/group")), group);
    }

    #[test]
    fn an_image_without_etc_gets_it_with_both_files_and_their_modes() {
        let r = rootfs();
        let named = name_jail_user(r.path(), 101, 989, HOME).expect("named");
        assert_eq!(
            named,
            Named {
                passwd: Entry::Added,
                group: Entry::Added
            }
        );
        let mode = |p: &str| fs::metadata(r.path().join(p)).expect("stat").mode() & 0o777;
        assert_eq!(mode("etc"), 0o755);
        assert_eq!(mode("etc/passwd"), 0o644);
        assert_eq!(mode("etc/group"), 0o644);
        assert_eq!(
            read(&r.path().join("etc/passwd")),
            "sandbox:x:101:989:mediatore sandbox:/home/sandbox:/bin/sh\n"
        );
    }

    #[test]
    fn a_symlinked_passwd_is_refused_and_its_target_is_untouched() {
        let r = rootfs();
        let outside = mediatore_testkit::tempfile::tempdir().expect("outside");
        let target = outside.path().join("shadow");
        write(&target, "secret\n");
        fs::create_dir_all(r.path().join("etc")).expect("etc");
        symlink(&target, r.path().join("etc/passwd")).expect("symlink");
        assert!(name_jail_user(r.path(), 101, 989, HOME).is_err());
        assert_eq!(read(&target), "secret\n");
    }

    #[test]
    fn a_symlinked_etc_is_refused_and_nothing_is_written_through_it() {
        let r = rootfs();
        let outside = mediatore_testkit::tempfile::tempdir().expect("outside");
        write(&outside.path().join("passwd"), "root:x:0:0::/:/bin/sh\n");
        symlink(outside.path(), r.path().join("etc")).expect("symlink");
        assert!(name_jail_user(r.path(), 101, 989, HOME).is_err());
        assert_eq!(
            read(&outside.path().join("passwd")),
            "root:x:0:0::/:/bin/sh\n"
        );
        assert!(!outside.path().join("group").exists());
    }

    #[test]
    fn a_directory_in_place_of_the_file_is_refused() {
        let r = rootfs();
        fs::create_dir_all(r.path().join("etc/passwd")).expect("a directory named passwd");
        assert!(name_jail_user(r.path(), 101, 989, HOME).is_err());
    }

    #[test]
    fn a_file_over_the_cap_is_not_read() {
        let r = rootfs();
        write(&r.path().join("etc/group"), "root:x:0:\n");
        let big = r.path().join("etc/passwd");
        write(&big, "root:x:0:0::/:/bin/sh\n");
        OpenOptions::new()
            .write(true)
            .open(&big)
            .and_then(|f| f.set_len(MAX_FILE_BYTES + 1))
            .expect("grow");
        assert!(name_jail_user(r.path(), 101, 989, HOME).is_err());
        assert_eq!(fs::metadata(&big).expect("stat").len(), MAX_FILE_BYTES + 1);
    }
}
