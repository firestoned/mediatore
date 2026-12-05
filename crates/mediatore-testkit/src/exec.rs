// Copyright (c) 2026 Erick Bourgeois, mediatore
// SPDX-License-Identifier: Apache-2.0

//! Executables a test writes and then runs, written so that running them never fails with
//! `ETXTBSY` ("Text file busy").
//!
//! The race: a test writes a script with `std::fs::write` while another test in the same
//! process spawns a child. The fork copies every open descriptor, the script's write
//! descriptor included, and the child holds it until its own `exec` closes it
//! (`O_CLOEXEC`). An `exec` of the script inside that window fails with `ETXTBSY`. Writing to
//! a temporary name and renaming does not help: the renamed inode is the one the child holds
//! open. What helps is never holding the descriptor in this process at all: the file is
//! written by a short-lived child (`sh -c 'cat > ...'` fed through a pipe, or `cp`), so no
//! fork of this process can inherit a write descriptor to it.

use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Stdio};

/// Write `content` to `path` with `mode`, through a child process, so that this process never
/// holds the file open for writing (see the module documentation).
///
/// # Panics
/// When the child cannot be run or fails; this is test scaffolding.
pub fn write_executable(path: &Path, content: &[u8], mode: u32) {
    let mut child = Command::new("sh")
        .arg("-c")
        .arg(r#"cat > "$1" && chmod "$2" "$1""#)
        .arg("sh")
        .arg(path)
        .arg(format!("{mode:o}"))
        .stdin(Stdio::piped())
        .spawn()
        .expect("spawn sh to write the executable");
    child
        .stdin
        .take()
        .expect("the child's stdin")
        .write_all(content)
        .expect("feed the executable to the child");
    let status = child.wait().expect("wait for the child");
    assert!(
        status.success(),
        "writing {} failed: {status}",
        path.display()
    );
}

/// Copy `from` to `to` with `mode`, through `cp`, for the same reason as [`write_executable`].
///
/// # Panics
/// When `cp` cannot be run or fails; this is test scaffolding.
pub fn copy_executable(from: &Path, to: &Path, mode: u32) {
    let status = Command::new("cp")
        .arg(from)
        .arg(to)
        .status()
        .expect("spawn cp");
    assert!(
        status.success(),
        "copying {} to {} failed: {status}",
        from.display(),
        to.display()
    );
    std::fs::set_permissions(to, std::os::unix::fs::PermissionsExt::from_mode(mode))
        .expect("chmod the copy");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_written_script_runs_and_has_its_mode() {
        let dir = crate::tempdir();
        let path = dir.join("tool");
        write_executable(&path, b"#!/bin/sh\necho ran \"$1\"\n", 0o755);
        let out = Command::new(&path).arg("x").output().unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stdout), "ran x\n");
        let mode = std::os::unix::fs::PermissionsExt::mode(
            &std::fs::metadata(&path).unwrap().permissions(),
        );
        assert_eq!(mode & 0o777, 0o755);
        let copy = dir.join("copy");
        copy_executable(&path, &copy, 0o711);
        let mode = std::os::unix::fs::PermissionsExt::mode(
            &std::fs::metadata(&copy).unwrap().permissions(),
        );
        assert_eq!(mode & 0o777, 0o711);
        assert_eq!(std::fs::read(&copy).unwrap(), std::fs::read(&path).unwrap());
    }
}
