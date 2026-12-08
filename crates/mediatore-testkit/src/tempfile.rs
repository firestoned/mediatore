// Copyright (c) 2026 Erick Bourgeois, mediatore (the changes to the copy)
// SPDX-License-Identifier: Apache-2.0 AND MIT
//
// Copied from tempfile 3.27.0 (MIT OR Apache-2.0, taken under MIT), src/lib.rs, src/util.rs,
// src/error.rs, src/dir/mod.rs, src/dir/imp/unix.rs, src/file/mod.rs and
// src/file/imp/unix.rs, under ADR-0090.
// Copyright (c) 2015 Steven Allen.
//
// Permission is hereby granted, free of charge, to any person obtaining a copy of this
// software and associated documentation files (the "Software"), to deal in the Software
// without restriction, including without limitation the rights to use, copy, modify, merge,
// publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons
// to whom the Software is furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all copies or
// substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED,
// INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR
// PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE
// FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR
// OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
// DEALINGS IN THE SOFTWARE.
//
// Trimmed to what the workspace calls: `tempdir`, `Builder::new().prefix(..).tempdir()`,
// `TempDir::{path, keep, close}` and `NamedTempFile::{new, path}`. The random part of a name
// comes from aws-lc-rs (already a dependency of this crate) where upstream used fastrand, so
// the copy adds no dependency; the temp-dir override, suffixes, permissions, `append`,
// `persist`, the unnamed and spooled files are not copied. A directory is made at mode 0700
// where upstream took the process default, since tests keep keys in them. Unix only, like
// every test here.

//! Uniquely named temporary directories and files for tests, removed on drop: never a
//! predictable path under the shared temp directory.

use std::ffi::{OsStr, OsString};
use std::fs::{File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};

/// How many names are tried before giving up, as upstream.
const NUM_RETRIES: u32 = 65536;
/// Random characters in a name, as upstream.
const NUM_RAND_CHARS: usize = 6;

/// A new temporary directory under the system's temp directory, removed on drop.
///
/// # Errors
///
/// The directory could not be created.
pub fn tempdir() -> io::Result<TempDir> {
    Builder::new().tempdir()
}

/// Names and creates a temporary directory or file.
#[derive(Debug)]
pub struct Builder<'a> {
    prefix: &'a OsStr,
}

impl Default for Builder<'_> {
    fn default() -> Self {
        Self {
            prefix: OsStr::new(".tmp"),
        }
    }
}

impl<'a> Builder<'a> {
    /// A builder with upstream's defaults: the prefix `.tmp`, six random characters.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The name starts with `prefix`.
    pub fn prefix<S: AsRef<OsStr> + ?Sized>(&mut self, prefix: &'a S) -> &mut Self {
        self.prefix = prefix.as_ref();
        self
    }

    /// Create the directory.
    ///
    /// # Errors
    ///
    /// The directory could not be created.
    pub fn tempdir(&self) -> io::Result<TempDir> {
        create_helper(&temp_base(), self.prefix, |path| create_dir(&path))
    }

    fn tempfile(&self) -> io::Result<NamedTempFile> {
        create_helper(&temp_base(), self.prefix, |path| {
            use std::os::unix::fs::OpenOptionsExt as _;
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
                .with_err_path(&path)?;
            Ok(NamedTempFile { path, _file: file })
        })
    }
}

/// A directory removed, with what it holds, when this is dropped.
pub struct TempDir {
    path: PathBuf,
    disable_cleanup: bool,
}

impl TempDir {
    /// Its path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Keep the directory: it is not removed, and its path is returned.
    #[must_use]
    pub fn keep(mut self) -> PathBuf {
        self.disable_cleanup = true;
        std::mem::take(&mut self.path)
    }

    /// Remove the directory now, reporting a failure the drop would ignore.
    ///
    /// # Errors
    ///
    /// The directory or something in it could not be removed.
    pub fn close(mut self) -> io::Result<()> {
        let result = std::fs::remove_dir_all(&self.path).with_err_path(&self.path);
        // Removed (or failed and reported): the drop must not try again.
        self.disable_cleanup = true;
        result
    }
}

impl AsRef<Path> for TempDir {
    fn as_ref(&self) -> &Path {
        self.path()
    }
}

impl std::fmt::Debug for TempDir {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TempDir")
            .field("path", &self.path())
            .finish()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        if !self.disable_cleanup {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }
}

/// A file removed when this is dropped.
#[derive(Debug)]
pub struct NamedTempFile {
    path: PathBuf,
    _file: File,
}

impl NamedTempFile {
    /// A new empty file under the system's temp directory, mode 0600.
    ///
    /// # Errors
    ///
    /// The file could not be created.
    pub fn new() -> io::Result<Self> {
        Builder::new().tempfile()
    }

    /// Its path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for NamedTempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// The system's temp directory, which every name is made under.
///
/// It is shared and may be set by `TMPDIR`, which is what Semgrep's
/// `rust.lang.security.temp-dir.temp-dir` warns of. Nothing here trusts a path in it: the
/// name is random from the system's generator, it is created exclusively (an existing name is
/// retried, never reused, and a symbolic link planted at it is not followed), and what is made
/// is private (a directory 0700, a file 0600). Tests only: this crate is never in a shipped
/// binary.
fn temp_base() -> PathBuf {
    std::env::temp_dir() // nosemgrep: rust.lang.security.temp-dir.temp-dir
}

/// Create a directory at `path`, as upstream's `dir::imp::unix::create`, but at mode 0700
/// (before the umask) rather than the process default: only its owner may list or enter it.
fn create_dir(path: &Path) -> io::Result<TempDir> {
    use std::os::unix::fs::DirBuilderExt as _;
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(path)
        .with_err_path(path)
        .map(|()| TempDir {
            path: path.to_path_buf(),
            disable_cleanup: false,
        })
}

/// `prefix` and [`NUM_RAND_CHARS`] random ASCII letters and digits.
fn tmpname(prefix: &OsStr) -> io::Result<OsString> {
    use aws_lc_rs::rand::{SecureRandom as _, SystemRandom};
    const ALPHANUMERIC: &[u8; 62] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let rng = SystemRandom::new();
    let mut name = prefix.to_os_string();
    let mut picked = 0;
    while picked < NUM_RAND_CHARS {
        let mut byte = [0_u8; 1];
        rng.fill(&mut byte)
            .map_err(|_| io::Error::other("the system random source failed"))?;
        // 248 is 4 * 62: anything above would favour the first characters.
        if byte[0] < 248 {
            let c = ALPHANUMERIC[usize::from(byte[0] % 62)];
            name.push(char::from(c).encode_utf8(&mut [0; 4]));
            picked += 1;
        }
    }
    Ok(name)
}

/// Try random names under `base` until `f` creates one, as upstream's `util::create_helper`:
/// a name that exists (or a socket address in use) is retried, any other error is final.
fn create_helper<R>(
    base: &Path,
    prefix: &OsStr,
    mut f: impl FnMut(PathBuf) -> io::Result<R>,
) -> io::Result<R> {
    let absolute;
    let base = if base.is_absolute() {
        base
    } else {
        absolute = std::env::current_dir()?.join(base);
        &absolute
    };
    for _ in 0..NUM_RETRIES {
        let path = base.join(tmpname(prefix)?);
        return match f(path) {
            Err(ref e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::AlreadyExists | io::ErrorKind::AddrInUse
                ) =>
            {
                continue;
            }
            res => res,
        };
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "too many temporary files exist",
    ))
    .with_err_path(base)
}

/// An I/O error with the path it was about, as upstream's `PathError`.
#[derive(Debug)]
struct PathError {
    path: PathBuf,
    err: io::Error,
}

impl std::fmt::Display for PathError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} at path {}", self.err, self.path.display())
    }
}

impl std::error::Error for PathError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.err.source()
    }
}

trait WithErrPath {
    fn with_err_path(self, path: &Path) -> Self;
}

impl<T> WithErrPath for io::Result<T> {
    fn with_err_path(self, path: &Path) -> Self {
        self.map_err(|err| {
            io::Error::new(
                err.kind(),
                PathError {
                    path: path.to_path_buf(),
                    err,
                },
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    #[test]
    fn a_tempdir_exists_under_the_temp_dir_and_is_removed_on_drop() {
        let dir = tempdir().unwrap();
        let path = dir.path().to_path_buf();
        assert!(path.is_dir());
        assert!(path.starts_with(temp_base()));
        let name = path.file_name().unwrap().to_str().unwrap();
        assert!(name.starts_with(".tmp"), "{name}");
        assert_eq!(name.len(), ".tmp".len() + NUM_RAND_CHARS);
        std::fs::write(path.join("inner"), "x").unwrap();
        drop(dir);
        assert!(!path.exists());
    }

    #[test]
    fn the_prefix_is_used_and_the_names_differ() {
        let a = Builder::new().prefix("mediatore-t-").tempdir().unwrap();
        let b = Builder::new().prefix("mediatore-t-").tempdir().unwrap();
        for d in [&a, &b] {
            let name = d.path().file_name().unwrap().to_str().unwrap();
            assert!(name.starts_with("mediatore-t-"), "{name}");
            assert!(
                name["mediatore-t-".len()..]
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric())
            );
        }
        assert_ne!(a.path(), b.path());
    }

    #[test]
    fn keep_leaves_the_directory() {
        let dir = tempdir().unwrap();
        let path = dir.keep();
        assert!(path.is_dir());
        std::fs::remove_dir_all(&path).unwrap();
    }

    #[test]
    fn close_removes_the_directory_and_reports() {
        let dir = tempdir().unwrap();
        let path = dir.path().to_path_buf();
        std::fs::create_dir(path.join("sub")).unwrap();
        dir.close().unwrap();
        assert!(!path.exists());
    }

    /// Upstream's `PathError`: a failure names the path it was about.
    #[test]
    fn a_failure_names_its_path() {
        let parent = tempdir().unwrap();
        let missing = parent.path().join("absent");
        let err = create_helper(&missing, OsStr::new("x"), |p| create_dir(&p)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert!(err.to_string().contains("absent"), "{err}");
    }

    /// Upstream retries a name that exists; the retry is what makes a collision harmless.
    #[test]
    fn an_existing_name_is_retried() {
        let parent = tempdir().unwrap();
        let mut tries = 0;
        let made = create_helper(parent.path(), OsStr::new("r"), |p| {
            tries += 1;
            if tries < 3 {
                Err(io::Error::from(io::ErrorKind::AlreadyExists))
            } else {
                create_dir(&p)
            }
        })
        .unwrap();
        assert_eq!(tries, 3);
        assert!(made.path().is_dir());
    }

    /// Tests keep keys and tokens in these directories: no other user may list or enter one.
    #[test]
    fn a_tempdir_is_private() {
        let dir = tempdir().unwrap();
        let mode = std::fs::metadata(dir.path()).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
    }

    #[test]
    fn a_named_file_is_private_and_removed_on_drop() {
        let f = NamedTempFile::new().unwrap();
        let path = f.path().to_path_buf();
        assert!(path.is_file());
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        std::fs::write(&path, "sa-jwt").unwrap();
        drop(f);
        assert!(!path.exists());
    }
}
