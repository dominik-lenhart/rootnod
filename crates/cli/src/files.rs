//! File mode for `rootnod run` (P7-03): `--secret-file ENV=name[:file]` and `--secret-dir ENV=name[:file]`.
//!
//! Some programs take a credential only from a file (`.npmrc`, docker's `config.json`, `.pgpass`, a service-account
//! JSON). The value goes into `<run dir>/<ENV>/<file>`, mode 0600, in directories of mode 0700 that belong to the
//! caller; ENV gets the file's path (`--secret-file`) or its directory's (`--secret-dir`). The run directory lives as
//! long as the command: `rootnod run` removes it once the command has ended (also when a signal ended it), and a run
//! directory whose `rootnod run` is gone (SIGKILL) is removed by the next `rootnod run`.
//!
//! The base is `$XDG_RUNTIME_DIR/rootnod-files` (a tmpfs of the user's own, so the value does not reach a disk), or
//! `/dev/shm/rootnod-files-<uid>` without it. A base that is not a directory of the caller's with mode 0700 is
//! refused, never repaired: another user could have created it first.
//!
//! Like the environment, the file is readable by the command's uid, the agent's: a net that keeps the value out of
//! transcripts and plain files in the home directory, not a boundary.

use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

/// The placeholder a template from a profile carries for the value.
pub const PLACEHOLDER: &str = "{{value}}";

/// The base directory for run directories, created (0700) if missing.
pub fn base() -> Result<PathBuf, String> {
    let base = base_path();
    private_dir(&base)?;
    Ok(base)
}

/// The base directory if it exists already and is private (for cleaning up after a run without files).
pub fn existing_base() -> Option<PathBuf> {
    let base = base_path();
    std::fs::symlink_metadata(&base).ok().filter(|m| m.is_dir())?;
    private_dir(&base).ok().map(|()| base)
}

fn base_path() -> PathBuf {
    let uid = nix::unistd::geteuid().as_raw();
    let runtime = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from).filter(|p| {
        p.is_absolute()
            && std::fs::symlink_metadata(p).is_ok_and(|m| m.is_dir() && m.uid() == uid && m.mode() & 0o077 == 0)
    });
    match runtime {
        Some(r) => r.join("rootnod-files"),
        None => PathBuf::from(format!("/dev/shm/rootnod-files-{uid}")),
    }
}

/// Creates `dir` (0700) unless it exists, then checks that it is a directory of the caller's, not a symlink, that no
/// one else may enter.
fn private_dir(dir: &Path) -> Result<(), String> {
    match std::fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(format!("{}: {e}", dir.display())),
    }
    let m = std::fs::symlink_metadata(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    if !m.is_dir() || m.uid() != nix::unistd::geteuid().as_raw() || m.mode() & 0o077 != 0 {
        return Err(format!(
            "{} is not a private directory of yours (mode 0700); remove it and try again",
            dir.display()
        ));
    }
    Ok(())
}

/// The start time of `pid` (field 22 of `/proc/<pid>/stat`), if it runs.
fn start_time(pid: &str) -> Option<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    stat.rsplit_once(')')?.1.split_whitespace().nth(19)?.parse().ok()
}

/// Removes the run directories in `base` whose `rootnod run` has gone (killed before it could clean up). Returns how
/// many. Never follows a symlink; entries that are not run directories of the caller's are left alone.
pub fn clean_leftovers(base: &Path) -> usize {
    let uid = nix::unistd::geteuid().as_raw();
    let Ok(entries) = std::fs::read_dir(base) else { return 0 };
    let mut n = 0;
    for e in entries.flatten() {
        let name = e.file_name();
        let Some((pid, start)) = name.to_str().and_then(|s| {
            let mut f = s.split('.');
            Some((f.next()?.to_string(), f.next()?.parse::<u64>().ok()?))
        }) else {
            continue;
        };
        let Ok(m) = std::fs::symlink_metadata(e.path()) else { continue };
        if !m.is_dir() || m.uid() != uid || start_time(&pid) == Some(start) {
            continue;
        }
        if std::fs::remove_dir_all(e.path()).is_ok() {
            n += 1;
        }
    }
    n
}

/// One run's directory: `<base>/<pid>.<start time>.<random>`, removed when dropped.
#[derive(Debug)]
pub struct RunDir {
    path: PathBuf,
}

impl RunDir {
    /// A new, empty run directory for this process in `base`.
    pub fn create_in(base: &Path) -> Result<Self, String> {
        let pid = std::process::id();
        let start = start_time(&pid.to_string()).ok_or("cannot read this process's start time")?;
        let mut r = [0u8; 8];
        getrandom::fill(&mut r).map_err(|_| "no randomness".to_string())?;
        let path = base.join(format!("{pid}.{start}.{}", rootnod_vault::hex::encode(&r).as_str()));
        std::fs::DirBuilder::new().mode(0o700).create(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let dir = RunDir { path };
        private_dir(&dir.path)?;
        Ok(dir)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Writes `content` to `<run dir>/<env>/<file>` (directory 0700, file 0600, both new) and returns the file's path.
    pub fn write(&self, env: &str, file: &str, content: &[u8]) -> Result<PathBuf, String> {
        if !rootnod_core::secret_args::valid_env_name(env) || !rootnod_core::secret_args::valid_file_name(file) {
            return Err("bad file name".into());
        }
        let dir = self.path.join(env);
        std::fs::DirBuilder::new().mode(0o700).create(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let path = dir.join(file);
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC)
            .open(&path)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        f.write_all(content).and_then(|()| f.flush()).map_err(|e| format!("{}: {e}", path.display()))?;
        Ok(path)
    }
}

impl Drop for RunDir {
    fn drop(&mut self) {
        // std's remove_dir_all does not follow symlinks (openat/unlinkat): what the command left there goes too.
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// The file's content: `template` with every [`PLACEHOLDER`] replaced by the value, or the value itself.
pub fn render(template: Option<&str>, value: &[u8]) -> zeroize::Zeroizing<Vec<u8>> {
    let mut out = zeroize::Zeroizing::new(Vec::new());
    match template {
        None => out.extend_from_slice(value),
        Some(t) => {
            let parts: Vec<&str> = t.split(PLACEHOLDER).collect();
            out.reserve(t.len() + parts.len() * value.len());
            for (i, p) in parts.iter().enumerate() {
                if i > 0 {
                    out.extend_from_slice(value);
                }
                out.extend_from_slice(p.as_bytes());
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("rootnod-files-test-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn the_file_is_0600_in_0700_directories_and_gone_with_the_run() {
        let base = tmp("modes");
        private_dir(&base).unwrap();
        let run = RunDir::create_in(&base).unwrap();
        let f = run.write("NPMRC", ".npmrc", b"//r/:_authToken=x\n").unwrap();
        let mode = |p: &Path| std::fs::symlink_metadata(p).unwrap().mode() & 0o7777;
        assert_eq!((mode(&f), mode(f.parent().unwrap()), mode(run.path()), mode(&base)), (0o600, 0o700, 0o700, 0o700));
        assert_eq!(std::fs::read(&f).unwrap(), b"//r/:_authToken=x\n");
        // A second write of the same file is refused, not overwritten.
        assert!(run.write("NPMRC", ".npmrc", b"y").is_err());
        assert!(run.write("A", "../x", b"y").is_err());
        let dir = run.path().to_path_buf();
        drop(run);
        assert!(!dir.exists() && !f.exists());
        // A base that others may enter is refused.
        std::fs::set_permissions(&base, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
        assert!(private_dir(&base).is_err());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn leftovers_of_a_killed_run_are_removed_and_live_ones_kept() {
        let base = tmp("leftovers");
        private_dir(&base).unwrap();
        let live = RunDir::create_in(&base).unwrap();
        live.write("T", "t", b"live").unwrap();
        // A run of a process that is gone: pid 1's start time is never this.
        let dead = base.join("1.999999999.00");
        std::fs::create_dir(&dead).unwrap();
        std::fs::write(dead.join("v"), b"old").unwrap();
        // Not a run directory: left alone.
        std::fs::write(base.join("note"), b"x").unwrap();
        assert_eq!(clean_leftovers(&base), 1);
        assert!(!dead.exists() && live.path().exists() && base.join("note").exists());
        drop(live);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn a_template_gets_the_value_at_each_placeholder() {
        assert_eq!(&render(None, b"v")[..], b"v");
        assert_eq!(&render(Some("a={{value}};b={{value}}\n"), b"T0K")[..], b"a=T0K;b=T0K\n");
        assert_eq!(&render(Some("none"), b"T")[..], b"none");
    }
}
