//! Is a command grant safe? A "this exact command" grant is keyed on the argv text, so it is only sound when the
//! files that text names cannot change under the requester: the executable, every path in the arguments and the
//! working directory must sit on a chain that only trusted owners (root) can write. Otherwise the request asks again.
//!
//! This is deliberately strict: a command run from a directory the requester owns (a home or project directory) never
//! gets a command grant, because tools like `make` read files from the working directory implicitly.

use std::ffi::OsStr;
use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

use rootnod_core::SudoAction;
use rootnod_policy::{Invocation, parse_sudo};

/// Who may own the files a grant relies on, and where a bare command name is looked up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trust {
    /// Owners that are trusted (production: root only).
    pub uids: Vec<u32>,
    /// Groups whose write bit is tolerated (production: root only).
    pub gids: Vec<u32>,
    /// Where sudo looks up a bare command name (sudo's `secure_path`; `rootnod doctor` checks the real one).
    pub secure_path: Vec<PathBuf>,
}

impl Default for Trust {
    fn default() -> Self {
        Trust {
            uids: vec![0],
            gids: vec![0],
            secure_path: ["/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"]
                .into_iter()
                .map(PathBuf::from)
                .collect(),
        }
    }
}

/// Symlink hops tolerated while checking one path.
const MAX_DEPTH: usize = 8;
/// Directory entries checked for the cwd or a directory argument before giving up (and asking).
const MAX_ENTRIES: usize = 4096;

impl Trust {
    /// True only when a command grant for `s` cannot be widened by the requester changing a file: a plain
    /// `sudo [-u root] cmd`, and the cwd, the resolved executable and every path-like argument are root-only writable.
    pub fn command_grantable(&self, s: &SudoAction) -> bool {
        let cwd = Path::new(OsStr::from_bytes(&s.cwd));
        if !cwd.is_absolute() || !self.path_ok(cwd) || !self.entries_ok(cwd) {
            return false;
        }
        self.files_ok(&s.argv, cwd)
    }

    /// For a suggested allow rule (P8-03), which holds in every working directory: a plain `sudo [-u root] cmd` with a
    /// bare command name whose binary (through `secure_path`) is root-only writable, and every absolute path among the
    /// arguments (or as the value of `--opt=/path`) on a root-only chain. Other arguments need no file check here: the
    /// suggester's safe list has already fixed their shape (fixed words, numbers, option clusters such as `-tlnp`, unit
    /// and container names), and any other argument with a `/` is refused.
    pub fn rule_files_ok(&self, argv: &[Vec<u8>]) -> bool {
        let Invocation::Run { plain: true, target_root: true, command, .. } = parse_sudo(argv) else { return false };
        let Some((exe, args)) = command.split_first() else { return false };
        if exe.contains(&b'/') || !plain_word(exe) || !self.exe_ok(exe, Path::new("/")) {
            return false;
        }
        args.iter().all(|a| {
            let v = match a.strip_prefix(b"--").and_then(|l| l.iter().position(|&b| b == b'=').map(|i| &l[i + 1..])) {
                Some(value) => value,
                None => a.as_slice(),
            };
            if v.starts_with(b"/") {
                plain_word(v) && self.path_ok(Path::new(OsStr::from_bytes(v)))
            } else {
                !a.contains(&b'/')
            }
        })
    }

    fn files_ok(&self, argv: &[Vec<u8>], cwd: &Path) -> bool {
        let Invocation::Run { plain: true, target_root: true, command, .. } = parse_sudo(argv) else {
            return false;
        };
        let Some((exe, args)) = command.split_first() else { return false };
        if !plain_word(exe) {
            return false;
        }
        self.exe_ok(exe, cwd) && args.iter().all(|a| self.arg_ok(cwd, a))
    }

    /// The binary sudo runs for `exe` (a path from `cwd`, or a bare name through `secure_path`) is root-only writable.
    fn exe_ok(&self, exe: &[u8], cwd: &Path) -> bool {
        let exe = if exe.contains(&b'/') {
            cwd.join(OsStr::from_bytes(exe))
        } else {
            // Like sudo: the first regular file with an exec bit. Every candidate up to it must be root-only too, or the
            // requester could change which one sudo picks.
            let runnable = |p: &PathBuf| fs::metadata(p).is_ok_and(|m| m.is_file() && m.mode() & 0o111 != 0);
            let mut chosen = None;
            for p in self.secure_path.iter().map(|d| d.join(OsStr::from_bytes(exe))) {
                if !self.path_ok(&p) {
                    return false;
                }
                if runnable(&p) {
                    chosen = Some(p);
                    break;
                }
            }
            let Some(p) = chosen else { return false };
            p
        };
        self.path_ok(&exe)
    }

    /// One argument of a grantable command. Only shapes whose file references are visible are accepted: a plain word
    /// or path (checked as a path relative to cwd), a short-option cluster of letters and digits, `--name`, or
    /// `--name=<plain word or path>`. Anything else (`-f/path`, `if=/path`, spaces, quotes, `~`, `$`) could embed a
    /// path the check cannot see, so the request asks every time.
    fn arg_ok(&self, cwd: &Path, a: &[u8]) -> bool {
        let path_arg = |v: &[u8]| {
            let p = cwd.join(OsStr::from_bytes(v));
            plain_word(v) && self.path_ok(&p) && (!p.is_dir() || self.entries_ok(&p))
        };
        if let Some(long) = a.strip_prefix(b"--") {
            let (name, value) = match long.iter().position(|&b| b == b'=') {
                Some(i) => (&long[..i], Some(&long[i + 1..])),
                None => (long, None),
            };
            let name_ok = !name.is_empty() && name.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-');
            return name_ok && value.is_none_or(path_arg);
        }
        if let Some(short) = a.strip_prefix(b"-") {
            // Only `-X`. In a cluster any letter may start an attached value (`-rCsub`), so clusters ask every time.
            return short.len() == 1 && short[0].is_ascii_alphanumeric();
        }
        path_arg(a)
    }

    /// Every existing component of `p` (absolute), and of the path it resolves to, is owned by a trusted uid and not
    /// writable by an untrusted group or by others. A missing tail is fine: its existing parent is checked, so only a
    /// trusted owner could create it. `..` is refused outright, since a tool may normalise it lexically past a missing
    /// component.
    pub fn path_ok(&self, p: &Path) -> bool {
        self.path_ok_depth(p, 0)
    }

    fn path_ok_depth(&self, p: &Path, depth: usize) -> bool {
        if depth > MAX_DEPTH || !p.is_absolute() || p.components().any(|c| c == Component::ParentDir) {
            return false;
        }
        let mut cur = PathBuf::new();
        for c in p.components() {
            match c {
                Component::RootDir => cur.push("/"),
                Component::Normal(n) => cur.push(n),
                Component::CurDir => {}
                Component::ParentDir | Component::Prefix(_) => return false,
            }
            match fs::symlink_metadata(&cur) {
                Ok(m) if m.file_type().is_symlink() => {
                    // The link itself sits in a checked directory; its owner must be trusted, its mode is meaningless.
                    if !self.uids.contains(&m.uid()) {
                        return false;
                    }
                    // Check where it points, then continue from there.
                    let Ok(real) = fs::canonicalize(&cur) else { return false };
                    if !self.path_ok_depth(&real, depth + 1) {
                        return false;
                    }
                    cur = real;
                }
                Ok(m) => {
                    if !self.meta_ok(&m) {
                        return false;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => return true,
                Err(_) => return false,
            }
        }
        true
    }

    /// The direct entries of directory `dir` are trusted too: a root-owned directory can still hold a file the requester
    /// owns (a `Makefile` read implicitly from the cwd, a file under a directory argument). Not recursive; a directory
    /// with more than `MAX_ENTRIES` entries is refused.
    fn entries_ok(&self, dir: &Path) -> bool {
        let Ok(rd) = fs::read_dir(dir) else { return false };
        let mut n = 0;
        for e in rd {
            n += 1;
            let Ok(path) = e.map(|e| e.path()) else { return false };
            let Ok(m) = fs::symlink_metadata(&path) else { return false };
            // A symlink is judged by its owner and by its target (path_ok follows it).
            let ok = if m.file_type().is_symlink() { self.path_ok(&path) } else { self.meta_ok(&m) };
            if n > MAX_ENTRIES || !ok {
                return false;
            }
        }
        true
    }

    fn meta_ok(&self, m: &fs::Metadata) -> bool {
        let mode = m.mode();
        self.uids.contains(&m.uid()) && mode & 0o002 == 0 && (mode & 0o020 == 0 || self.gids.contains(&m.gid()))
    }
}

/// Letters, digits and `._+-/`, not starting with `-`; `@,%` only in a word without `/` (unit instances like
/// `getty@tty1.service`), since `a,/path` would hide a path. No `:` at all (`host:file` names a remote file and cannot
/// be told apart from `user:group`), no `=`, whitespace, quotes or shell syntax.
fn plain_word(v: &[u8]) -> bool {
    let has_slash = v.contains(&b'/');
    !v.is_empty()
        && v[0] != b'-'
        && v.iter().all(|b| b.is_ascii_alphanumeric() || b"._+-/".contains(b) || (!has_slash && b"@,%".contains(b)))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn action(argv: &str, cwd: &Path) -> SudoAction {
        SudoAction {
            service: "sudo".into(),
            target_user: "root".into(),
            argv: argv.split(' ').map(|s| s.as_bytes().to_vec()).collect(),
            cwd: cwd.as_os_str().as_bytes().to_vec(),
        }
    }

    fn chmod(p: &Path, mode: u32) {
        fs::set_permissions(p, fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn temp_and_relative_paths_are_never_trusted() {
        let t = Trust::default();
        assert!(!t.path_ok(Path::new("/tmp/anything")), "/tmp is world-writable");
        assert!(t.path_ok(Path::new("/")));
        assert!(!t.path_ok(Path::new("relative")));
    }

    /// A tree under `target/`, with the owners of its ancestors (the developer and root) standing in for root.
    #[test]
    fn grantable_only_on_trusted_chains() {
        let base = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/trust-test");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("bin")).unwrap();
        fs::create_dir_all(base.join("work")).unwrap();
        fs::write(base.join("bin/tool"), b"").unwrap();
        let root = base.canonicalize().unwrap();
        for d in [root.clone(), root.join("bin"), root.join("work"), root.join("bin/tool")] {
            chmod(&d, 0o755);
        }
        let (mut uids, mut gids) = (vec![0], vec![0]);
        let mut p = root.clone();
        loop {
            let m = fs::metadata(&p).unwrap();
            uids.push(m.uid());
            gids.push(m.gid());
            if !p.pop() {
                break;
            }
        }
        let t = Trust { uids, gids, secure_path: vec![root.join("bin")] };
        assert!(t.path_ok(&root), "an ancestor of target/ is world-writable on this host");

        let work = root.join("work");
        let tool = root.join("bin/tool");
        let tool_s = tool.display().to_string();
        assert!(t.command_grantable(&action("sudo tool restart x", &work)));
        assert!(t.command_grantable(&action(&format!("sudo {tool_s} --config={tool_s}"), &work)));
        assert!(t.command_grantable(&action("sudo tool ./missing-file", &work)));
        // Not a plain sudo, or not root: never.
        assert!(!t.command_grantable(&action("sudo -E tool x", &work)));
        assert!(!t.command_grantable(&action("sudo -u bob tool x", &work)));
        // An unknown bare name cannot be resolved; a relative cwd is refused.
        assert!(!t.command_grantable(&action("sudo no-such-tool x", &work)));
        assert!(!t.command_grantable(&action("sudo tool x", Path::new("work"))));
        // A writable working directory, argument or executable: never.
        chmod(&work, 0o777);
        assert!(!t.command_grantable(&action("sudo tool x", &work)));
        chmod(&work, 0o755);
        let open = root.join("open");
        fs::create_dir_all(&open).unwrap();
        chmod(&open, 0o777);
        assert!(!t.command_grantable(&action(&format!("sudo tool {}/file", open.display()), &work)));
        assert!(!t.command_grantable(&action(&format!("sudo tool --out={}/file", open.display()), &work)));
        chmod(&tool, 0o666);
        assert!(!t.command_grantable(&action("sudo tool x", &work)));
        chmod(&tool, 0o755);
        // A symlink is judged by its target as well.
        std::os::unix::fs::symlink(&open, work.join("link")).unwrap();
        assert!(!t.command_grantable(&action("sudo tool link/file", &work)));
        // The link alone, as an entry of the cwd, also blocks every grant from there.
        assert!(!t.command_grantable(&action("sudo tool x", &work)));
        fs::remove_file(work.join("link")).unwrap();
        // Arguments that could hide a path from the check: refused whatever the files are.
        let tool_dir = root.join("bin").display().to_string();
        for c in [
            format!("sudo tool -f{tool_dir}"),
            format!("sudo tool if={tool_dir}"),
            "sudo tool ~/x".into(),
            "sudo tool $HOME".into(),
            "sudo tool --=x".into(),
            "sudo tool -".into(),
            format!("sudo tool host:{tool_dir}"),
            format!("sudo tool a,{tool_dir}"),
            "sudo tool missing/../../x".into(),
            "sudo tool evil.example:payload".into(),
            "sudo tool user@host:file".into(),
            "sudo tool a:b:c".into(),
            "sudo tool backup:payload".into(),
            "sudo tool www-data:www-data".into(),
            "sudo tool -rCsub".into(),
            "sudo tool -rf".into(),
        ] {
            assert!(!t.command_grantable(&action(&c, &work)), "{c}");
        }
        let mut spaced = action("sudo tool -c x", &work);
        spaced.argv[3] = b"cat /etc/x".to_vec();
        assert!(!t.command_grantable(&spaced), "an argument with a space");
        assert!(t.command_grantable(&action("sudo tool -r -f --force --out=x getty@tty1.service", &work)));
        // A file the requester could own inside a trusted cwd or directory argument (like a Makefile) is refused.
        let inner = root.join("inner");
        fs::create_dir_all(&inner).unwrap();
        chmod(&inner, 0o755);
        fs::write(inner.join("Makefile"), b"").unwrap();
        chmod(&inner.join("Makefile"), 0o644);
        assert!(t.command_grantable(&action("sudo tool x", &inner)));
        assert!(t.command_grantable(&action(&format!("sudo tool {}", inner.display()), &work)));
        chmod(&inner.join("Makefile"), 0o666);
        assert!(!t.command_grantable(&action("sudo tool x", &inner)));
        assert!(!t.command_grantable(&action(&format!("sudo tool {}", inner.display()), &work)));
        // An attached short-option value naming that directory.
        fs::create_dir_all(work.join("sub")).unwrap();
        chmod(&work.join("sub"), 0o755);
        assert!(!t.command_grantable(&action("sudo tool -Csub", &work)), "attached values are never accepted");
        assert!(t.command_grantable(&action("sudo tool -C sub", &work)));
        fs::write(work.join("sub/Makefile"), b"").unwrap();
        chmod(&work.join("sub/Makefile"), 0o666);
        assert!(!t.command_grantable(&action("sudo tool -C sub", &work)));
        fs::remove_dir_all(work.join("sub")).unwrap();
        // A symlink entry in the cwd pointing into a writable directory.
        std::os::unix::fs::symlink(&open, inner.join("to-open")).unwrap();
        chmod(&inner.join("Makefile"), 0o644);
        assert!(!t.command_grantable(&action("sudo tool x", &inner)));
        fs::remove_file(inner.join("to-open")).unwrap();
        assert!(t.command_grantable(&action("sudo tool x", &inner)));
        // An earlier secure_path candidate that is not runnable but writable decides nothing yet could later: refused.
        let early = root.join("early");
        fs::create_dir_all(&early).unwrap();
        chmod(&early, 0o777);
        let shadowed = Trust { secure_path: vec![early.clone(), root.join("bin")], ..t.clone() };
        assert!(!shadowed.command_grantable(&action("sudo tool x", &work)));
        chmod(&early, 0o755);
        assert!(shadowed.command_grantable(&action("sudo tool x", &work)));
        // A bare name resolves only to an executable file.
        fs::write(root.join("bin/noexec"), b"").unwrap();
        chmod(&root.join("bin/noexec"), 0o644);
        assert!(!t.command_grantable(&action("sudo noexec x", &work)));
        // ".." is refused: work/../open is the writable directory, and tools may normalise ".." lexically.
        assert!(!t.command_grantable(&action("sudo tool ../open/file", &work)));
        // Owners outside the trusted set are refused.
        if fs::metadata(&root).unwrap().uid() != 0 {
            let strict = Trust { uids: vec![0], gids: vec![0], secure_path: t.secure_path.clone() };
            assert!(!strict.command_grantable(&action("sudo tool x", &work)));
        }
        let _ = fs::remove_dir_all(&root);
    }

    /// P8-03 review: a suggested rule only for a bare name sudo resolves to a root-only binary, with root-only path
    /// arguments; the working directory plays no part (a rule holds in all of them).
    #[test]
    fn rule_files_only_on_root_chains_and_for_bare_names() {
        let t = Trust::default();
        let argv = |s: &str| s.split(' ').map(|a| a.as_bytes().to_vec()).collect::<Vec<_>>();
        assert!(t.rule_files_ok(&argv("sudo uname -a")), "uname from secure_path, root's");
        assert!(t.rule_files_ok(&argv("sudo ls /etc/hostname")));
        assert!(!t.rule_files_ok(&argv("sudo /usr/bin/uname -a")), "a path, not a bare name");
        assert!(!t.rule_files_ok(&argv("sudo no-such-tool-x9 a")), "not in secure_path");
        assert!(!t.rule_files_ok(&argv("sudo ls /tmp/x")), "world-writable argument");
        assert!(!t.rule_files_ok(&argv("sudo -E uname -a")), "not plain");
        // Option clusters the safe list allows pass (review: they were refused with a misleading reason); paths in
        // `--opt=` values are checked, and a relative path is refused.
        assert!(t.rule_files_ok(&argv("sudo uname -asr")), "a cluster");
        assert!(t.rule_files_ok(&argv("sudo uname --x=/etc/hostname")));
        assert!(!t.rule_files_ok(&argv("sudo uname --x=/tmp/x")), "world-writable value");
        assert!(!t.rule_files_ok(&argv("sudo uname a/b")), "a relative path");
        // A binary in secure_path that is not root-only.
        let base = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/trust-rule-test");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        fs::write(base.join("mytool"), b"#!/bin/sh\n").unwrap();
        chmod(&base.join("mytool"), 0o755);
        let mine = Trust { secure_path: vec![base.canonicalize().unwrap()], ..Trust::default() };
        assert!(!mine.rule_files_ok(&argv("sudo mytool restart")), "a binary the developer owns");
    }
}
