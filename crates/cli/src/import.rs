//! Importing plain-text secret files into the vault (P3-04), as root: `rootnod admin secret import|verify|quarantine
//! <manifest>`.
//!
//! A manifest names files, never values, so an agent can write it and the owner can read it on the phone (the
//! explainer reads the files a request leads to). Root reads each file and sends the value straight to the approver
//! over the admin socket: it never passes through stdout, a terminal or the agent's process. What is printed per
//! secret is its name, its policy and a tag that tells two values apart within that one run ([`Tagger`]); not the
//! length and no stable hash, which would help test guesses of a chosen password.
//!
//! ```toml
//! [[secret]]
//! name = "infra/coolify-cloud"
//! file = "/home/me/.config/coolify/app.coolify.io.token"
//! policy = "ask"
//! description = "Coolify Cloud API: deploy apps"
//! # key = "COOLIFY_TOKEN"   # only the value of this `KEY=value` line of the file
//! ```
//!
//! Under sudo, a file must belong to the user who ran sudo (`SUDO_UID`) and must not be a symlink, so a manifest
//! cannot import root's own files (`/etc/shadow`) into a secret that user can then ask for.
//!
//! The order the task asks for is enforced by the commands: `import` never replaces a stored value; `verify` compares
//! every file with the vault; `quarantine` moves a file only when every secret taken from it matches the vault, into
//! a root-only directory (not deleted), and refuses when `--confirm-switched` is missing (the users of the file must be
//! switched to the vault first).

use std::io::Read;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use serde::Deserialize;
use zeroize::Zeroizing;

/// Where quarantined files go: root only, kept until the owner removes them (14 days at least).
pub const QUARANTINE_DIR: &str = "/var/lib/rootnod/quarantine";
/// At most this many entries per manifest: `verify` compares each file with the vault, so one approval answers at
/// most this many "is the value X?" questions.
pub const MAX_ENTRIES: usize = 64;
/// Larger files are not token files.
const MAX_FILE: u64 = 256 * 1024;

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub name: String,
    pub file: PathBuf,
    pub policy: String,
    #[serde(default)]
    pub description: String,
    /// Take only the value of this `KEY=value` line.
    #[serde(default)]
    pub key: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    #[serde(default)]
    pub secret: Vec<Entry>,
}

/// Parses and checks a manifest: valid names (unique), policies, descriptions and absolute file paths.
pub fn parse_manifest(text: &str) -> Result<Vec<Entry>, String> {
    // The parser's messages can quote the file (a value, a key); only the line number is shown.
    let m: Manifest = toml::from_str(text).map_err(|e| {
        match e.span().map(|r| text[..r.start.min(text.len())].matches('\n').count() + 1) {
            Some(l) => format!("manifest line {l}: not a valid entry (fields: name, file, policy, description, key)"),
            None => "manifest: not valid (fields: name, file, policy, description, key)".to_string(),
        }
    })?;
    if m.secret.len() > MAX_ENTRIES {
        return Err(format!("a manifest lists at most {MAX_ENTRIES} secrets"));
    }
    let mut seen = std::collections::HashSet::new();
    for e in &m.secret {
        if !rootnod_vault::valid_name(&e.name) {
            return Err(format!("{}: {}", e.name, rootnod_vault::VaultError::BadName));
        }
        if !seen.insert(e.name.clone()) {
            return Err(format!("{} is in the manifest twice", e.name));
        }
        e.policy.parse::<rootnod_vault::SecretPolicy>().map_err(|why| format!("{}: {why}", e.name))?;
        if !rootnod_vault::valid_description(&e.description) {
            return Err(format!("{}: {}", e.name, rootnod_vault::VaultError::BadDescription));
        }
        if !e.file.is_absolute() {
            return Err(format!("{}: the file must be an absolute path", e.name));
        }
        if e.key.as_deref().is_some_and(|k| k.is_empty() || k.contains(char::is_whitespace) || k.contains('=')) {
            return Err(format!("{}: a key is the text before `=` on its line, without spaces", e.name));
        }
    }
    if m.secret.is_empty() {
        return Err("the manifest lists no [[secret]]".into());
    }
    Ok(m.secret)
}

/// The part after `KEY=` when `line` is `[export ]KEY=…` (leading blanks allowed), else `None`.
fn value_part<'a>(line: &'a [u8], key: &str) -> Option<&'a [u8]> {
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let l = line.trim_ascii_start();
    let l = l.strip_prefix(b"export ").map_or(l, <[u8]>::trim_ascii_start);
    l.strip_prefix(key.as_bytes()).and_then(|r| r.strip_prefix(b"="))
}

/// `content` without the lines that set one of `keys`, every other line byte for byte; and how many lines went.
pub fn strip_keys(content: &[u8], keys: &[&str]) -> (Zeroizing<Vec<u8>>, usize) {
    let mut out = Zeroizing::new(Vec::with_capacity(content.len()));
    let mut gone = 0;
    for line in content.split_inclusive(|b| *b == b'\n') {
        if keys.iter().any(|k| value_part(line, k).is_some()) {
            gone += 1;
        } else {
            out.extend_from_slice(line);
        }
    }
    (out, gone)
}

/// The value in a file's bytes: the whole file without trailing line breaks, or, with `key`, the value of the one
/// line `[export ]KEY=value` (value bare, `'…'` or `"…"`). Refused rather than guessed: no or several such lines,
/// shell expansion in the value (`$`, backquote) outside single quotes, whitespace at either end, NUL.
pub fn extract(content: &[u8], key: Option<&str>) -> Result<Zeroizing<Vec<u8>>, String> {
    let value: Zeroizing<Vec<u8>> = match key {
        None => {
            let mut end = content.len();
            while end > 0 && matches!(content[end - 1], b'\n' | b'\r') {
                end -= 1;
            }
            Zeroizing::new(content[..end].to_vec())
        }
        Some(key) => {
            let mut found: Option<Zeroizing<Vec<u8>>> = None;
            for line in content.split(|b| *b == b'\n') {
                let Some(rest) = value_part(line, key) else { continue };
                if found.is_some() {
                    return Err(format!("{key} is set on more than one line"));
                }
                let rest = rest.trim_ascii_end();
                let v = if let Some(inner) = rest.strip_prefix(b"'").and_then(|r| r.strip_suffix(b"'")) {
                    if inner.contains(&b'\'') {
                        return Err(format!("{key}: quoting too complex to read safely"));
                    }
                    inner.to_vec()
                } else {
                    let inner = rest.strip_prefix(b"\"").and_then(|r| r.strip_suffix(b"\"")).unwrap_or(rest);
                    if inner.iter().any(|b| b"$`\\\"'".contains(b)) {
                        return Err(format!("{key}: the value uses shell quoting or expansion; set it by hand"));
                    }
                    if rest.first() != Some(&b'"') && inner.iter().any(|b| b" \t#;&|<>()".contains(b)) {
                        return Err(format!("{key}: an unquoted value with shell characters; set it by hand"));
                    }
                    inner.to_vec()
                };
                found = Some(Zeroizing::new(v));
            }
            found.ok_or_else(|| format!("no line sets {key}"))?
        }
    };
    if value.is_empty() || value.len() > rootnod_vault::MAX_VALUE {
        return Err(format!("a secret value is 1 byte to {} KiB", rootnod_vault::MAX_VALUE / 1024));
    }
    if value.contains(&0) {
        return Err("the value holds a NUL byte".into());
    }
    if value.first().is_some_and(u8::is_ascii_whitespace) || value.last().is_some_and(u8::is_ascii_whitespace) {
        return Err("the value starts or ends with whitespace; check the file".into());
    }
    Ok(value)
}

/// Opens the directory `dir` (absolute) one component at a time without following any symlink, so a symlinked
/// parent cannot redirect root to another place (`O_PATH`; `..` is refused).
pub fn open_dir_nofollow(dir: &Path) -> Result<std::os::fd::OwnedFd, String> {
    use nix::fcntl::{OFlag, openat};
    use nix::sys::stat::Mode;
    use std::path::Component;
    if !dir.is_absolute() {
        return Err(format!("{} is not an absolute path", dir.display()));
    }
    let flags = OFlag::O_PATH | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
    let mut fd = nix::fcntl::open("/", flags, Mode::empty()).map_err(|e| format!("/: {e}"))?;
    for c in dir.components() {
        match c {
            Component::RootDir => {}
            Component::Normal(name) => {
                fd = openat(&fd, name, flags, Mode::empty()).map_err(|e| {
                    let why = if e == nix::errno::Errno::ELOOP || e == nix::errno::Errno::ENOTDIR {
                        "a symlink or not a directory".to_string()
                    } else {
                        e.to_string()
                    };
                    format!("{}: {why} (no symlinks on the way)", dir.display())
                })?;
            }
            _ => return Err(format!("{}: `.` and `..` are not allowed", dir.display())),
        }
    }
    Ok(fd)
}

fn split(path: &Path) -> Result<(&Path, &std::ffi::OsStr), String> {
    match (path.parent(), path.file_name()) {
        (Some(p), Some(n)) if path.is_absolute() => Ok((p, n)),
        _ => Err(format!("{} is not an absolute path to a file", path.display())),
    }
}

/// Reads a source file safely: no symlink anywhere on its path, a regular file, at most [`MAX_FILE`] bytes, owned by
/// `owner`.
pub fn read_source(path: &Path, owner: u32) -> Result<Zeroizing<Vec<u8>>, String> {
    use nix::fcntl::{OFlag, openat};
    use nix::sys::stat::Mode;
    let (dir, name) = split(path)?;
    let dfd = open_dir_nofollow(dir)?;
    // O_PATH first: nothing is opened for reading (no device side effects, no controlling tty) until the entry is
    // known to be a regular file of `owner`; then that same inode is reopened through /proc/self/fd.
    let pfd = openat(&dfd, name, OFlag::O_PATH | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC, Mode::empty())
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let st = nix::sys::stat::fstat(&pfd).map_err(|e| format!("{}: {e}", path.display()))?;
    if nix::sys::stat::SFlag::from_bits_truncate(st.st_mode & nix::sys::stat::SFlag::S_IFMT.bits())
        != nix::sys::stat::SFlag::S_IFREG
    {
        return Err(format!("{} is not a regular file", path.display()));
    }
    if st.st_uid != owner {
        return Err(format!("{} belongs to uid {}, not to uid {owner}", path.display(), st.st_uid));
    }
    use std::os::fd::AsRawFd;
    let fd = nix::fcntl::open(
        format!("/proc/self/fd/{}", pfd.as_raw_fd()).as_str(),
        OFlag::O_RDONLY | OFlag::O_NONBLOCK | OFlag::O_NOCTTY | OFlag::O_CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| format!("{}: {e}", path.display()))?;
    let f = std::fs::File::from(fd);
    let meta = f.metadata().map_err(|e| format!("{}: {e}", path.display()))?;
    if meta.ino() != st.st_ino || meta.dev() != st.st_dev || !meta.is_file() {
        return Err(format!("{} changed while it was read", path.display()));
    }
    if meta.len() > MAX_FILE {
        return Err(format!("{} is larger than {} KiB; not a token file", path.display(), MAX_FILE / 1024));
    }
    let mut buf = Zeroizing::new(Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0) + 1));
    f.take(MAX_FILE + 1).read_to_end(&mut buf).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(buf)
}

/// Reads a manifest like a source file (no symlink on its path, a regular file of `owner`, size-capped) and parses it.
pub fn read_manifest(path: &Path, owner: u32) -> Result<Vec<Entry>, String> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().map_err(|e| e.to_string())?.join(path)
    };
    let bytes = read_source(&abs, owner)?;
    let text = std::str::from_utf8(&bytes).map_err(|_| "the manifest is not UTF-8".to_string())?;
    parse_manifest(text)
}

/// Whose files may be read. Fails closed: as root, the user who ran sudo (`SUDO_UID`, never 0), unless `--owner
/// <uid>` names one (root's own files need `--owner 0`, which the phone shows); as anyone else, that user.
pub fn file_owner(explicit: Option<u32>) -> Result<u32, String> {
    if let Some(uid) = explicit {
        return Ok(uid);
    }
    let me = nix::unistd::geteuid().as_raw();
    if me != 0 {
        return Ok(me);
    }
    match std::env::var("SUDO_UID").ok().and_then(|u| u.parse::<u32>().ok()) {
        Some(uid) if uid != 0 => Ok(uid),
        _ => Err("as root, say whose files these are: run it through sudo as that user, or pass --owner <uid>".into()),
    }
}

/// A short tag that tells values apart within one run: SHA-256 over a random key of this run and the value. A stable
/// hash (or the length) would give anyone with the transcript something to test guesses of a chosen password
/// against; this tag means nothing outside the run that printed it.
pub struct Tagger(Zeroizing<[u8; 32]>);

impl std::fmt::Debug for Tagger {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Tagger(..)")
    }
}

impl Tagger {
    pub fn new() -> Result<Self, String> {
        let mut k = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut k[..]).map_err(|_| "no randomness".to_string())?;
        Ok(Self(k))
    }

    pub fn tag(&self, v: &[u8]) -> String {
        use sha2::Digest;
        let mut h = sha2::Sha256::new();
        h.update(&self.0[..]);
        h.update(v);
        h.finalize()[..4].iter().map(|b| format!("{b:02x}")).collect()
    }
}

/// One entry's value, read and extracted.
pub fn value_of(e: &Entry, owner: u32) -> Result<Zeroizing<Vec<u8>>, String> {
    let content = read_source(&e.file, owner)?;
    extract(&content, e.key.as_deref()).map_err(|why| format!("{}: {why}", e.file.display()))
}

fn hex_line(prefix: &str, parts: &[&str], value: &[u8], tail: Option<&str>) -> Zeroizing<String> {
    let hex = rootnod_vault::hex::encode(value);
    let mut line = Zeroizing::new(String::with_capacity(prefix.len() + 256 + hex.len() + tail.map_or(0, str::len)));
    line.push_str(prefix);
    for p in parts {
        line.push(' ');
        line.push_str(p);
    }
    line.push(' ');
    line.push_str(&hex);
    if let Some(t) = tail {
        line.push(' ');
        line.push_str(t);
    }
    line
}

/// `rootnod admin secret import <manifest> [--dry-run]`. Imports every entry whose name is free; a name that exists
/// is reported and skipped (rotate it on purpose instead). Stops at nothing: each entry reports on its own line.
pub fn import(socket: &Path, entries: &[Entry], dry_run: bool, owner: u32) -> Result<(), String> {
    let mut failed = 0;
    let tagger = Tagger::new()?;
    for e in entries {
        let v = match value_of(e, owner) {
            Ok(v) => v,
            Err(why) => {
                println!("{}  FAILED  {why}", e.name);
                failed += 1;
                continue;
            }
        };
        let what = format!("{}  {}  tag {}", e.name, e.policy, tagger.tag(&v));
        if dry_run {
            println!("{what}  ok (dry run)");
            continue;
        }
        let desc = rootnod_vault::hex::encode(e.description.as_bytes());
        let desc = (!e.description.is_empty()).then_some(desc.as_str());
        let line = hex_line("secret-import", &[&e.name, &e.policy], &v, desc);
        match crate::admin::call_ok(socket, &line) {
            Ok(_) => println!("{what}  imported"),
            Err(why) => {
                println!("{what}  FAILED  {why}");
                failed += 1;
            }
        }
    }
    if failed > 0 { Err(format!("{failed} of {} not imported", entries.len())) } else { Ok(()) }
}

/// `rootnod admin secret verify <manifest>`: whether each file still holds what the vault holds.
pub fn verify(socket: &Path, entries: &[Entry], owner: u32) -> Result<Vec<(String, bool)>, String> {
    let mut out = Vec::new();
    for e in entries {
        let same = match value_of(e, owner) {
            Ok(v) => {
                let line = hex_line("secret-verify", &[&e.name], &v, None);
                match crate::admin::call_ok(socket, &line) {
                    Ok(l) if l.first().map(String::as_str) == Some("MATCH") => {
                        println!("{}  matches the vault", e.name);
                        true
                    }
                    Ok(_) => {
                        println!("{}  DIFFERENT from the vault", e.name);
                        false
                    }
                    Err(why) => {
                        println!("{}  FAILED  {why}", e.name);
                        false
                    }
                }
            }
            Err(why) => {
                println!("{}  FAILED  {why}", e.name);
                false
            }
        };
        out.push((e.name.clone(), same));
    }
    Ok(out)
}

/// Where a file goes in quarantine: `<dir>/<stamp>/<path with / as %>`, one flat name per source path.
pub fn quarantine_path(dir: &Path, stamp: &str, file: &Path) -> PathBuf {
    let flat = file.to_string_lossy().trim_start_matches('/').replace('%', "%25").replace('/', "%");
    dir.join(stamp).join(flat)
}

/// What quarantine does with a file secrets were taken from by `key`: an env file whose other lines (other keys,
/// URLs, flags) scripts may still read.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum KeyFiles {
    /// Leave it where it is (the default): moving it would take the other lines with it.
    Keep,
    /// `--strip-keys`: move it, then write the file anew in its place without the imported lines.
    StripKeys,
    /// `--whole-files`: move it as it is, other lines included.
    Whole,
}

/// `rootnod admin secret quarantine <manifest> --confirm-switched [--strip-keys|--whole-files]`: moves every file
/// whose secrets all match the vault into the root-only quarantine (mode 0600, root), and lists what it moved in
/// `MOVED` there. Files that do not match stay where they are, and so do files with `key` entries unless `key_files`
/// says otherwise.
pub fn quarantine(
    socket: &Path,
    entries: &[Entry],
    dir: &Path,
    stamp: &str,
    owner: u32,
    key_files: KeyFiles,
) -> Result<(), String> {
    if !nix::unistd::geteuid().is_root() {
        return Err("quarantine must run as root".into());
    }
    let results = verify(socket, entries, owner)?;
    let mut files: Vec<&Path> = entries.iter().map(|e| e.file.as_path()).collect();
    files.sort();
    files.dedup();
    let target_dir = dir.join(stamp);
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&target_dir)
        .map_err(|e| format!("{}: {e}", target_dir.display()))?;
    for d in [dir, &target_dir] {
        let m = std::fs::symlink_metadata(d).map_err(|e| format!("{}: {e}", d.display()))?;
        if !m.is_dir() || m.uid() != 0 || m.mode() & 0o077 != 0 {
            return Err(format!("{} must be a root-only directory (0700)", d.display()));
        }
    }
    let target_fd = open_dir_nofollow(&target_dir)?;
    let mut moved = Vec::new();
    let mut kept = 0;
    for f in files {
        if std::fs::symlink_metadata(f).is_err() {
            println!("{}  not there (moved already?)", f.display());
            continue;
        }
        let all_match = entries.iter().zip(&results).filter(|(e, _)| e.file == f).all(|(_, (_, ok))| *ok);
        if !all_match {
            println!("{}  kept: not every secret from it matches the vault", f.display());
            kept += 1;
            continue;
        }
        let mine: Vec<&Entry> = entries.iter().filter(|e| e.file == f).collect();
        let keys: Vec<&str> = mine.iter().filter_map(|e| e.key.as_deref()).collect();
        // A whole-file entry means the file is the secret; only a file read solely by key has other lines.
        let partial = mine.iter().all(|e| e.key.is_some());
        if partial && key_files == KeyFiles::Keep {
            println!(
                "{}  kept: it has lines besides {}; pass --strip-keys to leave those in place, or --whole-files",
                f.display(),
                keys.join(", ")
            );
            kept += 1;
            continue;
        }
        let to = quarantine_path(dir, stamp, f);
        match move_file(f, &target_fd, &to, owner) {
            Ok(m) if partial && key_files == KeyFiles::StripKeys => match write_rest(&m, &keys) {
                Ok(n) => {
                    println!("{}  moved to {}; {n} other line(s) written back in its place", f.display(), to.display());
                    moved.push(format!("{}\t{}\twithout {}\n", f.display(), to.display(), keys.join(",")));
                }
                Err(why) => {
                    println!(
                        "{}  moved to {}, but the other lines were NOT written back: {why}",
                        f.display(),
                        to.display()
                    );
                    moved.push(format!("{}\t{}\trest not written\n", f.display(), to.display()));
                    kept += 1;
                }
            },
            Ok(_) => {
                println!("{}  moved to {}", f.display(), to.display());
                moved.push(format!("{}\t{}\n", f.display(), to.display()));
            }
            Err(why) => {
                println!("{}  kept: {why}", f.display());
                kept += 1;
            }
        }
    }
    if !moved.is_empty() {
        use std::io::Write;
        let log = target_dir.join("MOVED");
        let mut l = std::fs::File::options()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(&log)
            .map_err(|e| format!("{}: {e}", log.display()))?;
        l.write_all(moved.concat().as_bytes()).map_err(|e| e.to_string())?;
        l.sync_all().map_err(|e| e.to_string())?;
    }
    if kept > 0 { Err(format!("{kept} file(s) kept in place")) } else { Ok(()) }
}

/// Moves `from` into the quarantine directory `target` (an fd from [`open_dir_nofollow`]) as `to`'s file name, without
/// following a symlink anywhere: the source directory is walked with [`open_dir_nofollow`], the entry is checked with
/// `fstatat(AT_SYMLINK_NOFOLLOW)` (a regular file of `owner`), moved with `renameat2(RENAME_NOREPLACE)`, and then
/// opened `O_NOFOLLOW` in the quarantine to be made root's and 0600 through that fd. If the entry was swapped for
/// something else in between, it is still only moved (rename never follows), and the fd checks refuse to touch it.
/// Across file systems nothing is moved (the quarantine must be on the same file system as the files).
fn move_file(from: &Path, target: &std::os::fd::OwnedFd, to: &Path, owner: u32) -> Result<Moved, String> {
    use nix::fcntl::{AtFlags, OFlag, RenameFlags, openat, renameat2};
    use nix::sys::stat::{Mode, SFlag, fchmod, fstat, fstatat};
    let (dir, name) = split(from)?;
    let to_name = to.file_name().ok_or("bad quarantine name")?;
    let src = open_dir_nofollow(dir)?;
    let st = fstatat(&src, name, AtFlags::AT_SYMLINK_NOFOLLOW).map_err(|e| e.to_string())?;
    if SFlag::from_bits_truncate(st.st_mode & SFlag::S_IFMT.bits()) != SFlag::S_IFREG {
        return Err("not a regular file".into());
    }
    if st.st_uid != owner {
        return Err(format!("belongs to uid {}, not {owner}", st.st_uid));
    }
    if st.st_nlink != 1 {
        return Err("has more than one name (a hard link); move it by hand".into());
    }
    renameat2(&src, name, target, to_name, RenameFlags::RENAME_NOREPLACE).map_err(|e| match e {
        nix::errno::Errno::EXDEV => "the quarantine is on another file system; move it by hand".to_string(),
        nix::errno::Errno::EEXIST => format!("{} exists", to.display()),
        e => e.to_string(),
    })?;
    let fd = openat(
        target,
        to_name,
        OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| format!("moved, but cannot open it in the quarantine to lock it: {e}"))?;
    // Checked again on what was actually moved: the name may have been swapped for a hard link to someone else's
    // file between the check above and the rename. Such a file is left as it is (no chown, no chmod, no rest).
    let st = fstat(&fd).map_err(|e| e.to_string())?;
    if SFlag::from_bits_truncate(st.st_mode & SFlag::S_IFMT.bits()) != SFlag::S_IFREG
        || st.st_uid != owner
        || st.st_nlink != 1
    {
        return Err("moved, but what was moved is not that file any more; left untouched in the quarantine".into());
    }
    nix::unistd::fchown(&fd, Some(nix::unistd::Uid::from_raw(0)), Some(nix::unistd::Gid::from_raw(0)))
        .map_err(|e| e.to_string())?;
    fchmod(&fd, Mode::from_bits_truncate(0o600)).map_err(|e| e.to_string())?;
    Ok(Moved { copy: fd, dir: src, name: name.to_owned(), owner, gid: st.st_gid, mode: st.st_mode & 0o777 })
}

/// A file [`move_file`] put in the quarantine: an fd of the copy there, and where it was.
struct Moved {
    copy: std::os::fd::OwnedFd,
    dir: std::os::fd::OwnedFd,
    name: std::ffi::OsString,
    owner: u32,
    gid: u32,
    mode: u32,
}

/// Writes the quarantined copy without the lines of `keys` back where it was: a new file (`O_CREAT|O_EXCL`, so
/// nothing that appeared there meanwhile is touched), with the old owner and mode. Read from the copy itself, so the
/// rest is what was moved. Returns how many lines it wrote.
fn write_rest(m: &Moved, keys: &[&str]) -> Result<usize, String> {
    use nix::fcntl::{OFlag, openat};
    use nix::sys::stat::{Mode, fchmod};
    use std::io::Write;
    let mut content = Zeroizing::new(Vec::new());
    let copy = m.copy.try_clone().map_err(|e| e.to_string())?;
    std::fs::File::from(copy).take(MAX_FILE + 1).read_to_end(&mut content).map_err(|e| e.to_string())?;
    if content.len() as u64 > MAX_FILE {
        return Err("too large".into());
    }
    // Only into a directory of the owner: the walk refused symlinks, not someone else's directory.
    let d = nix::sys::stat::fstat(&m.dir).map_err(|e| e.to_string())?;
    if d.st_uid != m.owner {
        return Err(format!("its directory belongs to uid {}, not {}", d.st_uid, m.owner));
    }
    let (rest, _) = strip_keys(&content, keys);
    let fd = openat(
        &m.dir,
        m.name.as_os_str(),
        OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::from_bits_truncate(0o600),
    )
    .map_err(|e| format!("cannot create it anew: {e}"))?;
    nix::unistd::fchown(&fd, Some(nix::unistd::Uid::from_raw(m.owner)), Some(nix::unistd::Gid::from_raw(m.gid)))
        .map_err(|e| e.to_string())?;
    fchmod(&fd, Mode::from_bits_truncate(m.mode & 0o777)).map_err(|e| e.to_string())?;
    let mut f = std::fs::File::from(fd);
    f.write_all(&rest).and_then(|()| f.sync_all()).map_err(|e| e.to_string())?;
    Ok(rest.split_inclusive(|b| *b == b'\n').count())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn x(content: &str, key: Option<&str>) -> Result<String, String> {
        extract(content.as_bytes(), key).map(|v| String::from_utf8(v.to_vec()).unwrap())
    }

    #[test]
    fn whole_files_lose_only_trailing_line_breaks() {
        assert_eq!(x("tok-123\n", None).unwrap(), "tok-123");
        assert_eq!(x("tok-123\r\n\n", None).unwrap(), "tok-123");
        assert_eq!(x("{\n  \"a\": 1\n}\n", None).unwrap(), "{\n  \"a\": 1\n}");
        for bad in ["", "\n", " tok", "tok \n", "a\0b"] {
            assert!(x(bad, None).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn key_lines() {
        let env = "# comment\nexport A=one\nB='two words'\nC=\"three\"\n  export   D=four\r\nE=\n//registry.npmjs.org/:_authToken=npm_x\n";
        assert_eq!(x(env, Some("A")).unwrap(), "one");
        assert_eq!(x(env, Some("B")).unwrap(), "two words");
        assert_eq!(x(env, Some("C")).unwrap(), "three");
        assert_eq!(x(env, Some("D")).unwrap(), "four");
        assert_eq!(x(env, Some("//registry.npmjs.org/:_authToken")).unwrap(), "npm_x");
        assert!(x(env, Some("E")).is_err());
        assert!(x(env, Some("Z")).is_err());
        // A prefix of another key is not that key.
        assert!(x("AB=1\n", Some("A")).is_err());
        assert!(x("A=1\nA=2\n", Some("A")).is_err());
        for bad in ["A=$OTHER", "A=\"x$Y\"", "A=`id`", "A=a b", "A='it'\\''s'", "A=x;y", "A=\"a\\\"b\""] {
            assert!(x(bad, Some("A")).is_err(), "{bad}");
        }
        assert_eq!(x("A='$literal'\n", Some("A")).unwrap(), "$literal");
    }

    #[test]
    fn stripping_keys_keeps_every_other_line_as_it_is() {
        let env = "# env\r\nexport A=1\nB='2'\n  AB=3\nPLAIN=x\nexport  B2=y\nlast";
        let (rest, gone) = strip_keys(env.as_bytes(), &["A", "B"]);
        assert_eq!(std::str::from_utf8(&rest).unwrap(), "# env\r\n  AB=3\nPLAIN=x\nexport  B2=y\nlast");
        assert_eq!(gone, 2);
        // Every value extract finds, strip removes, and nothing else.
        for k in ["A", "B", "AB", "PLAIN", "B2"] {
            assert!(extract(env.as_bytes(), Some(k)).is_ok(), "{k}");
            let (r, n) = strip_keys(env.as_bytes(), &[k]);
            assert_eq!(n, 1, "{k}");
            assert!(extract(&r, Some(k)).is_err(), "{k}");
        }
    }

    #[test]
    fn manifests() {
        let ok = r#"
[[secret]]
name = "infra/coolify"
file = "/home/u/.config/coolify/token"
policy = "ask"
description = "Coolify API"

[[secret]]
name = "acme/stripe"
file = "/home/u/acme-env-setup.sh"
policy = "ask"
key = "STRIPE_SECRET_KEY"
"#;
        let e = parse_manifest(ok).unwrap();
        assert_eq!((e.len(), e[1].key.as_deref()), (2, Some("STRIPE_SECRET_KEY")));
        for bad in [
            "",
            "[[secret]]\nname = \"A\"\nfile = \"/x\"\npolicy = \"ask\"\n",
            "[[secret]]\nname = \"a\"\nfile = \"rel\"\npolicy = \"ask\"\n",
            "[[secret]]\nname = \"a\"\nfile = \"/x\"\npolicy = \"sometimes\"\n",
            "[[secret]]\nname = \"a\"\nfile = \"/x\"\npolicy = \"ask\"\nvalue = \"no values here\"\n",
            "[[secret]]\nname = \"a\"\nfile = \"/x\"\npolicy = \"ask\"\n[[secret]]\nname = \"a\"\nfile = \"/y\"\npolicy = \"ask\"\n",
            "[[secret]]\nname = \"a\"\nfile = \"/x\"\npolicy = \"ask\"\nkey = \"A B\"\n",
        ] {
            assert!(parse_manifest(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn sources_are_checked() {
        let dir = std::env::temp_dir().join(format!("rootnod-import-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("token");
        std::fs::write(&f, "v-1\n").unwrap();
        let me = nix::unistd::getuid().as_raw();
        assert_eq!(&read_source(&f, me).unwrap()[..], b"v-1\n");
        assert!(read_source(&f, me + 1).is_err());
        let link = dir.join("link");
        std::os::unix::fs::symlink(&f, &link).unwrap();
        assert!(read_source(&link, me).is_err());
        assert!(read_source(&dir, me).is_err());
        // A symlinked parent directory is refused too.
        std::os::unix::fs::symlink(&dir, dir.join("dirlink")).unwrap();
        assert!(read_source(&dir.join("dirlink/token"), me).is_err());
        assert!(read_source(&dir.join("sub/../token"), me).is_err());
        std::fs::write(dir.join("big"), vec![b'x'; 300 * 1024]).unwrap();
        assert!(read_source(&dir.join("big"), me).is_err());
        let (a, b) = (Tagger::new().unwrap(), Tagger::new().unwrap());
        assert_eq!(a.tag(b"abc"), a.tag(b"abc"));
        assert_ne!(a.tag(b"abc"), a.tag(b"abd"));
        assert_ne!(a.tag(b"abc"), b.tag(b"abc"), "a tag means nothing outside its run");
        // A manifest error never quotes the file's content.
        std::fs::write(dir.join("m.toml"), "SECRET_TOKEN=abc123\n").unwrap();
        let err = read_manifest(&dir.join("m.toml"), me).unwrap_err();
        assert!(!err.contains("abc123") && err.starts_with("manifest line 1"), "{err}");
        // Nor does a type error, where the parser would quote the value.
        let err = parse_manifest("[[secret]]\nname = \"a\"\nfile = \"/x\"\npolicy = 98765432\n").unwrap_err();
        assert!(!err.contains("98765432") && err.starts_with("manifest line 4"), "{err}");
        assert!(read_manifest(&dir.join("dirlink/m.toml"), me).is_err());
        let fifo = dir.join("fifo");
        nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::from_bits_truncate(0o600)).unwrap();
        assert!(read_source(&fifo, me).unwrap_err().contains("not a regular file"));
        assert_eq!(
            quarantine_path(Path::new("/q"), "20261119", Path::new("/home/u/.config/a%b/token")),
            PathBuf::from("/q/20261119/home%u%.config%a%25b%token")
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
