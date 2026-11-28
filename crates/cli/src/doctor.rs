//! `rootnod doctor` for agents (P4-02, agent part): can I get secrets, is sudo gated, which plain-text token files are
//! still readable. It never opens a token file: it reports paths, never contents.
//!
//! Plain-text candidates are a few generic patterns plus the lines of `~/.config/rootnod/plaintext-paths` (one path
//! per line, `*` matches within one path component, `~/` is the home directory), which keeps host-specific paths out
//! of this program.
//!
//! `rootnod doctor --scan` (P7-04) also looks inside the files of the home directory (root: `/root` and every
//! directory in `/home`) for known token formats ([`crate::tokens`]) and lists, with the known paths, each file's path,
//! size and format: never its content or any part of a value. It does not follow symlinks and skips build and
//! package caches, `.git`, and the key stores `~/.ssh` and `~/.gnupg`.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

const PATTERNS: &[&str] = &[
    "~/.config/*/token",
    "~/.config/*/*.token",
    "~/.config/*/*/token",
    "~/.config/*/api-token",
    "~/.config/*/*.key",
    "~/.npmrc",
    "~/.netrc",
];

/// Expands a pattern where `*` matches any name (not starting with `.`) within one component.
pub fn expand(pattern: &Path) -> Vec<PathBuf> {
    let mut out = vec![PathBuf::from("/")];
    for comp in pattern.components().skip(1) {
        let c = comp.as_os_str().to_string_lossy();
        let mut next = Vec::new();
        for base in &out {
            if c.contains('*') {
                let Ok(rd) = std::fs::read_dir(base) else { continue };
                let mut names: Vec<PathBuf> = rd
                    .flatten()
                    .filter(|e| {
                        let n = e.file_name().to_string_lossy().into_owned();
                        !n.starts_with('.') && matches(&c, &n)
                    })
                    .map(|e| e.path())
                    .collect();
                names.sort();
                next.extend(names);
            } else {
                next.push(base.join(&*c));
            }
        }
        out = next;
    }
    out.retain(|p| std::fs::symlink_metadata(p).is_ok_and(|m| m.is_file()));
    out
}

/// `*` matches any run of characters.
pub fn matches(pattern: &str, name: &str) -> bool {
    let parts: Vec<&str> = pattern.split('*').collect();
    if parts.len() == 1 {
        return pattern == name;
    }
    let (first, last) = (parts[0], parts[parts.len() - 1]);
    if !name.starts_with(first) || !name[first.len()..].ends_with(last) || name.len() < first.len() + last.len() {
        return false;
    }
    let mut rest = &name[first.len()..name.len() - last.len()];
    for p in &parts[1..parts.len() - 1] {
        match rest.find(p) {
            Some(i) => rest = &rest[i + p.len()..],
            None => return false,
        }
    }
    true
}

fn home() -> Option<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from)
}

fn tilde(p: &str, home: &Path) -> PathBuf {
    p.strip_prefix("~/").map_or_else(|| PathBuf::from(p), |r| home.join(r))
}

/// Readable plain-text candidates, sorted, without duplicates. An empty file (a `~/.npmrc` emptied by the
/// quarantine) holds no token and is not listed; this looks at the size only, never at the content.
pub fn plaintext(home: &Path) -> Vec<PathBuf> {
    let mut pats: Vec<String> = PATTERNS.iter().map(|s| (*s).to_string()).collect();
    if let Ok(t) = std::fs::read_to_string(home.join(".config/rootnod/plaintext-paths")) {
        pats.extend(t.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).map(str::to_string));
    }
    let mut out: Vec<PathBuf> = pats
        .iter()
        .flat_map(|p| expand(&tilde(p, home)))
        .filter(|p| std::fs::metadata(p).is_ok_and(|m| m.len() > 0) && std::fs::File::open(p).is_ok())
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Directory names never entered by the scan: caches and build output (large, rebuilt from elsewhere), git's object
/// store, and the key stores that are meant to hold keys.
const SKIP_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    ".cache",
    ".rustup",
    ".npm",
    ".bun",
    ".pnpm-store",
    ".venv",
    "venv",
    "__pycache__",
    ".gradle",
    ".m2",
    ".Trash",
    "Trash",
    ".ssh",
    ".gnupg",
];
/// Paths below a home directory never entered.
const SKIP_PATHS: &[&str] = &[".cargo/registry", ".cargo/git", ".local/share/containers", ".local/share/docker"];
const MAX_DEPTH: usize = 12;
const MAX_FILES: usize = 500_000;
/// Files larger than this are scanned only this far.
const MAX_FILE: u64 = 64 << 20;

/// One file the scan reports. `formats` empty: a known token path whose content matched no format.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub path: PathBuf,
    pub size: u64,
    pub formats: Vec<&'static str>,
}

/// How far the scan got.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ScanStats {
    pub files: usize,
    pub unreadable: usize,
    /// Stopped at [`MAX_FILES`].
    pub truncated: bool,
}

/// Opens a regular file without following a symlink and without blocking on a FIFO.
fn open_plain(p: &Path) -> Option<(std::fs::File, u64)> {
    use std::os::unix::fs::OpenOptionsExt;
    let flags = nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK | nix::libc::O_NOCTTY;
    let f = std::fs::File::options().read(true).custom_flags(flags).open(p).ok()?;
    let m = f.metadata().ok()?;
    m.is_file().then_some((f, m.len()))
}

/// Opens directory `name` in `parent` (or the absolute `path` for a root) without following a symlink in its last
/// component; every component above it is already an open directory, so nothing on the way can be swapped for a link.
fn open_dir(parent: Option<&nix::dir::Dir>, name: &Path) -> Option<nix::dir::Dir> {
    use nix::fcntl::OFlag;
    let flags = OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
    let mode = nix::sys::stat::Mode::empty();
    match parent {
        Some(p) => nix::dir::Dir::openat(p, name, flags, mode).ok(),
        None => nix::dir::Dir::open(name, flags, mode).ok(),
    }
}

/// Opens regular file `name` in `dir` without following a symlink and without blocking on a FIFO.
fn open_plain_at(dir: &nix::dir::Dir, name: &std::ffi::OsStr) -> Option<(std::fs::File, u64)> {
    use nix::fcntl::OFlag;
    let flags = OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_NOCTTY | OFlag::O_CLOEXEC;
    let fd = nix::fcntl::openat(dir, name, flags, nix::sys::stat::Mode::empty()).ok()?;
    let f = std::fs::File::from(fd);
    let m = f.metadata().ok()?;
    m.is_file().then_some((f, m.len()))
}

/// The type of `name` in `dir` when readdir did not say, without following a link.
fn type_at(dir: &nix::dir::Dir, name: &std::ffi::OsStr) -> Option<nix::dir::Type> {
    use nix::sys::stat::SFlag;
    let st = nix::sys::stat::fstatat(dir, name, nix::fcntl::AtFlags::AT_SYMLINK_NOFOLLOW).ok()?;
    match SFlag::from_bits_truncate(st.st_mode) & SFlag::S_IFMT {
        SFlag::S_IFDIR => Some(nix::dir::Type::Directory),
        SFlag::S_IFREG => Some(nix::dir::Type::File),
        _ => None,
    }
}

/// Walks `roots` (not following symlinks) and reports files with a known token format, plus `known` paths.
pub fn scan(roots: &[PathBuf], known: &[PathBuf]) -> (Vec<Finding>, ScanStats) {
    walk(roots, known, &mut |_| {})
}

/// A directory waiting to be walked: its open parent (none for a root), its path, its depth and its root.
type Pending = (Option<std::rc::Rc<nix::dir::Dir>>, PathBuf, usize, PathBuf);

/// [`scan`], calling `before_open` with each directory's path just before it is opened (tests swap it for a link).
///
/// Root runs this over every home in `/home`, whose owners can change their trees while it runs. So the walk holds an
/// open directory for each level and opens the next one relative to it (`openat`, `O_NOFOLLOW | O_DIRECTORY`), and
/// files the same way: a directory swapped for a symlink after it was listed is refused, never followed out of the
/// tree. A root that is a symlink is not followed either. A parent stays open only while children of it wait on the
/// stack, which a depth-first walk keeps to about one per level.
fn walk(roots: &[PathBuf], known: &[PathBuf], before_open: &mut dyn FnMut(&Path)) -> (Vec<Finding>, ScanStats) {
    use nix::dir::Type;
    use std::os::unix::ffi::OsStrExt;
    let mut stats = ScanStats::default();
    let mut found: Vec<Finding> = Vec::new();
    let mut stack: Vec<Pending> = roots.iter().rev().map(|r| (None, r.clone(), 0, r.clone())).collect();
    while let Some((parent, dir, depth, root)) = stack.pop() {
        before_open(&dir);
        let opened = match &parent {
            Some(p) => dir.file_name().and_then(|n| open_dir(Some(p), Path::new(n))),
            None => open_dir(None, &dir),
        };
        drop(parent);
        let Some(mut d) = opened else {
            stats.unreadable += 1;
            continue;
        };
        let mut entries: Vec<(std::ffi::OsString, Option<Type>)> = d
            .iter()
            .flatten()
            .map(|e| (std::ffi::OsStr::from_bytes(e.file_name().to_bytes()).to_os_string(), e.file_type()))
            .filter(|(n, _)| n != "." && n != "..")
            .collect();
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        let d = std::rc::Rc::new(d);
        let mut subdirs = Vec::new();
        for (name, t) in entries {
            let p = dir.join(&name);
            let Some(t) = t.or_else(|| type_at(&d, &name)) else { continue };
            if t == Type::Directory {
                let rel = p.strip_prefix(&root).unwrap_or(&p);
                let skip = SKIP_DIRS.iter().any(|s| name == **s) || SKIP_PATHS.iter().any(|s| rel == Path::new(s));
                if !skip && depth < MAX_DEPTH {
                    subdirs.push((Some(d.clone()), p, depth + 1, root.clone()));
                }
                continue;
            }
            if t != Type::File {
                continue;
            }
            if stats.files >= MAX_FILES {
                stats.truncated = true;
                break;
            }
            stats.files += 1;
            let Some((f, size)) = open_plain_at(&d, &name) else {
                stats.unreadable += 1;
                continue;
            };
            match crate::tokens::scan(f, MAX_FILE) {
                Ok((_, formats)) if !formats.is_empty() => found.push(Finding { path: p, size, formats }),
                Ok(_) => {}
                Err(_) => stats.unreadable += 1,
            }
        }
        if stats.truncated {
            break;
        }
        // Popped in name order.
        stack.extend(subdirs.into_iter().rev());
    }
    for k in known {
        if !found.iter().any(|f| &f.path == k)
            && let Some((_, size)) = open_plain(k)
        {
            found.push(Finding { path: k.clone(), size, formats: Vec::new() });
        }
    }
    found.sort_by(|a, b| a.path.cmp(&b.path));
    (found, stats)
}

/// The scan's report lines: path, size and format.
pub fn report(found: &[Finding]) -> Vec<String> {
    use std::os::unix::ffi::OsStrExt;
    found
        .iter()
        .map(|f| {
            let what = if f.formats.is_empty() { "known token path".to_string() } else { f.formats.join(", ") };
            format!("{} ({} bytes, {what})", rootnod_core::display_arg(f.path.as_os_str().as_bytes()), f.size)
        })
        .collect()
}

/// The directories `--scan` walks: the caller's home; for root also every home in `/home`.
fn scan_roots(home: &Path) -> Vec<PathBuf> {
    let mut roots = vec![home.to_path_buf()];
    if nix::unistd::geteuid().is_root()
        && let Ok(rd) = std::fs::read_dir("/home")
    {
        // A home that is a symlink is not walked (the walk opens it with `O_NOFOLLOW` too).
        let mut homes: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| std::fs::symlink_metadata(p).is_ok_and(|m| m.is_dir()) && p != home)
            .collect();
        homes.sort();
        roots.extend(homes);
    }
    roots
}

/// The vault key's paper copy (P7-01), as the approver sees it.
fn recovery_status() -> Result<String, String> {
    let path = std::env::var_os(crate::secret::SOCKET_ENV)
        .map_or_else(|| PathBuf::from(crate::secret::DEFAULT_SECRET_SOCKET), PathBuf::from);
    let mut s = UnixStream::connect(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    s.set_read_timeout(Some(Duration::from_secs(10))).map_err(|e| e.to_string())?;
    s.write_all(b"rootnod-secret/1 status\n").map_err(|e| e.to_string())?;
    let mut text = String::new();
    s.read_to_string(&mut text).map_err(|e| e.to_string())?;
    text.lines().find_map(|l| l.strip_prefix("RECOVERY ")).map(str::to_string).ok_or_else(|| "unknown".into())
}

fn secret_count() -> Result<(usize, usize), String> {
    let path = std::env::var_os(crate::secret::SOCKET_ENV)
        .map_or_else(|| PathBuf::from(crate::secret::DEFAULT_SECRET_SOCKET), PathBuf::from);
    let mut s = UnixStream::connect(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    s.set_read_timeout(Some(Duration::from_secs(10))).map_err(|e| e.to_string())?;
    s.write_all(b"rootnod-secret/1 list\n").map_err(|e| e.to_string())?;
    let mut text = String::new();
    s.read_to_string(&mut text).map_err(|e| e.to_string())?;
    if let Some(why) = text.strip_prefix("DENY") {
        return Err(why.trim().to_string());
    }
    let names: Vec<&str> =
        text.lines().filter_map(|l| l.strip_prefix("SECRET ")).filter_map(|l| l.split('\t').next()).collect();
    let mut groups: Vec<&str> = names.iter().map(|n| n.split_once('/').map_or("", |(g, _)| g)).collect();
    groups.sort();
    groups.dedup();
    Ok((names.len(), groups.len()))
}

/// The line `rootnod doctor` prints about auto-approval for the approver's answer to `rootnod-secret/1 auto-status`
/// (`AUTO <mode> <paused|active>\n`). `None` for off, and for any other answer: an approver from before this change
/// answers an unknown line with a `DENY`, and so does one that refuses this user; doctor then says nothing.
pub fn auto_line(reply: &str) -> Option<String> {
    let mut w = reply.strip_suffix('\n')?.split(' ');
    let (Some("AUTO"), Some(mode), Some(state), None) = (w.next(), w.next(), w.next(), w.next()) else { return None };
    let paused = match state {
        "paused" => true,
        "active" => false,
        _ => return None,
    };
    match (mode, paused) {
        ("observe", _) => Some("info  sudo: auto-approval observes only".into()),
        ("low" | "medium", true) => Some("info  sudo: auto-approval is paused".into()),
        ("low", false) => Some(auto_on("low")),
        ("medium", false) => Some(auto_on("low or medium")),
        _ => None,
    }
}

fn auto_on(rates: &str) -> String {
    format!(
        "warn  sudo: auto-approval is on: requests the AI check rates {rates} run without the owner (rootnod admin auto status)"
    )
}

/// Asks the approver (secret socket, as this user) about auto-approval; `None` on any failure or odd answer.
fn auto_note(path: &Path) -> Option<String> {
    let mut s = UnixStream::connect(path).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(10))).ok()?;
    s.write_all(b"rootnod-secret/1 auto-status\n").ok()?;
    let mut text = String::new();
    s.take(256).read_to_string(&mut text).ok()?;
    auto_line(&text)
}

pub fn run(deep: bool) -> Result<(), String> {
    let mut problems = 0;
    let vault_on = match secret_count() {
        Ok((n, g)) => {
            println!("ok    secrets: {n} available in {g} groups (rootnod secret list)");
            true
        }
        Err(why) => {
            problems += 1;
            println!("FAIL  secrets: {why}");
            false
        }
    };
    if vault_on {
        match recovery_status().as_deref() {
            Ok("verified") => println!("ok    vault recovery: a verified copy of the vault key exists"),
            Ok("exported") => println!(
                "warn  vault recovery: the key was exported but the copy never checked; the owner runs, as root:\n      \
                 rootnod admin vault recovery verify"
            ),
            Ok("missing") => println!(
                "warn  vault recovery: no verified copy of the vault key; a lost disk loses every secret. The owner\n      \
                 runs, as root at a terminal: rootnod admin vault recovery export, then ... recovery verify"
            ),
            _ => println!("info  vault recovery: unknown (the approver predates recovery copies)"),
        }
    }
    match std::fs::read_to_string("/etc/pam.d/sudo") {
        Ok(t) if t.lines().any(|l| !l.trim_start().starts_with('#') && l.contains("pam_rootnod.so")) => {
            println!("ok    sudo: every sudo outside the allow list waits for the owner's phone (up to 5 min).");
            println!("      Never use sudo -n (it fails at once); give sudo calls a tool timeout of 6 min or more.");
        }
        Ok(_) => println!("info  sudo: not gated by rootnod on this host"),
        Err(e) => println!("info  sudo: cannot read /etc/pam.d/sudo: {e}"),
    }
    let secret_socket = std::env::var_os(crate::secret::SOCKET_ENV)
        .map_or_else(|| PathBuf::from(crate::secret::DEFAULT_SECRET_SOCKET), PathBuf::from);
    if let Some(l) = auto_note(&secret_socket) {
        println!("{l}");
    }
    if let Some(home) = home().filter(|_| deep) {
        let known = plaintext(&home);
        let (found, stats) = scan(&scan_roots(&home), &known);
        if found.is_empty() {
            println!("ok    token scan: {} files, no known token format and no known token path", stats.files);
        } else {
            println!(
                "warn  token scan: {} of {} files hold a token or are known token paths; do not open them:",
                found.len(),
                stats.files
            );
            for l in report(&found) {
                println!("      {l}");
            }
            println!(
                "      Move them into the vault (rootnod admin secret import); a value that was ever shared is leaked:"
            );
            println!("      rotate it and run rootnod admin secret leaked <name>.");
        }
        if stats.truncated {
            println!("info  token scan: stopped after {MAX_FILES} files");
        }
        println!("info  token scan: ~/.ssh, ~/.gnupg, .git and caches are not scanned");
    } else if let Some(home) = home() {
        let files = plaintext(&home);
        if files.is_empty() {
            println!("ok    plain-text tokens: none of the known files is readable");
        } else {
            println!("warn  plain-text tokens: {} known file(s) still readable; do not open them:", files.len());
            for f in files {
                println!("      {}", f.display());
            }
        }
    }
    println!();
    println!("Credentials only through rootnod: `rootnod secret list`, then");
    println!("`rootnod run --secret ENV=<name> -- <command>`. Never cat a token file or print a value.");
    if problems > 0 { Err(format!("{problems} problem(s)")) } else { Ok(()) }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn approver_says(reply: &'static str) -> PathBuf {
        use std::os::unix::net::UnixListener;
        // One directory per call: tests run in parallel threads of one process.
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let d = std::env::temp_dir().join(format!("rootnod-doctor-auto-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let sock = d.join("secret.sock");
        let l = UnixListener::bind(&sock).unwrap();
        std::thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            let mut line = [0u8; 64];
            let n = c.read(&mut line).unwrap();
            assert_eq!(&line[..n], b"rootnod-secret/1 auto-status\n");
            c.write_all(reply.as_bytes()).unwrap();
        });
        sock
    }

    #[test]
    fn auto_on_is_a_warn_line() {
        assert_eq!(
            auto_note(&approver_says("AUTO medium active\n")).as_deref(),
            Some(
                "warn  sudo: auto-approval is on: requests the AI check rates low or medium run without the owner (rootnod admin auto status)"
            )
        );
        assert_eq!(
            auto_note(&approver_says("AUTO low active\n")).as_deref(),
            Some(
                "warn  sudo: auto-approval is on: requests the AI check rates low run without the owner (rootnod admin auto status)"
            )
        );
        assert_eq!(auto_line("AUTO medium paused\n").as_deref(), Some("info  sudo: auto-approval is paused"));
        assert_eq!(auto_line("AUTO low paused\n").as_deref(), Some("info  sudo: auto-approval is paused"));
        assert_eq!(auto_line("AUTO observe active\n").as_deref(), Some("info  sudo: auto-approval observes only"));
    }

    #[test]
    fn auto_off_prints_nothing() {
        assert_eq!(auto_note(&approver_says("AUTO off active\n")), None);
        assert_eq!(auto_line("AUTO off paused\n"), None);
    }

    #[test]
    fn an_approver_from_before_prints_nothing_about_auto_approval() {
        // What an unknown request line gets today, and what a refused user gets: no line, no error, no warning.
        assert_eq!(auto_note(&approver_says("DENY bad request\n")), None);
        assert_eq!(auto_note(&approver_says("DENY uid 1000 may not ask for secrets (secret_users)\n")), None);
        // No approver at all, an empty answer and anything odd.
        assert_eq!(auto_note(Path::new("/nonexistent/rootnod-secret.sock")), None);
        for odd in [
            "",
            "AUTO",
            "AUTO medium",
            "AUTO medium active extra\n",
            "AUTO high active\n",
            "AUTO medium maybe\n",
            "AUTO medium active",
        ] {
            assert_eq!(auto_line(odd), None, "{odd:?}");
        }
    }

    #[test]
    fn globbing() {
        assert!(matches("*.token", "app.coolify.io.token"));
        assert!(matches("a*b*c", "aXXbYYc"));
        assert!(!matches("a*b*c", "aXXc"));
        assert!(!matches("*.token", "token"));
        assert!(matches("token", "token"));
        let dir = std::env::temp_dir().join(format!("rootnod-doctor-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for p in ["a/token", "b/x.token", "c/d/token", ".hidden/token"] {
            let f = dir.join(".config").join(p);
            std::fs::create_dir_all(f.parent().unwrap()).unwrap();
            std::fs::write(&f, "x").unwrap();
        }
        std::fs::create_dir_all(dir.join(".config/rootnod")).unwrap();
        std::fs::write(dir.join("extra.env"), "x").unwrap();
        std::fs::write(dir.join(".npmrc"), "").unwrap();
        std::fs::write(dir.join("emptied.env"), "").unwrap();
        std::fs::write(dir.join(".config/rootnod/plaintext-paths"), "# mine\n~/extra.env\n~/missing\n~/emptied.env\n")
            .unwrap();
        let got: Vec<String> =
            plaintext(&dir).iter().map(|p| p.strip_prefix(&dir).unwrap().display().to_string()).collect();
        assert_eq!(got, [".config/a/token", ".config/b/x.token", ".config/c/d/token", "extra.env"]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_scan_finds_planted_tokens_and_prints_none_of_them() {
        use crate::tokens::tests::planted;
        let home = std::env::temp_dir().join(format!("rootnod-scan-{}", std::process::id()));
        let outside = std::env::temp_dir().join(format!("rootnod-scan-out-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        let _ = std::fs::remove_dir_all(&outside);
        let vcs = ".g".to_string() + "it";
        for d in ["projects/app", &vcs, "projects/app/node_modules/x", ".config/tool", ".ssh"] {
            std::fs::create_dir_all(home.join(d)).unwrap();
        }
        std::fs::create_dir_all(&outside).unwrap();
        let gh = planted("ghp_", 36);
        let slack = planted("xoxb-", 40);
        std::fs::write(home.join("projects/app/.env"), format!("A=1\nGITHUB_TOKEN={gh}\n")).unwrap();
        std::fs::write(home.join("notes.txt"), format!("slack {slack}\n")).unwrap();
        // Skipped: the version store, a package cache, the ssh key store; not followed: a symlink to a token elsewhere.
        for p in [home.join(&vcs).join("config"), home.join("projects/app/node_modules/x/t"), home.join(".ssh/t")] {
            std::fs::write(p, &gh).unwrap();
        }
        std::fs::write(outside.join("t"), &gh).unwrap();
        std::os::unix::fs::symlink(outside.join("t"), home.join("link")).unwrap();
        // A known path without a known format is still listed.
        std::fs::write(home.join(".config/tool/token"), "opaque").unwrap();
        let known = plaintext(&home);
        let (found, stats) = scan(std::slice::from_ref(&home), &known);
        let rel: Vec<(String, u64, Vec<&str>)> = found
            .iter()
            .map(|f| (f.path.strip_prefix(&home).unwrap().display().to_string(), f.size, f.formats.clone()))
            .collect();
        assert_eq!(
            rel,
            [
                (".config/tool/token".to_string(), 6, vec![]),
                ("notes.txt".to_string(), 6 + slack.len() as u64 + 1, vec!["Slack token"]),
                ("projects/app/.env".to_string(), 17 + gh.len() as u64 + 1, vec!["GitHub token"]),
            ]
        );
        assert!(stats.files >= 3 && !stats.truncated);
        let text = report(&found).join("\n");
        assert!(text.contains("projects/app/.env (58 bytes, GitHub token)"), "{text}");
        for part in [&gh[..], &gh[4..14], &slack[5..15], "opaque"] {
            assert!(!text.contains(part), "{text}");
        }
        std::fs::remove_dir_all(&home).unwrap();
        std::fs::remove_dir_all(&outside).unwrap();
    }

    #[test]
    fn a_directory_swapped_for_a_symlink_while_scanning_is_not_followed() {
        use crate::tokens::tests::planted;
        let base = std::env::temp_dir().join(format!("rootnod-scan-swap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let (home, outside) = (base.join("home"), base.join("outside"));
        std::fs::create_dir_all(home.join("projects/app")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        let gh = planted("ghp_", 36);
        std::fs::write(outside.join(".env"), format!("GITHUB_TOKEN={gh}\n")).unwrap();
        // The owner of the tree swaps a listed directory for a link to elsewhere just before the walk enters it.
        let target = home.join("projects/app");
        let mut swap = |p: &Path| {
            if p == target {
                std::fs::remove_dir(&target).unwrap();
                std::os::unix::fs::symlink(&outside, &target).unwrap();
            }
        };
        let (found, stats) = walk(std::slice::from_ref(&home), &[], &mut swap);
        assert!(found.is_empty(), "followed the swapped link: {found:?}");
        assert_eq!(stats.unreadable, 1);
        // A root that is a symlink is not followed either.
        let link = base.join("home-link");
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        let (found, _) = scan(std::slice::from_ref(&link), &[]);
        assert!(found.is_empty(), "followed a symlinked root: {found:?}");
        std::fs::remove_dir_all(&base).unwrap();
    }
}
