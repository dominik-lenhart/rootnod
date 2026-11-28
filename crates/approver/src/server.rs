//! The approver's Unix sockets (synchronous, one thread per connection, ADR-0004).
//!
//! # PAM socket (`rootnod-pam/1`, `rootnod-pam/2`)
//! The PAM module writes one line: `rootnod-pam/<1|2> service=<sudo|sudo-i> ruser=<name>\n`. The approver answers with
//! an optional `PENDING <id> <code> <secs>\n` while the owner is asked, then exactly one of `ALLOW\n` or
//! `DENY <reason>\n`. To a `rootnod-pam/2` client only, it may first send one `NOTE <text>\n` (printable ASCII, 1 to
//! 200 characters): the fixed reason a request that could have been approved automatically needs the owner
//! (ADR-0016 §4). A request being judged gets nothing until the verdict: then `ALLOW`, or the note and `PENDING`.
//! The peer must have uid 0 (the setuid sudo process); everything about the request comes from the kernel and `/proc`,
//! and `ruser` is only cross-checked against the peer's real uid.
//!
//! # Admin socket (root only, P1-07)
//! One command per connection: `pending`, `approve <id>` or `deny <id>`, `auto-status`, `auto-pause`, `auto-resume`,
//! and the enrolment, vault and suggest commands below. Replies are tab-separated lines ending with `END`, or `OK` /
//! `ERR <message>`.

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use nix::sys::socket::{getsockopt, sockopt};
use rootnod_core::Action;
use rootnod_policy::Policy;

use crate::auto::{AutoMode, Judge, JudgeError, MAX_NOTE};
use crate::hub::{AssertionJson, RawAssertion};
use crate::peer::{PeerInfo, read_peer, read_secret_peer};
use crate::state::{Admission, Approver, EnrolStatus, Final, Judged};
use rootnod_passkey::{b64url, b64url_decode};

pub const PAM_PROTOCOL: &str = "rootnod-pam/1";
/// The protocol with a note before `PENDING` (ADR-0016 §4).
pub const PAM_PROTOCOL_2: &str = "rootnod-pam/2";
pub const MAX_CONNECTIONS: usize = 64;
pub const SECRET_PROTOCOL: &str = "rootnod-secret/1";
pub const MAX_SECRET_CONNECTIONS: usize = 32;
/// Of those, at most this many from one uid, so one user cannot block secret release for the others.
pub const MAX_SECRET_CONNECTIONS_PER_UID: usize = 8;
/// The whole request line must arrive within this time (a slow trickle cannot hold a slot).
const SECRET_LINE_DEADLINE: Duration = Duration::from_secs(5);
/// A batch of [`rootnod_core::secret_args::MAX_SECRETS`] names and variables fits.
const MAX_SECRET_LINE: usize = 2048;
const MAX_LINE: u64 = 512;
/// Admin lines carry an enrolment's registration and assertion (base64url JSON) or a secret value in hex (up to
/// `rootnod_vault::MAX_VALUE` bytes); the socket is root-only.
const MAX_ADMIN_LINE: usize = 2 * rootnod_vault::MAX_VALUE + 4096;
const READ_TIMEOUT: Duration = Duration::from_secs(5);

/// Where the policy comes from. The daemon reloads the file for every request, so an approved edit takes effect at
/// once; a file that fails to load falls back to "ask everything".
#[derive(Debug, Clone)]
pub enum PolicySource {
    File(PathBuf),
    Fixed(Arc<Policy>),
}

impl PolicySource {
    fn load(&self) -> Arc<Policy> {
        match self {
            PolicySource::File(p) => {
                let (policy, err) = Policy::load_or_fallback(p);
                if let Some(e) = err {
                    eprintln!("rootnod-approver: {e}; using the fallback policy (ask everything)");
                }
                Arc::new(policy)
            }
            PolicySource::Fixed(p) => p.clone(),
        }
    }
}

/// Stands in when no judge was given: every ask fails, so the request goes to the owner.
struct NoJudge;

impl Judge for NoJudge {
    fn ask(&self, _input: &str, _deadline: Duration) -> Result<rootnod_judge::Judgement, JudgeError> {
        Err(JudgeError::Connect("no judge configured".into()))
    }
}

/// The `NOTE` line for `note`, or `None` unless it is one line of printable ASCII, 1 to [`MAX_NOTE`] characters.
pub fn note_line(note: &str) -> Option<String> {
    let ok = (1..=MAX_NOTE).contains(&note.len()) && note.bytes().all(|b| b.is_ascii_graphic() || b == b' ');
    ok.then(|| format!("NOTE {note}\n"))
}

/// The judge the PAM path asks (ADR-0016); without one, a judging request goes to the owner.
#[derive(Clone)]
struct JudgeHandle(Arc<dyn Judge>);

impl std::fmt::Debug for JudgeHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("JudgeHandle")
    }
}

#[derive(Debug)]
pub struct Server {
    pub approver: Arc<Approver>,
    pub policy: PolicySource,
    pub proc_root: PathBuf,
    /// The uid every peer must have: 0 in production; tests use their own.
    pub peer_uid: u32,
    active: AtomicUsize,
    /// Secret-socket connections, counted apart: any local user may connect there, so they must not use up sudo's.
    /// Open secret connections per uid.
    active_secret: std::sync::Mutex<std::collections::HashMap<u32, usize>>,
    judge: Option<JudgeHandle>,
}

fn username(uid: u32) -> Option<String> {
    nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(uid)).ok().flatten().map(|u| u.name)
}

/// Parses the PAM request line: the protocol version (1 or 2), the service and the user.
pub fn parse_pam_line(line: &str) -> Option<(u8, String, String)> {
    let mut it = line.strip_suffix('\n')?.split(' ');
    let version = match it.next()? {
        PAM_PROTOCOL => 1,
        PAM_PROTOCOL_2 => 2,
        _ => return None,
    };
    let service = it.next()?.strip_prefix("service=")?;
    let ruser = it.next()?.strip_prefix("ruser=")?;
    let ok = |s: &str| !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_graphic());
    if it.next().is_some() || !ok(service) || !ok(ruser) || !matches!(service, "sudo" | "sudo-i") {
        return None;
    }
    Some((version, service.to_string(), ruser.to_string()))
}

fn read_line(stream: &UnixStream) -> Option<String> {
    read_line_max(stream, MAX_LINE)
}

fn read_line_max(stream: &UnixStream, max: u64) -> Option<String> {
    stream.set_read_timeout(Some(READ_TIMEOUT)).ok()?;
    let mut line = String::new();
    BufReader::new(stream.take(max)).read_line(&mut line).ok()?;
    line.ends_with('\n').then_some(line)
}

/// Reads one line of at most `max` bytes that must arrive in full within `deadline`.
fn read_line_by(mut stream: &UnixStream, max: usize, deadline: Duration) -> Option<String> {
    let end = std::time::Instant::now() + deadline;
    let mut line = Vec::new();
    let mut chunk = [0u8; 256];
    loop {
        let left = end.checked_duration_since(std::time::Instant::now()).filter(|d| !d.is_zero())?;
        stream.set_read_timeout(Some(left)).ok()?;
        let room = (max - line.len()).min(chunk.len());
        if room == 0 {
            return None;
        }
        match stream.read(&mut chunk[..room]) {
            Ok(0) | Err(_) => return None,
            Ok(n) => line.extend_from_slice(&chunk[..n]),
        }
        if let Some(i) = line.iter().position(|&b| b == b'\n') {
            line.truncate(i + 1);
            return String::from_utf8(line).ok();
        }
    }
}

/// Reads one admin line into a buffer that is allocated once at full size (so no reallocation leaves a copy behind)
/// and wiped when dropped: a `secret-set` line carries a value.
fn read_admin_line(mut stream: &UnixStream) -> Option<zeroize::Zeroizing<Vec<u8>>> {
    use zeroize::Zeroize;
    stream.set_read_timeout(Some(READ_TIMEOUT)).ok()?;
    let mut line = zeroize::Zeroizing::new(Vec::with_capacity(MAX_ADMIN_LINE));
    let mut chunk = [0u8; 4096];
    let done = loop {
        let room = (MAX_ADMIN_LINE - line.len()).min(chunk.len());
        if room == 0 {
            break false;
        }
        match stream.read(&mut chunk[..room]) {
            Ok(0) | Err(_) => break false,
            Ok(n) => {
                line.extend_from_slice(&chunk[..n]);
                if let Some(end) = line.iter().position(|&b| b == b'\n') {
                    line.truncate(end + 1);
                    break true;
                }
            }
        }
    };
    chunk.zeroize();
    done.then_some(line)
}

/// Parses `rootnod-secret/1 <name> <ENV|->`.
pub fn parse_secret_line(line: &str) -> Option<(String, Option<String>)> {
    let rest = line.strip_suffix('\n')?.strip_prefix(SECRET_PROTOCOL)?.strip_prefix(' ')?;
    let (name, env) = rest.split_once(' ')?;
    if !rootnod_core::secret_args::valid_secret_name(name) {
        return None;
    }
    let env = match env {
        "-" => None,
        e if rootnod_core::secret_args::valid_env_name(e) => Some(e.to_string()),
        _ => return None,
    };
    Some((name.to_string(), env))
}

/// Parses `rootnod-secret/1 BATCH <name> <ENV> <name> <ENV> ...` (P7-02): 2 to
/// [`rootnod_core::secret_args::MAX_SECRETS`] secrets of one `rootnod run`, each with its variable, no variable twice.
/// `BATCH` is not a valid secret name, so an older approver refuses the line as a bad request and the CLI falls back to
/// one request per secret.
pub fn parse_batch_line(line: &str) -> Option<Vec<(String, String)>> {
    use rootnod_core::secret_args::{MAX_SECRETS, valid_env_name, valid_secret_name};
    let rest = line.strip_suffix('\n')?.strip_prefix(SECRET_PROTOCOL)?.strip_prefix(" BATCH ")?;
    let words: Vec<&str> = rest.split(' ').collect();
    if !words.len().is_multiple_of(2) || !(2..=MAX_SECRETS).contains(&(words.len() / 2)) {
        return None;
    }
    let mut uses: Vec<(String, String)> = Vec::new();
    for pair in words.chunks(2) {
        let (name, env) = (pair[0], pair[1]);
        if !valid_secret_name(name) || !valid_env_name(env) || uses.iter().any(|(_, e)| e == env) {
            return None;
        }
        uses.push((name.to_string(), env.to_string()));
    }
    Some(uses)
}

/// A secret's usage (P7-05) as tab-separated fields: last release, releases in 7 days, owner approvals in 7 days,
/// first seen (Unix seconds, `-` for none), rotate-by date (`-`), hints joined by `,` (`-`).
pub fn usage_fields(s: &crate::state::SecretInfo, now: u64) -> String {
    let t = |v: Option<u64>| v.map_or_else(|| "-".to_string(), |v| v.to_string());
    let hints = s.hints(now);
    format!(
        "{}\t{}\t{}\t{}\t{}\t{}",
        t(s.usage.last_release),
        s.usage.releases_7d,
        s.usage.asked_7d,
        t(s.usage.first_seen),
        s.usage.rotate_by.as_deref().unwrap_or("-"),
        if hints.is_empty() { "-".to_string() } else { hints.join(",") }
    )
}

/// The policy as listed: `allow+helper` for a helper secret with policy allow.
fn policy_label(s: &crate::state::SecretInfo) -> String {
    if s.helper { format!("{}+helper", s.policy) } else { s.policy.to_string() }
}

/// Whether `pid`'s stdout (as root sees `<proc>/<pid>/fd/1`) is a pipe or a socket: what a helper may write to.
pub fn helper_stdout_ok(proc_root: &Path, pid: u32) -> Result<(), String> {
    use std::os::unix::fs::FileTypeExt;
    let m = std::fs::metadata(proc_root.join(pid.to_string()).join("fd/1"))
        .map_err(|_| "rootnod helper: cannot see where its output goes".to_string())?;
    let t = m.file_type();
    if t.is_fifo() || t.is_socket() {
        Ok(())
    } else {
        Err("rootnod helper writes only into a pipe or socket a program reads, not a terminal or a file".into())
    }
}

/// Whether `pid`'s stdout (as root sees `<proc>/<pid>/fd/1`) is a terminal only root can read: the only place the
/// KEK's paper form is shown (P7-01).
///
/// - fd 1 is a character device named `/dev/pts/*`, `/dev/tty*` or `/dev/console`; a pipe, a socket (the journal), a
///   file, `/dev/null` or anything it cannot see is refused;
/// - it is the requester's controlling terminal (`/dev/tty` stands for it);
/// - a virtual console or serial line passes. A pty passes only if every process that holds its master
///   (`/dev/ptmx`, matched by `tty-index` in `fdinfo`) runs as root in all its uids, and, recursively, if such a
///   holder has a controlling pty itself (sudo's `use_pty`, a root `script` or `tmux` client), that one passes too.
///   An agent's own pty (`script -qc`, tmux, its terminal emulator) has a master held by the owner's uid: refused. So
///   the export works from a root login (break-glass SSH as root, whose `sshd-session` holds the master, or the
///   console), not from `sudo` in a user's terminal. Anything it cannot see fails closed.
pub fn terminal_stdout_ok(proc_root: &Path, pid: u32) -> Result<(), String> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let fd = proc_root.join(pid.to_string()).join("fd/1");
    let refuse =
        || "recovery export writes only to root's terminal, never into a file, a pipe or the journal".to_string();
    let target = std::fs::read_link(&fd).map_err(|_| refuse())?;
    let m = std::fs::metadata(&fd).map_err(|_| refuse())?;
    let t = target.to_string_lossy();
    let named = t.starts_with("/dev/pts/") || t.starts_with("/dev/tty") || t == "/dev/console";
    if !(m.file_type().is_char_device() && named) {
        return Err(refuse());
    }
    let ctty = controlling_tty(proc_root, pid).ok_or_else(refuse)?;
    let dev = if dev_parts(m.rdev()) == (5, 0) { ctty } else { m.rdev() };
    if dev == 0 || dev != ctty {
        return Err("recovery export writes only to the requester's own controlling terminal".into());
    }
    root_only_terminal(proc_root, dev, 0)
}

/// (major, minor) of a device number as glibc encodes it (and `/proc/<pid>/stat` field 7 for the usual sizes).
fn dev_parts(dev: u64) -> (u64, u64) {
    (((dev >> 8) & 0xfff) | ((dev >> 32) & !0xfff), (dev & 0xff) | ((dev >> 12) & !0xff))
}

/// The controlling terminal (`tty_nr`, field 7 of `/proc/<pid>/stat`; 0: none).
fn controlling_tty(proc_root: &Path, pid: u32) -> Option<u64> {
    let stat = std::fs::read_to_string(proc_root.join(pid.to_string()).join("stat")).ok()?;
    // After the command name in parentheses (which may hold anything): state, ppid, pgrp, session, tty_nr.
    let rest = &stat[stat.rfind(')')? + 1..];
    rest.split_whitespace().nth(4)?.parse::<i64>().ok().and_then(|v| u64::try_from(v).ok())
}

/// Whether every uid on the `Uid:` line of `/proc/<pid>/status` is 0.
fn runs_as_root(proc_root: &Path, pid: &str) -> Option<bool> {
    let status = std::fs::read_to_string(proc_root.join(pid).join("status")).ok()?;
    let line = status.lines().find_map(|l| l.strip_prefix("Uid:"))?;
    let uids: Vec<&str> = line.split_whitespace().collect();
    Some(uids.len() == 4 && uids.iter().all(|u| *u == "0"))
}

/// The pids holding the master of pty `index` (fds pointing at `/dev/ptmx` whose `fdinfo` says `tty-index: index`).
fn pty_master_holders(proc_root: &Path, index: u64) -> Result<Vec<String>, String> {
    let cannot = || "recovery export cannot see who holds the terminal".to_string();
    let mut out = Vec::new();
    for e in std::fs::read_dir(proc_root).map_err(|_| cannot())? {
        let e = e.map_err(|_| cannot())?;
        let name = e.file_name().to_string_lossy().to_string();
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let fds = match std::fs::read_dir(e.path().join("fd")) {
            Ok(f) => f,
            // Gone since it was listed.
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return Err(cannot()),
        };
        for f in fds.flatten() {
            let Ok(link) = std::fs::read_link(f.path()) else { continue };
            if link != Path::new("/dev/ptmx") && link != Path::new("/dev/pts/ptmx") {
                continue;
            }
            let info = std::fs::read_to_string(e.path().join("fdinfo").join(f.file_name())).map_err(|_| cannot())?;
            let idx = info.lines().find_map(|l| l.strip_prefix("tty-index:")).map(str::trim);
            // A master whose index the kernel does not say cannot be ruled out.
            match idx.map(str::parse::<u64>) {
                Some(Ok(i)) if i == index => out.push(name.clone()),
                Some(Ok(_)) => {}
                _ => return Err(cannot()),
            }
        }
    }
    Ok(out)
}

/// See [`terminal_stdout_ok`]: terminal `dev` and, for a pty, everyone holding its master, recursively.
fn root_only_terminal(proc_root: &Path, dev: u64, depth: usize) -> Result<(), String> {
    let (major, minor) = dev_parts(dev);
    if !(136..=143).contains(&major) {
        // A virtual console (4, 0..63), a serial line, the console: no master another process could read.
        return if dev == 0 { Err("recovery export needs a terminal".into()) } else { Ok(()) };
    }
    if depth >= 4 {
        return Err("recovery export: the terminal is nested too deep to check".into());
    }
    let index = (major - 136) * 256 + minor;
    let holders = pty_master_holders(proc_root, index)?;
    if holders.is_empty() {
        return Err("recovery export cannot see who holds the terminal".into());
    }
    for h in holders {
        if runs_as_root(proc_root, &h) != Some(true) {
            return Err("recovery export refuses a terminal a non-root process can read (an agent's pty, tmux, sudo \
                        from a user's terminal); run it in a root login: SSH as root or the console"
                .into());
        }
        let Some(outer) = controlling_tty(proc_root, h.parse().unwrap_or(0)) else {
            return Err("recovery export cannot see who holds the terminal".into());
        };
        if outer != 0 {
            root_only_terminal(proc_root, outer, depth + 1)?;
        }
    }
    Ok(())
}

/// True while the client still holds the connection: a non-blocking peek sees EOF once it has gone.
fn connected(stream: &UnixStream) -> bool {
    use nix::sys::socket::{MsgFlags, recv};
    use std::os::fd::AsRawFd;
    let mut b = [0u8; 1];
    match recv(stream.as_raw_fd(), &mut b, MsgFlags::MSG_PEEK | MsgFlags::MSG_DONTWAIT) {
        Ok(0) => false,
        Ok(_) => true,
        Err(e) => e == nix::errno::Errno::EAGAIN || e == nix::errno::Errno::EINTR,
    }
}

/// The process that connected, as a pidfd, watched while its secret request waits (P7-06). `None` when the kernel
/// does not say: the request then counts as abandoned at once.
fn requester(stream: &UnixStream) -> Option<std::os::fd::OwnedFd> {
    getsockopt(stream, sockopt::PeerPidfd).ok()
}

/// True while the client holds the connection and the process that asked still runs. The connection alone is not
/// enough during a long `--wait`: a child that inherited the socket would keep it open after the requester ended.
fn still_there(stream: &UnixStream, requester: Option<&std::os::fd::OwnedFd>) -> bool {
    connected(stream) && requester.is_some_and(|fd| matches!(crate::peer::pidfd_pid(fd), Ok(Some(_))))
}

fn peer_uid_ok(stream: &UnixStream, want: u32) -> bool {
    getsockopt(stream, sockopt::PeerCredentials).is_ok_and(|c| c.uid() == want)
}

pub use rootnod_core::display_arg;

impl Server {
    pub fn new(approver: Arc<Approver>, policy: PolicySource, peer_uid: u32) -> Self {
        Server {
            approver,
            policy,
            proc_root: crate::peer::proc_root(),
            peer_uid,
            active: AtomicUsize::new(0),
            active_secret: std::sync::Mutex::new(std::collections::HashMap::new()),
            judge: None,
        }
    }

    /// The judge for auto-approval (ADR-0016). Without one, `Admission::Judge` cannot occur (the daemon forces the mode
    /// off); should it occur anyway, the request goes to the owner.
    pub fn with_judge(mut self, judge: Arc<dyn Judge>) -> Self {
        self.judge = Some(JudgeHandle(judge));
        self
    }

    /// Accepts PAM connections forever.
    pub fn serve_pam(self: &Arc<Self>, listener: UnixListener) {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { continue };
            if self.active.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
                self.active.fetch_sub(1, Ordering::SeqCst);
                let mut s = stream;
                let _ = s.write_all(b"DENY busy\n");
                continue;
            }
            let me = self.clone();
            let spawned = std::thread::Builder::new().name("pam".into()).spawn(move || {
                me.handle_pam(stream);
                me.active.fetch_sub(1, Ordering::SeqCst);
            });
            if spawned.is_err() {
                self.active.fetch_sub(1, Ordering::SeqCst);
            }
        }
    }

    /// Accepts secret requests forever (P3-02). The socket is open to every local user; who asks comes from the kernel.
    pub fn serve_secret(self: &Arc<Self>, listener: UnixListener) {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            // The uid from the kernel decides at once: users who may not ask take no slot and no thread.
            let Ok(cred) = getsockopt(&stream, sockopt::PeerCredentials) else { continue };
            let uid = cred.uid();
            if !self.approver.may_ask_secrets(uid) {
                Self::deny(&mut stream, &format!("uid {uid} may not ask for secrets (secret_users)"));
                continue;
            }
            if !self.take_secret_slot(uid) {
                Self::deny(&mut stream, "busy");
                continue;
            }
            let me = self.clone();
            let spawned = std::thread::Builder::new().name("secret".into()).spawn(move || {
                me.handle_secret(stream);
                me.free_secret_slot(uid);
            });
            if spawned.is_err() {
                self.free_secret_slot(uid);
            }
        }
    }

    fn take_secret_slot(&self, uid: u32) -> bool {
        let mut m = self.active_secret.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if m.values().sum::<usize>() >= MAX_SECRET_CONNECTIONS
            || m.get(&uid).copied().unwrap_or(0) >= MAX_SECRET_CONNECTIONS_PER_UID
        {
            return false;
        }
        *m.entry(uid).or_insert(0) += 1;
        true
    }

    fn free_secret_slot(&self, uid: u32) {
        let mut m = self.active_secret.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(n) = m.get_mut(&uid) {
            *n -= 1;
            if *n == 0 {
                m.remove(&uid);
            }
        }
    }

    /// One secret request: `rootnod-secret/1 <name> <ENV|->`. The reply is `PENDING <id> <code> <secs>` while the
    /// owner decides, then `VALUE <hex>` or `DENY <reason>` (or just `DENY`, never a value, on any other path).
    pub fn handle_secret(&self, mut stream: UnixStream) {
        let Some(line) = read_line_by(&stream, MAX_SECRET_LINE, SECRET_LINE_DEADLINE) else {
            return Self::deny(&mut stream, "bad request");
        };
        if line == format!("{SECRET_PROTOCOL} list\n") {
            return self.secret_list(&mut stream);
        }
        // `rootnod-secret/1 status` → `RECOVERY verified|exported|missing`, `END` (for `rootnod doctor`).
        if line == format!("{SECRET_PROTOCOL} status\n") {
            let uid = match getsockopt(&stream, sockopt::PeerCredentials) {
                Ok(c) => c.uid(),
                Err(_) => return Self::deny(&mut stream, "cannot identify the requester"),
            };
            return match self.approver.recovery_status_for(uid) {
                Ok(s) => Self::reply(&mut stream, &format!("RECOVERY {}\nEND\n", s.as_str())),
                Err(e) => Self::deny(&mut stream, &e.to_string()),
            };
        }
        // `rootnod-secret/1 auto-status` → `AUTO <mode> <paused|active>` (for `rootnod doctor`). Only the mode and
        // whether it is paused: no counts. `serve_secret` has already refused any uid outside `secret_users`, so a
        // stranger never gets here; it creates no request, journal entry or card.
        if line == format!("{SECRET_PROTOCOL} auto-status\n") {
            let st = self.approver.auto_status();
            return Self::reply(
                &mut stream,
                &format!("AUTO {} {}\n", st.mode.name(), if st.paused { "paused" } else { "active" }),
            );
        }
        if line.starts_with(&format!("{SECRET_PROTOCOL} BATCH ")) {
            let Some(uses) = parse_batch_line(&line) else { return Self::deny(&mut stream, "bad request") };
            let peer = match read_secret_peer(&stream, &self.proc_root) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("rootnod-approver: cannot read the secret requester: {e}");
                    return Self::deny(&mut stream, "cannot identify the requester");
                }
            };
            return self.decide_secret_batch(&mut stream, &peer, &uses);
        }
        let Some((name, env)) = parse_secret_line(&line) else { return Self::deny(&mut stream, "bad request") };
        let peer = match read_secret_peer(&stream, &self.proc_root) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("rootnod-approver: cannot read the secret requester: {e}");
                return Self::deny(&mut stream, "cannot identify the requester");
            }
        };
        self.decide_secret(&mut stream, &peer, &name, env.as_deref());
    }

    /// `rootnod-secret/1 list`: `SECRET <name>\t<policy>\t<description>` lines, then `END`. Names and policies only,
    /// never a value; only for `secret_users` (the uid is the kernel's). Agents get no usage (P7-05): that is for root's
    /// `admin secret list` and the phone.
    fn secret_list(&self, stream: &mut UnixStream) {
        let uid = match getsockopt(&*stream, sockopt::PeerCredentials) {
            Ok(c) => c.uid(),
            Err(_) => return Self::deny(stream, "cannot identify the requester"),
        };
        match self.approver.secret_catalog(uid) {
            Ok(all) => {
                let mut out: String = all
                    .iter()
                    .map(|s| format!("SECRET {}\t{}\t{}\n", s.name, policy_label(s), s.description))
                    .collect();
                out.push_str("END\n");
                Self::reply(stream, &out);
            }
            Err(e) => Self::deny(stream, &e.to_string()),
        }
    }

    /// The decision for an identified peer (split out so tests can supply the peer). The peer's own command line must
    /// ask for this secret under this variable: that command line, not the client's message, is what the owner sees.
    pub fn decide_secret(&self, stream: &mut UnixStream, peer: &PeerInfo, name: &str, env: Option<&str>) {
        if peer.euid != peer.uid {
            return Self::deny(stream, "a setuid requester cannot ask for a secret");
        }
        let Some(call) = rootnod_core::secret_args::parse(&peer.cmdline) else {
            return Self::deny(
                stream,
                "the requester's command line is not rootnod run --secret or rootnod secret get",
            );
        };
        if !call.uses.iter().any(|u| u.name == name && u.env.as_deref() == env) {
            return Self::deny(stream, "the requester's command line does not ask for this secret");
        }
        let helper = call.kind.is_helper();
        // A helper's value goes to the program that reads its stdout: a pipe or a socket. Not a terminal or a file,
        // where an agent would read it (its tool output is a file). Checked here, on the requester's own fd 1, not
        // trusted from the client. A net like scrubbing, not a boundary: `| cat` passes it.
        if helper && let Err(why) = helper_stdout_ok(&self.proc_root, peer.pid) {
            return Self::deny(stream, &why);
        }
        let allowed = match self.approver.admit_secret_as(peer, name, env, call.argv, helper) {
            Admission::Allow { id, .. } => Some(id),
            Admission::Deny { reason, .. } => return Self::deny(stream, &reason),
            // Secret requests never take the automatic path (ADR-0016).
            Admission::Judge { .. } => return Self::deny(stream, "not a sudo request"),
            Admission::Ask { id, code, expires_at } => {
                let secs = expires_at.saturating_sub(
                    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs()),
                );
                Self::reply(stream, &format!("PENDING {id} {code} {secs}\n"));
                let s: &UnixStream = stream;
                let who = requester(s);
                match self.approver.wait(&id, &|| still_there(s, who.as_ref())) {
                    Final::Allow => Some(id),
                    Final::Deny(why) => return Self::deny(stream, why),
                }
            }
        };
        if let Some(id) = allowed {
            match self.approver.release_for(name, Some(&id)) {
                Ok(value) => {
                    let hex = rootnod_vault::hex::encode(&value);
                    // Sized up front: no reallocation leaves a copy of the value behind.
                    let mut line = zeroize::Zeroizing::new(String::with_capacity(7 + hex.len()));
                    line.push_str("VALUE ");
                    line.push_str(&hex);
                    line.push('\n');
                    Self::reply(stream, &line);
                }
                Err(e) => Self::deny(stream, &e.to_string()),
            }
        }
    }

    /// A batch (P7-02): the peer's own command line must be `rootnod run` and ask for every one of `uses` under its
    /// variable. Replies `PENDING <id> <code> <secs>` for each request the owner must decide (usually one), then one
    /// `VALUE <hex>` line per secret in the order asked, all in one write and only once every secret is allowed; any
    /// refusal is a single `DENY <reason>` and no value.
    pub fn decide_secret_batch(&self, stream: &mut UnixStream, peer: &PeerInfo, uses: &[(String, String)]) {
        use rootnod_core::secret_args::CallKind;
        if peer.euid != peer.uid {
            return Self::deny(stream, "a setuid requester cannot ask for a secret");
        }
        let Some(call) = rootnod_core::secret_args::parse(&peer.cmdline).filter(|c| c.kind == CallKind::Run) else {
            return Self::deny(stream, "the requester's command line is not rootnod run --secret");
        };
        if !uses.iter().all(|(n, e)| call.uses.iter().any(|u| u.name == *n && u.env.as_deref() == Some(e.as_str()))) {
            return Self::deny(stream, "the requester's command line does not ask for these secrets");
        }
        let probe = stream.try_clone();
        let who = requester(stream);
        let mut pending =
            |id: &str, code: &str, secs: u64| Self::reply(stream, &format!("PENDING {id} {code} {secs}\n"));
        let still = || probe.as_ref().is_ok_and(|p| still_there(p, who.as_ref()));
        let consumed = match self.approver.admit_secret_batch(peer, uses, &call.argv, &mut pending, &still) {
            Ok(c) => c,
            Err(why) => return Self::deny(stream, &why),
        };
        let mut values = Vec::with_capacity(uses.len());
        for (name, _) in uses {
            let id = consumed.iter().find(|(_, names)| names.contains(name)).map(|(id, _)| id.as_str());
            match self.approver.release_for(name, id) {
                Ok(v) => values.push(v),
                Err(e) => {
                    // None of the values goes out: the others' requests are journaled as not released too.
                    let why = e.to_string();
                    let others: Vec<(String, Vec<String>)> = consumed
                        .iter()
                        .map(|(id, names)| (id.clone(), names.iter().filter(|n| *n != name).cloned().collect()))
                        .collect();
                    self.approver.not_released(&others, &why);
                    return Self::deny(stream, &why);
                }
            }
        }
        let len: usize = values.iter().map(|v| 7 + 2 * v.len()).sum();
        // Sized up front: no reallocation leaves a copy of a value behind.
        let mut out = zeroize::Zeroizing::new(String::with_capacity(len));
        for v in &values {
            let hex = zeroize::Zeroizing::new(rootnod_vault::hex::encode(v));
            out.push_str("VALUE ");
            out.push_str(&hex);
            out.push('\n');
        }
        Self::reply(stream, &out);
    }

    /// Accepts admin connections forever (one at a time).
    pub fn serve_admin(self: &Arc<Self>, listener: UnixListener) {
        for stream in listener.incoming().flatten() {
            self.handle_admin(stream);
        }
    }

    fn reply(stream: &mut UnixStream, line: &str) {
        let _ = stream.set_write_timeout(Some(READ_TIMEOUT));
        let _ = stream.write_all(line.as_bytes());
    }

    fn deny(stream: &mut UnixStream, reason: &str) {
        let reason: String = reason.chars().map(|c| if c.is_ascii_graphic() || c == ' ' { c } else { '?' }).collect();
        Self::reply(stream, &format!("DENY {reason}\n"));
    }

    /// One PAM request. Every path that does not end in a consumed allow replies DENY (or just closes).
    pub fn handle_pam(&self, mut stream: UnixStream) {
        if !peer_uid_ok(&stream, self.peer_uid) {
            return;
        }
        let Some(line) = read_line(&stream) else { return Self::deny(&mut stream, "bad request") };
        let Some((version, service, ruser)) = parse_pam_line(&line) else {
            return Self::deny(&mut stream, "bad request");
        };
        let peer = match read_peer(&stream, &self.proc_root) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("rootnod-approver: cannot read the peer: {e}");
                return Self::deny(&mut stream, "cannot identify the requester");
            }
        };
        self.decide(&mut stream, &peer, &service, &ruser, version);
    }

    /// The decision for an identified peer (split out so tests can supply the peer). `version` is the client's
    /// protocol: only a `rootnod-pam/2` client is ever sent a `NOTE`.
    pub fn decide(&self, stream: &mut UnixStream, peer: &PeerInfo, service: &str, ruser: &str, version: u8) {
        if peer.euid != self.peer_uid {
            return Self::deny(stream, "requester is not sudo");
        }
        if username(peer.uid).as_deref() != Some(ruser) {
            return Self::deny(stream, "requesting user does not match the process");
        }
        let policy = self.policy.load();
        match self.approver.admit_sudo(peer, service, &policy) {
            Admission::Allow { .. } => Self::reply(stream, "ALLOW\n"),
            Admission::Deny { reason, .. } => Self::deny(stream, &reason),
            // Judged on this connection's own thread (it may take up to a minute), always, on every path: a request
            // left `Judging` would never end. Nothing is sent before the verdict.
            Admission::Judge { id } => {
                let judged = {
                    let s: &UnixStream = stream;
                    let judge: &dyn Judge = self.judge.as_ref().map_or(&NoJudge, |j| j.0.as_ref());
                    self.approver.judge(&id, judge, &|| connected(s))
                };
                match judged {
                    Judged::Allow => Self::reply(stream, "ALLOW\n"),
                    Judged::Gone => {
                        let why = if connected(stream) { "expired" } else { "abandoned" };
                        Self::deny(stream, why);
                    }
                    Judged::Ask { code, expires_at, note } => {
                        self.pending_then_wait(stream, &id, &code, expires_at, note.as_deref(), version);
                    }
                }
            }
            Admission::Ask { id, code, expires_at } => {
                let note = self.approver.card_note(&id);
                self.pending_then_wait(stream, &id, &code, expires_at, note.as_deref(), version);
            }
        }
    }

    /// The note (to a protocol 2 client only), `PENDING`, and the wait for the owner. In `observe`, the judge is asked
    /// beside the owner on a thread of its own, once `PENDING` is out.
    fn pending_then_wait(
        &self,
        stream: &mut UnixStream,
        id: &str,
        code: &str,
        expires_at: u64,
        note: Option<&str>,
        version: u8,
    ) {
        let secs = expires_at.saturating_sub(
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs()),
        );
        let mut out = String::new();
        if version >= 2
            && let Some(line) = note.and_then(note_line)
        {
            out.push_str(&line);
        }
        out.push_str(&format!("PENDING {id} {code} {secs}\n"));
        Self::reply(stream, &out);
        if self.approver.config().auto.mode == AutoMode::Observe
            && let Some(judge) = &self.judge
        {
            // Bounded by the judge's slots: two run, eight wait, any further one is refused at once inside `observe`.
            let (approver, judge, id) = (self.approver.clone(), judge.0.clone(), id.to_string());
            let _ = std::thread::Builder::new().name("observe".into()).spawn(move || approver.observe(&id, &*judge));
        }
        let s: &UnixStream = stream;
        match self.approver.wait(id, &|| connected(s)) {
            Final::Allow => Self::reply(stream, "ALLOW\n"),
            Final::Deny(why) => Self::deny(stream, why),
        }
    }

    /// One admin command. The peer must be root.
    pub fn handle_admin(&self, mut stream: UnixStream) {
        if !peer_uid_ok(&stream, self.peer_uid) {
            return;
        }
        let Some(line) = read_admin_line(&stream) else { return };
        let Ok(line) = std::str::from_utf8(&line) else { return };
        let mut words = line.trim_end().splitn(2, ' ');
        let reply = match (words.next(), words.next()) {
            (Some("pending"), None) => {
                let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
                let mut out = String::new();
                for p in self.approver.pending() {
                    let (service, argv, cwd) = match &p.request.action {
                        Action::Sudo(s) => (s.service.clone(), &s.argv, &s.cwd),
                        // Which secrets, into which variables (`secret get`: printed), for the root terminal too.
                        Action::Secret(s) => {
                            (format!("secret {} as {}", s.name, s.env.as_deref().unwrap_or("output")), &s.argv, &s.cwd)
                        }
                    };
                    let argv: Vec<String> = argv.iter().map(|a| display_arg(a)).collect();
                    let anc: Vec<String> = p.request.ancestry.iter().map(|a| display_arg(&a.comm)).collect();
                    out.push_str(&format!(
                        "{}\t{}\t{}s\tuid={}\t{}\t{}\t{}\t{}\t{}\n",
                        p.id,
                        p.code,
                        p.request.expires_at.saturating_sub(now),
                        p.request.requester.uid,
                        service,
                        p.rule_id,
                        display_arg(cwd),
                        anc.join("<"),
                        argv.join(" "),
                    ));
                }
                out.push_str("END\n");
                out
            }
            (Some("approve"), Some(id)) => match self.approver.approve_terminal(id) {
                Ok(()) => "OK\n".into(),
                Err(e) => format!("ERR {e}\n"),
            },
            (Some("deny"), Some(id)) => match self.approver.deny(id, "terminal") {
                Ok(()) => "OK\n".into(),
                Err(e) => format!("ERR {e}\n"),
            },
            (Some(cmd), rest) if cmd.starts_with("enroll") || cmd == "credentials" || cmd == "revoke" => {
                self.admin_credentials(cmd, rest)
            }
            (Some("vault-recovery-export"), None) => self.recovery_export(&stream),
            // `auto-status` → `<mode>\t<paused|active>\tsuspended=N\tusers=N\tauto=N\tasked=N`, `END` (ADR-0016 §5).
            (Some("auto-status"), None) => {
                let st = self.approver.auto_status();
                format!(
                    "{}\t{}\tsuspended={}\tusers={}\tauto={}\tasked={}\nEND\n",
                    st.mode.name(),
                    if st.paused { "paused" } else { "active" },
                    st.suspended,
                    st.suspended_users,
                    st.today_auto,
                    st.today_asked
                )
            }
            (Some("auto-pause"), None) => match self.approver.auto_pause("terminal") {
                Ok(()) => "OK\n".into(),
                Err(e) => format!("ERR {e}\n"),
            },
            (Some("auto-resume"), None) => match self.approver.auto_resume("terminal") {
                Ok(()) => "OK\n".into(),
                Err(e) => format!("ERR {e}\n"),
            },
            // `sudo-suggest <days> <min>` (P8-03) → per command line approved often, `SUGGEST <approvals>\t<last>\t
            // <command>` followed by `RULE <hex TOML>`, or `SEEN <approvals>\t<last>\t<why no rule>\t<command>`;
            // then `END`. Read-only: it changes nothing.
            (Some("sudo-suggest"), Some(args)) => {
                let mut it = args.split(' ').map(str::parse::<u64>);
                let (Some(Ok(days)), Some(Ok(min)), None) = (it.next(), it.next(), it.next()) else {
                    return Self::reply(&mut stream, "ERR usage: sudo-suggest <days> <min>\n");
                };
                let policy = self.policy.load();
                let now = self.approver.now();
                let min = u32::try_from(min).unwrap_or(u32::MAX);
                let mut out = String::new();
                // The files a rule would rely on must be root's: the binary sudo resolves and every path-like
                // argument, as for a command grant (a rule holds in every working directory, so relative paths are
                // refused before this).
                let trust = &self.approver.config().trust;
                let files_ok = |argv: &[Vec<u8>]| trust.rule_files_ok(argv);
                let decisions = self.approver.sudo_decisions();
                for s in rootnod_policy::suggest::suggest(&policy, &decisions, now, days, min, &files_ok) {
                    // Printable ASCII only (`\xNN` for the rest: no control, bidi or zero-width character reaches
                    // root's terminal), the same form as `pending` and the card.
                    let shown = s.words.iter().map(|w| rootnod_core::display_arg(w)).collect::<Vec<_>>().join(" ");
                    match (&s.rule, s.no_rule) {
                        (Some((_, toml)), _) => {
                            out.push_str(&format!("SUGGEST {}\t{}\t{shown}\n", s.approvals, s.last));
                            out.push_str(&format!("RULE {}\n", rootnod_vault::hex::encode(toml.as_bytes()).as_str()));
                        }
                        (None, why) => {
                            let why = why.unwrap_or(rootnod_policy::suggest::NOT_SAFE);
                            out.push_str(&format!("SEEN {}\t{}\t{why}\t{shown}\n", s.approvals, s.last));
                        }
                    }
                }
                out.push_str("END\n");
                out
            }
            (Some(cmd), rest) if cmd.starts_with("secret") || cmd.starts_with("vault") => self.admin_vault(cmd, rest),
            _ => "ERR unknown command\n".into(),
        };
        Self::reply(&mut stream, &reply);
    }

    /// `vault-recovery-export` → `KEK <version> <hex>` lines, `OK` (P7-01). Only when the requester's stdout is a
    /// terminal, which the approver checks itself; the CLI checks too. The reply is built in a buffer wiped after use.
    fn recovery_export(&self, stream: &UnixStream) -> String {
        let peer = match read_peer(stream, &self.proc_root) {
            Ok(p) => p,
            Err(_) => return "ERR cannot identify the requester\n".into(),
        };
        if let Err(why) = terminal_stdout_ok(&self.proc_root, peer.pid) {
            return format!("ERR {why}\n");
        }
        match self.approver.recovery_export() {
            Ok(keys) => {
                let mut out = zeroize::Zeroizing::new(String::with_capacity(keys.len() * 80 + 4));
                for (v, k) in &keys {
                    out.push_str("KEK ");
                    out.push_str(&v.to_string());
                    out.push(' ');
                    out.push_str(&rootnod_vault::hex::encode(&k[..]));
                    out.push('\n');
                }
                out.push_str("OK\n");
                let mut s = stream;
                let _ = s.set_write_timeout(Some(READ_TIMEOUT));
                let _ = s.write_all(out.as_bytes());
                // Already answered: the caller's reply is empty.
                String::new()
            }
            Err(e) => format!("ERR {e}\n"),
        }
    }
}

impl Server {
    /// Vault commands (P3-01). Root only, like every admin command. Values arrive in hex on `secret-set` and never
    /// leave: `vault-status` → `STATUS <key versions> <versions in use> <count>` (versions comma-separated, `-` for
    /// none); `secrets` → `<name>\t<kek version>\t<created>\t<updated>\t<policy>` lines; `secret-set <name> <hex value>`;
    /// `secret-policy <name> ask|ask+grant[:<minutes>]|allow|deny`;
    /// `secret-rm <name>`; `vault-rotate` → `ROTATED <re-wrapped> <already current>`; `vault-check` → `CHECKED <n>`
    /// once every secret opens with the loaded keys.
    fn admin_vault(&self, cmd: &str, rest: Option<&str>) -> String {
        // Proxy routes and GitHub Apps (P7-07, P7-08): root's terminal only, like every admin command.
        if let Some(reply) = crate::proxy::admin(&self.approver, cmd, rest) {
            return reply;
        }
        let list = |v: &[u32]| {
            if v.is_empty() { "-".to_string() } else { v.iter().map(u32::to_string).collect::<Vec<_>>().join(",") }
        };
        let res = match (cmd, rest.map(|r| r.split_once(' ').unwrap_or((r, "")))) {
            ("vault-status", None) => self.approver.vault_status().map(|s| {
                format!(
                    "STATUS {} {} {}\nRECOVERY {}\nOK\n",
                    list(&s.key_versions),
                    list(&s.in_use),
                    s.secrets,
                    self.approver.recovery_status().as_str()
                )
            }),
            // `vault-recovery-verify <version> <hex key>` → `MATCH` (journaled) or `DIFFERENT`.
            ("vault-recovery-verify", Some((version, key))) => {
                let Ok(version) = version.parse::<u32>() else { return "ERR bad version\n".into() };
                let Some(key) = rootnod_vault::hex::decode(key) else { return "ERR the key is not hex\n".into() };
                self.approver
                    .recovery_verify(version, &key)
                    .map(|same| if same { "MATCH\nOK\n".into() } else { "DIFFERENT\nOK\n".into() })
            }
            // `secret-leaked <name>` → policy deny at once, then `RELEASE <at>\t<uid>\t<session>\t<cwd>\t<env>\t<command>`
            // lines for the recent releases, newest first (P7-04). Never a value.
            ("secret-leaked", Some((name, ""))) => self.approver.secret_leaked(name).map(|items| {
                let mut out = String::new();
                for i in items {
                    let f = |o: Option<String>| o.unwrap_or_else(|| "-".into()).replace('\t', " ");
                    out.push_str(&format!(
                        "RELEASE {}\t{}\t{}\t{}\t{}\t{}\n",
                        i.at,
                        i.uid.map_or_else(|| "-".into(), |u| u.to_string()),
                        f(i.session),
                        f(i.cwd),
                        f(i.env),
                        f(i.command)
                    ));
                }
                out.push_str("OK\n");
                out
            }),
            ("secrets", None) => self.approver.secrets().map(|all| {
                let mut out: String = all
                    .iter()
                    .map(|s| {
                        format!(
                            "{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
                            s.name,
                            s.kek,
                            s.created_at,
                            s.updated_at,
                            policy_label(s),
                            s.description,
                            usage_fields(s, self.approver.now())
                        )
                    })
                    .collect();
                out.push_str("END\n");
                out
            }),
            ("secret-set", Some((name, value))) => {
                let Some(value) = rootnod_vault::hex::decode(value) else { return "ERR the value is not hex\n".into() };
                self.approver.secret_put(name, &value, "terminal").map(|()| "OK\n".into())
            }
            // `secret-import <name> <policy> <hex value> [<hex description>]`: a new secret, never a replacement.
            ("secret-import", Some((name, rest))) => {
                let mut f = rest.split(' ');
                let (Some(policy), Some(value), desc, None) = (f.next(), f.next(), f.next(), f.next()) else {
                    return "ERR usage: secret-import <name> <policy> <hex value> [<hex description>]\n".into();
                };
                let policy = match policy.parse() {
                    Ok(p) => p,
                    Err(e) => return format!("ERR {e}\n"),
                };
                let Some(value) = rootnod_vault::hex::decode(value) else { return "ERR the value is not hex\n".into() };
                let desc = match desc.map(|d| rootnod_vault::hex::decode(d).map(|b| String::from_utf8(b.to_vec()))) {
                    None => String::new(),
                    Some(Some(Ok(d))) => d,
                    Some(_) => return "ERR the description is not hex UTF-8\n".into(),
                };
                self.approver.secret_import(name, &value, policy, &desc, "terminal").map(|()| "OK\n".into())
            }
            // `secret-helper <name> on|off`: whether `rootnod helper` may have it (with policy allow).
            // `secret-rotate-by <name> <YYYY-MM-DD|off>` (P7-05): the owner's reminder, root's terminal only.
            ("secret-rotate-by", Some((name, date))) => {
                let date = if date == "off" { None } else { Some(date) };
                self.approver.secret_rotate_by(name, date, "terminal").map(|()| "OK\n".into())
            }
            ("secret-helper", Some((name, on @ ("on" | "off")))) => {
                self.approver.secret_helper(name, on == "on", "terminal").map(|()| "OK\n".into())
            }
            // `secret-describe <name> [<hex description>]` (none: remove it).
            ("secret-describe", Some((name, desc))) => {
                let desc = if desc.is_empty() {
                    String::new()
                } else {
                    match rootnod_vault::hex::decode(desc).map(|b| String::from_utf8(b.to_vec())) {
                        Some(Ok(d)) => d,
                        _ => return "ERR the description is not hex UTF-8\n".into(),
                    }
                };
                self.approver.secret_describe(name, &desc).map(|()| "OK\n".into())
            }
            // `secret-verify <name> <hex value>` → `MATCH` or `DIFFERENT`.
            ("secret-verify", Some((name, value))) => {
                let Some(value) = rootnod_vault::hex::decode(value) else { return "ERR the value is not hex\n".into() };
                self.approver
                    .secret_matches(name, &value)
                    .map(|same| if same { "MATCH\nOK\n".into() } else { "DIFFERENT\nOK\n".into() })
            }
            ("secret-rm", Some((name, ""))) => self.approver.secret_delete(name, "terminal").map(|()| "OK\n".into()),
            // `secret-bind <name> [<dir>...|off]` (P8-04): no directory lists the binding as `BOUND <dir>` lines.
            ("secret-bind", Some((name, ""))) => Ok(self
                .approver
                .secret_binding(name)
                .iter()
                .map(|d| format!("BOUND {d}\n"))
                .chain(std::iter::once("OK\n".to_string()))
                .collect()),
            ("secret-bind", Some((name, "off"))) => {
                self.approver.secret_bind(name, &[], "terminal").map(|()| "OK\n".into())
            }
            ("secret-bind", Some((name, dirs))) => {
                let dirs: Vec<String> = dirs.split(' ').map(str::to_string).collect();
                self.approver.secret_bind(name, &dirs, "terminal").map(|()| "OK\n".into())
            }
            // `secret-group-grant <group> [on|off]` (P8-05): without on/off it answers `ON` or `OFF`.
            ("secret-group-grant", Some((group, ""))) => {
                Ok(format!("{}\nOK\n", if self.approver.secret_group_grant_on(group) { "ON" } else { "OFF" }))
            }
            ("secret-group-grant", Some((group, on @ ("on" | "off")))) => {
                self.approver.secret_group_grant(group, on == "on", "terminal").map(|()| "OK\n".into())
            }
            // `secret-rename <old> <new>` (P8-02).
            ("secret-rename", Some((old, new))) if !new.is_empty() && !new.contains(' ') => {
                self.approver.secret_rename(old, new, "terminal").map(|()| "OK\n".into())
            }
            ("secret-policy", Some((name, policy))) => match policy.parse() {
                Ok(p) => self.approver.secret_policy(name, p, "terminal").map(|()| "OK\n".into()),
                Err(e) => return format!("ERR {e}\n"),
            },
            ("vault-check", None) => self.approver.vault_check().map(|n| format!("CHECKED {n}\nOK\n")),
            ("vault-rotate", None) => {
                self.approver.vault_rotate().map(|r| format!("ROTATED {} {}\nOK\n", r.rewrapped, r.current))
            }
            _ => return "ERR unknown command\n".into(),
        };
        res.unwrap_or_else(|e| format!("ERR {e}\n"))
    }
}

/// The body of `enroll-finish`: the raw WebAuthn fields, base64url, as the browser returned them.
#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct EnrollFinish {
    nonce: String,
    client_data_json: String,
    attestation_object: String,
    assertion: Option<AssertionJson>,
}

impl Server {
    /// Enrolment and credential commands (P2-05). Root only, like every admin command:
    /// `enroll` → `TOKEN <hex> <secs> <enroll origin>`; `enroll-begin <token>` → `BEGIN <json>` and
    /// `enroll-finish <json>` → `FINGERPRINT <fp>` (relayed by root's enrolment page, see `rootnod::enroll_web`);
    /// `enroll-status <token>` → `WAITING` |
    /// `REGISTERED <fp> <alg> <be> <voucher fp|first>` | `FAILED <why>`; `enroll-confirm <token> yes <fp>` (pins only if
    /// `<fp>` is the registered fingerprint) or `enroll-confirm <token> no`; `credentials` → `<fp>\t<alg>\t<be>\t<active|revoked>` lines; `revoke <fp>`.
    fn admin_credentials(&self, cmd: &str, rest: Option<&str>) -> String {
        let token = |t: &str| -> Option<[u8; 16]> {
            if t.len() != 32 || !t.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) {
                return None;
            }
            let mut out = [0u8; 16];
            for (i, b) in out.iter_mut().enumerate() {
                *b = u8::from_str_radix(&t[2 * i..2 * i + 2], 16).ok()?;
            }
            Some(out)
        };
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let args: Vec<&str> = rest.map(|r| r.split(' ').collect()).unwrap_or_default();
        let res = match (cmd, args.as_slice()) {
            ("enroll", []) => self.approver.enrol_issue().map(|(t, exp)| {
                let hex: String = t.iter().map(|b| format!("{b:02x}")).collect();
                format!("TOKEN {hex} {} {}\n", exp.saturating_sub(now), self.approver.config().enroll_origin)
            }),
            ("enroll-begin", [t]) => {
                let Some(t) = token(t) else { return "ERR bad token\n".into() };
                self.approver.enrol_begin(&t).map(|b| {
                    let existing: Vec<serde_json::Value> = b
                        .existing
                        .iter()
                        .map(|(id, alg)| serde_json::json!({ "id": b64url(id), "alg": alg }))
                        .collect();
                    let exclude: Vec<String> = b.exclude.iter().map(|id| b64url(id)).collect();
                    let body = serde_json::json!({
                        "nonce": b64url(&b.nonce),
                        "challenge": b64url(&b.challenge),
                        "rp_id": b.rp_id,
                        "user_id": b64url(&b.user_id),
                        "exclude": exclude,
                        "existing": existing,
                    });
                    format!("BEGIN {body}\n")
                })
            }
            ("enroll-finish", [_]) => {
                let Some(f) = rest.and_then(|r| serde_json::from_str::<EnrollFinish>(r).ok()) else {
                    return "ERR bad request\n".into();
                };
                let Some(nonce) = b64url_decode(&f.nonce).and_then(|n| <[u8; 32]>::try_from(n).ok()) else {
                    return "ERR bad nonce\n".into();
                };
                let (Some(cdj), Some(att)) = (b64url_decode(&f.client_data_json), b64url_decode(&f.attestation_object))
                else {
                    return "ERR bad registration encoding\n".into();
                };
                let raw = match f.assertion.map(|a| a.decode()) {
                    None => None,
                    Some(Some(raw)) => Some(raw),
                    Some(None) => return "ERR bad assertion encoding\n".into(),
                };
                self.approver
                    .enrol_finish(&nonce, &cdj, &att, raw.as_ref().map(RawAssertion::response))
                    .map(|fp| format!("FINGERPRINT {fp}\n"))
            }
            ("enroll-status", [t]) => {
                let Some(t) = token(t) else { return "ERR bad token\n".into() };
                self.approver.enrol_status(&t).map(|s| match s {
                    EnrolStatus::Waiting => "WAITING\n".to_string(),
                    EnrolStatus::Registered { fingerprint, alg, backup_eligible, vouched_by } => {
                        let v = vouched_by.unwrap_or_else(|| "first".into());
                        format!("REGISTERED {fingerprint} {alg} {backup_eligible} {v}\n")
                    }
                    EnrolStatus::Failed(why) => format!("FAILED {why}\n"),
                })
            }
            ("enroll-confirm", [t, "yes", fp]) => {
                let Some(t) = token(t) else { return "ERR bad token\n".into() };
                self.approver.enrol_confirm(&t, Some(fp)).map(|()| String::new())
            }
            ("enroll-cancel", [t]) => {
                let Some(t) = token(t) else { return "ERR bad token\n".into() };
                self.approver.enrol_cancel(&t).map(|()| String::new())
            }
            ("enroll-confirm", [t, "no"]) => {
                let Some(t) = token(t) else { return "ERR bad token\n".into() };
                self.approver.enrol_confirm(&t, None).map(|()| String::new())
            }
            ("credentials", []) => Ok(self
                .approver
                .credential_list()
                .into_iter()
                .map(|c| {
                    let state = if c.revoked { "revoked" } else { "active" };
                    format!("{}\t{}\t{}\t{state}\n", c.fingerprint, c.alg, c.backup_eligible)
                })
                .collect::<String>()),
            ("revoke", [fp]) => self.approver.revoke(fp).map(|()| String::new()),
            _ => return "ERR unknown command\n".into(),
        };
        match res {
            Ok(body) if cmd == "credentials" => format!("{body}END\n"),
            Ok(body) => format!("{body}OK\n"),
            Err(e) => format!("ERR {e}\n"),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    #[test]
    fn pam_line() {
        assert_eq!(
            parse_pam_line("rootnod-pam/1 service=sudo ruser=alice\n"),
            Some((1, "sudo".into(), "alice".into()))
        );
        assert_eq!(parse_pam_line("rootnod-pam/1 service=sudo-i ruser=a\n"), Some((1, "sudo-i".into(), "a".into())));
        assert_eq!(
            parse_pam_line("rootnod-pam/2 service=sudo ruser=alice\n"),
            Some((2, "sudo".into(), "alice".into()))
        );
        for bad in [
            "rootnod-pam/1 service=sudo ruser=alice",
            "rootnod-pam/1 service=su ruser=alice\n",
            "rootnod-pam/3 service=sudo ruser=alice\n",
            "rootnod-pam/2 service=sudo ruser=alice",
            "rootnod-pam/2 service=sudo ruser=a extra\n",
            "rootnod-pam/1 service=sudo ruser=\n",
            "rootnod-pam/1 service=sudo ruser=a extra\n",
            "rootnod-pam/1 ruser=a service=sudo\n",
            "rootnod-spike/0 service=sudo\n",
        ] {
            assert_eq!(parse_pam_line(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn a_note_is_one_short_line_of_printable_ascii_or_nothing() {
        assert_eq!(note_line("not automatic: rated critical").as_deref(), Some("NOTE not automatic: rated critical\n"));
        assert_eq!(note_line(&"a".repeat(200)), Some(format!("NOTE {}\n", "a".repeat(200))));
        for bad in
            [String::new(), "a".repeat(201), "a\nALLOW".into(), "caf\u{e9}".into(), "a\tb".into(), "\x1b[2J".into()]
        {
            assert_eq!(note_line(&bad), None, "{bad:?}");
        }
        // Every reason's fixed text passes.
        use crate::auto::CardReason;
        let long = vec!["/srv/app/".to_string() + &"x".repeat(300)];
        for r in [
            CardReason::NotPlain,
            CardReason::Protected("sudoers"),
            CardReason::FileChanged(long.clone()),
            CardReason::Critical { unread: long },
            CardReason::JudgeUnavailable,
        ] {
            assert!(note_line(&r.note()).is_some(), "{r:?}");
        }
    }

    #[test]
    fn display() {
        assert_eq!(display_arg(b"ls"), "ls");
        assert_eq!(display_arg(b"a b"), "'a b'");
        assert_eq!(display_arg(b""), "''");
        assert_eq!(display_arg(b"x\ny\x1b"), "x\\x0ay\\x1b");
        assert_eq!(display_arg(b"it's"), "it\\x27s");
    }
}
