//! Auto-approval (ADR-0016): the pieces the approver's state machine uses to let a sudo request the judge rates low
//! or medium run without the owner. The decision itself lives in [`crate::state`] (`Approver::judge`), under the same
//! lock, journal and single-use rules as an approval; this module holds what is decided outside that lock: the
//! configuration, the fixed reasons a request goes to the owner instead, the judge's socket, the re-hash of the files
//! the judge read, the run slots, the pause file and `auto.log`.
//!
//! Every failure here leads to the owner, never to an allow.

use std::collections::{HashMap, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use rootnod_judge::{FileRead, Judgement, LineError, MAX_LINE, Risk, Unread};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// The longest a request waits for the judge (`auto_judge_secs`).
pub const MAX_JUDGE_SECS: u64 = 60;
/// Judge runs at a time.
pub const RUN_SLOTS: usize = 2;
/// Requests that may wait for a run slot; one more goes to the owner.
pub const MAX_WAITING: usize = 8;
/// The most files the approver hashes again before it allows.
pub const MAX_REHASH_FILES: usize = 8;
/// The largest file it hashes again (bytes); a larger one is not allowed.
pub const MAX_REHASH_BYTES: u64 = 4 * 1024 * 1024;
/// The rolling window of the per-session and per-uid budgets and of the per-uid count of critical verdicts.
pub const BUDGET_WINDOW_SECS: u64 = 3600;
/// With this many critical verdicts for one uid in the rolling hour, nothing is automatic for that uid.
pub const USER_HIGHS: usize = 3;
/// The upper bound of `auto_per_hour_user`.
pub const MAX_PER_HOUR_USER: u32 = 10_000;
/// The longest note the requester is shown (ADR-0016 §4).
pub const MAX_NOTE: usize = 200;
/// `auto.log` is cut at start when it is larger than this, to its newest [`LOG_KEEP`] bytes.
pub const LOG_MAX: u64 = 4 * 1024 * 1024;
pub const LOG_KEEP: u64 = 2 * 1024 * 1024;
/// Judgements kept in memory for history, newest first out.
pub const RECORDS_KEPT: usize = 4096;
pub const LOG_FILE: &str = "auto.log";
pub const PAUSE_FILE: &str = "auto-paused";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AutoMode {
    Off,
    /// Judge and log every request, never allow.
    Observe,
    /// Low runs without the owner.
    Low,
    /// Low and medium run without the owner.
    Medium,
}

impl AutoMode {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "off" => Some(AutoMode::Off),
            "observe" => Some(AutoMode::Observe),
            "low" => Some(AutoMode::Low),
            "medium" => Some(AutoMode::Medium),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            AutoMode::Off => "off",
            AutoMode::Observe => "observe",
            AutoMode::Low => "low",
            AutoMode::Medium => "medium",
        }
    }

    /// Whether a request of `risk` may run without the owner in this mode. Never `High`, never in `Off` or `Observe`.
    pub fn allows(self, risk: Risk) -> bool {
        matches!((self, risk), (AutoMode::Low, Risk::Low) | (AutoMode::Medium, Risk::Low | Risk::Medium))
    }

    /// Low or medium: requests are held back while the judge decides.
    pub fn decides(self) -> bool {
        matches!(self, AutoMode::Low | AutoMode::Medium)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutoConfig {
    pub mode: AutoMode,
    /// How long one request waits for the judge, 1 to [`MAX_JUDGE_SECS`].
    pub judge_secs: u64,
    /// Auto-approvals per session in a rolling hour, at least 1.
    pub per_hour: u32,
    /// Auto-approvals per uid in a rolling hour, at least `per_hour` (the session is requester-shaped; the uid,
    /// from `SO_PEERCRED`, is not).
    pub per_hour_user: u32,
    /// The language of the judge's summary and concerns.
    pub language: String,
    /// Where `auto.log` and the pause file live.
    pub state_dir: PathBuf,
}

impl Default for AutoConfig {
    fn default() -> Self {
        AutoConfig {
            mode: AutoMode::Off,
            judge_secs: 20,
            per_hour: 30,
            per_hour_user: 120,
            language: "en".into(),
            state_dir: PathBuf::from("/var/lib/rootnod"),
        }
    }
}

/// Why a request that could have run by itself goes to the owner. Only these fixed texts, and the paths where they
/// apply, are told to the requester (ADR-0016 §4); the model's words stay on the owner's phone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CardReason {
    NotPlain,
    TooLarge,
    Protected(&'static str),
    /// The judge would see the command with a value redacted, so not the command that runs (ADR-0016 §3).
    Redacted,
    Partial(Vec<String>),
    FileChanged(Vec<String>),
    Critical {
        unread: Vec<String>,
    },
    TakeALook,
    Budget,
    /// The uid's rolling hour is used up.
    BudgetUser,
    Suspended,
    /// [`USER_HIGHS`] critical verdicts for the uid within the rolling hour.
    SuspendedUser,
    Paused,
    JudgeUnavailable,
}

/// A path as the requester may be shown it: printable ASCII only, every other byte `?`.
fn ascii(p: &str) -> String {
    p.bytes().map(|b| if b.is_ascii_graphic() || b == b' ' { b as char } else { '?' }).collect()
}

/// `head` followed by the paths, cut to [`MAX_NOTE`] characters (with `...` when cut).
fn with_paths(head: &str, paths: &[String]) -> String {
    let list = paths.iter().map(|p| ascii(p)).collect::<Vec<_>>().join(", ");
    let s = format!("{head}{list}");
    if s.len() <= MAX_NOTE { s } else { format!("{}...", &s[..MAX_NOTE - 3]) }
}

impl CardReason {
    /// The snake_case name, for the owner's card and `auto.log`.
    pub fn code(&self) -> &'static str {
        match self {
            CardReason::NotPlain => "not_plain",
            CardReason::TooLarge => "too_large",
            CardReason::Protected(_) => "protected",
            CardReason::Redacted => "redacted",
            CardReason::Partial(_) => "partial",
            CardReason::FileChanged(_) => "file_changed",
            CardReason::Critical { .. } => "critical",
            CardReason::TakeALook => "take_a_look",
            CardReason::Budget => "budget",
            CardReason::BudgetUser => "budget_user",
            CardReason::Suspended => "suspended",
            CardReason::SuspendedUser => "suspended_user",
            CardReason::Paused => "paused",
            CardReason::JudgeUnavailable => "judge_unavailable",
        }
    }

    /// The fixed line the requester may be shown: printable ASCII, at most [`MAX_NOTE`] characters.
    pub fn note(&self) -> String {
        let s = match self {
            CardReason::NotPlain => "not automatic: not a plain sudo command".to_string(),
            CardReason::TooLarge => "not automatic: the request is too large to check".to_string(),
            CardReason::Protected(c) => format!("not automatic: it names a protected subject ({})", ascii(c)),
            CardReason::Redacted => "not automatic: the command holds a value the check could not see".to_string(),
            CardReason::Partial(p) => with_paths("not automatic: a file was only partly read: ", p),
            CardReason::FileChanged(p) => with_paths("not automatic: a file changed after it was checked: ", p),
            CardReason::Critical { unread } if !unread.is_empty() => {
                with_paths("not automatic: rated critical; could not read: ", unread)
            }
            CardReason::Critical { .. } => "not automatic: rated critical".to_string(),
            CardReason::TakeALook => "not automatic: rated take a look".to_string(),
            CardReason::Budget => "not automatic: this session's hourly budget is used up".to_string(),
            CardReason::BudgetUser => "not automatic: this user's hourly budget is used up".to_string(),
            CardReason::Suspended => "not automatic: suspended for this session after a critical request".to_string(),
            CardReason::SuspendedUser => {
                "not automatic: paused for this user after several critical requests".to_string()
            }
            CardReason::Paused => "not automatic: automatic approval is paused".to_string(),
            CardReason::JudgeUnavailable => "not automatic: the check is not available right now".to_string(),
        };
        // Already bounded and ASCII; kept as a last guard.
        let s = ascii(&s);
        if s.len() <= MAX_NOTE { s } else { s[..MAX_NOTE].to_string() }
    }
}

/// Why the judge gave no answer. Every one of them sends the request to the owner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JudgeError {
    Connect(String),
    Io(String),
    Timeout,
    TooLong,
    Line(LineError),
}

impl std::fmt::Display for JudgeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            JudgeError::Connect(e) => write!(f, "cannot reach the judge: {e}"),
            JudgeError::Io(e) => write!(f, "judge connection failed: {e}"),
            JudgeError::Timeout => f.write_str("the judge did not answer in time"),
            JudgeError::TooLong => f.write_str("the judge's answer is too long"),
            JudgeError::Line(e) => write!(f, "the judge's answer is not valid: {e:?}"),
        }
    }
}

/// Asks the judge about one request.
pub trait Judge: Send + Sync {
    /// The judge's answer to `input`, within `deadline` overall.
    fn ask(&self, input: &str, deadline: Duration) -> Result<Judgement, JudgeError>;
}

/// The judge behind its unix socket (`rootnod-judge.socket`): write the input, close the writing side, read one line.
#[derive(Debug, Clone)]
pub struct SocketJudge {
    pub socket: PathBuf,
}

/// The time left until `end`, or `None` when it has passed.
fn left(end: Instant) -> Option<Duration> {
    end.checked_duration_since(Instant::now()).filter(|d| !d.is_zero())
}

fn io_err(e: &std::io::Error) -> JudgeError {
    match e.kind() {
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => JudgeError::Timeout,
        _ => JudgeError::Io(e.to_string()),
    }
}

impl Judge for SocketJudge {
    /// One overall deadline: the time left is computed before every write and read and set as the timeout, so a peer
    /// that trickles bytes cannot stretch it. At most [`MAX_LINE`] + 1 bytes are read.
    fn ask(&self, input: &str, deadline: Duration) -> Result<Judgement, JudgeError> {
        let end = Instant::now() + deadline;
        let mut s = UnixStream::connect(&self.socket).map_err(|e| JudgeError::Connect(e.to_string()))?;
        let mut out = input.as_bytes();
        while !out.is_empty() {
            let t = left(end).ok_or(JudgeError::Timeout)?;
            s.set_write_timeout(Some(t)).map_err(|e| io_err(&e))?;
            match s.write(out) {
                Ok(0) => return Err(JudgeError::Io("the judge closed the connection".into())),
                Ok(n) => out = &out[n..],
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(io_err(&e)),
            }
        }
        s.shutdown(std::net::Shutdown::Write).map_err(|e| io_err(&e))?;
        let mut buf = Vec::with_capacity(4096);
        let mut chunk = [0u8; 8192];
        loop {
            let t = left(end).ok_or(JudgeError::Timeout)?;
            s.set_read_timeout(Some(t)).map_err(|e| io_err(&e))?;
            let room = (MAX_LINE + 1).saturating_sub(buf.len()).min(chunk.len());
            match s.read(&mut chunk[..room]) {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    if buf.len() > MAX_LINE {
                        return Err(JudgeError::TooLong);
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(io_err(&e)),
            }
        }
        rootnod_judge::parse_line(&buf).map_err(JudgeError::Line)
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// One file read again (outside any lock). It is never opened for reading before it is known to be a regular file,
/// and no symlink is followed in any component: the listed paths are canonical (the read tool lists the path of the
/// descriptor it opened), so a symlink anywhere in the path now means the tree changed. Steps: the path must be
/// canonical text (absolute, no empty, `.` or `..` component, no NUL byte), else `None` before any open; `/` is opened
/// with `O_PATH | O_DIRECTORY`, then each directory component with `openat(dir, name, O_PATH | O_NOFOLLOW |
/// O_DIRECTORY)`, so a symlink (a magic link included) where a directory is expected fails, and the last component with
/// `openat(dir, name, O_PATH | O_NOFOLLOW)`, which gives a symlink there as the link itself; mounts are crossed, since
/// project directories live on other mounts. `openat2` is not used: under the unit's `RestrictSUIDSGID=yes` systemd's
/// seccomp filter answers it with `ENOSYS`. Then `fstat`: a regular file of at most [`MAX_REHASH_BYTES`] (a symlink
/// handle is refused here); only then open it for reading through `/proc/self/fd/N` with `O_NOCTTY | O_NONBLOCK`;
/// `fstat` again: the same device and inode, still regular; read at most the cap + 1; the SHA-256 must equal `want`.
/// `None` on any failure: there is no fallback to a plain `open` of the path, which could hand root a device or a
/// terminal (and a controlling tty) the requester swapped in.
fn rehash_one(path: &str, want: &str) -> Option<Vec<u8>> {
    rehash_with(path, want, reopen_through_proc)
}

/// Opens `path` as an `O_PATH` handle one component at a time, following no symlink (see [`rehash_one`]).
fn open_no_symlinks(path: &str) -> Option<OwnedFd> {
    use nix::fcntl::{OFlag, open, openat};
    use nix::sys::stat::Mode;
    let rest = path.strip_prefix('/')?;
    if path.contains('\0') {
        return None;
    }
    let parts: Vec<&str> = rest.split('/').collect();
    if parts.iter().any(|c| c.is_empty() || *c == "." || *c == "..") {
        return None;
    }
    let (last, dirs) = parts.split_last()?;
    let mut dir = open("/", OFlag::O_PATH | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC, Mode::empty()).ok()?;
    for name in dirs {
        let flags = OFlag::O_PATH | OFlag::O_NOFOLLOW | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC;
        dir = openat(&dir, *name, flags, Mode::empty()).ok()?;
    }
    openat(&dir, *last, OFlag::O_PATH | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC, Mode::empty()).ok()
}

/// Opens the file an `O_PATH` handle names for reading, through `/proc/self/fd/N`.
fn reopen_through_proc(handle: &OwnedFd) -> Option<OwnedFd> {
    use nix::fcntl::{OFlag, open};
    use nix::sys::stat::Mode;
    use std::os::fd::AsRawFd;
    open(
        format!("/proc/self/fd/{}", handle.as_raw_fd()).as_str(),
        OFlag::O_RDONLY | OFlag::O_NOCTTY | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC,
        Mode::empty(),
    )
    .ok()
}

/// [`rehash_one`] with the reopen step given, so a test can check that a reopen landing on another file is refused.
fn rehash_with(path: &str, want: &str, reopen: impl Fn(&OwnedFd) -> Option<OwnedFd>) -> Option<Vec<u8>> {
    use nix::sys::stat::{SFlag, fstat};
    let regular = |mode: u32| SFlag::from_bits_truncate(mode & SFlag::S_IFMT.bits()) == SFlag::S_IFREG;
    let handle = open_no_symlinks(path)?;
    let st = fstat(&handle).ok()?;
    if !regular(st.st_mode) || st.st_size < 0 || st.st_size as u64 > MAX_REHASH_BYTES {
        return None;
    }
    let fd = reopen(&handle)?;
    let again = fstat(&fd).ok()?;
    if !regular(again.st_mode) || again.st_dev != st.st_dev || again.st_ino != st.st_ino {
        return None;
    }
    let mut content = Vec::with_capacity(usize::try_from(st.st_size).ok()?);
    File::from(fd).take(MAX_REHASH_BYTES + 1).read_to_end(&mut content).ok()?;
    if content.len() as u64 > MAX_REHASH_BYTES {
        return None;
    }
    (hex(&Sha256::digest(&content)) == want).then_some(content)
}

/// Reads every file the judge read again, immediately before an allow (outside the approver's lock): at most
/// [`MAX_REHASH_FILES`], each a regular file (see `rehash_one`: no symlink in any component, never opened for reading
/// before it is known to be regular, at most [`MAX_REHASH_BYTES`]) whose SHA-256 equals what the judge saw. Returns the contents for the protected-word check.
/// A file without a hash, or any failure, is [`CardReason::FileChanged`] naming the paths.
pub fn rehash(files: &[FileRead]) -> Result<Vec<Vec<u8>>, CardReason> {
    if files.len() > MAX_REHASH_FILES {
        return Err(CardReason::FileChanged(files.iter().map(|f| f.path.clone()).collect()));
    }
    let mut contents = Vec::with_capacity(files.len());
    let mut bad = Vec::new();
    for f in files {
        match f.sha256.as_deref().and_then(|want| rehash_one(&f.path, want)) {
            Some(c) => contents.push(c),
            None => bad.push(f.path.clone()),
        }
    }
    if bad.is_empty() { Ok(contents) } else { Err(CardReason::FileChanged(bad)) }
}

/// The daemon's start-up check that [`rehash`] works in its sandbox: hashes `path` with a plain read and re-hashes it
/// with [`rehash`]. `false` when either fails (the path must be canonical, like every listed path), and for anything
/// but a regular file, which the plain read is never tried on (a FIFO would hold the start-up).
pub fn rehash_self_check(path: &Path) -> bool {
    if !std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_file()) {
        return false;
    }
    let (Some(p), Ok(content)) = (path.to_str(), std::fs::read(path)) else { return false };
    let f = FileRead { path: p.into(), sha256: Some(hex(&Sha256::digest(&content))), partial: false };
    rehash(&[f]).is_ok_and(|c| c == [content])
}

/// The longest the re-hash of one request may take (it is also cut to the time the request has left).
pub const REHASH_SECS: u64 = 5;
/// Re-hash workers that may be alive at once. Past its deadline a worker is left to finish or hang on its own; while
/// this many are alive no new one is started, so a stalled filesystem costs at most this many parked threads.
pub const MAX_STUCK_REHASH: usize = 4;

/// How one request's files are read again: [`rehash`] in the daemon; a test may put in one that blocks.
pub type RehashFn = dyn Fn(&[FileRead]) -> Result<Vec<Vec<u8>>, CardReason> + Send + Sync;

/// Runs the re-hash of one request on a worker thread with a deadline, so a file on a stalled mount (FUSE, a network
/// filesystem) cannot hold the request's thread, and with it a PAM connection slot. At most [`MAX_STUCK_REHASH`]
/// workers are alive at once: a worker past its deadline keeps its place until it returns, so a stalled filesystem
/// parks at most that many threads, and the requests that find no place go to the owner at once. A worker gets owned
/// copies of the paths and hashes and returns a value: it never holds the approver's lock or touches the journal.
pub(crate) struct Rehasher {
    f: Arc<RehashFn>,
    /// Workers alive: running, or past their deadline and not yet returned.
    live: Arc<AtomicUsize>,
}

/// A worker's place, given back when the worker ends, however it ends (a panic included).
struct Place(Arc<AtomicUsize>);

impl Drop for Place {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl std::fmt::Debug for Rehasher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Rehasher").finish_non_exhaustive()
    }
}

impl Default for Rehasher {
    fn default() -> Self {
        Rehasher::new(Arc::new(rehash))
    }
}

impl Rehasher {
    pub(crate) fn new(f: Arc<RehashFn>) -> Self {
        Rehasher { f, live: Arc::new(AtomicUsize::new(0)) }
    }

    /// The re-hash of `files` within `deadline`. No place free, no thread, no answer in time, or a worker that died:
    /// [`CardReason::FileChanged`] naming every path, and the request goes to the owner.
    pub(crate) fn run(&self, files: &[FileRead], deadline: Duration) -> Result<Vec<Vec<u8>>, CardReason> {
        // Nothing to read again: no worker needed.
        if files.is_empty() {
            return Ok(Vec::new());
        }
        let changed = || CardReason::FileChanged(files.iter().map(|f| f.path.clone()).collect());
        if self
            .live
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| (n < MAX_STUCK_REHASH).then_some(n + 1))
            .is_err()
        {
            return Err(changed());
        }
        let place = Place(self.live.clone());
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let (f, owned) = (self.f.clone(), files.to_vec());
        // The place moves into the worker; if the thread cannot be started, the closure and the place are dropped.
        let started = std::thread::Builder::new().name("rootnod-rehash".into()).spawn(move || {
            let r = f(&owned);
            drop(place);
            let _ = tx.send(r);
        });
        if started.is_err() {
            return Err(changed());
        }
        rx.recv_timeout(deadline).unwrap_or_else(|_| Err(changed()))
    }

    /// Re-hash workers alive now (running, or past their deadline and not yet returned).
    pub(crate) fn workers(&self) -> usize {
        self.live.load(Ordering::SeqCst)
    }
}

/// Auto-approval as `rootnod admin auto status` shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutoStatus {
    pub mode: AutoMode,
    pub paused: bool,
    /// Sessions suspended after a critical request.
    pub suspended: usize,
    /// Uids with [`USER_HIGHS`] or more critical verdicts in the rolling hour.
    pub suspended_users: usize,
    /// Over the last 24 hours (hourly buckets; the name is kept for the admin line and the hub JSON): requests that
    /// ran without the owner, and requests that went to the owner although they took the automatic path. In observe
    /// mode nothing runs: the first counts requests that would have run, the second those that would have asked.
    pub today_auto: u32,
    pub today_asked: u32,
}

/// What the owner's card shows about a request that took the automatic path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JudgementView {
    pub judgement: Option<Judgement>,
    /// [`CardReason::code`] of why it was not automatic; `None` in `observe` when it would have run.
    pub reason: Option<String>,
    pub note: Option<String>,
    /// Judged in `observe`: nothing runs by itself, so the owner is told what would have happened.
    pub observe: bool,
}

/// The two run slots and the short queue in front of them. Waiting counts against the request's deadline.
#[derive(Debug, Default)]
pub(crate) struct Slots {
    /// (running, waiting)
    state: Mutex<(usize, usize)>,
    cv: Condvar,
}

#[derive(Debug)]
pub(crate) struct Slot<'a>(&'a Slots);

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        let mut s = self.0.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        s.0 = s.0.saturating_sub(1);
        self.0.cv.notify_one();
    }
}

impl Slots {
    /// A run slot before `end`, or `None` (queue full, or no slot in time).
    pub(crate) fn acquire(&self, end: Instant) -> Option<Slot<'_>> {
        let mut s = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if s.0 < RUN_SLOTS {
            s.0 += 1;
            return Some(Slot(self));
        }
        if s.1 >= MAX_WAITING {
            return None;
        }
        s.1 += 1;
        loop {
            let Some(t) = left(end) else {
                s.1 -= 1;
                return None;
            };
            s = self.cv.wait_timeout(s, t).unwrap_or_else(std::sync::PoisonError::into_inner).0;
            if s.0 < RUN_SLOTS {
                s.1 -= 1;
                s.0 += 1;
                return Some(Slot(self));
            }
        }
    }
}

/// One line of `auto.log`: a judgement (with `id`) or a pause or resume (with `event`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AutoRecord {
    pub ts: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub risk: Option<Risk>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub concerns: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub files: Option<Vec<FileRead>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unread: Option<Vec<Unread>>,
    /// How long the judge took (seconds, one decimal); absent when it was not asked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secs: Option<f64>,
    /// `auto` or `asked`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// `pause` or `resume`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via: Option<String>,
}

impl AutoRecord {
    pub(crate) fn judged(
        ts: u64,
        id: &str,
        mode: AutoMode,
        j: Option<&Judgement>,
        secs: Option<f64>,
        allowed: bool,
        reason: Option<&CardReason>,
    ) -> Self {
        AutoRecord {
            ts,
            id: Some(id.to_string()),
            mode: Some(mode.name().into()),
            risk: j.map(|j| j.risk),
            summary: j.map(|j| j.summary.clone()),
            concerns: j.map(|j| j.concerns.clone()),
            files: j.map(|j| j.files.clone()),
            unread: j.map(|j| j.unread.clone()),
            secs: secs.map(|s| (s * 10.0).round() / 10.0),
            outcome: Some(if allowed { "auto" } else { "asked" }.into()),
            reason: reason.map(|r| r.code().into()),
            event: None,
            via: None,
        }
    }

    pub(crate) fn switch(ts: u64, event: &str, via: &str) -> Self {
        AutoRecord {
            ts,
            id: None,
            mode: None,
            risk: None,
            summary: None,
            concerns: None,
            files: None,
            unread: None,
            secs: None,
            outcome: None,
            reason: None,
            event: Some(event.into()),
            via: Some(via.into()),
        }
    }
}

fn open_nofollow(path: &Path) -> std::io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NOCTTY | nix::libc::O_CLOEXEC)
        .open(path)
}

fn sync_dir(dir: &Path) -> std::io::Result<()> {
    OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_DIRECTORY | nix::libc::O_NOCTTY | nix::libc::O_CLOEXEC)
        .open(dir)?
        .sync_all()
}

/// `auto.log`: one JSON line per judgement and per pause or resume, appended, mode 0600, fsynced per line. Read back
/// at start into a map by id (bad lines skipped), and cut to its newest [`LOG_KEEP`] bytes when larger than
/// [`LOG_MAX`]. Older approvers ignore the file.
#[derive(Debug)]
pub(crate) struct AutoLog {
    path: PathBuf,
    file: Option<File>,
    records: HashMap<String, AutoRecord>,
    order: VecDeque<String>,
}

impl AutoLog {
    /// A log at `dir/auto.log` that has not been read back (auto-approval off).
    pub(crate) fn open_empty(dir: &Path) -> Self {
        AutoLog { path: dir.join(LOG_FILE), file: None, records: HashMap::new(), order: VecDeque::new() }
    }

    /// Reads `dir/auto.log` back. A missing or unreadable file is not an error: the log starts empty (the reason is
    /// returned for the daemon to print).
    pub(crate) fn open(dir: &Path) -> (Self, Vec<AutoRecord>, Option<String>) {
        let path = dir.join(LOG_FILE);
        let mut log = AutoLog { path, file: None, records: HashMap::new(), order: VecDeque::new() };
        let (text, why) = match Self::read_back(&log.path) {
            Ok(t) => (t, None),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (Vec::new(), None),
            Err(e) => (Vec::new(), Some(format!("{}: {e}", log.path.display()))),
        };
        let mut all = Vec::new();
        for line in text.split(|b| *b == b'\n') {
            let Ok(r) = serde_json::from_slice::<AutoRecord>(line) else { continue };
            if let Some(id) = r.id.clone() {
                log.remember(id, r.clone());
            }
            all.push(r);
        }
        (log, all, why)
    }

    /// The file's content, cut first when it is too large.
    fn read_back(path: &Path) -> std::io::Result<Vec<u8>> {
        let mut f = open_nofollow(path)?;
        let m = f.metadata()?;
        if !m.file_type().is_file() {
            return Err(std::io::Error::other("not a regular file"));
        }
        if m.len() <= LOG_MAX {
            let mut v = Vec::new();
            f.take(LOG_MAX).read_to_end(&mut v)?;
            return Ok(v);
        }
        f.seek(SeekFrom::Start(m.len() - LOG_KEEP))?;
        let mut v = Vec::new();
        f.take(LOG_KEEP).read_to_end(&mut v)?;
        // Start at a line.
        let start = v.iter().position(|b| *b == b'\n').map_or(v.len(), |i| i + 1);
        let v = v.split_off(start);
        let tmp = path.with_extension("log.tmp");
        let _ = std::fs::remove_file(&tmp);
        {
            let mut t = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NOCTTY | nix::libc::O_CLOEXEC)
                .open(&tmp)?;
            t.write_all(&v)?;
            t.sync_all()?;
        }
        std::fs::rename(&tmp, path)?;
        if let Some(dir) = path.parent() {
            sync_dir(dir)?;
        }
        Ok(v)
    }

    fn remember(&mut self, id: String, r: AutoRecord) {
        if self.records.insert(id.clone(), r).is_none() {
            self.order.push_back(id);
        }
        while self.order.len() > RECORDS_KEPT {
            if let Some(old) = self.order.pop_front() {
                self.records.remove(&old);
            }
        }
    }

    /// Appends one line and fsyncs it. When the file is opened (first append, or again after a failed write) and does
    /// not end in a newline, a crash or a short write left a torn line: the record starts on a line of its own, so
    /// the fragment cannot swallow it at the next start.
    pub(crate) fn append(&mut self, r: &AutoRecord) -> std::io::Result<()> {
        let mut line = serde_json::to_vec(r).map_err(std::io::Error::other)?;
        line.push(b'\n');
        if self.file.is_none() {
            let f = OpenOptions::new()
                .read(true)
                .append(true)
                .create(true)
                .mode(0o600)
                .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NOCTTY | nix::libc::O_CLOEXEC)
                .open(&self.path)?;
            let m = f.metadata()?;
            if !m.file_type().is_file() {
                return Err(std::io::Error::other("auto.log is not a regular file"));
            }
            if m.permissions().mode() & 0o077 != 0 {
                f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
            }
            if m.len() > 0 {
                let mut last = [0u8; 1];
                std::os::unix::fs::FileExt::read_exact_at(&f, &mut last, m.len() - 1)?;
                if last[0] != b'\n' {
                    line.insert(0, b'\n');
                }
            }
            self.file = Some(f);
        }
        let res = match self.file.as_mut() {
            Some(f) => f.write_all(&line).and_then(|()| f.sync_data()),
            None => Err(std::io::Error::other("auto.log is not open")),
        };
        if res.is_err() {
            // Opened again next time.
            self.file = None;
            return res;
        }
        if let Some(id) = r.id.clone() {
            self.remember(id, r.clone());
        }
        Ok(())
    }

    pub(crate) fn record(&self, id: &str) -> Option<AutoRecord> {
        self.records.get(id).cloned()
    }
}

/// Whether auto-approval is paused: the pause file exists. `Err` when the state directory cannot be read, which the
/// caller treats as paused (fail closed).
pub(crate) fn pause_file_exists(dir: &Path) -> Result<bool, String> {
    match std::fs::symlink_metadata(dir.join(PAUSE_FILE)) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // NotFound for the file, but the directory itself must be there and readable.
            std::fs::read_dir(dir).map(|_| false).map_err(|e| format!("{}: {e}", dir.display()))
        }
        Err(e) => Err(format!("{}: {e}", dir.join(PAUSE_FILE).display())),
    }
}

/// Creates the pause file (0600) and fsyncs it and its directory.
pub(crate) fn write_pause_file(dir: &Path) -> Result<(), String> {
    let path = dir.join(PAUSE_FILE);
    let f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NOCTTY | nix::libc::O_CLOEXEC)
        .open(&path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    f.sync_all().map_err(|e| format!("{}: {e}", path.display()))?;
    sync_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))
}

/// Removes the pause file and fsyncs its directory. A missing file is fine.
pub(crate) fn remove_pause_file(dir: &Path) -> Result<(), String> {
    let path = dir.join(PAUSE_FILE);
    match std::fs::remove_file(&path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("{}: {e}", path.display())),
    }
    sync_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use std::os::unix::net::UnixListener;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("rootnod-auto-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        // The listed paths are canonical (the read tool prints the path of what it opened).
        d.canonicalize().unwrap()
    }

    fn sha(b: &[u8]) -> String {
        hex(&Sha256::digest(b))
    }

    #[test]
    fn the_socket_judge_gives_up_at_one_deadline_on_a_dripping_peer() {
        let dir = tmp("drip");
        let sock = dir.join("judge.sock");
        let l = UnixListener::bind(&sock).unwrap();
        std::thread::spawn(move || {
            if let Ok((mut c, _)) = l.accept() {
                let mut req = Vec::new();
                let _ = c.read_to_end(&mut req);
                // One byte every 100 ms for 10 s: each read succeeds well within any per-read timeout.
                for _ in 0..100 {
                    if c.write_all(b" ").is_err() {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        });
        let j = SocketJudge { socket: sock };
        let t = Instant::now();
        let r = j.ask("x", Duration::from_millis(700));
        let took = t.elapsed();
        assert_eq!(r, Err(JudgeError::Timeout));
        assert!(took < Duration::from_millis(1500), "took {took:?}");
    }

    #[test]
    fn the_socket_judge_gives_up_at_the_deadline_on_a_silent_peer() {
        let dir = tmp("silent");
        let sock = dir.join("judge.sock");
        let l = UnixListener::bind(&sock).unwrap();
        std::thread::spawn(move || {
            if let Ok((c, _)) = l.accept() {
                std::thread::sleep(Duration::from_secs(5));
                drop(c);
            }
        });
        let t = Instant::now();
        assert_eq!((SocketJudge { socket: sock }).ask("x", Duration::from_millis(300)), Err(JudgeError::Timeout));
        assert!(t.elapsed() < Duration::from_millis(700), "took {:?}", t.elapsed());
    }

    #[test]
    fn the_socket_judge_reads_one_line_and_refuses_too_much() {
        let dir = tmp("line");
        let sock = dir.join("judge.sock");
        let l = UnixListener::bind(&sock).unwrap();
        let line = r#"{"v":1,"risk":"low","summary":"x","concerns":[],"files":[],"unread":[]}"#;
        std::thread::spawn(move || {
            for (i, c) in l.incoming().enumerate() {
                let Ok(mut c) = c else { continue };
                let mut req = Vec::new();
                let _ = c.read_to_end(&mut req);
                if i == 0 {
                    let _ = c.write_all(format!("{line}\n").as_bytes());
                } else {
                    let _ = c.write_all(&vec![b'a'; MAX_LINE + 10]);
                }
            }
        });
        let j = SocketJudge { socket: sock };
        assert_eq!(j.ask("x", Duration::from_secs(5)).unwrap().risk, Risk::Low);
        assert_eq!(j.ask("x", Duration::from_secs(5)), Err(JudgeError::TooLong));
        assert!(matches!(
            (SocketJudge { socket: dir.join("none") }).ask("x", Duration::from_secs(1)),
            Err(JudgeError::Connect(_))
        ));
    }

    #[test]
    fn rehash_refuses_a_fifo_a_directory_a_symlink_and_a_missing_file_without_hanging() {
        let dir = tmp("rehash");
        let good = dir.join("good.sh");
        std::fs::write(&good, b"echo hi\n").unwrap();
        let fifo = dir.join("fifo");
        assert!(std::process::Command::new("mkfifo").arg(&fifo).status().unwrap().success());
        let link = dir.join("link");
        std::os::unix::fs::symlink(&good, &link).unwrap();
        let big = dir.join("big");
        std::fs::write(&big, vec![b'a'; MAX_REHASH_BYTES as usize + 1]).unwrap();
        let fr = |p: &Path, h: Option<String>| FileRead { path: p.to_str().unwrap().into(), sha256: h, partial: false };
        let h = Some(sha(b"echo hi\n"));
        assert_eq!(rehash(&[fr(&good, h.clone())]).unwrap(), vec![b"echo hi\n".to_vec()]);
        let t = Instant::now();
        for p in [&fifo, &dir, &link, &dir.join("missing"), &big] {
            let r = rehash(&[fr(&good, h.clone()), fr(p, h.clone())]);
            assert_eq!(r, Err(CardReason::FileChanged(vec![p.to_str().unwrap().into()])), "{p:?}");
        }
        assert!(t.elapsed() < Duration::from_secs(5));
        // Without a hash, or with another one.
        assert!(rehash(&[fr(&good, None)]).is_err());
        assert!(rehash(&[fr(&good, Some(sha(b"other")))]).is_err());
        // More than the cap.
        assert!(rehash(&vec![fr(&good, h); MAX_REHASH_FILES + 1]).is_err());
    }

    #[test]
    fn rehash_never_follows_a_symlinked_parent_and_refuses_devices() {
        let dir = tmp("rehash-parents");
        let content = b"docker compose up -d\n".to_vec();
        let h = Some(sha(&content));
        let fr = |p: &Path| FileRead { path: p.to_str().unwrap().into(), sha256: h.clone(), partial: false };
        // The judge read `p/deploy.sh`; then `p` is replaced by a symlink to a directory with a same-content twin.
        std::fs::create_dir_all(dir.join("p")).unwrap();
        std::fs::create_dir_all(dir.join("twin")).unwrap();
        std::fs::write(dir.join("p/deploy.sh"), &content).unwrap();
        std::fs::write(dir.join("twin/deploy.sh"), &content).unwrap();
        let listed = dir.join("p/deploy.sh");
        assert!(rehash(&[fr(&listed)]).is_ok(), "the real file passes");
        std::fs::rename(dir.join("p"), dir.join("p.old")).unwrap();
        std::os::unix::fs::symlink(dir.join("twin"), dir.join("p")).unwrap();
        assert_eq!(rehash(&[fr(&listed)]), Err(CardReason::FileChanged(vec![listed.to_str().unwrap().into()])));
        // A symlinked parent directory to the real one is refused too.
        std::os::unix::fs::symlink(dir.join("p.old"), dir.join("q")).unwrap();
        assert!(rehash(&[fr(&dir.join("q/deploy.sh"))]).is_err());
        // A device, reached directly and through a symlinked parent.
        std::os::unix::fs::symlink("/dev", dir.join("devlink")).unwrap();
        let null_hash = Some(sha(b""));
        for p in [PathBuf::from("/dev/null"), dir.join("devlink/null")] {
            let f = FileRead { path: p.to_str().unwrap().into(), sha256: null_hash.clone(), partial: false };
            assert_eq!(rehash(&[f]), Err(CardReason::FileChanged(vec![p.to_str().unwrap().into()])), "{p:?}");
        }
    }

    #[test]
    fn rehash_never_opens_a_fifo_for_reading() {
        let dir = tmp("rehash-fifo-open");
        let fifo = dir.join("fifo");
        assert!(std::process::Command::new("mkfifo").arg(&fifo).status().unwrap().success());
        // A writer blocks in open() until someone opens the FIFO for reading: if rehash did, it would wake up.
        let (tx, rx) = std::sync::mpsc::channel();
        let f2 = fifo.clone();
        let writer = std::thread::spawn(move || {
            let w = OpenOptions::new().write(true).open(&f2);
            let _ = tx.send(w.is_ok());
        });
        std::thread::sleep(Duration::from_millis(100));
        let f = FileRead { path: fifo.to_str().unwrap().into(), sha256: Some(sha(b"")), partial: false };
        assert!(rehash(&[f]).is_err());
        assert!(rx.recv_timeout(Duration::from_millis(300)).is_err(), "rehash opened the FIFO for reading");
        // Release the writer.
        let _r = OpenOptions::new().read(true).custom_flags(nix::libc::O_NONBLOCK).open(&fifo).unwrap();
        writer.join().unwrap();
    }

    #[test]
    fn rehash_one_reads_a_nested_regular_file_with_the_right_hash() {
        let dir = tmp("walk-nested");
        std::fs::create_dir_all(dir.join("a/b/c")).unwrap();
        let p = dir.join("a/b/c/run.sh");
        std::fs::write(&p, b"make install\n").unwrap();
        let p = p.to_str().unwrap();
        assert_eq!(rehash_one(p, &sha(b"make install\n")), Some(b"make install\n".to_vec()));
        // The wrong hash.
        assert_eq!(rehash_one(p, &sha(b"make\n")), None);
    }

    #[test]
    fn rehash_one_follows_no_symlink_in_the_middle_or_at_the_end() {
        let dir = tmp("walk-links");
        std::fs::create_dir_all(dir.join("real")).unwrap();
        std::fs::write(dir.join("real/f.sh"), b"ls\n").unwrap();
        std::os::unix::fs::symlink(dir.join("real"), dir.join("mid")).unwrap();
        std::os::unix::fs::symlink(dir.join("real/f.sh"), dir.join("real/last")).unwrap();
        let h = sha(b"ls\n");
        assert!(rehash_one(dir.join("real/f.sh").to_str().unwrap(), &h).is_some(), "the real path passes");
        assert_eq!(rehash_one(dir.join("mid/f.sh").to_str().unwrap(), &h), None, "symlink as a middle component");
        assert_eq!(rehash_one(dir.join("real/last").to_str().unwrap(), &h), None, "symlink as the last component");
    }

    #[test]
    fn rehash_one_refuses_a_path_that_is_not_canonical_text() {
        let dir = tmp("walk-text");
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("f.sh"), b"id\n").unwrap();
        let h = sha(b"id\n");
        let d = dir.to_str().unwrap();
        assert!(rehash_one(&format!("{d}/f.sh"), &h).is_some(), "the canonical path passes");
        for p in [
            format!("{d}/sub/../f.sh"),
            format!("{d}/./f.sh"),
            format!("{d}//f.sh"),
            format!("{d}/f.sh/"),
            format!("{d}/f.sh\0"),
            String::new(),
            "/".into(),
        ] {
            assert_eq!(rehash_one(&p, &h), None, "{p:?}");
        }
        // A relative path, resolved against the working directory (the crate's directory under cargo test).
        let manifest = std::fs::read("Cargo.toml").unwrap();
        assert_eq!(rehash_one("Cargo.toml", &sha(&manifest)), None, "a relative path");
    }

    #[test]
    fn rehash_one_refuses_a_magic_link_a_directory_and_a_fifo() {
        let dir = tmp("walk-kinds");
        let p = dir.join("f.sh");
        std::fs::write(&p, b"uptime\n").unwrap();
        let h = sha(b"uptime\n");
        let open = File::open(&p).unwrap();
        let n = std::os::fd::AsRawFd::as_raw_fd(&open);
        for magic in [format!("/proc/self/fd/{n}"), format!("/proc/{}/fd/{n}", std::process::id())] {
            assert_eq!(rehash_one(&magic, &h), None, "{magic}");
        }
        assert_eq!(rehash_one(dir.to_str().unwrap(), &sha(b"")), None, "a directory");
        let fifo = dir.join("fifo");
        assert!(std::process::Command::new("mkfifo").arg(&fifo).status().unwrap().success());
        let t = Instant::now();
        assert_eq!(rehash_one(fifo.to_str().unwrap(), &sha(b"")), None, "a FIFO");
        assert!(t.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn rehash_refuses_a_reopen_that_lands_on_another_file() {
        // The reopen must give the very file the handle names: a twin with the same content is still refused.
        let dir = tmp("walk-reopen");
        let p = dir.join("f.sh");
        std::fs::write(&p, b"df -h\n").unwrap();
        let twin = dir.join("twin.sh");
        std::fs::write(&twin, b"df -h\n").unwrap();
        let h = sha(b"df -h\n");
        assert!(rehash_with(p.to_str().unwrap(), &h, reopen_through_proc).is_some(), "the real reopen passes");
        let to_twin = |_: &OwnedFd| -> Option<OwnedFd> { File::open(dir.join("twin.sh")).ok().map(OwnedFd::from) };
        assert_eq!(rehash_with(p.to_str().unwrap(), &h, to_twin), None);
    }

    #[test]
    fn the_self_check_passes_a_readable_file_and_fails_a_symlink() {
        let dir = tmp("self-check");
        let p = dir.join("approver.toml");
        std::fs::write(&p, b"auto_approve = \"low\"\n").unwrap();
        std::os::unix::fs::symlink(&p, dir.join("link.toml")).unwrap();
        assert!(rehash_self_check(&p));
        assert!(!rehash_self_check(&dir.join("link.toml")));
        assert!(!rehash_self_check(&dir.join("missing.toml")));
        // A FIFO with no writer would hold a plain read for ever; the check answers without opening it.
        let fifo = dir.join("fifo.toml");
        assert!(std::process::Command::new("mkfifo").arg(&fifo).status().unwrap().success());
        assert!(!rehash_self_check(&fifo));
        assert!(!rehash_self_check(&dir));
    }

    #[test]
    fn no_openat2_call_in_the_approver_sources() {
        // Under the shipped unit, `RestrictSUIDSGID=yes` makes systemd's seccomp filter answer every `openat2` with
        // ENOSYS (it cannot look into `struct open_how`), so a re-hash through it fails for every file. The call's
        // two argument types are looked for as well, so a spaced or renamed call is found too.
        let needles =
            [format!("{}{}", "openat", "2("), format!("{}{}", "Open", "How"), format!("{}{}", "Resolve", "Flag")];
        let mut stack = vec![PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src")];
        let mut seen = 0;
        while let Some(d) = stack.pop() {
            for e in std::fs::read_dir(&d).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    stack.push(p);
                } else if p.extension().is_some_and(|x| x == "rs") {
                    seen += 1;
                    let text = std::fs::read_to_string(&p).unwrap();
                    for needle in &needles {
                        assert!(!text.contains(needle), "{} uses openat2 ({needle})", p.display());
                    }
                }
            }
        }
        assert!(seen > 1);
    }

    #[test]
    fn notes_are_fixed_ascii_and_bounded() {
        let long: Vec<String> = (0..40).map(|i| format!("/srv/app/very/long/path/number/{i}/file.sh")).collect();
        let reasons = [
            CardReason::NotPlain,
            CardReason::TooLarge,
            CardReason::Protected("setcap"),
            CardReason::Redacted,
            CardReason::Partial(long.clone()),
            CardReason::FileChanged(vec!["/srv/\u{e9}t\u{e9}\n.sh".into()]),
            CardReason::Critical { unread: long },
            CardReason::Critical { unread: Vec::new() },
            CardReason::TakeALook,
            CardReason::Budget,
            CardReason::BudgetUser,
            CardReason::Suspended,
            CardReason::SuspendedUser,
            CardReason::Paused,
            CardReason::JudgeUnavailable,
        ];
        for r in &reasons {
            let n = r.note();
            assert!(n.len() <= MAX_NOTE, "{n}");
            assert!(n.bytes().all(|b| b.is_ascii_graphic() || b == b' '), "{n}");
            assert!(n.starts_with("not automatic: "), "{n}");
        }
        assert_eq!(CardReason::FileChanged(vec!["/srv/\u{e9}.sh".into()]).note(), {
            "not automatic: a file changed after it was checked: /srv/??.sh"
        });
        assert_eq!(CardReason::Protected("setcap").note(), "not automatic: it names a protected subject (setcap)");
        assert_eq!(CardReason::Critical { unread: vec![] }.note(), "not automatic: rated critical");
        assert_eq!(CardReason::Redacted.note(), "not automatic: the command holds a value the check could not see");
        assert_eq!(CardReason::Redacted.code(), "redacted");
        assert_eq!(CardReason::TakeALook.code(), "take_a_look");
        assert_eq!(CardReason::JudgeUnavailable.code(), "judge_unavailable");
    }

    #[test]
    fn modes_allow_only_up_to_their_level_and_never_high() {
        use AutoMode::*;
        for m in [Off, Observe, Low, Medium] {
            assert!(!m.allows(Risk::High));
        }
        assert!(Low.allows(Risk::Low) && !Low.allows(Risk::Medium));
        assert!(Medium.allows(Risk::Low) && Medium.allows(Risk::Medium));
        assert!(!Off.allows(Risk::Low) && !Observe.allows(Risk::Low));
    }

    #[test]
    fn the_log_is_read_back_and_cut_when_too_large() {
        let dir = tmp("log");
        let (mut log, _, why) = AutoLog::open(&dir);
        assert!(why.is_none());
        log.append(&AutoRecord::judged(5, "abc", AutoMode::Medium, None, Some(1.23), false, Some(&CardReason::Budget)))
            .unwrap();
        log.append(&AutoRecord::switch(6, "pause", "hub")).unwrap();
        let mode = std::fs::metadata(dir.join(LOG_FILE)).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        // A bad line is skipped.
        std::fs::OpenOptions::new().append(true).open(dir.join(LOG_FILE)).unwrap().write_all(b"garbage\n").unwrap();
        let (log, all, _) = AutoLog::open(&dir);
        assert_eq!(all.len(), 2);
        let r = log.record("abc").unwrap();
        assert_eq!((r.outcome.as_deref(), r.reason.as_deref(), r.secs), (Some("asked"), Some("budget"), Some(1.2)));

        let filler = format!("{}\n", serde_json::to_string(&AutoRecord::switch(1, "pause", "x")).unwrap());
        let n = (LOG_MAX as usize / filler.len()) + 10;
        std::fs::write(dir.join(LOG_FILE), filler.repeat(n)).unwrap();
        let (_, all, why) = AutoLog::open(&dir);
        assert!(why.is_none());
        let len = std::fs::metadata(dir.join(LOG_FILE)).unwrap().len();
        assert!(len <= LOG_KEEP && len > LOG_KEEP - 2 * filler.len() as u64, "{len}");
        assert_eq!(all.len() as u64, len / filler.len() as u64);
    }

    #[test]
    fn a_rehash_worker_gives_its_place_back_however_it_ends() {
        let f = FileRead { path: "/srv/a.sh".into(), sha256: Some(sha(b"")), partial: false };
        let changed = Err(CardReason::FileChanged(vec!["/srv/a.sh".into()]));
        // A worker that panics: the request goes to the owner, the place comes back.
        let r = Rehasher::new(Arc::new(|_: &[FileRead]| -> Result<Vec<Vec<u8>>, CardReason> { panic!("boom") }));
        assert_eq!(r.run(std::slice::from_ref(&f), Duration::from_secs(5)), changed);
        let t = Instant::now();
        while r.workers() > 0 && t.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(r.workers(), 0);
        // A deadline already passed: the owner, whatever the worker later says.
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let rx = Mutex::new(rx);
        let r = Rehasher::new(Arc::new(move |_: &[FileRead]| {
            let _ = rx.lock().unwrap().recv();
            Ok(vec![Vec::new()])
        }));
        assert_eq!(r.run(std::slice::from_ref(&f), Duration::ZERO), changed);
        assert_eq!(r.workers(), 1);
        drop(tx);
        let t = Instant::now();
        while r.workers() > 0 && t.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(r.workers(), 0);
    }

    #[test]
    fn a_torn_last_line_does_not_swallow_the_next_record() {
        let dir = tmp("torn");
        // A crash or a short write left half a line without its newline.
        std::fs::write(dir.join(LOG_FILE), b"{\"ts\":1,\"id\":\"half\",\"mo").unwrap();
        let (mut log, _, _) = AutoLog::open(&dir);
        log.append(&AutoRecord::judged(7, "next", AutoMode::Medium, None, None, true, None)).unwrap();
        let (log, all, _) = AutoLog::open(&dir);
        assert_eq!(log.record("next").map(|r| r.ts), Some(7));
        assert_eq!(all.len(), 1);
        // A file that ends in a newline gets none extra.
        let (mut log, _, _) = AutoLog::open(&dir);
        log.append(&AutoRecord::switch(8, "pause", "hub")).unwrap();
        let text = std::fs::read_to_string(dir.join(LOG_FILE)).unwrap();
        assert!(!text.contains("\n\n") && text.ends_with('\n'), "{text:?}");
    }

    #[test]
    fn slots_admit_two_queue_eight_and_refuse_more() {
        let s = Slots::default();
        let end = Instant::now() + Duration::from_millis(200);
        let a = s.acquire(end).unwrap();
        let _b = s.acquire(end).unwrap();
        // A third waits and gives up at the deadline.
        assert!(s.acquire(end).is_none());
        drop(a);
        let _a = s.acquire(Instant::now() + Duration::from_millis(50)).unwrap();
        // With the queue full, one more is refused at once.
        s.state.lock().unwrap().1 = MAX_WAITING;
        let t = Instant::now();
        assert!(s.acquire(Instant::now() + Duration::from_secs(5)).is_none());
        assert!(t.elapsed() < Duration::from_secs(1));
    }
}
