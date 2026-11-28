//! Who is on the other end of the socket, read from the kernel and never from the client (ADR-0004, ADR-0011).
//!
//! In consent mode the peer is the sudo process itself, with the PAM module loaded. Its effective uid is 0 (setuid),
//! its real uid is the caller, and `/proc/<pid>/cmdline` is the exact sudo command line.
//!
//! PID reuse: the approver takes a pidfd for the peer (`SO_PEERPIDFD`) and reads its pid from
//! `/proc/self/fdinfo/<fd>` before and after reading `/proc/<pid>`. If the process exited in between, fdinfo reports
//! `Pid: -1` and the read fails, so data from a recycled pid is never used.

use std::fs;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

use nix::sys::socket::{getsockopt, sockopt};
use rootnod_core::{Ancestor, MAX_ANCESTRY};

/// Kernel facts about the peer of a connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerInfo {
    /// Effective uid at connect time (SO_PEERCRED).
    pub euid: u32,
    pub pid: u32,
    /// Real uid (first field of `Uid:` in `/proc/<pid>/status`): the user who ran sudo.
    pub uid: u32,
    /// Start time in clock ticks after boot (field 22 of `/proc/<pid>/stat`).
    pub start_time: u64,
    pub cmdline: Vec<Vec<u8>>,
    pub cwd: Vec<u8>,
    /// Parents, nearest first, up to [`MAX_ANCESTRY`]. Display hint only.
    pub ancestry: Vec<Ancestor>,
    /// The parents' start times, in the order of `ancestry` (for secret grants, which bind to an agent session).
    pub ancestry_starts: Vec<u64>,
    /// When the process started, in Unix seconds (rounded down): the boot time plus [`Self::start_time`]. `None` when
    /// it cannot be told. A `rootnod run --wait` is measured from it, so asking again cannot wait longer (P7-06).
    pub started_at: Option<u64>,
    /// Display labels for the phone's card (P7-06), read for secret requests only. Unauthenticated: the session label
    /// comes from the requester's environment, which the agent controls.
    pub labels: PeerLabels,
}

/// What the phone's card shows about where a secret request comes from (P7-06). Hints, never a decision.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PeerLabels {
    /// The requesting session as the agent's environment or terminal names it: `T3 thread 1a2b3c4d`, `Claude Code
    /// session 1a2b3c4d`, `tmux pane %3`, `terminal pts/4`. The agent sets its environment, so this is a label only.
    pub session: Option<String>,
    /// The repository the working directory is in: the name of the nearest directory with `.git`. Unverified too: the
    /// agent can make a `.git` anywhere it may write.
    pub repo: Option<String>,
}

/// The environment variables a session label is taken from, in order, with how it is shown and how much of the value.
const SESSION_VARS: &[(&[u8], &str, usize)] = &[
    (b"T3CODE_THREAD_ID", "T3 thread", 12),
    (b"CLAUDE_CODE_SESSION_ID", "Claude Code session", 8),
    (b"CODEX_THREAD_ID", "Codex thread", 8),
    (b"TMUX_PANE", "tmux pane", 8),
    (b"STY", "screen", 24),
];
/// At most this much of `/proc/<pid>/environ` is read.
const MAX_ENVIRON: u64 = 256 * 1024;

/// A label part: at most `max` of `A-Z a-z 0-9 . _ - % /`, or `None` when nothing is left.
fn label_part(raw: &[u8], max: usize) -> Option<String> {
    let s: String = raw
        .iter()
        .filter(|b| b.is_ascii_alphanumeric() || b"._-%/".contains(b))
        .take(max)
        .map(|&b| char::from(b))
        .collect();
    (!s.is_empty()).then_some(s)
}

/// The session label from an environment block (`KEY=value\0...`). Only the names in [`SESSION_VARS`] are looked
/// at; nothing else of the environment is kept.
pub fn session_from_environ(environ: &[u8]) -> Option<String> {
    SESSION_VARS.iter().find_map(|(key, shown, max)| {
        let v = environ.split(|&b| b == 0).find_map(|kv| kv.strip_prefix(*key)?.strip_prefix(b"="))?;
        Some(format!("{shown} {}", label_part(v, *max)?))
    })
}

/// Reads the labels of process `pid` (as root: its environment, its fds 0 to 2 and its working directory). Best
/// effort: anything unreadable is left out. The environment buffer is wiped after use (it may hold other values).
pub fn read_labels(proc_root: &Path, pid: u32) -> PeerLabels {
    use std::io::Read as _;
    use zeroize::Zeroize as _;
    let dir = proc_root.join(pid.to_string());
    let mut env = Vec::new();
    if let Ok(f) = fs::File::open(dir.join("environ")) {
        let _ = f.take(MAX_ENVIRON).read_to_end(&mut env);
    }
    let mut session = session_from_environ(&env);
    env.zeroize();
    if session.is_none() {
        session = (0..3).find_map(|fd| {
            let l = link_bytes(&dir.join("fd").join(fd.to_string())).ok()?;
            let pts = l.strip_prefix(b"/dev/pts/")?;
            if pts.is_empty() || !pts.iter().all(u8::is_ascii_digit) {
                return None;
            }
            Some(format!("terminal pts/{}", label_part(pts, 6)?))
        });
    }
    PeerLabels { session, repo: repo_of(&dir.join("cwd"), &link_bytes(&dir.join("cwd")).unwrap_or_default()) }
}

/// The repository `cwd` (the path as `/proc` shows it, reached through `cwd_link`) is in: the last part of the nearest
/// directory, up to 32 levels, that holds `.git`.
pub fn repo_of(cwd_link: &Path, cwd: &[u8]) -> Option<String> {
    let parts: Vec<&[u8]> = cwd.split(|&b| b == b'/').filter(|p| !p.is_empty()).collect();
    let mut dir = cwd_link.to_path_buf();
    for up in 0..parts.len().min(32) {
        if fs::symlink_metadata(dir.join(".git")).is_ok() {
            return label_part(parts[parts.len() - 1 - up], 64);
        }
        dir.push("..");
    }
    None
}

/// The boot time in Unix seconds, from the `btime` line of `/proc/stat`.
pub fn boot_time(stat: &str) -> Option<u64> {
    stat.lines().find_map(|l| l.strip_prefix("btime ")?.trim().parse().ok())
}

/// When a process that started `ticks` clock ticks after boot started, in Unix seconds (rounded down, so a wait
/// measured from it ends early rather than late).
pub fn started_at(proc_root: &Path, ticks: u64) -> Option<u64> {
    use nix::unistd::{SysconfVar, sysconf};
    let hz = u64::try_from(sysconf(SysconfVar::CLK_TCK).ok()??).ok().filter(|&h| h > 0)?;
    let boot = boot_time(&fs::read_to_string(proc_root.join("stat")).ok()?)?;
    boot.checked_add(ticks / hz)
}

/// One process, as read from `/proc`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcInfo {
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub start_time: u64,
    pub comm: Vec<u8>,
    pub exe: Vec<u8>,
    pub cmdline: Vec<Vec<u8>>,
    pub cwd: Vec<u8>,
}

fn invalid(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, why.to_string())
}

/// Parses `/proc/<pid>/stat`: (ppid, start_time). The comm field may contain spaces and parentheses, so fields are
/// counted from the last `)`.
fn parse_stat(stat: &str) -> io::Result<(u32, u64)> {
    let rest = &stat[stat.rfind(')').ok_or_else(|| invalid("stat"))? + 1..];
    let f: Vec<&str> = rest.split_whitespace().collect();
    // After ")": state(3) ppid(4) ... starttime(22) → indices 0 and 19.
    let ppid = f.get(1).and_then(|s| s.parse().ok()).ok_or_else(|| invalid("stat ppid"))?;
    let start = f.get(19).and_then(|s| s.parse().ok()).ok_or_else(|| invalid("stat starttime"))?;
    Ok((ppid, start))
}

fn parse_real_uid(status: &str) -> io::Result<u32> {
    status
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))
        .and_then(|v| v.split_whitespace().next())
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| invalid("status Uid"))
}

fn split_cmdline(raw: &[u8]) -> Vec<Vec<u8>> {
    let raw = raw.strip_suffix(&[0]).unwrap_or(raw);
    if raw.is_empty() {
        return Vec::new();
    }
    raw.split(|&b| b == 0).map(<[u8]>::to_vec).collect()
}

fn link_bytes(p: &Path) -> io::Result<Vec<u8>> {
    use std::os::unix::ffi::OsStringExt;
    Ok(fs::read_link(p)?.into_os_string().into_vec())
}

/// Reads one process from `proc_root` (normally `/proc`).
pub fn read_process(proc_root: &Path, pid: u32) -> io::Result<ProcInfo> {
    let dir = proc_root.join(pid.to_string());
    let ctx = |what: &'static str| move |e: io::Error| io::Error::new(e.kind(), format!("{what} of pid {pid}: {e}"));
    let (ppid, start_time) = parse_stat(&fs::read_to_string(dir.join("stat")).map_err(ctx("stat"))?)?;
    let uid = parse_real_uid(&fs::read_to_string(dir.join("status")).map_err(ctx("status"))?)?;
    let mut comm = fs::read(dir.join("comm")).map_err(ctx("comm"))?;
    if comm.last() == Some(&b'\n') {
        comm.pop();
    }
    Ok(ProcInfo {
        pid,
        ppid,
        uid,
        start_time,
        comm,
        exe: link_bytes(&dir.join("exe")).unwrap_or_default(),
        cmdline: split_cmdline(&fs::read(dir.join("cmdline")).map_err(ctx("cmdline"))?),
        cwd: link_bytes(&dir.join("cwd")).map_err(ctx("cwd"))?,
    })
}

/// Parents of `ppid` (the parent of a process started at `start`) upwards, nearest first, best effort (a parent may
/// exit while we read).
pub fn ancestry(proc_root: &Path, ppid: u32, start: u64) -> Vec<Ancestor> {
    ancestry_with_starts(proc_root, ppid, start).0
}

/// [`ancestry`] and each parent's start time. A parent always started before its child, so a "parent" that started
/// later is a recycled pid (the real one exited while we read): the chain ends there.
pub fn ancestry_with_starts(proc_root: &Path, mut ppid: u32, mut child_start: u64) -> (Vec<Ancestor>, Vec<u64>) {
    let (mut out, mut starts) = (Vec::new(), Vec::new());
    while ppid > 0 && out.len() < MAX_ANCESTRY {
        let Ok(p) = read_process(proc_root, ppid) else { break };
        if p.start_time > child_start {
            break;
        }
        child_start = p.start_time;
        starts.push(p.start_time);
        out.push(Ancestor { pid: p.pid, uid: p.uid, comm: p.comm, exe: p.exe });
        ppid = p.ppid;
    }
    (out, starts)
}

/// The pid a pidfd refers to, from `/proc/self/fdinfo`. `None` when the process has exited.
pub fn pidfd_pid(fd: &OwnedFd) -> io::Result<Option<u32>> {
    let info = fs::read_to_string(format!("/proc/self/fdinfo/{}", fd.as_raw_fd()))?;
    let pid: i64 = info
        .lines()
        .find_map(|l| l.strip_prefix("Pid:"))
        .and_then(|v| v.trim().parse().ok())
        .ok_or_else(|| invalid("not a pidfd"))?;
    Ok(u32::try_from(pid).ok().filter(|&p| p > 0))
}

/// The boot id (`/proc/sys/kernel/random/boot_id`, a UUID) as 16 bytes.
pub fn boot_id() -> io::Result<[u8; 16]> {
    parse_uuid(fs::read_to_string("/proc/sys/kernel/random/boot_id")?.trim())
}

fn parse_uuid(s: &str) -> io::Result<[u8; 16]> {
    let hex: String = s.chars().filter(|c| *c != '-').collect();
    if hex.len() != 32 {
        return Err(invalid("boot_id"));
    }
    let mut out = [0u8; 16];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).map_err(|_| invalid("boot_id"))?;
    }
    Ok(out)
}

/// Reads the peer of `stream` in a PID-reuse-safe way.
pub fn read_peer(stream: &UnixStream, proc_root: &Path) -> io::Result<PeerInfo> {
    read_peer_with(stream, proc_root, false)
}

/// [`read_peer`] with the card's labels ([`read_labels`]), for secret requests.
pub fn read_secret_peer(stream: &UnixStream, proc_root: &Path) -> io::Result<PeerInfo> {
    read_peer_with(stream, proc_root, true)
}

fn read_peer_with(stream: &UnixStream, proc_root: &Path, labelled: bool) -> io::Result<PeerInfo> {
    let cred = getsockopt(stream, sockopt::PeerCredentials).map_err(io::Error::from)?;
    let pidfd = getsockopt(stream, sockopt::PeerPidfd).map_err(io::Error::from)?;
    let pid = pidfd_pid(&pidfd)?.ok_or_else(|| invalid("peer exited"))?;
    if i64::from(pid) != i64::from(cred.pid()) {
        return Err(invalid("pidfd and SO_PEERCRED disagree"));
    }
    let p = read_process(proc_root, pid)?;
    let (anc, starts) = ancestry_with_starts(proc_root, p.ppid, p.start_time);
    let labels = if labelled { read_labels(proc_root, pid) } else { PeerLabels::default() };
    // Still the same process? If it exited, the pid may now be someone else's.
    if pidfd_pid(&pidfd)? != Some(pid) {
        return Err(invalid("peer exited while being read"));
    }
    Ok(PeerInfo {
        euid: cred.uid(),
        pid,
        uid: p.uid,
        start_time: p.start_time,
        started_at: started_at(proc_root, p.start_time),
        cmdline: p.cmdline,
        cwd: p.cwd,
        ancestry: anc,
        ancestry_starts: starts,
        labels,
    })
}

/// The default proc root.
pub fn proc_root() -> PathBuf {
    PathBuf::from("/proc")
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use std::os::unix::ffi::OsStrExt;

    /// The start in Unix seconds: boot time plus ticks, rounded down; nothing without a `btime`.
    #[test]
    fn start_in_unix_seconds() {
        assert_eq!(boot_time("cpu  1 2 3\nbtime 1795000000\nprocesses 9\n"), Some(1_795_000_000));
        assert_eq!(boot_time("cpu  1 2 3\n"), None);
        let dir = std::env::temp_dir().join(format!("rootnod-btime-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("stat"), "btime 1795000000\n").unwrap();
        let hz = u64::try_from(nix::unistd::sysconf(nix::unistd::SysconfVar::CLK_TCK).unwrap().unwrap()).unwrap();
        assert_eq!(started_at(&dir, 90 * hz + hz / 2), Some(1_795_000_090));
        fs::write(dir.join("stat"), "cpu 1\n").unwrap();
        assert_eq!(started_at(&dir, 5), None);
        fs::remove_dir_all(&dir).unwrap();
        // This process, read from the real /proc: it started before now.
        let me = read_process(Path::new("/proc"), std::process::id()).unwrap();
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        assert!(started_at(Path::new("/proc"), me.start_time).is_some_and(|s| s <= now && s + 3600 > now));
    }

    #[test]
    fn stat_with_hostile_comm() {
        let stat = "123 (a) b ) c) S 77 123 123 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 98765 0 0";
        assert_eq!(parse_stat(stat).unwrap(), (77, 98765));
        assert!(parse_stat("123 (x").is_err());
    }

    #[test]
    fn status_real_uid() {
        assert_eq!(parse_real_uid("Name:\tsudo\nUid:\t1000\t0\t0\t0\n").unwrap(), 1000);
        assert!(parse_real_uid("Name:\tx\n").is_err());
    }

    #[test]
    fn cmdline_split() {
        assert_eq!(split_cmdline(b"sudo\0ls\0-la\0"), vec![b"sudo".to_vec(), b"ls".to_vec(), b"-la".to_vec()]);
        assert_eq!(split_cmdline(b"a\0\0b\0"), vec![b"a".to_vec(), vec![], b"b".to_vec()]);
        assert!(split_cmdline(b"").is_empty());
    }

    #[test]
    fn uuid() {
        assert_eq!(parse_uuid("00112233-4455-6677-8899-aabbccddeeff").unwrap()[15], 0xff);
        assert!(parse_uuid("nope").is_err());
        assert!(boot_id().is_ok());
    }

    /// Reading our own process gives our real argv, cwd and uid.
    #[test]
    fn reads_self() {
        let me = read_process(&proc_root(), std::process::id()).unwrap();
        let args: Vec<Vec<u8>> = std::env::args_os().map(|a| a.as_bytes().to_vec()).collect();
        assert_eq!(me.cmdline, args);
        assert_eq!(me.cwd, std::env::current_dir().unwrap().as_os_str().as_bytes());
        assert_eq!(me.uid, nix::unistd::getuid().as_raw());
        assert!(!ancestry(&proc_root(), me.ppid, me.start_time).is_empty());
    }

    /// Over a real socket pair, the peer is this process, read through its pidfd.
    #[test]
    fn peer_of_socketpair() {
        let (a, _b) = UnixStream::pair().unwrap();
        let p = read_peer(&a, &proc_root()).unwrap();
        assert_eq!(p.pid, std::process::id());
        assert_eq!(p.euid, nix::unistd::geteuid().as_raw());
    }

    /// A pidfd of an exited child reports no pid.
    #[test]
    fn pidfd_of_exited_peer() {
        use std::os::unix::net::UnixListener;
        let path = std::env::temp_dir().join(format!("peer-{}.sock", std::process::id()));
        let _ = fs::remove_file(&path);
        let l = UnixListener::bind(&path).unwrap();
        let mut child = std::process::Command::new("sh")
            .arg("-c")
            .arg(format!("exec 3<>/dev/null; exec python3 -c 'import socket,time;s=socket.socket(socket.AF_UNIX);s.connect(\"{}\");time.sleep(0.3)' 2>/dev/null || sleep 0.3", path.display()))
            .spawn()
            .unwrap();
        // Without python3 there is no connection; skip rather than hang.
        l.set_nonblocking(true).unwrap();
        let start = std::time::Instant::now();
        let conn = loop {
            match l.accept() {
                Ok((c, _)) => break Some(c),
                Err(_) if start.elapsed() < std::time::Duration::from_secs(2) => {
                    std::thread::sleep(std::time::Duration::from_millis(20))
                }
                Err(_) => break None,
            }
        };
        let Some(conn) = conn else {
            child.wait().unwrap();
            return;
        };
        let pidfd = getsockopt(&conn, sockopt::PeerPidfd).unwrap();
        assert!(pidfd_pid(&pidfd).unwrap().is_some());
        child.wait().unwrap();
        assert_eq!(pidfd_pid(&pidfd).unwrap(), None);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn session_labels_come_only_from_the_known_variables_and_are_cleaned() {
        let env = b"GH_TOKEN=ghp_notalabel\0T3CODE_THREAD_ID=1a2b3c4d-5e6f-7a8b\0TMUX_PANE=%3\0";
        assert_eq!(session_from_environ(env).as_deref(), Some("T3 thread 1a2b3c4d-5e6"));
        assert_eq!(session_from_environ(b"TMUX_PANE=%3\0").as_deref(), Some("tmux pane %3"));
        // Control characters and spaces are dropped; an empty result is no label; a prefix of a name does not count.
        assert_eq!(session_from_environ(b"STY=12\x1b[31m.pts 0\0").as_deref(), Some("screen 1231m.pts0"));
        assert_eq!(session_from_environ(b"CLAUDE_CODE_SESSION_ID=\x07\0"), None);
        assert_eq!(session_from_environ(b"XT3CODE_THREAD_ID=1\0T3CODE_THREAD=2\0GH_TOKEN=x\0"), None);
        assert_eq!(session_from_environ(b""), None);
    }

    #[test]
    fn the_repo_is_the_nearest_directory_with_git() {
        let base = std::env::temp_dir().join(format!("rootnod-repo-{}", std::process::id()));
        let cwd = base.join("work/myrepo/src/deep");
        fs::create_dir_all(&cwd).unwrap();
        fs::create_dir_all(base.join("work/myrepo/.git")).unwrap();
        let shown = cwd.as_os_str().as_bytes().to_vec();
        assert_eq!(repo_of(&cwd, &shown).as_deref(), Some("myrepo"));
        let outside = base.join("work");
        assert_eq!(repo_of(&outside, outside.as_os_str().as_bytes()), None);
        let _ = fs::remove_dir_all(&base);
    }
}
