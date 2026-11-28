//! Is root's terminal private? (P2-05) The enrolment link carries the token, and the confirmation is typed at the
//! terminal, so no process the agent could reach may see the terminal's output or write its input.
//!
//! What sees a pty's output (and can write its input) is whoever holds its master side (recognised by device number,
//! 5:2, whatever its path), and anyone who can open that process's `/proc/<pid>/fd` entries can do the same. So every
//! holder must run as root, all four uids (real, effective, saved, filesystem): being non-dumpable is not enough,
//! because any process can make itself so. And it must be a relay whose behaviour is known: sshd (the network end),
//! `sudo`, `su` or `script` ([`RELAYS`]). Anything else, a root tmux or screen server included, could pass the output
//! on over a socket to clients this check cannot see, so it is refused. Every descriptor of every relay is followed:
//! a terminal it holds is checked the same way (`sudo` relays to the terminal it was started on). rootnod's own fds 0,
//! 1 and 2 must all be terminals. Terminals are recognised by device number; anything unrecognised or unreadable fails
//! closed.
//!
//! So a root login over SSH, root on the console, or `script`/`sudo` run by root on such a terminal pass. The
//! owner's own SSH session does not, even with `sudo -i`: its sshd child runs as the owner and is dumpable, so a
//! process running as the owner (the agent, in consent mode) could open its master and read the link and type the
//! confirmation. Neither do tmux, screen or terminal emulators running as anyone but root.

use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;

/// What a descriptor is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Tty {
    /// `/dev/pts/<n>` of the host's devpts.
    Pty(u32),
    /// A virtual console, the console or a serial line: hardware, nothing relays it.
    Hardware,
    /// A terminal this check does not understand (`/dev/tty`, another devpts instance, an unknown driver).
    Unknown,
    /// Nothing that carries the terminal's output elsewhere: /dev/null and the like, a pty master (the relay's own
    /// side, found through `holders`), a directory, an anonymous inode.
    None,
    /// An anonymous pipe or a socket: where the other end is cannot be seen from here.
    Channel,
    /// A regular file; private if only root can open it (root-owned, no group or other bits). A named pipe is never
    /// private: whoever opened its other end, at any time, reads it.
    File { private: bool },
}

/// What the check needs from `/proc`; the real one is [`Proc`].
pub trait ProcView {
    fn fd(&self, pid: u32, fd: u32) -> Tty;
    /// Every descriptor of `pid`; an error if any cannot be read.
    fn fds(&self, pid: u32) -> Result<Vec<(u32, Tty)>, String>;
    /// The basename of the executable.
    fn exe(&self, pid: u32) -> String;
    /// Processes holding the master side of `/dev/pts/<n>`.
    fn holders(&self, pty: u32) -> Vec<u32>;
    /// Real, effective, saved and filesystem uid.
    fn uids(&self, pid: u32) -> Option<[u32; 4]>;
    fn name(&self, pid: u32) -> String;
}

const MAX_DEPTH: usize = 6;

/// The processes allowed to hold a pty master in the chain: their output goes to the network (sshd), to their own
/// descriptors 0-2 (sudo, su, script) and, for script, to a file. Not tmux or screen: they serve clients.
pub const RELAYS: &[&str] = &["sshd-session", "sshd", "sudo", "sudo-rs", "su", "script"];

/// `Ok` if the terminal on `pid`'s descriptors 0, 1 and 2 is private; otherwise why not.
pub fn check(proc: &dyn ProcView, pid: u32) -> Result<(), String> {
    let mut seen = Vec::new();
    for fd in 0..3 {
        match proc.fd(pid, fd) {
            Tty::Hardware => {}
            Tty::Pty(n) => follow(proc, n, &mut seen)?,
            Tty::Unknown => return Err(format!("descriptor {fd} is a terminal this check does not recognise")),
            Tty::None | Tty::Channel | Tty::File { .. } => return Err(format!("descriptor {fd} is not a terminal")),
        }
    }
    Ok(())
}

fn follow(proc: &dyn ProcView, first: u32, seen: &mut Vec<u32>) -> Result<(), String> {
    let mut todo = vec![(first, 0usize)];
    while let Some((n, depth)) = todo.pop() {
        if seen.contains(&n) {
            continue;
        }
        seen.push(n);
        if depth >= MAX_DEPTH {
            return Err("the terminal is relayed too many times to check".into());
        }
        let holders = proc.holders(n);
        if holders.is_empty() {
            return Err(format!("nobody holds the other side of /dev/pts/{n}"));
        }
        for h in holders {
            if proc.uids(h) != Some([0; 4]) {
                return Err(format!(
                    "{} (pid {h}) does not run as root and sees this terminal (your own SSH session, tmux or screen?)",
                    proc.name(h)
                ));
            }
            let exe = proc.exe(h);
            if !RELAYS.contains(&exe.as_str()) {
                return Err(format!(
                    "{exe} (pid {h}) holds this terminal; only sshd, sudo, su or script may (no tmux or screen)"
                ));
            }
            // Where the relay sends the output: sshd to its network socket, sudo and su to their fds 0-2, script to
            // those and its typescript. So fds 0-2 (and every fd of script) must be a terminal (followed), /dev/null
            // or a file only root can open; never an anonymous pipe or a socket, whose other end could
            // be anyone's. sudo and su keep internal pipes and socketpairs above fd 2 (signals, their monitor), which
            // carry no output. Any file a relay holds must be private.
            let sshd = exe.starts_with("sshd");
            let script = exe == "script";
            for (fd, t) in proc.fds(h).map_err(|e| format!("{exe} (pid {h}): {e}"))? {
                match t {
                    Tty::Pty(m) => todo.push((m, depth + 1)),
                    Tty::Unknown => {
                        return Err(format!("{exe} (pid {h}) relays a terminal this check does not recognise"));
                    }
                    Tty::File { private: false } => {
                        return Err(format!("{exe} (pid {h}) writes to a file others can read (descriptor {fd})"));
                    }
                    Tty::Channel if (fd < 3 && !sshd) || script => {
                        return Err(format!(
                            "{exe} (pid {h}) passes the terminal on to a pipe or socket (descriptor {fd})"
                        ));
                    }
                    Tty::Hardware | Tty::None | Tty::Channel | Tty::File { private: true } => {}
                }
            }
        }
    }
    Ok(())
}

/// The real `/proc` (needs root to see other processes' descriptors).
#[derive(Debug)]
pub struct Proc(pub PathBuf);

impl Default for Proc {
    fn default() -> Self {
        Proc(PathBuf::from("/proc"))
    }
}

/// glibc's `major()`/`minor()`.
fn dev_parts(rdev: u64) -> (u64, u64) {
    let major = ((rdev >> 8) & 0xfff) | ((rdev >> 32) & !0xfff);
    let minor = (rdev & 0xff) | ((rdev >> 12) & !0xff);
    (major, minor)
}

/// Classifies a character device by number: pty slaves (136-143) of the devpts instance `pts_dev`, virtual consoles
/// and serial lines (4), the console (5:1); `/dev/null` and friends (1) are not terminals; the rest is unknown.
fn classify(is_char: bool, rdev: u64, dev: u64, pts_dev: Option<u64>) -> Tty {
    if !is_char {
        return Tty::None;
    }
    match dev_parts(rdev) {
        (major @ 136..=143, minor) if pts_dev == Some(dev) => {
            u32::try_from((major - 136) * 256 + minor).map(Tty::Pty).unwrap_or(Tty::Unknown)
        }
        (4, _) | (5, 1) => Tty::Hardware,
        // A pty master: the relay's own side of the terminal it holds, found through `holders`.
        (5, 2) => Tty::None,
        (1, _) => Tty::None,
        _ => Tty::Unknown,
    }
}

/// What the descriptor at `/proc/<pid>/fd/<n>` is; `None` for `/dev/tty`, which needs the process's other fds.
fn describe(link: &std::path::Path) -> Result<Option<Tty>, String> {
    use std::os::unix::fs::FileTypeExt;
    let target = std::fs::read_link(link).map_err(|e| format!("descriptor: {e}"))?;
    let t = target.to_string_lossy();
    if t.starts_with("socket:[") || t.starts_with("pipe:[") {
        return Ok(Some(Tty::Channel));
    }
    if t.starts_with("anon_inode:") {
        return Ok(Some(Tty::None));
    }
    let m = std::fs::metadata(link).map_err(|e| format!("descriptor: {e}"))?;
    let ft = m.file_type();
    Ok(Some(if ft.is_char_device() {
        if dev_parts(m.rdev()) == (5, 0) {
            return Ok(None);
        }
        let pts = std::fs::metadata("/dev/pts/ptmx").ok().map(|p| p.dev());
        classify(true, m.rdev(), m.dev(), pts)
    } else if ft.is_fifo() {
        Tty::File { private: false }
    } else if ft.is_file() {
        Tty::File { private: m.uid() == 0 && m.mode() & 0o077 == 0 }
    } else if ft.is_dir() {
        Tty::None
    } else if ft.is_socket() {
        Tty::Channel
    } else {
        Tty::Unknown
    }))
}

impl Proc {
    /// `/dev/tty` on `pid`: its controlling terminal (`tty_nr` in /proc/<pid>/stat). The number alone does not say
    /// which devpts instance it is of, so it counts only if the same pty is open on another of its descriptors, which
    /// was recognised by device and instance (and is followed); anything else is unknown.
    fn ctty(&self, pid: u32, others: &[(u32, Tty)]) -> Tty {
        let Ok(stat) = std::fs::read_to_string(self.0.join(format!("{pid}/stat"))) else { return Tty::Unknown };
        // Fields after the parenthesised command: state, ppid, pgrp, session, tty_nr.
        let nr = stat.rsplit_once(')').and_then(|(_, rest)| rest.split_whitespace().nth(4)?.parse::<u64>().ok());
        let Some(nr) = nr.filter(|n| *n != 0) else { return Tty::Unknown };
        match classify(true, nr, 0, Some(0)) {
            Tty::Pty(n) if others.iter().any(|(_, t)| *t == Tty::Pty(n)) => Tty::None,
            _ => Tty::Unknown,
        }
    }

    fn pids(&self) -> Vec<u32> {
        std::fs::read_dir(&self.0)
            .map(|d| d.flatten().filter_map(|e| e.file_name().to_str()?.parse().ok()).collect())
            .unwrap_or_default()
    }
}

impl ProcView for Proc {
    fn fd(&self, pid: u32, fd: u32) -> Tty {
        // rootnod's own fds: /dev/tty there is refused (unknown) rather than resolved; nothing passes it as 0-2.
        match describe(&self.0.join(format!("{pid}/fd/{fd}"))) {
            Ok(Some(t)) => t,
            Ok(None) => Tty::Unknown,
            Err(_) => Tty::None,
        }
    }

    fn fds(&self, pid: u32) -> Result<Vec<(u32, Tty)>, String> {
        let dir = std::fs::read_dir(self.0.join(format!("{pid}/fd"))).map_err(|e| format!("descriptors: {e}"))?;
        let (mut out, mut devtty) = (Vec::new(), Vec::new());
        for e in dir {
            let e = e.map_err(|e| format!("descriptors: {e}"))?;
            let fd: u32 = e.file_name().to_string_lossy().parse().map_err(|_| "descriptors: odd name")?;
            match describe(&e.path())? {
                Some(t) => out.push((fd, t)),
                None => devtty.push(fd),
            }
        }
        for fd in devtty {
            let t = self.ctty(pid, &out);
            out.push((fd, t));
        }
        Ok(out)
    }

    fn exe(&self, pid: u32) -> String {
        std::fs::read_link(self.0.join(format!("{pid}/exe")))
            .ok()
            .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
            .unwrap_or_default()
    }

    fn holders(&self, pty: u32) -> Vec<u32> {
        let mut out = Vec::new();
        for pid in self.pids() {
            let Ok(fds) = std::fs::read_dir(self.0.join(format!("{pid}/fd"))) else { continue };
            for fd in fds.flatten() {
                // A master is the ptmx device (5:2), by number, whatever path opened it. One of another devpts
                // instance cannot be told apart through /dev/ptmx and may be counted too: that only refuses more.
                use std::os::unix::fs::FileTypeExt;
                let Ok(m) = std::fs::metadata(fd.path()) else { continue };
                if !m.file_type().is_char_device() || dev_parts(m.rdev()) != (5, 2) {
                    continue;
                }
                let info = self.0.join(format!("{pid}/fdinfo/{}", fd.file_name().to_string_lossy()));
                let index = std::fs::read_to_string(info).ok().and_then(|t| {
                    t.lines().find_map(|l| l.strip_prefix("tty-index:")).and_then(|v| v.trim().parse::<u32>().ok())
                });
                if index == Some(pty) && !out.contains(&pid) {
                    out.push(pid);
                }
            }
        }
        out
    }

    fn uids(&self, pid: u32) -> Option<[u32; 4]> {
        let status = std::fs::read_to_string(self.0.join(format!("{pid}/status"))).ok()?;
        let line = status.lines().find_map(|l| l.strip_prefix("Uid:"))?;
        let v: Vec<u32> = line.split_whitespace().filter_map(|x| x.parse().ok()).collect();
        v.try_into().ok()
    }

    fn name(&self, pid: u32) -> String {
        std::fs::read_to_string(self.0.join(format!("{pid}/comm"))).map(|s| s.trim().to_string()).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use std::collections::HashMap;

    use super::*;

    #[derive(Default)]
    struct Fake {
        fds: HashMap<(u32, u32), Tty>,
        extra: HashMap<u32, Vec<Tty>>,
        exe: HashMap<u32, &'static str>,
        holders: HashMap<u32, Vec<u32>>,
        uids: HashMap<u32, [u32; 4]>,
    }

    impl ProcView for Fake {
        fn fd(&self, pid: u32, fd: u32) -> Tty {
            self.fds.get(&(pid, fd)).cloned().unwrap_or(Tty::None)
        }
        fn fds(&self, pid: u32) -> Result<Vec<(u32, Tty)>, String> {
            if self.exe.get(&pid) == Some(&"unreadable") {
                return Err("gone".into());
            }
            let mut v: Vec<(u32, Tty)> = (0..3).map(|fd| (fd, self.fd(pid, fd))).collect();
            v.extend(self.extra.get(&pid).cloned().unwrap_or_default().into_iter().zip(3..).map(|(t, fd)| (fd, t)));
            Ok(v)
        }
        fn exe(&self, pid: u32) -> String {
            match self.exe.get(&pid) {
                Some(&"unreadable") => "sudo".into(),
                Some(e) => (*e).into(),
                None => "sshd-session".into(),
            }
        }
        fn holders(&self, pty: u32) -> Vec<u32> {
            self.holders.get(&pty).cloned().unwrap_or_default()
        }
        fn uids(&self, pid: u32) -> Option<[u32; 4]> {
            self.uids.get(&pid).copied()
        }
        fn name(&self, pid: u32) -> String {
            format!("p{pid}")
        }
    }

    const ROOT: [u32; 4] = [0; 4];

    /// rootnod is pid 1; `on` puts all of a process's fds 0-2 on one terminal.
    fn fake(on: &[(u32, Tty)], holders: &[(u32, &[u32])], uids: &[(u32, [u32; 4])]) -> Fake {
        Fake {
            extra: HashMap::new(),
            exe: HashMap::new(),
            fds: on.iter().flat_map(|(p, t)| (0..3).map(move |fd| ((*p, fd), t.clone()))).collect(),
            holders: holders.iter().map(|(k, v)| (*k, v.to_vec())).collect(),
            uids: uids.iter().copied().collect(),
        }
    }

    #[test]
    fn root_logins_and_root_relays_are_private() {
        // SSH as root: pts/2 held by sshd's monitor and session (both root), whose fds are sockets.
        assert_eq!(check(&fake(&[(1, Tty::Pty(2))], &[(2, &[20, 21])], &[(20, ROOT), (21, ROOT)]), 1), Ok(()));
        // The console.
        assert!(check(&fake(&[(1, Tty::Hardware)], &[], &[]), 1).is_ok());
        // sudo (root) relaying from a root login.
        let f = fake(&[(1, Tty::Pty(5)), (10, Tty::Pty(3))], &[(5, &[10]), (3, &[20])], &[(10, ROOT), (20, ROOT)]);
        assert!(check(&f, 1).is_ok());
    }

    #[test]
    fn the_owners_ssh_session_tmux_or_a_non_dumpable_fake_are_not() {
        // ssh owner@ + sudo -i: pts/5 ← sudo (root) ← pts/3 ← sshd's session child running as the owner.
        let owner = [1000; 4];
        let f = fake(
            &[(1, Tty::Pty(5)), (10, Tty::Pty(3))],
            &[(5, &[10]), (3, &[20, 21])],
            &[(10, ROOT), (20, ROOT), (21, owner)],
        );
        let e = check(&f, 1).unwrap_err();
        assert!(e.contains("p21 (pid 21) does not run as root"), "{e}");
        // Anything not fully root: a set-uid-style mix counts as not root.
        for uids in [[0, 0, 1000, 0], [1000, 0, 0, 0], [0, 0, 0, 1000]] {
            assert!(check(&fake(&[(1, Tty::Pty(5))], &[(5, &[30])], &[(30, uids)]), 1).is_err());
        }
        // A holder whose uids cannot be read.
        assert!(check(&fake(&[(1, Tty::Pty(5))], &[(5, &[30])], &[]), 1).is_err());
    }

    #[test]
    fn only_known_relays_may_hold_the_terminal() {
        // A root tmux server: root, its fds 0-2 are /dev/null, but it serves clients over a socket.
        let mut f = fake(&[(1, Tty::Pty(2))], &[(2, &[40])], &[(40, ROOT)]);
        f.exe.insert(40, "tmux");
        let e = check(&f, 1).unwrap_err();
        assert!(e.contains("tmux (pid 40) holds this terminal"), "{e}");
        // A relay whose descriptors cannot be read fails closed.
        let mut f = fake(&[(1, Tty::Pty(2))], &[(2, &[41])], &[(41, ROOT)]);
        f.exe.insert(41, "unreadable");
        assert!(check(&f, 1).is_err());
        // A relay's terminal on a descriptor beyond 0-2 is followed too.
        let mut f = fake(&[(1, Tty::Pty(2))], &[(2, &[20]), (7, &[30])], &[(20, ROOT), (30, [1000; 4])]);
        f.extra.insert(20, vec![Tty::Pty(7)]);
        assert!(check(&f, 1).is_err());
        let mut f = fake(&[(1, Tty::Pty(2))], &[(2, &[20])], &[(20, ROOT)]);
        f.extra.insert(20, vec![Tty::Unknown]);
        assert!(check(&f, 1).is_err());
        for exe in RELAYS {
            let mut f = fake(&[(1, Tty::Pty(2))], &[(2, &[20])], &[(20, ROOT)]);
            f.exe.insert(20, exe);
            assert!(check(&f, 1).is_ok(), "{exe}");
        }
    }

    #[test]
    fn every_descriptor_counts() {
        // stdin private, stdout redirected elsewhere: the token would go there.
        let mut f = fake(&[(1, Tty::Pty(2))], &[(2, &[20])], &[(20, ROOT)]);
        f.fds.insert((1, 1), Tty::None);
        assert_eq!(check(&f, 1), Err("descriptor 1 is not a terminal".into()));
        // stderr on another terminal that an owner's process holds.
        let mut f = fake(&[(1, Tty::Pty(2))], &[(2, &[20]), (7, &[30])], &[(20, ROOT), (30, [1000; 4])]);
        f.fds.insert((1, 2), Tty::Pty(7));
        assert!(check(&f, 1).is_err());
        // A relay that writes to a terminal of its own.
        let mut f = fake(&[(1, Tty::Pty(2))], &[(2, &[20]), (7, &[30])], &[(20, ROOT), (30, [1000; 4])]);
        f.fds.insert((20, 1), Tty::Pty(7));
        assert!(check(&f, 1).is_err());
    }

    #[test]
    fn relays_send_the_output_only_to_terminals_or_private_files() {
        let relay = |exe: &'static str, fd: u32, t: Tty| {
            let mut f = fake(&[(1, Tty::Pty(2))], &[(2, &[20])], &[(20, ROOT)]);
            f.exe.insert(20, exe);
            if fd < 3 {
                f.fds.insert((20, fd), t);
            } else {
                f.extra.insert(20, vec![t]);
            }
            check(&f, 1)
        };
        // root's `script ... | cat`, or a socket the other end of which could be anyone's.
        for exe in ["script", "sudo", "sudo-rs", "su"] {
            let e = relay(exe, 1, Tty::Channel).unwrap_err();
            assert!(e.contains("pipe or socket (descriptor 1)"), "{e}");
        }
        for exe in ["sudo", "sudo-rs", "su"] {
            assert!(relay(exe, 4, Tty::Channel).is_ok(), "{exe}'s own signalling");
        }
        // script's typescript is any descriptor: an anonymous pipe or socket there is refused too.
        assert!(relay("script", 3, Tty::Channel).unwrap_err().contains("pipe or socket (descriptor 3)"));
        // sshd's output goes to the network.
        assert!(relay("sshd-session", 1, Tty::Channel).is_ok());
        // script's typescript, or output redirected to a file.
        for fd in [1, 4] {
            let e = relay("script", fd, Tty::File { private: false }).unwrap_err();
            assert!(e.contains("file others can read"), "{e}");
            assert!(relay("script", fd, Tty::File { private: true }).is_ok());
        }
        assert!(relay("sudo", 0, Tty::None).is_ok(), "/dev/null");
    }

    #[test]
    fn unknown_or_looping_terminals_fail_closed() {
        assert!(check(&fake(&[(1, Tty::Unknown)], &[], &[]), 1).is_err());
        assert!(check(&fake(&[(1, Tty::Pty(5))], &[], &[]), 1).is_err(), "no holder found");
        let mut f = fake(&[(1, Tty::Pty(2))], &[(2, &[20])], &[(20, ROOT)]);
        f.fds.insert((20, 0), Tty::Unknown);
        assert!(check(&f, 1).is_err(), "a relay on an unrecognised terminal");
        // A relay loop ends, it does not spin.
        assert!(check(&fake(&[(1, Tty::Pty(5)), (10, Tty::Pty(5))], &[(5, &[10])], &[(10, ROOT)]), 1).is_ok());
        // A long chain of relays is refused.
        let on: Vec<(u32, Tty)> = (1..=9).map(|i| (i, Tty::Pty(i))).collect();
        let holders: Vec<(u32, Vec<u32>)> = (1..=9).map(|i| (i, vec![i + 1])).collect();
        let h: Vec<(u32, &[u32])> = holders.iter().map(|(k, v)| (*k, v.as_slice())).collect();
        let uids: Vec<(u32, [u32; 4])> = (1..=10).map(|i| (i, ROOT)).collect();
        assert!(check(&fake(&on, &h, &uids), 1).is_err());
    }

    #[test]
    fn devices_by_number() {
        let rdev = |major: u64, minor: u64| (major << 8) | (minor & 0xff) | ((minor & !0xff) << 12);
        assert_eq!(classify(true, rdev(136, 7), 27, Some(27)), Tty::Pty(7));
        assert_eq!(classify(true, rdev(136, 300), 27, Some(27)), Tty::Pty(300));
        assert_eq!(classify(true, rdev(137, 1), 27, Some(27)), Tty::Pty(257));
        assert_eq!(classify(true, rdev(136, 7), 99, Some(27)), Tty::Unknown, "another devpts instance");
        assert_eq!(classify(true, rdev(4, 1), 7, Some(27)), Tty::Hardware);
        assert_eq!(classify(true, rdev(4, 64), 7, Some(27)), Tty::Hardware);
        assert_eq!(classify(true, rdev(5, 1), 7, Some(27)), Tty::Hardware);
        assert_eq!(classify(true, rdev(5, 0), 7, Some(27)), Tty::Unknown, "/dev/tty");
        assert_eq!(classify(true, rdev(1, 3), 7, Some(27)), Tty::None, "/dev/null");
        assert_eq!(classify(true, rdev(5, 2), 7, Some(27)), Tty::None, "a master");
        assert_eq!(classify(true, rdev(188, 0), 7, Some(27)), Tty::Unknown, "a USB serial driver");
        assert_eq!(classify(false, 0, 7, Some(27)), Tty::None);
    }

    #[test]
    fn real_descriptors_are_described() {
        let dir = std::env::temp_dir().join(format!("rootnod-tty-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("f");
        std::fs::write(&file, b"").unwrap();
        std::fs::set_permissions(&file, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
        let (r, _w) = std::io::pipe().unwrap();
        let f = std::fs::File::open(&file).unwrap();
        let null = std::fs::File::open("/dev/null").unwrap();
        let link = |fd: &dyn std::os::fd::AsRawFd| PathBuf::from(format!("/proc/self/fd/{}", fd.as_raw_fd()));
        assert_eq!(describe(&link(&r)).unwrap(), Some(Tty::Channel));
        // 0600: private exactly when its owner (whoever runs the test) is root.
        let root = std::fs::metadata(&file).unwrap().uid() == 0;
        assert_eq!(describe(&link(&f)).unwrap(), Some(Tty::File { private: root }));
        assert_eq!(describe(&link(&null)).unwrap(), Some(Tty::None));
        // A named pipe is never private, whatever its mode.
        let fifo = dir.join("p");
        assert!(std::process::Command::new("/usr/bin/mkfifo").arg(&fifo).status().unwrap().success());
        let p = std::fs::OpenOptions::new().read(true).write(true).open(&fifo).unwrap();
        assert_eq!(describe(&link(&p)).unwrap(), Some(Tty::File { private: false }));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
