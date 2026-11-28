//! Stand-in approver for the M0-02 container suite (tests/container/m0-02.sh). Never install it anywhere.
//!
//! Usage: spike_approver <socket> <mode> <log>
//! Speaks `rootnod-pam/1`. Modes: allow (PENDING, then ALLOW), deny, close (EOF without reply), garbage, hang
//! (PENDING, then nothing).
//! For each connection it logs the peer's pid and uid (SO_PEERCRED), the request line, and the peer's argv and the
//! argv of its parent, read from /proc. That shows what the real approver can learn without trusting the client.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{BufRead, BufReader, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;

fn cmdline(pid: i32) -> String {
    std::fs::read(format!("/proc/{pid}/cmdline"))
        .map(|b| {
            b.split(|&c| c == 0)
                .filter(|s| !s.is_empty())
                .map(|s| String::from_utf8_lossy(s))
                .collect::<Vec<_>>()
                .join(" ")
        })
        .unwrap_or_else(|e| format!("<{e}>"))
}

fn ppid(pid: i32) -> Option<i32> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rest = &stat[stat.rfind(')')? + 2..];
    rest.split(' ').nth(1)?.parse().ok()
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let (sock, mode, log) = (&a[1], a[2].as_str(), &a[3]);
    let _ = std::fs::remove_file(sock);
    let listener = UnixListener::bind(sock).unwrap();
    std::fs::set_permissions(sock, std::fs::Permissions::from_mode(0o600)).unwrap();
    for stream in listener.incoming() {
        let mut s = stream.unwrap();
        let mut cred = libc::ucred { pid: 0, uid: 0, gid: 0 };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: valid out-pointers sized for SO_PEERCRED.
        unsafe {
            libc::getsockopt(s.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED, (&raw mut cred).cast(), &raw mut len)
        };
        let mut line = String::new();
        let _ = BufReader::new(&s).read_line(&mut line);
        let parent = ppid(cred.pid).unwrap_or(-1);
        let mut f = std::fs::OpenOptions::new().create(true).append(true).open(log).unwrap();
        writeln!(
            f,
            "peer pid={} uid={} req={:?} argv=[{}] parent=[{}]",
            cred.pid,
            cred.uid,
            line,
            cmdline(cred.pid),
            cmdline(parent)
        )
        .unwrap();
        const PENDING: &[u8] = b"PENDING 0123456789abcdef 1234-5678-9A 120\n";
        match mode {
            "allow" => {
                let _ = s.write_all(PENDING);
                let _ = s.write_all(b"ALLOW\n");
            }
            "deny" => drop(s.write_all(b"DENY test\n")),
            "garbage" => drop(s.write_all(b"ALLOW maybe\n")),
            "close" => {}
            "hang" => {
                let _ = s.write_all(PENDING);
                std::thread::sleep(std::time::Duration::from_secs(3600));
            }
            other => panic!("unknown mode {other}"),
        }
    }
}
