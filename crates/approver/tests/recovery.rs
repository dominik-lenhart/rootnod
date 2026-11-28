//! P7-01 (vault recovery) and P7-04 (`secret leaked`) acceptance on the approver's side: export only to a terminal,
//! verify in constant time with a journaled match, the status that `rootnod doctor` reads, no key byte in the
//! journal, records an older approver still reads; `leaked` denies at once and reports releases without a value.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use rootnod_approver::journal::{Event, Journal};
use rootnod_approver::peer::PeerInfo;
use rootnod_approver::recovery::RecoveryStatus;
use rootnod_approver::server::{PolicySource, Server, terminal_stdout_ok};
use rootnod_approver::state::*;
use rootnod_core::Ancestor;
use rootnod_vault::{KeyRing, Store};

const VALUE: &[u8] = b"ghp_LEAKED-value-in-the-vault";
const K1: &str = "42";
const K2: &str = "5a";

#[derive(Clone)]
struct Manual(Arc<AtomicU64>);
impl Clock for Manual {
    fn now(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

fn ring(versions: &[(u32, &str)]) -> KeyRing {
    KeyRing::parse(&versions.iter().map(|(v, b)| format!("{v} {}\n", b.repeat(32))).collect::<String>()).unwrap()
}

struct Rig {
    dir: PathBuf,
    a: Arc<Approver>,
    s: Arc<Server>,
}

fn open(dir: &Path, keys: KeyRing) -> Rig {
    let cfg = Config { host_id: "h".into(), secret_users: vec![1000], ..Config::default() };
    let clock = Manual(Arc::new(AtomicU64::new(1_800_000_000)));
    let store = Store::open(&dir.join("vault"), keys).unwrap();
    let a =
        Approver::open(cfg, &dir.join("journal"), Vec::new(), Box::new(clock), [7; 16]).unwrap().with_vault(Ok(store));
    let a = Arc::new(a);
    let policy = rootnod_policy::Policy::parse("version = 1\ndefault = \"ask\"\n").unwrap();
    let uid = nix::unistd::getuid().as_raw();
    let s = Arc::new(Server::new(a.clone(), PolicySource::Fixed(Arc::new(policy)), uid));
    Rig { dir: dir.into(), a, s }
}

fn fresh(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("recovery-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

impl Rig {
    /// One admin command through the real handler (the peer is this test process).
    fn admin(&self, line: &str) -> String {
        let (server_end, mut client) = UnixStream::pair().unwrap();
        client.write_all(line.as_bytes()).unwrap();
        client.write_all(b"\n").unwrap();
        let s = self.s.clone();
        let h = std::thread::spawn(move || s.handle_admin(server_end));
        let mut out = String::new();
        client.read_to_string(&mut out).unwrap();
        h.join().unwrap();
        out
    }

    fn journal(&self) -> Vec<u8> {
        std::fs::read(self.dir.join("journal")).unwrap()
    }
}

fn contains(hay: &[u8], needle: &str) -> bool {
    hay.windows(needle.len()).any(|w| w == needle.as_bytes())
}

#[test]
fn export_needs_a_terminal_and_verify_is_journaled_without_key_bytes() {
    let dir = fresh("export");
    let rig = open(&dir, ring(&[(1, K1)]));
    assert_eq!(rig.a.recovery_status(), RecoveryStatus::Missing);
    // This test's stdout is a pipe or a file, never a terminal: the approver refuses, and journals nothing.
    let out = rig.admin("vault-recovery-export");
    assert!(out.starts_with("ERR recovery export writes only to root's terminal"), "{out}");
    assert!(!contains(&rig.journal(), "recovery exported"));

    // What the CLI gets once the terminal check passes: every loaded key, journaled first by fingerprint.
    let keys = rig.a.recovery_export().unwrap();
    assert_eq!(keys.iter().map(|(v, k)| (*v, k[0])).collect::<Vec<_>>(), [(1, 0x42)]);
    assert_eq!(rig.a.recovery_status(), RecoveryStatus::Exported);

    // A wrong copy is DIFFERENT and journals nothing; the right one is a MATCH and makes the copy verified.
    let wrong = format!("vault-recovery-verify 1 {}{}", K1.repeat(31), "43");
    assert_eq!(rig.admin(&wrong), "DIFFERENT\nOK\n");
    assert_eq!(rig.a.recovery_status(), RecoveryStatus::Exported);
    assert_eq!(rig.admin(&format!("vault-recovery-verify 1 {}", K1.repeat(31))), "DIFFERENT\nOK\n", "too short");
    assert!(rig.admin(&format!("vault-recovery-verify 2 {}", K1.repeat(32))).starts_with("ERR no key version 2"));
    assert_eq!(rig.admin(&format!("vault-recovery-verify 1 {}", K1.repeat(32))), "MATCH\nOK\n");
    assert_eq!(rig.a.recovery_status(), RecoveryStatus::Verified);
    assert!(rig.admin("vault-status").contains("\nRECOVERY verified\n"));

    // No key byte in the journal: neither the key nor a group of it in any case.
    let j = rig.journal();
    for needle in [K1.repeat(32), K1.repeat(4)] {
        assert!(!contains(&j, &needle), "{needle}");
    }
    for g in rootnod_vault::recovery::encode(1, &[0x42; 32]).iter() {
        assert!(!contains(&j, g));
    }
    // Recorded as events an older approver knows (rollback): policy changes without a secret name.
    let events: Vec<Event> = Journal::open(&dir.join("journal")).unwrap().1.into_iter().map(|r| r.event).collect();
    let rec: Vec<&Event> = events.iter().filter(|e| rootnod_approver::recovery::is_recovery(e)).collect();
    assert_eq!(rec.len(), 2);
    assert!(
        rec.iter().all(|e| matches!(e, Event::SecretPolicy { name, via, .. } if name.is_empty() && via == "terminal"))
    );
    assert!(contains(&j, r#""type":"secret_policy","name":"","policy":"recovery verified 1:"#));
    // ... and they are no secret's log entries.
    assert!(rig.a.secret_log("", None, 10).0.is_empty());

    // The status survives a restart; a new key version after a rotation needs its own verified copy.
    drop(rig);
    let rig = open(&dir, ring(&[(1, K1)]));
    assert_eq!(rig.a.recovery_status(), RecoveryStatus::Verified);
    drop(rig);
    let rig = open(&dir, ring(&[(1, K1), (2, K2)]));
    assert_eq!(rig.a.recovery_status(), RecoveryStatus::Missing);
    assert!(rig.admin("vault-status").contains("\nRECOVERY missing\n"));
    drop(rig);
    // The same version number with another key (a rebuilt host that ran keygen again) is not covered either.
    let rig = open(&dir, ring(&[(1, K2)]));
    assert_eq!(rig.a.recovery_status(), RecoveryStatus::Missing);
}

#[test]
fn the_status_on_the_secret_socket_is_for_secret_users_only() {
    let dir = fresh("status");
    let rig = open(&dir, ring(&[(1, K1)]));
    assert!(rig.a.recovery_status_for(1000).is_ok());
    assert!(rig.a.recovery_status_for(1001).is_err());
    // Through the socket the uid is the kernel's: this test process is no secret user, unless it runs as 1000.
    let (server_end, mut client) = UnixStream::pair().unwrap();
    client.write_all(b"rootnod-secret/1 status\n").unwrap();
    let s = rig.s.clone();
    let h = std::thread::spawn(move || s.handle_secret(server_end));
    let mut out = String::new();
    client.read_to_string(&mut out).unwrap();
    h.join().unwrap();
    if nix::unistd::getuid().as_raw() == 1000 {
        assert_eq!(out, "RECOVERY missing\nEND\n");
    } else {
        assert!(out.starts_with("DENY"), "{out}");
    }
}

#[test]
fn only_a_terminal_counts_as_one() {
    let dir = fresh("tty");
    let fd = dir.join("proc/77/fd");
    std::fs::create_dir_all(&fd).unwrap();
    let point = |to: &str| {
        let _ = std::fs::remove_file(fd.join("1"));
        std::os::unix::fs::symlink(to, fd.join("1")).unwrap();
    };
    let file = dir.join("copy.txt");
    std::fs::write(&file, b"").unwrap();
    let sock = dir.join("s");
    let _l = std::os::unix::net::UnixListener::bind(&sock).unwrap();
    for to in [file.to_str().unwrap(), sock.to_str().unwrap(), "/dev/null", "/dev/zero"] {
        point(to);
        assert!(terminal_stdout_ok(&dir.join("proc"), 77).is_err(), "{to}");
    }
    let _ = std::fs::remove_file(fd.join("1"));
    assert!(terminal_stdout_ok(&dir.join("proc"), 77).is_err(), "nothing to see");
    // A terminal device passes (where the host has one to point at) when it is the controlling terminal and a virtual
    // console.
    if Path::new("/dev/tty").exists() {
        point("/dev/tty");
        assert!(terminal_stdout_ok(&dir.join("proc"), 77).is_err(), "no stat: cannot tell");
        stat(&dir, 77, 4 << 8 | 1);
        assert!(terminal_stdout_ok(&dir.join("proc"), 77).is_ok());
        stat(&dir, 77, 0);
        assert!(terminal_stdout_ok(&dir.join("proc"), 77).is_err(), "no controlling terminal");
    }
}

/// `/proc/<pid>/stat` with controlling terminal `tty_nr`, and `status` with all uids `uid`.
fn stat(dir: &Path, pid: u32, tty_nr: u64) {
    let p = dir.join(format!("proc/{pid}"));
    std::fs::create_dir_all(p.join("fd")).unwrap();
    std::fs::create_dir_all(p.join("fdinfo")).unwrap();
    std::fs::write(p.join("stat"), format!("{pid} (odd ) name) S 1 {pid} {pid} {tty_nr} -1 4194560 0 0\n")).unwrap();
}

fn uid(dir: &Path, pid: u32, uid: u32) {
    let p = dir.join(format!("proc/{pid}"));
    std::fs::write(p.join("status"), format!("Name:\tx\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\nGid:\t0\t0\t0\t0\n"))
        .unwrap();
}

/// Process `pid` holds the master of pty `index` on fd 5.
fn holds_master(dir: &Path, pid: u32, index: u64) {
    let p = dir.join(format!("proc/{pid}"));
    let _ = std::fs::remove_file(p.join("fd/5"));
    std::os::unix::fs::symlink("/dev/ptmx", p.join("fd/5")).unwrap();
    std::fs::write(p.join("fdinfo/5"), format!("pos:\t0\nflags:\t02\nmnt_id:\t1\nino:\t2\ntty-index:\t{index}\n"))
        .unwrap();
}

#[test]
fn a_pty_counts_only_when_root_alone_holds_its_master() {
    if !Path::new("/dev/tty").exists() {
        return;
    }
    let dir = fresh("pty");
    let proc_root = dir.join("proc");
    // The requester (77) writes to /dev/tty, its controlling terminal /dev/pts/7.
    let pts7 = 136 << 8 | 7;
    stat(&dir, 77, pts7);
    uid(&dir, 77, 0);
    std::os::unix::fs::symlink("/dev/tty", proc_root.join("77/fd/1")).unwrap();
    // Nobody seen holding the master: refused.
    assert!(terminal_stdout_ok(&proc_root, 77).unwrap_err().contains("cannot see who holds"));
    // An agent's pty (script -qc, tmux, its terminal): the master is held by the owner's uid.
    stat(&dir, 500, 0);
    uid(&dir, 500, 1000);
    holds_master(&dir, 500, 7);
    assert!(terminal_stdout_ok(&proc_root, 77).unwrap_err().contains("non-root"));
    // A root login over SSH: root's sshd-session holds it and has no controlling terminal.
    uid(&dir, 500, 0);
    assert!(terminal_stdout_ok(&proc_root, 77).is_ok());
    // Another pty's master (index 8) held by the agent does not matter.
    stat(&dir, 600, 0);
    uid(&dir, 600, 1000);
    holds_master(&dir, 600, 8);
    assert!(terminal_stdout_ok(&proc_root, 77).is_ok());
    // sudo with use_pty in the agent's terminal: root's sudo holds pts/7, but its own terminal is pts/8, whose master
    // the agent holds.
    stat(&dir, 500, 136 << 8 | 8);
    assert!(terminal_stdout_ok(&proc_root, 77).unwrap_err().contains("non-root"));
    // A setuid-like holder (one uid not 0) counts as not root.
    stat(&dir, 500, 0);
    std::fs::write(proc_root.join("500/status"), "Uid:\t1000\t0\t0\t0\n").unwrap();
    assert!(terminal_stdout_ok(&proc_root, 77).is_err());
    uid(&dir, 500, 0);
    // A master whose tty-index the kernel does not show cannot be ruled out.
    std::fs::write(proc_root.join("600/fdinfo/5"), "pos:\t0\n").unwrap();
    assert!(terminal_stdout_ok(&proc_root, 77).is_err());
    holds_master(&dir, 600, 8);
    // stdout on another terminal than the controlling one is refused.
    stat(&dir, 77, 136 << 8 | 9);
    let _ = std::fs::remove_file(proc_root.join("77/fd/1"));
    if Path::new("/dev/tty1").exists() {
        std::os::unix::fs::symlink("/dev/tty1", proc_root.join("77/fd/1")).unwrap();
        assert!(terminal_stdout_ok(&proc_root, 77).unwrap_err().contains("own controlling terminal"));
    }
}

fn anc(pid: u32, exe: &str) -> Ancestor {
    Ancestor { pid, uid: 1000, comm: exe.rsplit('/').next().unwrap().as_bytes().to_vec(), exe: exe.as_bytes().to_vec() }
}

fn peer(cmdline: &str) -> PeerInfo {
    PeerInfo {
        euid: 1000,
        pid: 4242,
        uid: 1000,
        start_time: 99,
        cmdline: cmdline.split(' ').map(|a| a.as_bytes().to_vec()).collect(),
        cwd: b"/home/agent/repo".to_vec(),
        ancestry: vec![anc(4200, "/usr/bin/bash"), anc(500, "/usr/bin/claude"), anc(1, "/usr/lib/systemd/systemd")],
        ancestry_starts: vec![98, 50, 1],
        labels: Default::default(),
        started_at: None,
    }
}

/// The reply lines of one secret request; `decide` runs while it is pending.
fn ask(rig: &Rig, name: &str, decide: impl FnOnce(&str) + Send) -> Vec<String> {
    let (mut server_end, client) = UnixStream::pair().unwrap();
    let s = rig.s.clone();
    let p = peer(&format!("/usr/bin/rootnod run --secret GH={name} -- git push"));
    let n = name.to_string();
    std::thread::scope(|scope| {
        let h = scope.spawn(move || s.decide_secret(&mut server_end, &p, &n, Some("GH")));
        let mut r = BufReader::new(&client);
        let mut out = Vec::new();
        let mut decide = Some(decide);
        loop {
            let mut l = String::new();
            if r.read_line(&mut l).unwrap() == 0 {
                break;
            }
            let l = l.trim_end().to_string();
            let pending = l.starts_with("PENDING ");
            if pending {
                (decide.take().unwrap())(l.split(' ').nth(1).unwrap());
            }
            out.push(l);
            if !pending {
                break;
            }
        }
        h.join().unwrap();
        out
    })
}

#[test]
fn leaked_denies_at_once_and_reports_releases_without_the_value() {
    let dir = fresh("leaked");
    let rig = open(&dir, ring(&[(1, K1)]));
    let store = Store::open(&dir.join("vault"), ring(&[(1, K1)])).unwrap();
    store.put("github", VALUE, 0).unwrap();
    store.put("other", b"other-value-here", 0).unwrap();
    rig.a.secret_policy("github", "allow".parse().unwrap(), "terminal").unwrap();
    let released = ask(&rig, "github", |id| rig.a.deny(id, "test").unwrap());
    assert!(released[0].starts_with("VALUE "), "{released:?}");
    // A second request waits for the owner when `leaked` comes: it is denied, not left for a tap.
    rig.a.secret_policy("github", "ask".parse().unwrap(), "terminal").unwrap();
    let report = std::sync::Mutex::new(String::new());
    let waited = ask(&rig, "github", |_| *report.lock().unwrap() = rig.admin("secret-leaked github"));
    assert!(waited[0].starts_with("PENDING ") && waited[1].starts_with("DENY"), "{waited:?}");
    let report = report.into_inner().unwrap();

    // One release (the first request; the denied one is not a release), with who, where and which command.
    let rows: Vec<&str> = report.lines().filter(|l| l.starts_with("RELEASE ")).collect();
    assert_eq!(rows.len(), 1, "{report}");
    let f: Vec<&str> = rows[0].trim_start_matches("RELEASE ").split('\t').collect();
    assert_eq!(f[1..], ["1000", "bash<claude<systemd", "/home/agent/repo", "GH", "git push"], "{report}");
    assert!(report.ends_with("OK\n"));
    let hex = rootnod_vault::hex::encode(VALUE);
    assert!(!report.contains(std::str::from_utf8(VALUE).unwrap()) && !report.contains(hex.as_str()));

    // The next request is refused at once (policy deny), the other secret is untouched, and the change is journaled.
    let next = ask(&rig, "github", |id| rig.a.deny(id, "test").unwrap());
    assert!(next[0].starts_with("DENY") && next[0].contains("policy deny"), "{next:?}");
    assert_eq!(rig.a.secrets().unwrap().iter().find(|s| s.name == "other").unwrap().policy.to_string(), "ask");
    assert!(contains(&rig.journal(), r#""name":"github","policy":"deny (leaked)""#));
    assert!(!contains(&rig.journal(), std::str::from_utf8(VALUE).unwrap()));
    // An unknown name changes nothing and says so.
    assert!(rig.admin("secret-leaked nosuch").starts_with("ERR"));
}
