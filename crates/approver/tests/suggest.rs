//! P8-03 in the approver: the owner's decisions on sudo requests that reached ask by the default come from the journal
//! (also after a restart), `sudo-suggest` on the admin socket lists exact allow rules the policy in force accepts, and
//! only root's admin socket answers it.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rootnod_approver::peer::PeerInfo;
use rootnod_approver::server::{PolicySource, Server};
use rootnod_approver::state::{Admission, Approver, Config, SystemClock};
use rootnod_policy::{Policy, Verdict};

const POLICY: &str = "version = 1\ndefault = \"ask\"\n\n[[rule]]\nid = \"ask-reboot\"\nverdict = \"ask\"\ncommand = [\"systemctl\", \"reboot\", \"**\"]\n";

fn peer(cmd: &str) -> PeerInfo {
    PeerInfo {
        euid: 0,
        pid: 77,
        uid: 1000,
        start_time: 1,
        cmdline: cmd.split(' ').map(|s| s.as_bytes().to_vec()).collect(),
        cwd: b"/srv/app".to_vec(),
        ancestry: vec![],
        ancestry_starts: Vec::new(),
        labels: Default::default(),
        started_at: None,
    }
}

fn open(dir: &Path) -> Arc<Approver> {
    Arc::new(
        Approver::open(Config::default(), &dir.join("journal"), Vec::new(), Box::new(SystemClock), [7; 16]).unwrap(),
    )
}

/// Serves the admin socket for `a`, answering only `uid`.
fn serve(a: &Arc<Approver>, dir: &Path, name: &str, uid: u32) -> PathBuf {
    let sock = dir.join(name);
    let _ = std::fs::remove_file(&sock);
    let policy = Policy::parse(POLICY).unwrap();
    let s = Arc::new(Server::new(a.clone(), PolicySource::Fixed(Arc::new(policy)), uid));
    let l = UnixListener::bind(&sock).unwrap();
    std::thread::spawn(move || s.serve_admin(l));
    sock
}

fn admin(sock: &Path, line: &str) -> Vec<String> {
    let mut c = UnixStream::connect(sock).unwrap();
    c.write_all(format!("{line}\n").as_bytes()).unwrap();
    let mut out = Vec::new();
    for l in BufReader::new(c).lines() {
        let Ok(l) = l else { break };
        let last = l == "OK" || l == "END" || l.starts_with("ERR");
        out.push(l);
        if last {
            break;
        }
    }
    out
}

fn decide(a: &Approver, cmd: &str, approve: bool) {
    let policy = Policy::parse(POLICY).unwrap();
    let Admission::Ask { id, .. } = a.admit_sudo(&peer(cmd), "sudo", &policy) else { panic!("{cmd}") };
    if approve { a.approve_terminal(&id).unwrap() } else { a.deny(&id, "terminal").unwrap() }
}

fn unhex(s: &str) -> String {
    let b: Vec<u8> = (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect();
    String::from_utf8(b).unwrap()
}

#[test]
fn approved_three_times_is_suggested_from_the_journal_and_only_to_root() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("suggest-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let me = nix::unistd::getuid().as_raw();
    let a = open(&dir);
    for _ in 0..3 {
        decide(&a, "sudo uname -a", true);
        decide(&a, "sudo uname -r", true);
        decide(&a, "sudo bash -c id", true);
        // Not on the safe list.
        decide(&a, "sudo rootnod-no-such-tool restart", true);
        decide(&a, "sudo systemctl reboot", true);
    }
    decide(&a, "sudo uname -r", false);
    for _ in 0..2 {
        decide(&a, "sudo uname -s", true);
    }
    let sock = serve(&a, &dir, "admin.sock", me);
    let check = |sock: &Path| {
        let r = admin(sock, "sudo-suggest 14 3");
        assert_eq!(r.len(), 5, "{r:?}");
        let i = r.iter().position(|l| l.starts_with("SUGGEST ")).unwrap();
        assert!(r[i].starts_with("SUGGEST 3\t") && r[i].ends_with("\tuname -a"), "{r:?}");
        let rule = unhex(r[i + 1].strip_prefix("RULE ").unwrap());
        // Off the safe list (a shell; a tool not on it): listed with the reason, no rule.
        let mut seen: Vec<&str> = r.iter().filter(|l| l.starts_with("SEEN ")).map(|l| l.as_str()).collect();
        seen.sort();
        let why = "\tnot on the safe list; write one by hand if you are sure\t";
        assert!(seen[0].starts_with("SEEN 3\t") && seen[0].ends_with(&format!("{why}bash -c id")), "{r:?}");
        assert!(seen[1].ends_with(&format!("{why}rootnod-no-such-tool restart")), "{r:?}");
        assert_eq!(r[4], "END");
        // The rule pasted into the policy allows exactly that command line.
        let pasted = Policy::parse(&format!("{POLICY}\n{rule}")).unwrap();
        let argv = |s: &str| s.split(' ').map(|a| a.as_bytes().to_vec()).collect::<Vec<_>>();
        assert_eq!(pasted.evaluate_sudo(&argv("sudo uname -a")).verdict, Verdict::Allow);
        assert_eq!(pasted.evaluate_sudo(&argv("sudo uname -a -r")).verdict, Verdict::Ask);
    };
    check(&sock);
    // Two approvals are enough with --min 2: cron (never denied) then shows too, sshd (denied once) still not.
    let r = admin(&sock, "sudo-suggest 14 2");
    let shown: Vec<&str> = r.iter().filter_map(|l| l.strip_prefix("SUGGEST ")).collect();
    assert_eq!(shown.len(), 2, "{r:?}");
    assert!(shown.iter().any(|s| s.ends_with("uname -s")) && !r.iter().any(|l| l.contains("uname -r")));
    assert!(admin(&sock, "sudo-suggest 14").last().unwrap().starts_with("ERR usage"));

    // From the journal after a restart.
    drop(a);
    let a = open(&dir);
    check(&serve(&a, &dir, "admin2.sock", me));
    // Another uid gets nothing on the admin socket.
    let other = serve(&a, &dir, "admin3.sock", me + 1);
    assert!(admin(&other, "sudo-suggest 14 3").is_empty());
}

/// Review of P8-03: a listed command line reaches root's terminal as printable ASCII only. A right-to-left override
/// (U+202E) or a zero-width space (U+200B) is escaped as `pending` and the card do (`rootnod_core::display_arg`).
#[test]
fn bidi_and_zero_width_characters_are_escaped() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("suggest-bidi-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let a = open(&dir);
    for _ in 0..3 {
        decide(&a, "sudo tool /srv/\u{202e}fdp.exe", true);
        decide(&a, "sudo tool a\u{200b}b", true);
    }
    let r = admin(&serve(&a, &dir, "admin.sock", nix::unistd::getuid().as_raw()), "sudo-suggest 14 3");
    assert_eq!(r.len(), 3, "{r:?}");
    for l in &r {
        assert!(l.bytes().all(|b| b == b'\t' || b == b' ' || b.is_ascii_graphic()), "{l:?}");
    }
    assert!(r.iter().any(|l| l.ends_with("\ttool /srv/\\xe2\\x80\\xaefdp.exe")), "{r:?}");
    assert!(r.iter().any(|l| l.ends_with("\ttool a\\xe2\\x80\\x8bb")), "{r:?}");
}
