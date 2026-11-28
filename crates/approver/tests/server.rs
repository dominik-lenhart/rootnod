//! The socket layer in-process: the peer is this test process (its argv is not a sudo command line, so the policy
//! default decides). The full sudo flow runs in the container suite.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use rootnod_approver::auto::{AutoConfig, AutoMode, CardReason, Judge, JudgeError};
use rootnod_approver::journal::{Event, Journal};
use rootnod_approver::peer::PeerInfo;
use rootnod_approver::server::{PolicySource, Server};
use rootnod_approver::state::{Approver, Config, SystemClock};
use rootnod_judge::{Judgement, Risk};
use rootnod_policy::Policy;

struct Rig {
    dir: PathBuf,
    pam: PathBuf,
    admin: PathBuf,
    journal: PathBuf,
}

fn me() -> String {
    nix::unistd::User::from_uid(nix::unistd::getuid()).unwrap().unwrap().name
}

fn rig(name: &str, default: &str, peer_uid: u32) -> Rig {
    rig_auto(name, default, peer_uid, AutoMode::Off, None).0
}

/// A rig with auto-approval in `mode` (state beside the journal) and, if given, a judge.
fn rig_auto(
    name: &str,
    default: &str,
    peer_uid: u32,
    mode: AutoMode,
    judge: Option<Arc<dyn Judge>>,
) -> (Rig, Arc<Server>) {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("srv-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("state")).unwrap();
    let r = Rig { pam: dir.join("pam.sock"), admin: dir.join("admin.sock"), journal: dir.join("journal"), dir };
    let policy = Policy::parse(&format!("version = 1\ndefault = \"{default}\"\n")).unwrap();
    let auto = AutoConfig { mode, judge_secs: 10, state_dir: r.dir.join("state"), ..AutoConfig::default() };
    let a = Approver::open(
        Config { ttl_secs: 30, auto, ..Config::default() },
        &r.journal,
        vec![],
        Box::new(SystemClock),
        [1; 16],
    )
    .unwrap();
    let mut s = Server::new(Arc::new(a), PolicySource::Fixed(Arc::new(policy)), peer_uid);
    if let Some(j) = judge {
        s = s.with_judge(j);
    }
    let s = Arc::new(s);
    let (pam, admin) = (UnixListener::bind(&r.pam).unwrap(), UnixListener::bind(&r.admin).unwrap());
    let (s2, s3) = (s.clone(), s.clone());
    std::thread::spawn(move || s2.serve_admin(admin));
    std::thread::spawn(move || s3.serve_pam(pam));
    (r, s)
}

/// The fake judge: one verdict after a delay (a timeout when the delay is past the deadline), counting its calls.
struct Fake {
    risk: Risk,
    delay: Duration,
    calls: AtomicUsize,
}

impl Fake {
    fn new(risk: Risk, delay: Duration) -> Arc<Self> {
        Arc::new(Fake { risk, delay, calls: AtomicUsize::new(0) })
    }
    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl Judge for Fake {
    fn ask(&self, _input: &str, deadline: Duration) -> Result<Judgement, JudgeError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        std::thread::sleep(self.delay.min(deadline));
        if self.delay > deadline {
            return Err(JudgeError::Timeout);
        }
        Ok(Judgement {
            risk: self.risk,
            summary: "restarts a service".into(),
            concerns: Vec::new(),
            files: Vec::new(),
            unread: Vec::new(),
        })
    }
}

/// This user running `sudo systemctl restart nginx`: a plain request the judge is asked about.
fn sudo_peer() -> PeerInfo {
    PeerInfo {
        euid: uid(),
        pid: 4242,
        uid: uid(),
        start_time: 99,
        cmdline: ["sudo", "systemctl", "restart", "nginx"].iter().map(|w| w.as_bytes().to_vec()).collect(),
        cwd: b"/srv/app".to_vec(),
        ancestry: vec![],
        ancestry_starts: vec![],
        labels: Default::default(),
        started_at: None,
    }
}

/// Runs the decision for `peer` on one end of a socket pair in its own thread; the test reads the other end.
fn decide(s: &Arc<Server>, peer: PeerInfo, version: u8) -> (BufReader<UnixStream>, std::thread::JoinHandle<()>) {
    let (mut a, b) = UnixStream::pair().unwrap();
    b.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    let s = s.clone();
    let h = std::thread::spawn(move || s.decide(&mut a, &peer, "sudo", &me(), version));
    (BufReader::new(b), h)
}

fn events(r: &Rig) -> Vec<Event> {
    Journal::open(&r.journal).unwrap().1.into_iter().map(|x| x.event).collect()
}

fn requested_ids(r: &Rig) -> Vec<String> {
    events(r)
        .into_iter()
        .filter_map(|e| match e {
            Event::Requested { id, .. } => Some(id),
            _ => None,
        })
        .collect()
}

fn send(path: &PathBuf, line: &str) -> BufReader<UnixStream> {
    let mut s = UnixStream::connect(path).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.write_all(line.as_bytes()).unwrap();
    BufReader::new(s)
}

fn next(r: &mut BufReader<UnixStream>) -> String {
    let mut l = String::new();
    r.read_line(&mut l).unwrap();
    l
}

fn admin(r: &Rig, cmd: &str) -> String {
    let mut c = send(&r.admin, &format!("{cmd}\n"));
    let mut out = String::new();
    loop {
        let l = next(&mut c);
        if l.is_empty() {
            break;
        }
        out.push_str(&l);
        if l == "END\n" || l.starts_with("OK") || l.starts_with("ERR") {
            break;
        }
    }
    out
}

fn uid() -> u32 {
    nix::unistd::getuid().as_raw()
}

#[test]
fn ask_then_terminal_approve() {
    let r = rig("approve", "ask", uid());
    let mut c = send(&r.pam, &format!("rootnod-pam/1 service=sudo ruser={}\n", me()));
    let pending = next(&mut c);
    let parts: Vec<&str> = pending.split(' ').collect();
    assert_eq!(parts[0], "PENDING", "{pending}");
    let id = parts[1].to_string();
    let listing = admin(&r, "pending");
    assert!(listing.contains(&id), "{listing}");
    assert!(listing.contains(&format!("uid={}", uid())));
    assert_eq!(admin(&r, &format!("approve {id}")), "OK\n");
    assert_eq!(next(&mut c), "ALLOW\n");
    assert!(admin(&r, &format!("approve {id}")).starts_with("ERR"));
    let ev: Vec<Event> = Journal::open(&r.journal).unwrap().1.into_iter().map(|x| x.event).collect();
    assert!(ev.iter().any(|e| matches!(e, Event::Consumed { id: x } if *x == id)));
    let _ = std::fs::remove_dir_all(&r.dir);
}

#[test]
fn terminal_deny() {
    let r = rig("deny", "ask", uid());
    let mut c = send(&r.pam, &format!("rootnod-pam/1 service=sudo ruser={}\n", me()));
    let id = next(&mut c).split(' ').nth(1).unwrap().to_string();
    assert_eq!(admin(&r, &format!("deny {id}")), "OK\n");
    assert_eq!(next(&mut c), "DENY denied\n");
}

#[test]
fn policy_default_deny() {
    let r = rig("default-deny", "deny", uid());
    let mut c = send(&r.pam, &format!("rootnod-pam/1 service=sudo ruser={}\n", me()));
    assert!(next(&mut c).starts_with("DENY "));
}

#[test]
fn disconnect_abandons() {
    let r = rig("abandon", "ask", uid());
    let mut c = send(&r.pam, &format!("rootnod-pam/1 service=sudo ruser={}\n", me()));
    let id = next(&mut c).split(' ').nth(1).unwrap().to_string();
    drop(c);
    std::thread::sleep(Duration::from_millis(600));
    assert!(admin(&r, &format!("approve {id}")).starts_with("ERR"));
    let ev: Vec<Event> = Journal::open(&r.journal).unwrap().1.into_iter().map(|x| x.event).collect();
    assert!(ev.iter().any(|e| matches!(e, Event::Denied { via, .. } if via == "abandoned")));
}

#[test]
fn wrong_user_or_bad_line_is_denied() {
    let r = rig("wrong", "ask", uid());
    let mut c = send(&r.pam, "rootnod-pam/1 service=sudo ruser=someone-else\n");
    assert!(next(&mut c).starts_with("DENY "));
    let mut c = send(&r.pam, "hello\n");
    assert_eq!(next(&mut c), "DENY bad request\n");
    let mut c = send(&r.pam, "rootnod-pam/1 service=login ruser=x\n");
    assert_eq!(next(&mut c), "DENY bad request\n");
}

#[test]
fn wrong_peer_uid_gets_nothing() {
    let r = rig("peer", "ask", uid() + 1);
    // The server closes without a reply: the client sees EOF or a reset, never a decision.
    for (path, line) in
        [(&r.pam, format!("rootnod-pam/1 service=sudo ruser={}\n", me())), (&r.admin, "pending\n".into())]
    {
        let mut s = UnixStream::connect(path).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let _ = s.write_all(line.as_bytes());
        let mut l = String::new();
        let got = BufReader::new(s).read_line(&mut l);
        assert!(got.is_err() || l.is_empty(), "{l:?}");
    }
}

#[test]
fn a_judged_low_request_gets_allow_without_pending() {
    let judge = Fake::new(Risk::Low, Duration::ZERO);
    let (r, s) = rig_auto("judged-low", "ask", uid(), AutoMode::Medium, Some(judge.clone()));
    let (mut c, h) = decide(&s, sudo_peer(), 2);
    h.join().unwrap();
    let mut all = String::new();
    c.read_to_string(&mut all).unwrap();
    assert_eq!(all, "ALLOW\n", "no NOTE, no PENDING");
    assert_eq!(judge.calls(), 1);
    let id = requested_ids(&r).pop().unwrap();
    assert!(events(&r).iter().any(|e| matches!(e, Event::Allowed { id: x, via, .. } if *x == id && via == "auto")));
    let _ = std::fs::remove_dir_all(&r.dir);
}

#[test]
fn a_judged_high_request_gets_a_note_then_pending() {
    let judge = Fake::new(Risk::High, Duration::ZERO);
    let (r, s) = rig_auto("judged-high", "ask", uid(), AutoMode::Medium, Some(judge));
    let (mut c, h) = decide(&s, sudo_peer(), 2);
    let note = CardReason::Critical { unread: vec![] }.note();
    assert_eq!(next(&mut c), format!("NOTE {note}\n"));
    let pending = next(&mut c);
    assert!(pending.starts_with("PENDING "), "{pending}");
    let id = pending.split(' ').nth(1).unwrap().to_string();
    assert_eq!(admin(&r, &format!("deny {id}")), "OK\n");
    assert_eq!(next(&mut c), "DENY denied\n");
    h.join().unwrap();
    assert_eq!(next(&mut c), "", "nothing after the decision");
    let _ = std::fs::remove_dir_all(&r.dir);
}

#[test]
fn a_v1_client_never_gets_a_note() {
    // Judged critical: a /1 client gets PENDING first.
    let (r, s) = rig_auto("v1-judged", "ask", uid(), AutoMode::Medium, Some(Fake::new(Risk::High, Duration::ZERO)));
    let (mut c, h) = decide(&s, sudo_peer(), 1);
    let pending = next(&mut c);
    assert!(pending.starts_with("PENDING "), "{pending}");
    let id = pending.split(' ').nth(1).unwrap().to_string();
    assert_eq!(admin(&r, &format!("deny {id}")), "OK\n");
    assert_eq!(next(&mut c), "DENY denied\n");
    h.join().unwrap();
    let _ = std::fs::remove_dir_all(&r.dir);
    // Over the socket, a request that is not plain (this test binary): PENDING first again.
    let (r, _s) = rig_auto("v1-socket", "ask", uid(), AutoMode::Medium, Some(Fake::new(Risk::Low, Duration::ZERO)));
    let mut c = send(&r.pam, &format!("rootnod-pam/1 service=sudo ruser={}\n", me()));
    let pending = next(&mut c);
    assert!(pending.starts_with("PENDING "), "{pending}");
    let id = pending.split(' ').nth(1).unwrap().to_string();
    assert_eq!(admin(&r, &format!("deny {id}")), "OK\n");
    assert_eq!(next(&mut c), "DENY denied\n");
    let _ = std::fs::remove_dir_all(&r.dir);
}

#[test]
fn a_v2_client_gets_the_note_once_before_pending() {
    let judge = Fake::new(Risk::Low, Duration::ZERO);
    let (r, _s) = rig_auto("v2-socket", "ask", uid(), AutoMode::Medium, Some(judge.clone()));
    let mut c = send(&r.pam, &format!("rootnod-pam/2 service=sudo ruser={}\n", me()));
    assert_eq!(next(&mut c), format!("NOTE {}\n", CardReason::NotPlain.note()));
    let pending = next(&mut c);
    assert!(pending.starts_with("PENDING "), "{pending}");
    let id = pending.split(' ').nth(1).unwrap().to_string();
    assert_eq!(admin(&r, &format!("deny {id}")), "OK\n");
    assert_eq!(next(&mut c), "DENY denied\n");
    assert_eq!(next(&mut c), "");
    assert_eq!(judge.calls(), 0, "a request that is not plain never reaches the judge");
    // Auto-approval off: a /2 client gets no note either.
    let (r2, _s) = rig_auto("v2-off", "ask", uid(), AutoMode::Off, None);
    let mut c = send(&r2.pam, &format!("rootnod-pam/2 service=sudo ruser={}\n", me()));
    let pending = next(&mut c);
    assert!(pending.starts_with("PENDING "), "{pending}");
    let _ = std::fs::remove_dir_all(&r.dir);
    let _ = std::fs::remove_dir_all(&r2.dir);
}

#[test]
fn observe_sends_pending_at_once() {
    let judge = Fake::new(Risk::Low, Duration::from_secs(3));
    let (r, s) = rig_auto("observe", "ask", uid(), AutoMode::Observe, Some(judge.clone()));
    let t = Instant::now();
    let (mut c, h) = decide(&s, sudo_peer(), 2);
    let pending = next(&mut c);
    assert!(pending.starts_with("PENDING "), "no note in observe: {pending}");
    assert!(t.elapsed() < Duration::from_millis(1500), "{:?}", t.elapsed());
    let id = pending.split(' ').nth(1).unwrap().to_string();
    // The judge is asked beside the owner, and its verdict is attached to the pending request.
    let end = Instant::now() + Duration::from_secs(8);
    while s
        .approver
        .pending()
        .iter()
        .find(|p| p.id == id)
        .and_then(|p| p.judgement.clone())
        .and_then(|j| j.judgement)
        .is_none()
    {
        assert!(Instant::now() < end, "the observe thread never attached a judgement");
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(judge.calls(), 1);
    assert_eq!(admin(&r, &format!("deny {id}")), "OK\n");
    assert_eq!(next(&mut c), "DENY denied\n");
    h.join().unwrap();
    assert!(!events(&r).iter().any(|e| matches!(e, Event::Allowed { .. })), "observe never allows");
    let _ = std::fs::remove_dir_all(&r.dir);
}

#[test]
fn a_requester_that_disconnects_while_judged_leaves_nothing_behind() {
    // The judge would allow; the requester is gone before the decision even starts.
    let judge = Fake::new(Risk::Low, Duration::from_millis(500));
    let (r, s) = rig_auto("judged-gone", "ask", uid(), AutoMode::Medium, Some(judge.clone()));
    let (mut a, b) = UnixStream::pair().unwrap();
    drop(b);
    let s2 = s.clone();
    let h = std::thread::spawn(move || s2.decide(&mut a, &sudo_peer(), "sudo", &me(), 2));
    let t = Instant::now();
    while !h.is_finished() {
        assert!(t.elapsed() < Duration::from_secs(5), "the connection's thread never ended");
        std::thread::sleep(Duration::from_millis(20));
    }
    h.join().unwrap();
    assert_eq!(judge.calls(), 1, "judge() is called on every path, so no entry is left judging");
    let id = requested_ids(&r).pop().unwrap();
    let ev = events(&r);
    assert!(
        ev.iter().any(|e| matches!(e, Event::Denied { id: x, via, .. } if *x == id && via == "abandoned")),
        "{ev:?}"
    );
    assert!(!ev.iter().any(|e| matches!(e, Event::Allowed { .. })));
    assert!(s.approver.pending().is_empty());
    assert_eq!(s.approver.auto_status().today_auto, 0);
    let _ = std::fs::remove_dir_all(&r.dir);
}

#[test]
fn admin_auto_verbs() {
    let (r, _s) = rig_auto("admin-auto", "ask", uid(), AutoMode::Medium, Some(Fake::new(Risk::Low, Duration::ZERO)));
    assert_eq!(admin(&r, "auto-status"), "medium\tactive\tsuspended=0\tusers=0\tauto=0\tasked=0\nEND\n");
    assert_eq!(admin(&r, "auto-pause"), "OK\n");
    assert_eq!(admin(&r, "auto-status"), "medium\tpaused\tsuspended=0\tusers=0\tauto=0\tasked=0\nEND\n");
    assert!(r.dir.join("state/auto-paused").exists());
    assert_eq!(admin(&r, "auto-resume"), "OK\n");
    assert_eq!(admin(&r, "auto-status"), "medium\tactive\tsuspended=0\tusers=0\tauto=0\tasked=0\nEND\n");
    assert!(admin(&r, "auto-status now").starts_with("ERR"));
    assert!(admin(&r, "auto-resume x").starts_with("ERR"));
    // A request asked while paused counts as asked.
    assert_eq!(admin(&r, "auto-pause"), "OK\n");
    let mut c = send(&r.pam, &format!("rootnod-pam/2 service=sudo ruser={}\n", me()));
    assert!(next(&mut c).starts_with("NOTE "));
    assert!(admin(&r, "auto-status").contains("\tasked=1\n"));
    let _ = std::fs::remove_dir_all(&r.dir);
}
