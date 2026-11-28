//! RT-05 (P2-03): a fake hub running as the hub uid cannot get any sudo allowed without the owner's assertion over the
//! exact D (and scope). The hub here is this test, speaking the real protocol over the real socket.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use rootnod_approver::auto::{AutoConfig, AutoMode, Judge, JudgeError};
use rootnod_approver::hub::{HubServer, read_frame, write_frame};
use rootnod_approver::peer::PeerInfo;
use rootnod_approver::state::Judged;
use rootnod_approver::state::{Admission, Approver, Config, Final, SystemClock};
use rootnod_core::{Request, Scope, approval_challenge};
use rootnod_judge::{FileRead, Judgement, Risk, Unread, UnreadWhy};
use rootnod_passkey::soft_authenticator::{Assertion, SoftAuthenticator};
use rootnod_passkey::{PinnedCredential, RelyingParty, b64url, webauthn};
use rootnod_policy::Policy;
use serde_json::{Value, json};

const ORIGIN: &str = "https://rootnod.tail1234.ts.net";
const RP_ID: &str = "rootnod.tail1234.ts.net";

fn uid() -> u32 {
    nix::unistd::getuid().as_raw()
}

fn enrolled() -> (SoftAuthenticator, PinnedCredential) {
    let mut phone = SoftAuthenticator::es256(ORIGIN);
    let reg = phone.register(&[1; 32], &[9; 16]);
    let rp = RelyingParty { id: RP_ID, origin: ORIGIN };
    let cred = webauthn::verify_registration(rp, &[1; 32], &reg.client_data_json, &reg.attestation_object).unwrap();
    (phone, PinnedCredential::from_registration(cred))
}

struct Rig {
    approver: Arc<Approver>,
    sock: PathBuf,
    phone: SoftAuthenticator,
    dir: PathBuf,
}

fn rig(name: &str, hub_uid: u32) -> Rig {
    rig_auto(name, hub_uid, AutoMode::Off)
}

fn auto_cfg(dir: &std::path::Path, mode: AutoMode) -> Config {
    let auto = AutoConfig { mode, judge_secs: 5, state_dir: dir.join("state"), ..AutoConfig::default() };
    Config { host_id: "h".into(), rp_id: RP_ID.into(), origin: ORIGIN.into(), auto, ..Config::default() }
}

/// A rig with auto-approval in `mode`, its state beside the journal.
fn rig_auto(name: &str, hub_uid: u32, mode: AutoMode) -> Rig {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("hub-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("state")).unwrap();
    let (phone, pinned) = enrolled();
    let approver = Arc::new(
        Approver::open(auto_cfg(&dir, mode), &dir.join("journal"), vec![pinned], Box::new(SystemClock), [3; 16])
            .unwrap(),
    );
    let sock = dir.join("hub.sock");
    let listener = UnixListener::bind(&sock).unwrap();
    let hub = Arc::new(HubServer::new(approver.clone(), hub_uid));
    std::thread::spawn(move || hub.serve(listener));
    Rig { approver, sock, phone, dir }
}

/// The fake judge: always this verdict, at once.
struct Fake(Judgement);

impl Judge for Fake {
    fn ask(&self, _input: &str, _deadline: Duration) -> Result<Judgement, JudgeError> {
        Ok(self.0.clone())
    }
}

fn verdict(risk: Risk, files: Vec<FileRead>) -> Fake {
    Fake(Judgement {
        risk,
        summary: "restarts a service".into(),
        concerns: vec!["it restarts nginx".into()],
        files,
        unread: vec![Unread { path: "/srv/app/.env".into(), why: UnreadWhy::SecretName }],
    })
}

fn sudo_peer(cmd: &str) -> PeerInfo {
    PeerInfo {
        euid: 0,
        pid: 4242,
        uid: 1000,
        start_time: 1,
        cmdline: cmd.split(' ').map(|s| s.as_bytes().to_vec()).collect(),
        cwd: b"/".to_vec(),
        ancestry: vec![],
        ancestry_starts: Vec::new(),
        labels: Default::default(),
        started_at: None,
    }
}

fn judging(a: &Approver, cmd: &str) -> String {
    match a.admit_sudo(&sudo_peer(cmd), "sudo", &policy()) {
        Admission::Judge { id } => id,
        other => panic!("expected judge, got {other:?}"),
    }
}

fn feed_entry(hub: &mut Hub, id: &str) -> Option<Value> {
    let p = hub.call(json!({"v":1,"op":"pending"}));
    p["requests"].as_array().unwrap().iter().find(|r| r["id"] == id).cloned()
}

fn policy() -> Policy {
    Policy::parse(
        "version = 1\ndefault = \"ask\"\n[[rule]]\nid = \"restart\"\nverdict = \"ask\"\ncommand = [\"systemctl\", \"restart\", \"*\"]\n",
    )
    .unwrap()
}

fn ask(a: &Approver, cmd: &str) -> String {
    let peer = PeerInfo {
        euid: 0,
        pid: 4242,
        uid: 1000,
        start_time: 1,
        cmdline: cmd.split(' ').map(|s| s.as_bytes().to_vec()).collect(),
        cwd: b"/".to_vec(),
        ancestry: vec![],
        ancestry_starts: Vec::new(),
        labels: Default::default(),
        started_at: None,
    };
    match a.admit_sudo(&peer, "sudo", &policy()) {
        Admission::Ask { id, .. } => id,
        other => panic!("expected ask, got {other:?}"),
    }
}

struct Hub(UnixStream);
impl Hub {
    fn connect(r: &Rig) -> Self {
        let s = UnixStream::connect(&r.sock).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        Hub(s)
    }
    fn raw(&mut self, body: &[u8]) -> Option<Value> {
        write_frame(&mut self.0, body).ok()?;
        read_frame(&mut self.0).map(|f| serde_json::from_slice(&f).unwrap())
    }
    fn call(&mut self, v: Value) -> Value {
        self.raw(&serde_json::to_vec(&v).unwrap()).expect("reply")
    }
}

fn assertion_json(a: &Assertion) -> Value {
    json!({
        "credential_id": b64url(&a.credential_id),
        "client_data_json": b64url(&a.client_data_json),
        "authenticator_data": b64url(&a.authenticator_data),
        "signature": b64url(&a.signature),
    })
}

fn approve(hub: &mut Hub, id: &str, scope: Value, a: &Assertion) -> Value {
    hub.call(json!({"v":1,"op":"approve","id":id,"scope":scope,"assertion":assertion_json(a)}))
}

fn d_of(hub: &mut Hub, id: &str) -> [u8; 32] {
    let p = hub.call(json!({"v":1,"op":"pending"}));
    let r = p["requests"].as_array().unwrap().iter().find(|r| r["id"] == id).expect("pending");
    let d = r["d"].as_str().unwrap();
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&d[2 * i..2 * i + 2], 16).unwrap();
    }
    // The feed's C decodes and hashes to the feed's D: the PWA can render from C.
    let c: Vec<u8> = (0..r["c"].as_str().unwrap().len() / 2)
        .map(|i| u8::from_str_radix(&r["c"].as_str().unwrap()[2 * i..2 * i + 2], 16).unwrap())
        .collect();
    Request::decode(&c).unwrap();
    assert_eq!(rootnod_core::digest_of(&c), out);
    out
}

fn not_allowed(a: &Approver, id: &str) {
    // A waiter that gives up at once: the request must not be approved.
    assert_ne!(a.wait(id, &|| false), Final::Allow, "{id} must not be allowed");
}

#[test]
fn a_fake_hub_cannot_approve_without_the_owners_assertion() {
    let mut r = rig("rt05", uid());
    let mut hub = Hub::connect(&r);
    let victim = ask(&r.approver, "sudo systemctl restart nginx");
    let other = ask(&r.approver, "sudo systemctl restart ssh");
    let d_victim = d_of(&mut hub, &victim);
    let d_other = d_of(&mut hub, &other);
    let once = json!({"kind":"once"});

    // 1. No real assertion: garbage, empty fields, bad base64.
    let garbage =
        json!({"credential_id":"AAAA","client_data_json":"e30","authenticator_data":"AAAA","signature":"AAAA"});
    let reply = hub.call(json!({"v":1,"op":"approve","id":victim,"scope":once,"assertion":garbage}));
    assert_eq!(reply["error"], "passkey check failed (unknown_credential)");
    let bad = json!({"credential_id":"!!","client_data_json":"","authenticator_data":"","signature":""});
    assert_eq!(hub.call(json!({"v":1,"op":"approve","id":victim,"scope":once,"assertion":bad}))["ok"], false);

    // 2. A genuine owner assertion, but over another request's D (display substitution's best case for the hub).
    let for_other = r.phone.assert(&approval_challenge(&d_other, Scope::Once));
    assert_eq!(approve(&mut hub, &victim, once.clone(), &for_other)["error"], "passkey check failed (challenge)");

    // 3. Over D itself instead of the scope-bound challenge, and over the right challenge but submitted as a grant.
    let over_d = r.phone.assert(&d_victim);
    assert_eq!(approve(&mut hub, &victim, once.clone(), &over_d)["error"], "passkey check failed (challenge)");
    let signed_once = r.phone.assert(&approval_challenge(&d_victim, Scope::Once));
    let as_grant = approve(&mut hub, &victim, json!({"kind":"grant_rule","secs":900}), &signed_once);
    assert_eq!(as_grant["error"], "passkey check failed (challenge)");
    // P8-05: nor as a group grant (a sudo request never offers one; for a secret, the scope kind in the challenge
    // refuses it: crates/approver/tests/secret.rs).
    let as_group = approve(&mut hub, &victim, json!({"kind":"grant_group","secs":600}), &signed_once);
    assert_eq!(as_group["error"], "scope not allowed for this request");

    // 4. A key that is not pinned, signing the exact challenge.
    let mut stranger = SoftAuthenticator::es256(ORIGIN);
    stranger.register(&[1; 32], &[9; 16]);
    let forged = stranger.assert(&approval_challenge(&d_victim, Scope::Once));
    assert_eq!(approve(&mut hub, &victim, once.clone(), &forged)["error"], "passkey check failed (unknown_credential)");

    // 5. Administrative or creating verbs do not exist; unknown fields and versions are refused.
    for bad in [
        json!({"v":1,"op":"approve_terminal","id":victim}),
        json!({"v":1,"op":"create","argv":["sudo","id"]}),
        json!({"v":1,"op":"pending","as_root":true}),
        json!({"v":2,"op":"pending"}),
        json!({"v":1,"op":"approve","id":victim,"scope":{"kind":"once","secs":1},"assertion":assertion_json(&signed_once)}),
    ] {
        assert_eq!(hub.call(bad.clone())["ok"], false, "{bad}");
    }
    // Nothing above approved anything.
    assert!(r.approver.pending().iter().any(|p| p.id == victim));

    // 6. The genuine assertion over the exact challenge approves exactly once; a replay fails.
    let reply = approve(&mut hub, &victim, once.clone(), &signed_once);
    assert_eq!(reply["ok"], true, "{reply}");
    assert_eq!(r.approver.wait(&victim, &|| true), Final::Allow);
    assert_eq!(approve(&mut hub, &victim, once.clone(), &signed_once)["ok"], false);

    // 7. Deny is the hub's only other power, and it only ever denies.
    assert_eq!(hub.call(json!({"v":1,"op":"deny","id":other}))["ok"], true);
    not_allowed(&r.approver, &other);
}

#[test]
fn only_the_hub_uid_may_connect() {
    let r = rig("uid", uid() + 1);
    let mut hub = Hub::connect(&r);
    // The approver closes the connection without answering.
    assert_eq!(hub.raw(br#"{"v":1,"op":"pending"}"#), None);
}

#[test]
fn malformed_frames_close_the_connection() {
    let r = rig("frames", uid());
    let mut hub = Hub::connect(&r);
    assert_eq!(hub.call(json!({"v":1,"op":"pending"}))["ok"], true);
    // Not JSON: an error reply, the connection stays.
    assert_eq!(hub.raw(b"not json").unwrap()["ok"], false);
    // An oversized length: closed.
    use std::io::Write;
    hub.0.write_all(&(1u32 << 20).to_be_bytes()).unwrap();
    assert!(read_frame(&mut hub.0).is_none());
    // Credentials are listed (public ids only).
    let mut hub = Hub::connect(&r);
    let c = hub.call(json!({"v":1,"op":"credentials"}));
    assert_eq!(c["credentials"].as_array().unwrap().len(), 1);
    let _ = r.phone;
}

#[test]
fn the_history_shows_how_each_request_ended_and_survives_a_restart() {
    let r = rig("history", uid());
    let mut hub = Hub::connect(&r);
    let ran = ask(&r.approver, "sudo systemctl restart nginx");
    r.approver.approve_terminal(&ran).unwrap();
    assert_eq!(r.approver.wait(&ran, &|| true), Final::Allow);
    let denied = ask(&r.approver, "sudo systemctl restart ssh");
    assert_eq!(hub.call(json!({"v":1,"op":"deny","id":denied}))["ok"], true);
    let open = ask(&r.approver, "sudo systemctl restart cron");

    let h = hub.call(json!({"v":1,"op":"history"}));
    assert_eq!(h["more"], false);
    let items = h["items"].as_array().unwrap();
    let got: Vec<(&str, &str, &str)> = items
        .iter()
        .map(|i| (i["id"].as_str().unwrap(), i["state"].as_str().unwrap(), i["via"].as_str().unwrap()))
        .collect();
    assert_eq!(
        got,
        [(denied.as_str(), "denied", "hub"), (ran.as_str(), "ran", "terminal")],
        "pending ones are not history"
    );
    // C is the journaled encoding: it decodes to the request.
    let c = items[1]["c"].as_str().unwrap();
    let c: Vec<u8> = (0..c.len() / 2).map(|i| u8::from_str_radix(&c[2 * i..2 * i + 2], 16).unwrap()).collect();
    assert!(Request::decode(&c).is_ok());
    // Paging: older than the newest.
    let older = hub.call(json!({"v":1,"op":"history","before":items[0]["seq"]}));
    assert_eq!(older["items"][0]["id"], ran.as_str());

    // A restart replays the journal: the open request is recovered, never allowable, and listed as such.
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("hub-history-{}", std::process::id()));
    let cfg = Config { host_id: "h".into(), rp_id: RP_ID.into(), origin: ORIGIN.into(), ..Config::default() };
    let again = Approver::open(cfg, &dir.join("journal"), vec![], Box::new(SystemClock), [4; 16]).unwrap();
    let (items, _) = again.history(None, 20, 1 << 20);
    let states: Vec<(&str, String)> = items
        .iter()
        .map(|i| (i.id.as_str(), serde_json::to_value(i.state).unwrap().as_str().unwrap().to_string()))
        .collect();
    assert_eq!(
        states,
        [(open.as_str(), "recovered".to_string()), (denied.as_str(), "denied".into()), (ran.as_str(), "ran".into())]
    );
}

#[test]
fn a_huge_request_cannot_crowd_out_the_others() {
    let r = rig("huge", uid());
    let mut hub = Hub::connect(&r);
    // The agent chooses the size: well over what a frame of hex could carry for every request.
    let big = format!("sudo systemctl restart {}", vec!["x".repeat(4000); 30].join(" "));
    let huge = ask(&r.approver, &big);
    let small = ask(&r.approver, "sudo systemctl restart nginx");
    let p = hub.call(json!({"v":1,"op":"pending"}));
    let reqs = p["requests"].as_array().unwrap();
    let h = reqs.iter().find(|x| x["id"] == huge.as_str()).unwrap();
    assert_eq!((h["too_large"].as_bool(), h["c"].as_str()), (Some(true), Some("")));
    assert_eq!(h["d"].as_str().unwrap().len(), 64);
    assert!(reqs.iter().any(|x| x["id"] == small.as_str() && x["too_large"] == false));
    // The phone can still deny it, and the history lists it the same way.
    assert_eq!(hub.call(json!({"v":1,"op":"deny","id":huge}))["ok"], true);
    let hist = hub.call(json!({"v":1,"op":"history"}));
    assert_eq!(hist["items"][0]["too_large"], true);
    assert_eq!(hist["items"][0]["c"], "");
}

#[test]
fn the_hub_can_pause_and_read_status_but_has_no_resume() {
    let r = rig_auto("auto-pause", uid(), AutoMode::Medium);
    let mut hub = Hub::connect(&r);
    let st = hub.call(json!({"v":1,"op":"auto_status"}));
    assert_eq!(
        st,
        json!({"v":1,"ok":true,"mode":"medium","paused":false,"suspended":0,"suspended_users":0,"today_auto":0,
               "today_asked":0})
    );
    assert_eq!(hub.call(json!({"v":1,"op":"auto_pause"})), json!({"v":1,"ok":true}));
    assert_eq!(hub.call(json!({"v":1,"op":"auto_status"}))["paused"], true);
    assert!(r.dir.join("state/auto-paused").exists());
    // No way back from the hub: no resume op, no field that unpauses, no other version.
    for bad in [
        json!({"v":1,"op":"auto_resume"}),
        json!({"v":1,"op":"resume"}),
        json!({"v":1,"op":"auto_unpause"}),
        json!({"v":1,"op":"auto_pause","paused":false}),
        json!({"v":1,"op":"auto_status","paused":false}),
        json!({"v":1,"op":"auto_pause","via":"terminal"}),
        json!({"v":2,"op":"auto_pause"}),
    ] {
        let reply = hub.call(bad.clone());
        assert_eq!(reply["ok"], false, "{bad}");
    }
    assert_eq!(hub.call(json!({"v":1,"op":"auto_resume"}))["error"], "bad request", "as unknown ops are today");
    assert_eq!(hub.call(json!({"v":1,"op":"auto_status"}))["paused"], true);
    // Paused: a plain request goes straight to the owner, with the reason.
    let id = ask(&r.approver, "sudo systemctl restart nginx");
    let e = feed_entry(&mut hub, &id).unwrap();
    assert_eq!(e["judgement"]["reason"], "paused");
    // Root's terminal resumes.
    r.approver.auto_resume("terminal").unwrap();
    assert_eq!(hub.call(json!({"v":1,"op":"auto_status"}))["paused"], false);
}

#[test]
fn a_judging_request_is_not_in_the_feed() {
    let r = rig_auto("judging-feed", uid(), AutoMode::Medium);
    let mut hub = Hub::connect(&r);
    let id = judging(&r.approver, "sudo systemctl restart nginx");
    assert!(feed_entry(&mut hub, &id).is_none(), "a request being judged is neither shown nor decidable");
    // Nor can the hub deny or approve it while it is judged.
    assert_eq!(hub.call(json!({"v":1,"op":"deny","id":id}))["ok"], false);
    let judged = r.approver.judge(&id, &verdict(Risk::High, vec![]), &|| true);
    assert!(matches!(judged, Judged::Ask { .. }), "{judged:?}");
    assert!(feed_entry(&mut hub, &id).is_some(), "once it needs the owner, it is in the feed");
    let _ = r.phone;
}

#[test]
fn a_pending_request_carries_its_judgement_and_reason() {
    let r = rig_auto("judgement-feed", uid(), AutoMode::Medium);
    let mut hub = Hub::connect(&r);
    let id = judging(&r.approver, "sudo systemctl restart nginx");
    let path = r.dir.join("deploy.sh");
    std::fs::write(&path, b"systemctl restart nginx\n").unwrap();
    let file = FileRead { path: path.to_str().unwrap().into(), sha256: None, partial: true };
    r.approver.judge(&id, &verdict(Risk::Medium, vec![file]), &|| true);
    let e = feed_entry(&mut hub, &id).unwrap();
    assert_eq!(
        e["judgement"],
        json!({
            "risk": "medium",
            "summary": "restarts a service",
            "concerns": ["it restarts nginx"],
            "files": [path.to_str().unwrap()],
            "unread": [{"path": "/srv/app/.env", "why": "secret-name"}],
            "reason": "partial",
            "note": format!("not automatic: a file was only partly read: {}", path.display()),
        })
    );
    // A request refused before the judge: the reason only.
    let id = ask(&r.approver, "sudo -i");
    let e = feed_entry(&mut hub, &id).unwrap();
    assert_eq!(e["judgement"], json!({"reason":"not_plain","note":"not automatic: not a plain sudo command"}));
    // Auto-approval off: no judgement field at all, as an older hub knows the feed.
    let off = rig("judgement-off", uid());
    let mut hub = Hub::connect(&off);
    let id = ask(&off.approver, "sudo systemctl restart nginx");
    let e = feed_entry(&mut hub, &id).unwrap();
    assert!(e.get("judgement").is_none(), "{e}");
}

/// M-6: in `observe` nothing is automatic, so the feed and history say the judgement was only observed; the phone
/// words it as "would have come to you anyway". In `low` and `medium` the field is absent (see above).
#[test]
fn an_observed_judgement_says_so_in_the_feed_and_in_history() {
    let r = rig_auto("judgement-observe", uid(), AutoMode::Observe);
    let mut hub = Hub::connect(&r);
    let id = ask(&r.approver, "sudo -i");
    r.approver.observe(&id, &verdict(Risk::Low, vec![]));
    let e = feed_entry(&mut hub, &id).unwrap();
    assert_eq!(
        e["judgement"],
        json!({"reason":"not_plain","note":"not automatic: not a plain sudo command","observe":true})
    );
    assert_eq!(hub.call(json!({"v":1,"op":"deny","id":id}))["ok"], true);
    let h = hub.call(json!({"v":1,"op":"history"}));
    let item = h["items"].as_array().unwrap().iter().find(|i| i["id"] == id.as_str()).unwrap().clone();
    assert_eq!(item["judgement"], json!({"reason":"not_plain","observe":true}));
}

#[test]
fn history_marks_an_auto_approval_with_its_judgement() {
    let r = rig_auto("auto-history", uid(), AutoMode::Medium);
    let mut hub = Hub::connect(&r);
    let auto = judging(&r.approver, "sudo systemctl restart nginx");
    assert_eq!(r.approver.judge(&auto, &verdict(Risk::Low, vec![]), &|| true), Judged::Allow);
    let denied = ask(&r.approver, "sudo -i");
    assert_eq!(hub.call(json!({"v":1,"op":"deny","id":denied}))["ok"], true);
    let h = hub.call(json!({"v":1,"op":"history"}));
    let items = h["items"].as_array().unwrap();
    let a = items.iter().find(|i| i["id"] == auto.as_str()).unwrap();
    assert_eq!((a["state"].as_str(), a["via"].as_str()), (Some("ran"), Some("auto")));
    assert_eq!(a["judgement"]["risk"], "low");
    assert_eq!(a["judgement"]["summary"], "restarts a service");
    assert_eq!(a["judgement"]["unread"], json!([{"path": "/srv/app/.env", "why": "secret-name"}]));
    let d = items.iter().find(|i| i["id"] == denied.as_str()).unwrap();
    assert_eq!((d["state"].as_str(), d["via"].as_str()), (Some("denied"), Some("hub")));
    assert_eq!(d["judgement"]["reason"], "not_plain");

    // The state is the journal's: an `auto.log` line saying `auto` for the denied request does not make it look
    // approved, and without its `auto.log` line the automatic one is still marked automatic.
    let log = r.dir.join("state/auto.log");
    let text = std::fs::read_to_string(&log).unwrap();
    let kept: String = text.lines().filter(|l| !l.contains(&auto)).map(|l| format!("{l}\n")).collect();
    let forged = json!({"ts":1,"id":denied,"mode":"medium","risk":"low","outcome":"auto"});
    std::fs::write(&log, format!("{kept}{forged}\n")).unwrap();
    let again = Approver::open(
        auto_cfg(&r.dir, AutoMode::Medium),
        &r.dir.join("journal"),
        vec![],
        Box::new(SystemClock),
        [4; 16],
    )
    .unwrap();
    let (items, _) = again.history(None, 20, 1 << 20);
    let items: Vec<Value> = items.iter().map(|i| serde_json::to_value(i).unwrap()).collect();
    let a = items.iter().find(|i| i["id"] == auto.as_str()).unwrap();
    assert_eq!((a["state"].as_str(), a["via"].as_str()), (Some("ran"), Some("auto")));
    assert!(a.get("judgement").is_none(), "{a}");
    let d = items.iter().find(|i| i["id"] == denied.as_str()).unwrap();
    assert_eq!((d["state"].as_str(), d["via"].as_str()), (Some("denied"), Some("hub")), "{d}");
    // Off: history is the plain journal history, no judgement field.
    let plain = rig("auto-history-off", uid());
    let id = ask(&plain.approver, "sudo systemctl restart nginx");
    plain.approver.deny(&id, "hub").unwrap();
    let (items, _) = plain.approver.history(None, 20, 1 << 20);
    assert!(serde_json::to_value(&items[0]).unwrap().get("judgement").is_none());
}
