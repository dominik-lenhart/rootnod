//! A throwaway rig for the PWA browser tests (web/e2e): a real approver (in-process, unprivileged, temp journal), its
//! hub socket, and the real hub router on loopback, plus root's enrolment page (rootnod admin enroll's server, over
//! the approver's real admin socket) on a second loopback port, plus a small control API for the tests. It pins one ES256 key
//! and prints its PKCS#8 so Playwright can load it into Chromium's virtual authenticator; the browser then produces
//! real assertions that the real approver verifies. Never for production: origin is http://localhost.
//!
//! The hub is reached as through `tailscale serve`, which sets the owner's login on every request, the service worker's
//! included; "hub_direct" is the hub without that front (no login: everything 403).
//!
//! Prints one JSON line: {"hub":"http://localhost:P","hub_direct","enroll":"http://localhost:E","control":"http://127.0.0.1:Q",
//! "credential_id","private_key"}.
//! Control: POST /ask {"cmd":"sudo ..."} → {"id"}; GET /result/{id} → {"state":"pending"|"allow"|"deny: why"};
//! POST /ask_secret {"args":"run --secret DEPLOY_TOKEN=deploy -- wrangler deploy","shell":4300,"agent":500} → {"id"} or
//! {"state"} (P3-02; the vault holds "deploy", policy ask+grant:30; /result/{id} → "value:<hex>" or "deny: why");
//! POST /deny/{id} denies as the terminal would; POST /down and /up take the approver socket away and back.
//! Root's side of enrolment: POST /enroll → {"token"}; GET /enroll/{token} → {"state","fingerprint"};
//! POST /enroll/{token}/yes|no confirms or refuses (as root does after comparing the fingerprint).
//! Vault (P3-03): POST /put_secret {"name","value","policy"} stores one as root would; GET /secret/{name} →
//! {"digest": SHA-256 hex of the stored value, or null, "policy"} (a digest, so the tests compare without a value).
//! Automatic approval (ADR-0016): RIG_AUTO=off|observe|low|medium (default off) turns it on with an in-process judge;
//! then /ask goes through the same decision as a sudo request over PAM (answers {"id"} when it came to the phone,
//! {"allowed":"auto"} when it ran without the owner). POST /judge {"risk":"low|medium|high","summary","concerns":[..],
//! "files":[..]} sets what the judge answers from then on, {"fail":true} makes it unavailable; GET /auto_status, POST /auto_resume (as root's terminal does).
//! Push (P2-06): the hub pushes to a fake push service that decrypts with the device keys the JSON line names
//! ("push": {endpoint, p256dh, auth}); GET /pushes → [{"endpoint","payload"}]; GET /subscriptions → {"count"}.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stdout)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use axum::extract::{Path, State};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use rootnod_approver::auto::{AutoConfig, AutoMode, Judge, JudgeError};
use rootnod_approver::hub::HubServer;
use rootnod_approver::peer::PeerInfo;
use rootnod_approver::server::{PolicySource, Server};
use rootnod_approver::state::{Admission, Approver, Config as ApproverConfig, EnrolStatus, Final, SystemClock};
use rootnod_cli::enroll_web::{EnrollWeb, Listener};
use rootnod_hub::app::{AppState, router};
use rootnod_hub::config::Config;
use rootnod_hub::push::{Pusher, SendFuture, Transport};
use rootnod_judge::{FileRead, Judgement, Risk};
use rootnod_passkey::{ALG_ES256, PinnedCredential};
use rootnod_policy::Policy;
use serde_json::{Value, json};

/// The push service: decrypts every push for the rig's one device and keeps the plaintext.
struct FakePushService {
    secret: [u8; 32],
    auth: [u8; 16],
    received: Mutex<Vec<Value>>,
}

impl Transport for FakePushService {
    fn send(&self, req: axum::http::Request<Vec<u8>>) -> SendFuture {
        let plain = rootnod_hub::ece::decrypt(req.body(), &self.secret, &self.auth);
        let payload = plain.map(|p| String::from_utf8_lossy(&p).trim_end().to_string()).unwrap_or_default();
        self.received.lock().unwrap().push(json!({ "endpoint": req.uri().to_string(), "payload": payload }));
        Box::pin(async { Ok(201) })
    }
}

/// The judge without a model: answers whatever the control API last set (a low, plain verdict at first).
struct RigJudge {
    next: Mutex<Option<Judgement>>,
}

impl Judge for RigJudge {
    fn ask(&self, _input: &str, _deadline: std::time::Duration) -> Result<Judgement, JudgeError> {
        self.next.lock().unwrap().clone().ok_or_else(|| JudgeError::Connect("the rig's judge is set to fail".into()))
    }
}

fn rig_verdict(risk: Risk, summary: &str) -> Judgement {
    Judgement { risk, summary: summary.into(), concerns: Vec::new(), files: Vec::new(), unread: Vec::new() }
}

async fn set_judge(State(c): State<Ctl>, Json(b): Json<Value>) -> Json<Value> {
    let next = if b["fail"].as_bool() == Some(true) {
        None
    } else {
        let risk = match b["risk"].as_str().unwrap_or("low") {
            "high" => Risk::High,
            "medium" => Risk::Medium,
            _ => Risk::Low,
        };
        let strings = |k: &str| -> Vec<String> {
            b[k].as_array()
                .map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect())
                .unwrap_or_default()
        };
        Some(Judgement {
            concerns: strings("concerns"),
            files: strings("files").into_iter().map(|path| FileRead { path, sha256: None, partial: false }).collect(),
            ..rig_verdict(risk, b["summary"].as_str().unwrap_or("Rig: a plain restart of a service."))
        })
    };
    *c.judge.next.lock().unwrap() = next;
    Json(json!({ "ok": true }))
}

#[derive(Clone)]
struct Ctl {
    judge: Arc<RigJudge>,
    push: Arc<Pusher>,
    service: Arc<FakePushService>,
    approver: Arc<Approver>,
    results: Arc<Mutex<HashMap<String, String>>>,
    sock: PathBuf,
    server: Arc<Server>,
    vault: Arc<rootnod_vault::Store>,
}

fn policy() -> Policy {
    Policy::parse(
        "version = 1\ndefault = \"ask\"\n[[rule]]\nid = \"restart\"\nverdict = \"ask\"\ncommand = [\"systemctl\", \"restart\", \"*\"]\n",
    )
    .unwrap()
}

async fn ask(State(c): State<Ctl>, Json(body): Json<Value>) -> Json<Value> {
    let cmd = body["cmd"].as_str().unwrap_or("sudo id").to_string();
    // `argv` (an array) for arguments with spaces in them, such as a `bash -c` script; else `cmd` split on spaces.
    let cmdline: Vec<Vec<u8>> = match body["argv"].as_array() {
        Some(a) => a.iter().map(|v| v.as_str().unwrap_or_default().as_bytes().to_vec()).collect(),
        None => cmd.split(' ').map(|s| s.as_bytes().to_vec()).collect(),
    };
    if c.approver.config().auto.mode != AutoMode::Off {
        return ask_auto(c, cmdline).await;
    }
    let peer = PeerInfo {
        euid: 0,
        pid: 4242,
        uid: 1000,
        start_time: 1,
        cmdline,
        cwd: b"/srv/app".to_vec(),
        ancestry: vec![],
        ancestry_starts: Vec::new(),
        labels: Default::default(),
        started_at: None,
    };
    match c.approver.admit_sudo(&peer, "sudo", &policy()) {
        Admission::Ask { id, .. } => {
            c.results.lock().unwrap().insert(id.clone(), "pending".into());
            let (a, results, id2) = (c.approver.clone(), c.results.clone(), id.clone());
            std::thread::spawn(move || {
                let state = match a.wait(&id2, &|| true) {
                    Final::Allow => "allow".to_string(),
                    Final::Deny(why) => format!("deny: {why}"),
                };
                results.lock().unwrap().insert(id2, state);
            });
            Json(json!({ "id": id }))
        }
        Admission::Allow { via, .. } => Json(json!({ "allowed": via })),
        Admission::Deny { reason, .. } => Json(json!({ "denied": reason })),
        // Auto-approval is off in this rig.
        Admission::Judge { id } => Json(json!({ "denied": format!("{id}: auto-approval is not wired") })),
    }
}

/// A sudo request with automatic approval on: the same decision as over PAM (protocol 2), on a socket pair. The reply
/// is {"id"} once it is pending, {"allowed":"auto"} when it ran without the owner, {"denied"} otherwise.
async fn ask_auto(c: Ctl, cmdline: Vec<Vec<u8>>) -> Json<Value> {
    use std::io::{BufRead, BufReader};
    let me = nix::unistd::getuid();
    let user = nix::unistd::User::from_uid(me).unwrap().unwrap().name;
    let peer = PeerInfo {
        euid: me.as_raw(),
        pid: 4242,
        uid: me.as_raw(),
        start_time: 1,
        cmdline,
        cwd: b"/srv/app".to_vec(),
        ancestry: vec![],
        ancestry_starts: Vec::new(),
        labels: Default::default(),
        started_at: None,
    };
    let (mut server_end, client) = std::os::unix::net::UnixStream::pair().unwrap();
    let s = c.server.clone();
    std::thread::spawn(move || s.decide(&mut server_end, &peer, "sudo", &user, 2));
    let (tx, rx) = std::sync::mpsc::channel();
    let results = c.results.clone();
    std::thread::spawn(move || {
        let mut r = BufReader::new(client);
        let mut id: Option<String> = None;
        loop {
            let mut l = String::new();
            if r.read_line(&mut l).unwrap_or(0) == 0 {
                break;
            }
            let l = l.trim_end().to_string();
            if l.starts_with("NOTE ") {
                continue;
            }
            if let Some(rest) = l.strip_prefix("PENDING ") {
                let i = rest.split(' ').next().unwrap().to_string();
                results.lock().unwrap().insert(i.clone(), "pending".into());
                let _ = tx.send(json!({ "id": i }));
                id = Some(i);
                continue;
            }
            let state = if l == "ALLOW" {
                "allow".to_string()
            } else {
                format!("deny: {}", l.strip_prefix("DENY ").unwrap_or(&l))
            };
            match &id {
                Some(i) => {
                    results.lock().unwrap().insert(i.clone(), state);
                }
                None if l == "ALLOW" => {
                    let _ = tx.send(json!({ "allowed": "auto" }));
                }
                None => {
                    let _ = tx.send(json!({ "denied": state }));
                }
            }
            break;
        }
    });
    Json(tokio::task::spawn_blocking(move || rx.recv().unwrap_or(json!({ "denied": "no answer" }))).await.unwrap())
}

async fn auto_state(State(c): State<Ctl>) -> Json<Value> {
    let st = c.approver.auto_status();
    Json(json!({
        "mode": st.mode.name(), "paused": st.paused, "suspended": st.suspended,
        "today_auto": st.today_auto, "today_asked": st.today_asked,
    }))
}

/// `rootnod admin auto resume` at root's terminal: ends the pause and every suspension.
async fn auto_resume(State(c): State<Ctl>) -> Json<Value> {
    Json(json!({ "ok": c.approver.auto_resume("terminal").is_ok() }))
}

/// A secret request (P3-02) from `rootnod <args>` run by the agent `claude` (pid `agent`, default 500) through a
/// fresh shell (pid `shell`). Answers
/// at once with {"id"} once it is pending, or {"state"} if it was decided without asking; the outcome lands under
/// /result/{id}: "value:<hex>" or "deny: why".
async fn ask_secret(State(c): State<Ctl>, Json(body): Json<Value>) -> Json<Value> {
    use std::io::{BufRead, BufReader};
    let args = body["args"].as_str().unwrap_or("secret get deploy").to_string();
    let call = rootnod_core::secret_args::parse(
        &std::iter::once("/usr/bin/rootnod").chain(args.split(' ')).map(|a| a.as_bytes().to_vec()).collect::<Vec<_>>(),
    )
    .expect("a rootnod run or secret get command line");
    let anc = |pid: u32, exe: &str| rootnod_core::Ancestor {
        pid,
        uid: 1000,
        comm: exe.rsplit('/').next().unwrap().as_bytes().to_vec(),
        exe: exe.as_bytes().to_vec(),
    };
    let shell = u32::try_from(body["shell"].as_u64().unwrap_or(4300)).unwrap();
    let agent = u32::try_from(body["agent"].as_u64().unwrap_or(500)).unwrap();
    let peer = PeerInfo {
        euid: 1000,
        pid: shell + 1,
        uid: 1000,
        start_time: 9,
        cmdline: std::iter::once("/usr/bin/rootnod").chain(args.split(' ')).map(|a| a.as_bytes().to_vec()).collect(),
        cwd: b"/srv/app".to_vec(),
        ancestry: vec![anc(shell, "/usr/bin/bash"), anc(agent, "/usr/bin/claude")],
        ancestry_starts: vec![8, 2],
        // What the approver reads from the requester's environment and working directory (P7-06).
        labels: rootnod_approver::peer::PeerLabels {
            session: body["session"].as_str().map(str::to_string),
            repo: Some("app".into()),
        },
        // The requester has just started: a `--wait` counts from here.
        started_at: std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).ok().map(|d| d.as_secs()),
    };
    let (mut server_end, client) = std::os::unix::net::UnixStream::pair().unwrap();
    let s = c.server.clone();
    if call.uses.len() >= 2 {
        // Several secrets of one run: one batch request (P7-02), values all in one reply.
        let uses: Vec<(String, String)> =
            call.uses.iter().map(|u| (u.name.clone(), u.env.clone().unwrap_or_default())).collect();
        std::thread::spawn(move || s.decide_secret_batch(&mut server_end, &peer, &uses));
    } else {
        let u = call.uses[0].clone();
        std::thread::spawn(move || s.decide_secret(&mut server_end, &peer, &u.name, u.env.as_deref()));
    }
    let (tx, rx) = std::sync::mpsc::channel();
    let results = c.results.clone();
    std::thread::spawn(move || {
        let mut r = BufReader::new(client);
        let mut id = None;
        loop {
            let mut l = String::new();
            if r.read_line(&mut l).unwrap_or(0) == 0 {
                break;
            }
            let l = l.trim_end().to_string();
            if let Some(rest) = l.strip_prefix("PENDING ") {
                let i = rest.split(' ').next().unwrap().to_string();
                results.lock().unwrap().insert(i.clone(), "pending".into());
                let _ = tx.send(json!({ "id": i }));
                id = Some(i);
                continue;
            }
            let state = match l.strip_prefix("VALUE ") {
                Some(hex) => format!("value:{hex}"),
                None => format!("deny: {}", l.strip_prefix("DENY ").unwrap_or(&l)),
            };
            match &id {
                Some(i) => {
                    results.lock().unwrap().insert(i.clone(), state);
                }
                None => {
                    let _ = tx.send(json!({ "state": state }));
                }
            }
            break;
        }
    });
    Json(rx.recv().unwrap_or(json!({ "state": "deny: no answer" })))
}

async fn deny(State(c): State<Ctl>, Path(id): Path<String>) -> Json<Value> {
    Json(json!({ "ok": c.approver.deny(&id, "terminal").is_ok() }))
}

async fn put_secret(State(c): State<Ctl>, Json(b): Json<Value>) -> Json<Value> {
    let (name, value, policy) =
        (b["name"].as_str().unwrap(), b["value"].as_str().unwrap(), b["policy"].as_str().unwrap());
    c.approver.secret_put(name, value.as_bytes(), "terminal").unwrap();
    c.approver.secret_policy(name, policy.parse().unwrap(), "terminal").unwrap();
    if let Some(d) = b["description"].as_str() {
        c.approver.secret_describe(name, d).unwrap();
    }
    // Root's opt-in for group grants (P8-05), as `rootnod admin secret group-grant <group> on` sets it.
    if let Some(g) = b["group_grant"].as_str() {
        c.approver.secret_group_grant(g, true, "terminal").unwrap();
    }
    Json(json!({ "ok": true }))
}

async fn secret_state(State(c): State<Ctl>, Path(name): Path<String>) -> Json<Value> {
    use sha2::{Digest, Sha256};
    let policy = c.approver.secrets().unwrap().into_iter().find(|s| s.name == name).map(|s| s.policy.to_string());
    // Read through a second handle on the same vault: `release` would refuse a secret whose policy is deny.
    let digest =
        c.vault.get(&name).ok().map(|v| Sha256::digest(&*v).iter().map(|b| format!("{b:02x}")).collect::<String>());
    Json(json!({ "digest": digest, "policy": policy }))
}

async fn result(State(c): State<Ctl>, Path(id): Path<String>) -> Json<Value> {
    Json(json!({ "state": c.results.lock().unwrap().get(&id).cloned().unwrap_or_default() }))
}

fn token(t: &str) -> Option<[u8; 16]> {
    let v: Vec<u8> = (0..t.len()).step_by(2).filter_map(|i| u8::from_str_radix(t.get(i..i + 2)?, 16).ok()).collect();
    v.try_into().ok()
}

async fn enroll_issue(State(c): State<Ctl>) -> Json<Value> {
    let (t, _) = c.approver.enrol_issue().unwrap();
    Json(json!({ "token": t.iter().map(|b| format!("{b:02x}")).collect::<String>() }))
}

async fn enroll_status(State(c): State<Ctl>, Path(t): Path<String>) -> Json<Value> {
    let Some(t) = token(&t) else { return Json(json!({ "state": "bad" })) };
    Json(match c.approver.enrol_status(&t) {
        Ok(EnrolStatus::Waiting) => json!({ "state": "waiting" }),
        Ok(EnrolStatus::Registered { fingerprint, .. }) => json!({ "state": "registered", "fingerprint": fingerprint }),
        Ok(EnrolStatus::Failed(why)) => json!({ "state": format!("failed: {why}") }),
        Err(e) => json!({ "state": e.to_string() }),
    })
}

async fn enroll_confirm(State(c): State<Ctl>, Path((t, answer)): Path<(String, String)>) -> Json<Value> {
    let Some(t) = token(&t) else { return Json(json!({ "ok": false })) };
    let fp = match c.approver.enrol_status(&t) {
        Ok(EnrolStatus::Registered { fingerprint, .. }) => fingerprint,
        _ => String::new(),
    };
    let r = c.approver.enrol_confirm(&t, (answer == "yes").then_some(fp.as_str()));
    Json(json!({ "ok": r.is_ok(), "credentials": c.approver.credential_list().len() }))
}

async fn pushes(State(c): State<Ctl>) -> Json<Value> {
    Json(Value::Array(c.service.received.lock().unwrap().clone()))
}

async fn subscriptions(State(c): State<Ctl>) -> Json<Value> {
    Json(json!({ "count": c.push.store.all().unwrap().len() }))
}

/// What `tailscale serve` does for the hub: the caller's Tailscale login on every request.
async fn as_tailscale_serve(mut req: axum::extract::Request) -> axum::extract::Request {
    req.headers_mut().insert("tailscale-user-login", axum::http::HeaderValue::from_static("owner@test"));
    req
}

async fn down(State(c): State<Ctl>) -> Json<Value> {
    let _ = std::fs::rename(&c.sock, c.sock.with_extension("down"));
    Json(json!({}))
}

async fn up(State(c): State<Ctl>) -> Json<Value> {
    let _ = std::fs::rename(c.sock.with_extension("down"), &c.sock);
    Json(json!({}))
}

/// The explainer (ADR-0013) without a model: answers every request the same way, as Claude Code's event stream with
/// one file read, and garbage when the request mentions `explain-fails`.
fn fake_explainer(path: &std::path::Path) {
    use std::io::{Read, Write};
    let listener = UnixListener::bind(path).unwrap();
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut c) = conn else { continue };
            let mut input = String::new();
            let _ = c.read_to_string(&mut input);
            let reply = if input.contains("explain-fails") {
                "not json".to_owned()
            } else {
                let answer = json!({"risk":"high","summary":"Rig: runs a shell script as root.","concerns":["The comment in it is the requester's"]});
                let read = "mcp__files__read_file";
                [
                    json!({"type":"system","subtype":"init","tools":[read]}),
                    json!({"type":"assistant","message":{"content":[{"type":"tool_use","id":"t1","name":read,"input":{"path":"/srv/compose.yml"}}]}}),
                    json!({"type":"user","message":{"content":[{"type":"tool_result","tool_use_id":"t1","content":[
                        {"type":"text","text":"file: /srv/compose.yml\nsize: 20 bytes"},{"type":"text","text":"services: {}"}]}]}}),
                    json!({"type":"result","subtype":"success","is_error":false,"result":answer.to_string()}),
                ]
                .iter()
                .map(|e| format!("{e}\n"))
                .collect()
            };
            let _ = c.write_all(reply.as_bytes());
        }
    });
}

#[tokio::main]
async fn main() {
    let dir = std::env::temp_dir().join(format!("rootnod-pwa-rig-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("auto-state")).unwrap();

    let hub_listener = tokio::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).await.unwrap();
    let port = hub_listener.local_addr().unwrap().port();
    let origin = format!("http://localhost:{port}");
    let enroll_listener = std::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
    let enroll_origin = format!("http://localhost:{}", enroll_listener.local_addr().unwrap().port());

    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &SystemRandom::new()).unwrap();
    let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref()).unwrap();
    let mut credential_id = [0u8; 16];
    getrandom::fill(&mut credential_id).unwrap();
    let pinned = PinnedCredential {
        credential_id: credential_id.to_vec(),
        alg: ALG_ES256,
        public_key: key.public_key().as_ref().to_vec(),
        sign_count: 0,
        backup_eligible: false,
        revoked: false,
    };

    let cfg = ApproverConfig {
        host_id: "rig-host".into(),
        rp_id: "localhost".into(),
        origin: origin.clone(),
        enroll_origin: enroll_origin.clone(),
        secret_users: vec![1000],
        // Unlock (ADR-0014) on, as the owner runs it: sign-in unlocks a device key and "Approve once" uses it.
        // RIG_UNLOCK_SECS=0 runs the rig with every approval on the passkey.
        unlock_secs: std::env::var("RIG_UNLOCK_SECS").ok().and_then(|v| v.parse().ok()).unwrap_or(1800),
        auto: AutoConfig {
            mode: std::env::var("RIG_AUTO").ok().and_then(|m| AutoMode::parse(&m)).unwrap_or(AutoMode::Off),
            judge_secs: 10,
            state_dir: dir.join("auto-state"),
            ..AutoConfig::default()
        },
        ..ApproverConfig::default()
    };
    // A vault with one secret (P3-02): "deploy", released on approval, grants up to 30 minutes.
    let keys = rootnod_vault::KeyRing::parse(&format!("1 {}\n", "33".repeat(32))).unwrap();
    let vault = rootnod_vault::Store::open(&dir.join("vault"), keys).unwrap();
    let keys = rootnod_vault::KeyRing::parse(&format!("1 {}\n", "33".repeat(32))).unwrap();
    let vault_view = Arc::new(rootnod_vault::Store::open(&dir.join("vault"), keys).unwrap());
    vault.put("deploy", b"rig-DEPLOY-secret-value", 0).unwrap();
    vault.set_policy("deploy", "ask+grant:30".parse().unwrap(), 0).unwrap();
    // A grouped secret with a description (2026-11-19): listed under its group.
    vault
        .put_new_described("infra/dns", b"rig-DNS-secret-value", "ask".parse().unwrap(), "DNS API: edits zones", 0)
        .unwrap();
    let approver = Arc::new(
        Approver::open(cfg, &dir.join("journal"), vec![pinned], Box::new(SystemClock), [5; 16])
            .unwrap()
            .with_vault(Ok(vault)),
    );
    let sock = dir.join("hub.sock");
    let hub_sock = HubServer::new(approver.clone(), nix::unistd::getuid().as_raw());
    let listener = UnixListener::bind(&sock).unwrap();
    let hs = Arc::new(hub_sock);
    std::thread::spawn(move || hs.serve(listener));
    let admin_sock = dir.join("admin.sock");
    let judge =
        Arc::new(RigJudge { next: Mutex::new(Some(rig_verdict(Risk::Low, "Rig: a plain restart of a service."))) });
    let admin = Arc::new(
        Server::new(approver.clone(), PolicySource::Fixed(Arc::new(policy())), nix::unistd::getuid().as_raw())
            .with_judge(judge.clone()),
    );
    let admin_listener = UnixListener::bind(&admin_sock).unwrap();
    let server = admin.clone();
    std::thread::spawn(move || admin.serve_admin(admin_listener));
    let page = Arc::new(EnrollWeb::new(admin_sock, enroll_origin.clone()));
    std::thread::spawn(move || page.serve(Listener::Tcp(enroll_listener)));

    // The production config refuses a non-https origin; the rig builds it directly.
    let config = Config {
        listen: SocketAddr::from(([127, 0, 0, 1], port)),
        approver_socket: sock.clone(),
        origin: origin.clone(),
        owner_logins: vec!["owner@test".into()],
        state_dir: dir.join("hub-state"),
        push_services: rootnod_hub::push::default_services(),
        explain_socket: Some(dir.join("explain.sock")),
        explain_language: "en".into(),
        remind_after_secs: rootnod_hub::config::DEFAULT_REMIND_AFTER_SECS,
        digest_at: None,
    };
    fake_explainer(&dir.join("explain.sock"));
    let secret = [11u8; 32];
    let device = json!({
        "endpoint": "https://web.push.apple.com/rig-device",
        "p256dh": URL_SAFE_NO_PAD.encode(rootnod_hub::ece::public_key(&secret).unwrap()),
        "auth": URL_SAFE_NO_PAD.encode([12u8; 16]),
    });
    let service = Arc::new(FakePushService { secret, auth: [12; 16], received: Mutex::default() });
    let push = Arc::new(rootnod_hub::push::open(&config, service.clone()).unwrap());
    let state = AppState::new(config).with_push(push.clone());
    tokio::spawn(rootnod_hub::push::watch(state.approver.clone(), push.clone(), state.explainer.clone()));
    let app = router(state);
    let direct_listener = tokio::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).await.unwrap();
    let direct = format!("http://localhost:{}", direct_listener.local_addr().unwrap().port());
    let front = app.clone().layer(axum::middleware::map_request(as_tailscale_serve));

    let ctl = Ctl { judge, push, service, approver, results: Arc::default(), sock, server, vault: vault_view };
    let control = Router::new()
        .route("/ask", post(ask))
        .route("/ask_secret", post(ask_secret))
        .route("/judge", post(set_judge))
        .route("/auto_status", get(auto_state))
        .route("/auto_resume", post(auto_resume))
        .route("/result/{id}", get(result))
        .route("/put_secret", post(put_secret))
        .route("/secret/{name}", get(secret_state))
        .route("/deny/{id}", post(deny))
        .route("/pushes", get(pushes))
        .route("/subscriptions", get(subscriptions))
        .route("/down", post(down))
        .route("/up", post(up))
        .route("/enroll", post(enroll_issue))
        .route("/enroll/{token}", get(enroll_status))
        .route("/enroll/{token}/{answer}", post(enroll_confirm))
        .with_state(ctl);
    let ctl_listener = tokio::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).await.unwrap();
    let ctl_addr = ctl_listener.local_addr().unwrap();

    println!(
        "{}",
        json!({
            "hub": origin,
            "hub_direct": direct,
            "enroll": enroll_origin,
            "push": device,
            "control": format!("http://{ctl_addr}"),
            "credential_id": URL_SAFE_NO_PAD.encode(credential_id),
            "credential_id_std": STANDARD.encode(credential_id),
            "private_key": STANDARD.encode(pkcs8.as_ref()),
        })
    );
    tokio::spawn(async move { axum::serve(ctl_listener, control).await.unwrap() });
    tokio::spawn(async move { axum::serve(direct_listener, app).await.unwrap() });
    axum::serve(hub_listener, front).await.unwrap();
}
