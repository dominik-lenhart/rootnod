//! A demo for trying the PWA on a real phone over the tailnet: the real hub (with real Web Push), the real approver
//! (in-process and unprivileged: no PAM, no sudo, nothing it decides runs anything) and root's enrolment page, each on
//! loopback for `tailscale serve` to publish. Never a production setup: enrolments are confirmed automatically (the
//! fingerprint is logged instead of compared at a root terminal), and requests are made up through the control API.
//!
//! `phone_demo --host <magicdns name> --login <tailscale login> --dir <state dir> [--hub-port 8444]
//!  [--enroll-port 8443] [--local-hub 18444] [--local-enroll 18443] [--control 18445]`
//!
//! Control (loopback): POST /enroll → {"link"}; POST /ask {"cmd"} → {"id"}; GET /result/{id} → {"state"};
//! GET /credentials.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::print_stdout, clippy::print_stderr)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Path, State};
use axum::routing::{get, post};
use axum::{Json, Router};
use rootnod_approver::hub::HubServer;
use rootnod_approver::peer::PeerInfo;
use rootnod_approver::server::{PolicySource, Server};
use rootnod_approver::state::{Admission, Approver, Config as ApproverConfig, EnrolStatus, Final, SystemClock};
use rootnod_cli::enroll_web::{EnrollWeb, Listener};
use rootnod_hub::app::{AppState, router};
use rootnod_hub::config::Config;
use rootnod_policy::Policy;
use serde_json::{Value, json};

#[derive(Clone)]
struct Ctl {
    approver: Arc<Approver>,
    results: Arc<Mutex<HashMap<String, String>>>,
    enroll_origin: String,
}

fn policy() -> Policy {
    Policy::parse("version = 1\ndefault = \"ask\"\n").unwrap()
}

async fn ask(State(c): State<Ctl>, Json(body): Json<Value>) -> Json<Value> {
    let cmd = body["cmd"].as_str().unwrap_or("sudo systemctl restart nginx").to_string();
    let peer = PeerInfo {
        euid: 0,
        pid: 4242,
        uid: 1000,
        start_time: 1,
        cmdline: cmd.split(' ').map(|s| s.as_bytes().to_vec()).collect(),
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
                println!("request {id2}: {state}");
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

async fn result(State(c): State<Ctl>, Path(id): Path<String>) -> Json<Value> {
    Json(json!({ "state": c.results.lock().unwrap().get(&id).cloned().unwrap_or_default() }))
}

/// Issues a token and confirms whatever registers with it (the demo's stand-in for root at the terminal).
async fn enroll(State(c): State<Ctl>) -> Json<Value> {
    let (token, _) = c.approver.enrol_issue().unwrap();
    let a = c.approver.clone();
    std::thread::spawn(move || {
        for _ in 0..600 {
            std::thread::sleep(Duration::from_millis(500));
            match a.enrol_status(&token) {
                Ok(EnrolStatus::Waiting) => continue,
                Ok(EnrolStatus::Registered { fingerprint, .. }) => {
                    let r = a.enrol_confirm(&token, Some(&fingerprint));
                    println!("enrolled {fingerprint}: {r:?}");
                    return;
                }
                other => {
                    println!("enrolment ended: {other:?}");
                    return;
                }
            }
        }
    });
    let t: String = token.iter().map(|b| format!("{b:02x}")).collect();
    Json(json!({ "link": format!("{}/#{t}", c.enroll_origin) }))
}

async fn credentials(State(c): State<Ctl>) -> Json<Value> {
    let list: Vec<Value> = c
        .approver
        .credential_list()
        .into_iter()
        .map(|cr| json!({ "fingerprint": cr.fingerprint, "revoked": cr.revoked }))
        .collect();
    Json(Value::Array(list))
}

fn arg(args: &[String], name: &str, default: Option<&str>) -> String {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1).cloned())
        .or(default.map(String::from))
        .unwrap_or_else(|| panic!("missing {name}"))
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let host = arg(&args, "--host", None);
    let login = arg(&args, "--login", None);
    let dir = PathBuf::from(arg(&args, "--dir", None));
    let port = |n: &str, d: &str| arg(&args, n, Some(d)).parse::<u16>().unwrap();
    let (hub_port, enroll_port) = (port("--hub-port", "8444"), port("--enroll-port", "8443"));
    let (local_hub, local_enroll, control) =
        (port("--local-hub", "18444"), port("--local-enroll", "18443"), port("--control", "18445"));
    let origin = format!("https://{host}:{hub_port}");
    let enroll_origin = format!("https://{host}:{enroll_port}");
    std::fs::create_dir_all(&dir).unwrap();

    let cfg = ApproverConfig {
        host_id: "demo".into(),
        rp_id: host.clone(),
        origin: origin.clone(),
        enroll_origin: enroll_origin.clone(),
        ..ApproverConfig::default()
    };
    let mut key = [0u8; 16];
    getrandom::fill(&mut key).unwrap();
    let approver = Arc::new(Approver::open(cfg, &dir.join("journal"), vec![], Box::new(SystemClock), key).unwrap());
    let uid = nix::unistd::getuid().as_raw();
    for s in ["hub.sock", "admin.sock"] {
        let _ = std::fs::remove_file(dir.join(s));
    }
    let hub_sock = dir.join("hub.sock");
    let hs = Arc::new(HubServer::new(approver.clone(), uid));
    let l = UnixListener::bind(&hub_sock).unwrap();
    std::thread::spawn(move || hs.serve(l));
    let admin_sock = dir.join("admin.sock");
    let admin = Arc::new(Server::new(approver.clone(), PolicySource::Fixed(Arc::new(policy())), uid));
    let l = UnixListener::bind(&admin_sock).unwrap();
    std::thread::spawn(move || admin.serve_admin(l));
    let page = Arc::new(EnrollWeb::new(admin_sock, enroll_origin.clone()));
    let l = std::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], local_enroll))).unwrap();
    std::thread::spawn(move || page.serve(Listener::Tcp(l)));

    let state_dir = dir.join("hub-state");
    let config = Config {
        listen: SocketAddr::from(([127, 0, 0, 1], local_hub)),
        approver_socket: hub_sock,
        origin: origin.clone(),
        owner_logins: vec![login],
        state_dir,
        push_services: rootnod_hub::push::default_services(),
        explain_socket: None,
        explain_language: "en".into(),
        remind_after_secs: rootnod_hub::config::DEFAULT_REMIND_AFTER_SECS,
        digest_at: None,
    };
    config.validate().unwrap();
    let push = Arc::new(rootnod_hub::push::open(&config, Arc::new(rootnod_hub::push::Https::new().unwrap())).unwrap());
    let state = AppState::new(config.clone()).with_push(push.clone());
    tokio::spawn(rootnod_hub::push::watch(state.approver.clone(), push, state.explainer.clone()));

    let ctl = Ctl { approver, results: Arc::default(), enroll_origin: enroll_origin.clone() };
    let control_app = Router::new()
        .route("/enroll", post(enroll))
        .route("/ask", post(ask))
        .route("/result/{id}", get(result))
        .route("/credentials", get(credentials))
        .with_state(ctl);
    let cl = tokio::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], control))).await.unwrap();
    tokio::spawn(async move { axum::serve(cl, control_app).await.unwrap() });
    println!("hub {origin} (local {local_hub}), enrolment {enroll_origin} (local {local_enroll}), control {control}");
    let hl = tokio::net::TcpListener::bind(config.listen).await.unwrap();
    axum::serve(hl, router(state)).await.unwrap();
}
