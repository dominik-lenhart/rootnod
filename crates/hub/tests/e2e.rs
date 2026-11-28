//! The hub's HTTP API against the real approver hub socket (in-process), with a software passkey as the phone.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use rootnod_approver::hub::HubServer;
use rootnod_approver::peer::PeerInfo;
use rootnod_approver::state::{Admission, Approver, Config as ApproverConfig, Final, SystemClock};
use rootnod_core::{Scope, approval_challenge, device_approval_message, unlock_challenge};
use rootnod_hub::app::{AppState, router};
use rootnod_hub::config::Config;
use rootnod_hub::push::{Pusher, SendFuture, Transport};
use rootnod_passkey::soft_authenticator::Assertion;
use rootnod_passkey::soft_authenticator::{SoftAuthenticator, SoftDeviceKey};
use rootnod_passkey::{PinnedCredential, RelyingParty, b64url, b64url_decode, webauthn};
use rootnod_policy::Policy;
use serde_json::{Value, json};
use tower::ServiceExt;

const ORIGIN: &str = "https://rootnod.tail1234.ts.net";
const RP_ID: &str = "rootnod.tail1234.ts.net";
const OWNER: &str = "owner@example.com";

struct Rig {
    approver: Arc<Approver>,
    app: axum::Router,
    phone: SoftAuthenticator,
    push: Arc<Pusher>,
    service: Arc<FakePushService>,
    sock: PathBuf,
    dir: PathBuf,
}

/// The push service: records what the hub sends and answers with `status`.
struct FakePushService {
    sent: Mutex<Vec<axum::http::Request<Vec<u8>>>>,
    status: Mutex<u16>,
}

impl Transport for FakePushService {
    fn send(&self, req: axum::http::Request<Vec<u8>>) -> SendFuture {
        self.sent.lock().unwrap().push(req);
        let status = *self.status.lock().unwrap();
        Box::pin(async move { Ok(status) })
    }
}

fn rig(name: &str) -> Rig {
    rig_with(name, "")
}

/// `extra` is appended to the hub's config, with `{dir}` replaced by the rig's directory.
fn rig_with(name: &str, extra: &str) -> Rig {
    rig_full(name, extra, 0)
}

fn rig_full(name: &str, extra: &str, unlock_secs: u32) -> Rig {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("hub-e2e-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut phone = SoftAuthenticator::es256(ORIGIN);
    let reg = phone.register(&[1; 32], &[9; 16]);
    let rp = RelyingParty { id: RP_ID, origin: ORIGIN };
    let cred = webauthn::verify_registration(rp, &[1; 32], &reg.client_data_json, &reg.attestation_object).unwrap();
    let cfg = ApproverConfig {
        host_id: "box".into(),
        rp_id: RP_ID.into(),
        origin: ORIGIN.into(),
        secret_users: vec![1000],
        unlock_secs,
        ..Default::default()
    };
    let approver = Arc::new(
        Approver::open(
            cfg,
            &dir.join("journal"),
            vec![PinnedCredential::from_registration(cred)],
            Box::new(SystemClock),
            [3; 16],
        )
        .unwrap()
        .with_vault(Ok(vault(&dir))),
    );
    let sock = dir.join("hub.sock");
    let listener = UnixListener::bind(&sock).unwrap();
    let hub = Arc::new(HubServer::new(approver.clone(), nix::unistd::getuid().as_raw()));
    std::thread::spawn(move || hub.serve(listener));
    let config = Config::parse(&format!(
        "origin = \"{ORIGIN}\"\nowner_logins = [\"{OWNER}\"]\napprover_socket = \"{}\"\nstate_dir = \"{}\"\n{}",
        sock.display(),
        dir.join("hub-state").display(),
        extra.replace("{dir}", &dir.display().to_string())
    ))
    .unwrap();
    let service = Arc::new(FakePushService { sent: Mutex::default(), status: Mutex::new(201) });
    let push = Arc::new(rootnod_hub::push::open(&config, service.clone()).unwrap());
    let sessions = rootnod_hub::session::Sessions::open(&dir.join("sessions.db")).unwrap();
    let app = router(AppState::new(config).with_push(push.clone()).with_sessions(sessions));
    Rig { approver, app, phone, push, service, sock, dir }
}

const SECRET: &[u8] = b"cf-DEPLOY-token-value-0042";

fn vault(dir: &std::path::Path) -> rootnod_vault::Store {
    let keys = rootnod_vault::KeyRing::parse(&format!("1 {}\n", "21".repeat(32))).unwrap();
    let store = rootnod_vault::Store::open(&dir.join("vault"), keys).unwrap();
    store.put("deploy", SECRET, 0).unwrap();
    store.set_policy("deploy", "ask+grant:30".parse().unwrap(), 0).unwrap();
    store
}

fn ask(a: &Approver, cmd: &str) -> String {
    let peer = PeerInfo {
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
    };
    let policy = Policy::parse("version = 1\ndefault = \"ask\"\n").unwrap();
    match a.admit_sudo(&peer, "sudo", &policy) {
        Admission::Ask { id, .. } => id,
        other => panic!("{other:?}"),
    }
}

async fn send(app: &axum::Router, req: Request<Body>) -> (StatusCode, Value, axum::http::HeaderMap) {
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let headers = res.headers().clone();
    let body = res.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null), headers)
}

/// A signed-in browser: the session cookie and its CSRF token (empty before sign-in).
#[derive(Default, Clone)]
struct Auth {
    cookie: String,
    csrf: String,
}

fn get(auth: &Auth, path: &str) -> Request<Body> {
    Request::get(path)
        .header("tailscale-user-login", OWNER)
        .header("cookie", auth.cookie.as_str())
        .body(Body::empty())
        .unwrap()
}

fn post(auth: &Auth, path: &str, body: &Value) -> Request<Body> {
    Request::post(path)
        .header("tailscale-user-login", OWNER)
        .header("origin", ORIGIN)
        .header("sec-fetch-site", "same-origin")
        .header("content-type", "application/json")
        .header("cookie", auth.cookie.as_str())
        .header("x-csrf-token", auth.csrf.as_str())
        .body(Body::from(serde_json::to_vec(body).unwrap()))
        .unwrap()
}

fn assertion_json(a: &Assertion) -> Value {
    json!({
        "credential_id": b64url(&a.credential_id),
        "client_data_json": b64url(&a.client_data_json),
        "authenticator_data": b64url(&a.authenticator_data),
        "signature": b64url(&a.signature),
    })
}

/// Signs in through the API with the phone: begin, sign the returned challenge, finish.
async fn sign_in(r: &mut Rig) -> Auth {
    let (status, begin, _) = send(&r.app, post(&Auth::default(), "/api/login/begin", &json!({}))).await;
    assert_eq!(status, StatusCode::OK, "{begin}");
    assert_eq!(begin["credentials"].as_array().unwrap().len(), 1);
    let challenge = b64url_decode(begin["challenge"].as_str().unwrap()).unwrap();
    let a = r.phone.assert(&challenge);
    let body = json!({"nonce": begin["nonce"], "assertion": assertion_json(&a)});
    let (status, fin, headers) = send(&r.app, post(&Auth::default(), "/api/login/finish", &body)).await;
    assert_eq!(status, StatusCode::OK, "{fin}");
    let cookie = headers["set-cookie"].to_str().unwrap();
    assert!(cookie.starts_with("__Host-rootnod=") && cookie.contains("HttpOnly") && cookie.contains("SameSite=Strict"));
    Auth { cookie: cookie.split(';').next().unwrap().to_string(), csrf: fin["csrf"].as_str().unwrap().to_string() }
}

fn d_from_hex(s: &str) -> [u8; 32] {
    let mut d = [0u8; 32];
    for (i, b) in d.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
    }
    d
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn list_approve_and_deny_through_the_hub() {
    let mut r = rig("flow");
    let id = ask(&r.approver, "sudo systemctl restart nginx");
    let other = ask(&r.approver, "sudo sh -c id");
    let auth = sign_in(&mut r).await;

    let (status, body, headers) = send(&r.app, get(&auth, "/api/requests")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(headers["content-security-policy"].to_str().unwrap().starts_with("default-src 'self'"));
    assert_eq!(headers["cache-control"], "no-store");
    let reqs = body["requests"].as_array().unwrap();
    let mine = reqs.iter().find(|x| x["id"] == id).unwrap();
    assert_eq!(mine["argv"], json!(["sudo", "systemctl", "restart", "nginx"]));
    assert_eq!(mine["cwd"], "/srv/app");
    assert_eq!(mine["host"], "box");
    assert_eq!(mine["root_equivalent"], false);
    assert_eq!(reqs.iter().find(|x| x["id"] == other).unwrap()["root_equivalent"], true);

    // The phone signs the scope-bound challenge over the D it was shown; the hub relays it.
    let a = r.phone.assert(&approval_challenge(&d_from_hex(mine["d"].as_str().unwrap()), Scope::Once));
    let assertion = assertion_json(&a);
    // Relayed for the wrong request: refused by the approver.
    let (status, _, _) = send(
        &r.app,
        post(&auth, &format!("/api/requests/{other}/approve"), &json!({"scope":{"kind":"once"},"assertion":assertion})),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, body, _) = send(
        &r.app,
        post(&auth, &format!("/api/requests/{id}/approve"), &json!({"scope":{"kind":"once"},"assertion":assertion})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(r.approver.wait(&id, &|| true), Final::Allow);

    let (status, _, _) = send(&r.app, post(&auth, &format!("/api/requests/{other}/deny"), &json!({}))).await;
    assert_eq!(status, StatusCode::OK);
    assert_ne!(r.approver.wait(&other, &|| false), Final::Allow);

    let (status, body, _) = send(&r.app, get(&auth, "/api/credentials")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["credentials"].as_array().unwrap().len(), 1);

    // History: both, newest first, decoded from C like the inbox, with how each ended.
    let (status, body, _) = send(&r.app, get(&auth, "/api/history")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let items = body["items"].as_array().unwrap();
    let ended: Vec<(&str, &str, &str)> = items
        .iter()
        .map(|i| (i["request"]["id"].as_str().unwrap(), i["state"].as_str().unwrap(), i["via"].as_str().unwrap()))
        .collect();
    assert_eq!(ended, [(other.as_str(), "denied", "hub"), (id.as_str(), "ran", "approval")]);
    assert_eq!(items[1]["request"]["argv"], json!(["sudo", "systemctl", "restart", "nginx"]));
    assert_eq!(
        (items[1]["scope"].as_str(), items[0]["request"]["root_equivalent"].as_bool()),
        (Some("once"), Some(true))
    );
    assert_eq!(body["more"], false);
    let older = format!("/api/history?before={}", items[0]["seq"]);
    let (_, body, _) = send(&r.app, get(&auth, &older)).await;
    assert_eq!(body["items"].as_array().unwrap().len(), 1);
    assert_eq!(send(&r.app, get(&auth, "/api/history?before=x")).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(send(&r.app, get(&auth, "/api/history?limit=9999")).await.0, StatusCode::BAD_REQUEST);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn requests_without_owner_origin_or_json_are_refused() {
    let mut r = rig("guard");
    let id = ask(&r.approver, "sudo systemctl restart nginx");
    let auth = sign_in(&mut r).await;
    let no_login = Request::get("/api/requests").body(Body::empty()).unwrap();
    assert_eq!(send(&r.app, no_login).await.0, StatusCode::FORBIDDEN);
    let stranger = Request::get("/api/requests").header("tailscale-user-login", "evil@x").body(Body::empty()).unwrap();
    assert_eq!(send(&r.app, stranger).await.0, StatusCode::FORBIDDEN);

    let path = format!("/api/requests/{id}/deny");
    let base = || {
        Request::post(path.as_str())
            .header("tailscale-user-login", OWNER)
            .header("content-type", "application/json")
            .header("cookie", auth.cookie.as_str())
            .header("x-csrf-token", auth.csrf.as_str())
    };
    assert_eq!(send(&r.app, base().body(Body::from("{}")).unwrap()).await.0, StatusCode::FORBIDDEN, "no origin");
    let wrong = base().header("origin", "https://evil.example").body(Body::from("{}")).unwrap();
    assert_eq!(send(&r.app, wrong).await.0, StatusCode::FORBIDDEN);
    let cross = base().header("origin", ORIGIN).header("sec-fetch-site", "cross-site").body(Body::from("{}")).unwrap();
    assert_eq!(send(&r.app, cross).await.0, StatusCode::FORBIDDEN);
    let form = Request::post(path.as_str())
        .header("tailscale-user-login", OWNER)
        .header("origin", ORIGIN)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from("a=b"))
        .unwrap();
    assert_eq!(send(&r.app, form).await.0, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    // Still pending after all of that.
    assert!(r.approver.pending().iter().any(|p| p.id == id));
    // A malformed id never reaches the approver.
    assert_eq!(send(&r.app, post(&auth, "/api/requests/..%2fx/deny", &json!({}))).await.0, StatusCode::NOT_FOUND);
}

/// P2-02: no session, no CSRF token or a wrong one, a reused or foreign sign-in, and a sign-in assertion used as an
/// approval are all refused; logout ends the session.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sessions_and_csrf_are_enforced() {
    let mut r = rig("session");
    let id = ask(&r.approver, "sudo systemctl restart nginx");
    let none = Auth::default();
    assert_eq!(send(&r.app, get(&none, "/api/requests")).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(
        send(&r.app, post(&none, &format!("/api/requests/{id}/deny"), &json!({}))).await.0,
        StatusCode::UNAUTHORIZED
    );

    let auth = sign_in(&mut r).await;
    let no_csrf = Auth { csrf: String::new(), ..auth.clone() };
    let bad_csrf = Auth { csrf: "x".repeat(43), ..auth.clone() };
    for a in [&no_csrf, &bad_csrf] {
        assert_eq!(
            send(&r.app, post(a, &format!("/api/requests/{id}/deny"), &json!({}))).await.0,
            StatusCode::FORBIDDEN
        );
    }
    assert!(r.approver.pending().iter().any(|p| p.id == id));
    assert_eq!(send(&r.app, get(&auth, "/api/session")).await.1["csrf"], auth.csrf.as_str());

    // A sign-in: the nonce is single use, and an assertion over anything else fails.
    let (_, begin, _) = send(&r.app, post(&none, "/api/login/begin", &json!({}))).await;
    let challenge = b64url_decode(begin["challenge"].as_str().unwrap()).unwrap();
    let wrong = r.phone.assert(&[7u8; 32]);
    let body = json!({"nonce": begin["nonce"], "assertion": assertion_json(&wrong)});
    assert_eq!(send(&r.app, post(&none, "/api/login/finish", &body)).await.0, StatusCode::UNAUTHORIZED);
    let good = r.phone.assert(&challenge);
    let body = json!({"nonce": begin["nonce"], "assertion": assertion_json(&good)});
    assert_eq!(send(&r.app, post(&none, "/api/login/finish", &body)).await.0, StatusCode::UNAUTHORIZED, "nonce spent");

    // A sign-in assertion cannot approve (its own domain), and an approval assertion cannot sign in.
    let (_, begin, _) = send(&r.app, post(&none, "/api/login/begin", &json!({}))).await;
    let login = r.phone.assert(&b64url_decode(begin["challenge"].as_str().unwrap()).unwrap());
    let body = json!({"scope":{"kind":"once"},"assertion":assertion_json(&login)});
    assert_eq!(send(&r.app, post(&auth, &format!("/api/requests/{id}/approve"), &body)).await.0, StatusCode::CONFLICT);
    let p = r.approver.pending().into_iter().find(|p| p.id == id).unwrap();
    let approval = r.phone.assert(&approval_challenge(&p.d, Scope::Once));
    let body = json!({"nonce": begin["nonce"], "assertion": assertion_json(&approval)});
    assert_eq!(send(&r.app, post(&none, "/api/login/finish", &body)).await.0, StatusCode::UNAUTHORIZED);
    assert!(r.approver.pending().iter().any(|p| p.id == id));

    // Logout ends it.
    assert_eq!(send(&r.app, post(&auth, "/api/logout", &json!({}))).await.0, StatusCode::OK);
    assert_eq!(send(&r.app, get(&auth, "/api/requests")).await.0, StatusCode::UNAUTHORIZED);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn approver_down_is_a_gateway_error() {
    let config = Config::parse(&format!(
        "origin = \"{ORIGIN}\"\nowner_logins = [\"{OWNER}\"]\napprover_socket = \"/nonexistent/hub.sock\"\n"
    ))
    .unwrap();
    let app = router(AppState::new(config));
    assert_eq!(send(&app, post(&Auth::default(), "/api/login/begin", &json!({}))).await.0, StatusCode::BAD_GATEWAY);
}

/// P2-05: enrolment never goes through the hub (root's `rootnod admin enroll` serves its own page).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_hub_has_no_enrolment_routes() {
    let mut r = rig("enroll");
    let (token, _) = r.approver.enrol_issue().unwrap();
    let t: String = token.iter().map(|b| format!("{b:02x}")).collect();
    let auth = sign_in(&mut r).await;
    for path in ["/api/enroll/begin", "/api/enroll/finish", "/api/enroll"] {
        let (st, _, _) = send(&r.app, post(&auth, path, &json!({ "token": t }))).await;
        assert!(st.is_client_error(), "{path}: {st}");
    }
    // The token was not touched: root's page can still use it.
    assert!(r.approver.enrol_begin(&token).is_ok());
}

/// A browser's push subscription: its key pair and secret (the "UA" side of RFC 8291).
fn device(n: u8) -> (Value, [u8; 32], [u8; 16]) {
    let secret = [n; 32];
    let public = rootnod_hub::ece::public_key(&secret).unwrap();
    let auth = [n; 16];
    let sub = json!({
        "endpoint": format!("https://web.push.apple.com/device-{n}"),
        "keys": { "p256dh": b64url(&public), "auth": b64url(&auth) },
        "expirationTime": null,
    });
    (sub, secret, auth)
}

async fn wait_sent(r: &Rig, n: usize) {
    for _ in 0..100 {
        if r.service.sent.lock().unwrap().len() >= n {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("expected {n} pushes, got {}", r.service.sent.lock().unwrap().len());
}

#[tokio::test]
async fn push_subscriptions_and_delivery() {
    let mut r = rig("push");
    assert_eq!(send(&r.app, get(&Auth::default(), "/api/push")).await.0, StatusCode::UNAUTHORIZED);
    let (sub, _, _) = device(7);
    assert_eq!(send(&r.app, post(&Auth::default(), "/api/push/subscribe", &sub)).await.0, StatusCode::UNAUTHORIZED);
    let auth = sign_in(&mut r).await;
    let (status, key, _) = send(&r.app, get(&auth, "/api/push")).await;
    assert_eq!(status, StatusCode::OK);
    let key = b64url_decode(key["key"].as_str().unwrap()).unwrap();
    assert_eq!((key.len(), key[0]), (65, 4));

    // Only known push services, valid keys, and the CSRF token.
    for endpoint in ["http://web.push.apple.com/x", "https://attacker.example/x", "https://localhost/x"] {
        let mut bad = sub.clone();
        bad["endpoint"] = json!(endpoint);
        assert_eq!(
            send(&r.app, post(&auth, "/api/push/subscribe", &bad)).await.0,
            StatusCode::BAD_REQUEST,
            "{endpoint}"
        );
    }
    let mut extra = sub.clone();
    extra["extra"] = json!(1);
    assert!(send(&r.app, post(&auth, "/api/push/subscribe", &extra)).await.0.is_client_error());
    let no_csrf = Auth { csrf: String::new(), ..auth.clone() };
    assert_eq!(send(&r.app, post(&no_csrf, "/api/push/subscribe", &sub)).await.0, StatusCode::FORBIDDEN);
    assert!(r.push.store.all().unwrap().is_empty());

    let (status, body, _) = send(&r.app, post(&auth, "/api/push/subscribe", &sub)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(send(&r.app, post(&auth, "/api/push/subscribe", &sub)).await.0, StatusCode::OK, "idempotent");
    assert_eq!(r.push.store.all().unwrap().len(), 1);

    // A new request reaches the push service once, encrypted for the device, without any command text.
    tokio::spawn(rootnod_hub::push::watch(
        rootnod_hub::client::ApproverClient::new(r.sock.clone()),
        r.push.clone(),
        None,
    ));
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let id = ask(&r.approver, "sudo systemctl restart secret-service");
    wait_sent(&r, 1).await;
    tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
    let sent = std::mem::take(&mut *r.service.sent.lock().unwrap());
    assert_eq!(sent.len(), 1, "one push per request, not one per poll");
    let req = &sent[0];
    assert_eq!(req.uri(), "https://web.push.apple.com/device-7");
    let h = req.headers();
    assert_eq!((h["ttl"].to_str().unwrap(), h["urgency"].to_str().unwrap()), ("300", "high"));
    assert_eq!(h["content-encoding"], "aes128gcm");
    assert!(h["authorization"].to_str().unwrap().starts_with("vapid t="));
    let (_, secret, auth_secret) = device(7);
    let plain = rootnod_hub::ece::decrypt(req.body(), &secret, &auth_secret).unwrap();
    assert_eq!(plain.len(), rootnod_hub::push::PAYLOAD_SIZE);
    let v: Value = serde_json::from_slice(&plain).unwrap();
    assert_eq!(v, json!({ "id": id, "kind": "sudo", "host": "box" }));
    assert!(!String::from_utf8_lossy(req.body()).contains("secret-service"));

    // The push service says the device is gone: the subscription goes.
    *r.service.status.lock().unwrap() = 410;
    ask(&r.approver, "sudo id");
    wait_sent(&r, 1).await;
    for _ in 0..50 {
        if r.push.store.all().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(r.push.store.all().unwrap().is_empty());

    // Unsubscribe, and the cap on devices.
    assert_eq!(send(&r.app, post(&auth, "/api/push/subscribe", &sub)).await.0, StatusCode::OK);
    let (status, body, _) =
        send(&r.app, post(&auth, "/api/push/unsubscribe", &json!({ "endpoint": sub["endpoint"] }))).await;
    assert_eq!((status, body), (StatusCode::OK, json!({ "removed": true })));
    for n in 0..16 {
        assert_eq!(send(&r.app, post(&auth, "/api/push/subscribe", &device(n + 20).0)).await.0, StatusCode::OK);
    }
    assert_eq!(send(&r.app, post(&auth, "/api/push/subscribe", &device(99).0)).await.0, StatusCode::CONFLICT);
}

#[tokio::test]
async fn without_push_the_routes_are_off_and_the_inbox_works() {
    let mut r = rig("nopush");
    r.app = router(AppState::new(
        Config::parse(&format!(
            "origin = \"{ORIGIN}\"\nowner_logins = [\"{OWNER}\"]\napprover_socket = \"{}\"\n",
            r.sock.clone().display()
        ))
        .unwrap(),
    ));
    let auth = sign_in(&mut r).await;
    assert_eq!(send(&r.app, get(&auth, "/api/push")).await.0, StatusCode::NOT_FOUND);
    assert_eq!(send(&r.app, post(&auth, "/api/push/subscribe", &device(1).0)).await.0, StatusCode::NOT_FOUND);
    ask(&r.approver, "sudo id");
    let (status, list, _) = send(&r.app, get(&auth, "/api/requests")).await;
    assert_eq!((status, list["requests"].as_array().unwrap().len()), (StatusCode::OK, 1));
}

/// P3-02 through the hub: the phone sees which secret goes into which variable of which command and what a grant
/// would cover; the passkey approval releases the value to the requester only. The value never reaches the hub's API,
/// its database, a push, or the journal (P3-01's remaining criterion).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn secret_release_through_the_hub() {
    use std::io::{BufRead, BufReader};
    let mut r = rig("secret");
    let auth = sign_in(&mut r).await;
    let mut seen = Vec::new();
    let (sub, dev_secret, dev_auth) = device(5);
    assert_eq!(send(&r.app, post(&auth, "/api/push/subscribe", &sub)).await.0, StatusCode::OK);
    tokio::spawn(rootnod_hub::push::watch(
        rootnod_hub::client::ApproverClient::new(r.sock.clone()),
        r.push.clone(),
        None,
    ));
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;

    let anc = |pid: u32, exe: &str| rootnod_core::Ancestor {
        pid,
        uid: 1000,
        comm: exe.rsplit('/').next().unwrap().as_bytes().to_vec(),
        exe: exe.as_bytes().to_vec(),
    };
    let peer = PeerInfo {
        euid: 1000,
        pid: 900,
        uid: 1000,
        start_time: 5,
        cmdline: "/usr/bin/rootnod run --secret DEPLOY_TOKEN=deploy -- wrangler deploy"
            .split(' ')
            .map(|a| a.as_bytes().to_vec())
            .collect(),
        cwd: b"/srv/app".to_vec(),
        ancestry: vec![anc(899, "/usr/bin/bash"), anc(500, "/usr/bin/claude")],
        ancestry_starts: vec![4, 2],
        labels: Default::default(),
        started_at: None,
    };
    let policy = Policy::parse("version = 1\ndefault = \"ask\"\n").unwrap();
    let server = Arc::new(rootnod_approver::server::Server::new(
        r.approver.clone(),
        rootnod_approver::server::PolicySource::Fixed(Arc::new(policy)),
        0,
    ));
    let (mut server_end, client) = std::os::unix::net::UnixStream::pair().unwrap();
    let p = peer.clone();
    let s = server.clone();
    let waiter = std::thread::spawn(move || s.decide_secret(&mut server_end, &p, "deploy", Some("DEPLOY_TOKEN")));
    let mut reader = BufReader::new(client);
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let id = line.split(' ').nth(1).unwrap().to_string();

    let (status, body, _) = send(&r.app, get(&auth, "/api/requests")).await;
    assert_eq!(status, StatusCode::OK);
    seen.push(body.to_string());
    let view = body["requests"].as_array().unwrap().iter().find(|x| x["id"] == id).unwrap().clone();
    assert_eq!(
        (&view["kind"], &view["secret"], &view["env"], &view["session"]),
        (&json!("secret"), &json!("deploy"), &json!("DEPLOY_TOKEN"), &json!("claude (pid 500)"))
    );
    assert_eq!(view["argv"], json!(["wrangler", "deploy"]));
    assert_eq!(view["rule"], "secret:ask+grant:30");
    assert_eq!(view["max_command_grant_secs"], 1800);
    wait_sent(&r, 1).await;

    let scope = Scope::GrantCommand { secs: 1800 };
    let a = r.phone.assert(&approval_challenge(&d_from_hex(view["d"].as_str().unwrap()), scope));
    let (status, body, _) = send(
        &r.app,
        post(
            &auth,
            &format!("/api/requests/{id}/approve"),
            &json!({"scope":{"kind":"grant_command","secs":1800},"assertion":assertion_json(&a)}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    seen.push(body.to_string());
    let mut value = String::new();
    reader.read_line(&mut value).unwrap();
    waiter.join().unwrap();
    let hex: String = SECRET.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(value.trim_end(), format!("VALUE {hex}"));

    // The same agent session, a new shell and command: covered by the grant, no new prompt.
    let mut again = peer.clone();
    again.ancestry[0] = anc(950, "/usr/bin/bash");
    // (`secret get` is never covered by a grant: it always asks, see the approver's tests.)
    again.cmdline = "/usr/bin/rootnod run --secret DEPLOY_TOKEN=deploy -- wrangler tail"
        .split(' ')
        .map(|a| a.as_bytes().to_vec())
        .collect();
    let (mut server_end, client) = std::os::unix::net::UnixStream::pair().unwrap();
    server.decide_secret(&mut server_end, &again, "deploy", Some("DEPLOY_TOKEN"));
    drop(server_end);
    let mut got = String::new();
    BufReader::new(client).read_line(&mut got).unwrap();
    assert_eq!(got.trim_end(), format!("VALUE {hex}"));

    let (_, body, _) = send(&r.app, get(&auth, "/api/history")).await;
    seen.push(body.to_string());
    let items = body["items"].as_array().unwrap();
    assert_eq!((items[1]["state"].as_str(), items[1]["scope"].as_str()), (Some("ran"), Some("command:1800")));
    assert_eq!((items[0]["state"].as_str(), items[0]["via"].as_str()), (Some("ran"), Some("grant")));
    assert_eq!(items[0]["request"]["secret"], "deploy");
    assert_eq!(items[0]["request"]["env"], "DEPLOY_TOKEN");

    // Nowhere but the requester: API bodies, push payloads (decrypted), the hub's state, the journal.
    for p in r.service.sent.lock().unwrap().iter() {
        seen.push(String::from_utf8_lossy(p.body()).into_owned());
        let plain = rootnod_hub::ece::decrypt(p.body(), &dev_secret, &dev_auth).unwrap();
        let v: Value = serde_json::from_slice(&plain).unwrap();
        assert_eq!(v, json!({ "id": id, "kind": "secret", "host": "box" }));
        seen.push(String::from_utf8_lossy(&plain).into_owned());
    }
    let mut files = vec![r.dir.join("journal")];
    for e in std::fs::read_dir(r.dir.join("hub-state")).unwrap() {
        files.push(e.unwrap().path());
    }
    let mut bytes: Vec<u8> = seen.join("\n").into_bytes();
    for f in &files {
        bytes.extend(std::fs::read(f).unwrap());
    }
    assert!(files.iter().any(|f| f.to_string_lossy().contains("hub-state")), "the hub's database was checked");
    for needle in [SECRET, hex.as_bytes()] {
        assert!(!bytes.windows(needle.len()).any(|w| w == needle), "the value leaked");
    }
}

/// P3-03 through the hub: the panel lists names and the access log, a change counts only with the owner's step-up
/// over exactly that change, and no reply ever carries a value (stored or new).
#[tokio::test]
async fn the_vault_panel_through_the_hub() {
    use rootnod_core::{SecretAdminOp, secret_admin_challenge};
    use sha2::{Digest, Sha256};
    const NEW: &[u8] = b"deploy-NEW-rotated";
    let mut r = rig("panel");
    let auth = sign_in(&mut r).await;
    let no_value = |v: &Value| {
        let t = v.to_string();
        for s in [SECRET, NEW] {
            assert!(!t.contains(std::str::from_utf8(s).unwrap()) && !t.contains(&b64url(s)), "value in reply: {t}");
        }
    };

    let (status, list, _) = send(&r.app, get(&auth, "/api/secrets")).await;
    assert_eq!(status, StatusCode::OK, "{list}");
    no_value(&list);
    assert_eq!((list["vault"].as_bool(), list["secrets"][0]["name"].as_str()), (Some(true), Some("deploy")));
    assert_eq!(list["secrets"][0]["policy"], "ask+grant:30");
    // Without a session, nothing.
    let (status, _, _) = send(&r.app, get(&Auth::default(), "/api/secrets")).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Rotate: begin, sign the change, send it.
    let (status, begin, _) = send(&r.app, post(&auth, "/api/step-up/begin", &json!({}))).await;
    assert_eq!(status, StatusCode::OK, "{begin}");
    let nonce: [u8; 32] = b64url_decode(begin["nonce"].as_str().unwrap()).unwrap().try_into().unwrap();
    let d: [u8; 32] = Sha256::digest(NEW).into();
    let a =
        r.phone.assert(&secret_admin_challenge(&nonce, &SecretAdminOp::Rotate { name: "deploy", value_digest: &d }));
    let change = json!({"kind":"rotate","name":"deploy","value":b64url(NEW)});
    let body = json!({"nonce": begin["nonce"], "change": change, "assertion": assertion_json(&a)});
    let (status, done, _) = send(&r.app, post(&auth, "/api/secrets/change", &body)).await;
    assert_eq!(status, StatusCode::OK, "{done}");
    no_value(&done);
    assert_eq!(&*r.approver.release("deploy").unwrap(), NEW);
    // Replayed: the nonce is spent.
    let (status, again, _) = send(&r.app, post(&auth, "/api/secrets/change", &body)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{again}");
    no_value(&again);
    // A step-up for one change does not cover another: delete with the rotate signature.
    let (_, begin, _) = send(&r.app, post(&auth, "/api/step-up/begin", &json!({}))).await;
    let nonce: [u8; 32] = b64url_decode(begin["nonce"].as_str().unwrap()).unwrap().try_into().unwrap();
    let a =
        r.phone.assert(&secret_admin_challenge(&nonce, &SecretAdminOp::Rotate { name: "deploy", value_digest: &d }));
    let body =
        json!({"nonce": begin["nonce"], "change": {"kind":"delete","name":"deploy"}, "assertion": assertion_json(&a)});
    let (status, _, _) = send(&r.app, post(&auth, "/api/secrets/change", &body)).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(r.approver.secrets().unwrap().iter().any(|s| s.name == "deploy"));

    let (status, log, _) = send(&r.app, get(&auth, "/api/secrets/deploy/log")).await;
    assert_eq!(status, StatusCode::OK, "{log}");
    no_value(&log);
    assert_eq!((log["items"][0]["kind"].as_str(), log["items"][0]["via"].as_str()), (Some("stored"), Some("phone")));
}

/// The explainer (ADR-0013): a unix socket that reads the request to EOF and answers. Records what it was given.
fn fake_explainer(path: &std::path::Path, reply: &'static str) -> Arc<Mutex<Vec<String>>> {
    use std::io::{Read, Write};
    let seen = Arc::new(Mutex::new(Vec::new()));
    let listener = UnixListener::bind(path).unwrap();
    let log = seen.clone();
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let mut c = conn.unwrap();
            let mut input = String::new();
            c.read_to_string(&mut input).unwrap();
            log.lock().unwrap().push(input);
            c.write_all(reply.as_bytes()).unwrap();
        }
    });
    seen
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn explanations_are_a_hint_from_the_explainer() {
    let mut r = rig_with("explain", "explain_socket = \"{dir}/explain.sock\"\nexplain_language = \"de\"\n");
    let seen = fake_explainer(
        &r.dir.join("explain.sock"),
        "Sure:\n```json\n{\"risk\":\"high\",\"summary\":\"Startet eine Shell als root.\",\"concerns\":[\"curl | sh\"]}\n```",
    );
    let id = ask(&r.approver, "sudo env GH_TOKEN=ghp_abcdefghijklmnopqrstuvwxyz0123456789 sh -c id");
    let auth = sign_in(&mut r).await;

    let path = format!("/api/requests/{id}/explain");
    let (status, body, _) = send(&r.app, post(&auth, &path, &json!({}))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["explanation"]["risk"], "high");
    assert_eq!(body["explanation"]["summary"], "Startet eine Shell als root.");
    assert_eq!(body["explanation"]["concerns"], json!(["curl | sh"]));
    assert_eq!(body["explanation"]["files"], json!([]), "a plain answer read no files");
    // Asked again: from the cache, no second run.
    let (status, _, _) = send(&r.app, post(&auth, &path, &json!({}))).await;
    assert_eq!(status, StatusCode::OK);
    // The inbox carries the cached verdict along.
    let (_, list, _) = send(&r.app, get(&auth, "/api/requests")).await;
    let item = list["requests"].as_array().unwrap().iter().find(|x| x["id"] == id).unwrap().clone();
    assert_eq!(item["explanation"]["risk"], "high");
    let seen = seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1);
    // What left the hub: the request as the phone shows it, the token redacted, the language set.
    assert!(seen[0].contains("GH_TOKEN=[redacted]") && !seen[0].contains("ghp_abc"), "{}", seen[0]);
    assert!(seen[0].contains("\"language\":\"de\"") && seen[0].contains("\"sh\",\"-c\",\"id\""), "{}", seen[0]);

    // Only pending requests, only with a session and the CSRF token (a run costs money).
    let (status, _, _) = send(&r.app, post(&auth, "/api/requests/00000000000000aa/explain", &json!({}))).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, _) = send(&r.app, post(&Auth::default(), &path, &json!({}))).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // An explanation decides nothing: the request is still pending.
    let (_, list, _) = send(&r.app, get(&auth, "/api/requests")).await;
    assert!(list["requests"].as_array().unwrap().iter().any(|x| x["id"] == id));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_an_explainer_nothing_leaves_the_hub() {
    let mut r = rig("noexplain");
    let id = ask(&r.approver, "sudo id");
    let auth = sign_in(&mut r).await;
    let (status, _, _) = send(&r.app, post(&auth, &format!("/api/requests/{id}/explain"), &json!({}))).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_broken_explainer_is_a_gateway_error_and_is_retried() {
    let mut r = rig_with("explainbad", "explain_socket = \"{dir}/explain.sock\"\n");
    let seen = fake_explainer(&r.dir.join("explain.sock"), "I cannot help with that.");
    let id = ask(&r.approver, "sudo id");
    let auth = sign_in(&mut r).await;
    let path = format!("/api/requests/{id}/explain");
    for _ in 0..2 {
        let (status, body, _) = send(&r.app, post(&auth, &path, &json!({}))).await;
        assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
    }
    assert_eq!(seen.lock().unwrap().len(), 2, "a failure is not cached");
}

/// ADR-0014: one passkey sign-in unlocks the phone's device key; the key then approves a request once with a tap,
/// sign-out locks it, and grants still need the passkey.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unlock_lets_the_phone_approve_with_its_device_key() {
    let mut r = rig_full("unlock", "", 1800);
    let key = SoftDeviceKey::new();
    let (status, begin, _) = send(&r.app, post(&Auth::default(), "/api/login/begin", &json!({}))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(begin["unlock_secs"], 1800);
    let nonce: [u8; 32] = b64url_decode(begin["nonce"].as_str().unwrap()).unwrap().try_into().unwrap();
    let a = r.phone.assert(&unlock_challenge(&nonce, &key.public(), 1800));
    let body = json!({"nonce": begin["nonce"], "assertion": assertion_json(&a), "key": b64url(&key.public())});
    let (status, fin, headers) = send(&r.app, post(&Auth::default(), "/api/login/finish", &body)).await;
    assert_eq!(status, StatusCode::OK, "{fin}");
    assert!(fin["unlocked_until"].as_u64().unwrap() > 0);
    let cookie = headers["set-cookie"].to_str().unwrap();
    let auth =
        Auth { cookie: cookie.split(';').next().unwrap().to_string(), csrf: fin["csrf"].as_str().unwrap().to_string() };

    let id = ask(&r.approver, "sudo systemctl restart nginx");
    let d = r.approver.digest(&id).unwrap();
    let device = |sig: &[u8]| json!({"device": {"key": b64url(&key.public()), "signature": b64url(sig)}});
    // A signature over another message is refused; the right one approves.
    let (status, _, _) =
        send(&r.app, post(&auth, &format!("/api/requests/{id}/approve"), &device(&key.sign(b"x")))).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let sig = key.sign(&device_approval_message(&d));
    let (status, body, _) = send(&r.app, post(&auth, &format!("/api/requests/{id}/approve"), &device(&sig))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // Mixed or extra fields are not a body.
    let other = ask(&r.approver, "sudo systemctl restart ssh");
    let mixed = json!({"device": {"key": b64url(&key.public()), "signature": b64url(&sig)}, "scope": {"kind": "grant_rule", "secs": 900}});
    assert_eq!(
        send(&r.app, post(&auth, &format!("/api/requests/{other}/approve"), &mixed)).await.0,
        StatusCode::BAD_REQUEST
    );
    // Sign-out locks the key.
    let (status, _, _) = send(&r.app, post(&auth, "/api/logout", &json!({"key": b64url(&key.public())}))).await;
    assert_eq!(status, StatusCode::OK);
    let auth = sign_in(&mut r).await;
    let sig = key.sign(&device_approval_message(&r.approver.digest(&other).unwrap()));
    let (status, body, _) = send(&r.app, post(&auth, &format!("/api/requests/{other}/approve"), &device(&sig))).await;
    assert_eq!((status, body["error"].as_str()), (StatusCode::CONFLICT, Some("locked")));
}

/// Sessions outlive a hub restart: a second router over the same state signs the same cookie in.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_outlives_a_hub_restart() {
    let mut r = rig("restart");
    let auth = sign_in(&mut r).await;
    let config = Config::parse(&format!(
        "origin = \"{ORIGIN}\"\nowner_logins = [\"{OWNER}\"]\napprover_socket = \"{}\"\nstate_dir = \"{}\"\n",
        r.sock.display(),
        r.dir.join("hub-state").display(),
    ))
    .unwrap();
    let again = rootnod_hub::session::Sessions::open(&r.dir.join("sessions.db")).unwrap();
    let app = router(AppState::new(config.clone()).with_sessions(again));
    assert_eq!(send(&app, get(&auth, "/api/requests")).await.0, StatusCode::OK);
    // A session ends with its passkey: revoked at the root terminal, the next hub to look signs it out.
    let fp = r.approver.credential_list()[0].fingerprint.clone();
    r.approver.revoke(&fp).unwrap();
    let again = rootnod_hub::session::Sessions::open(&r.dir.join("sessions.db")).unwrap();
    let app = router(AppState::new(config).with_sessions(again));
    assert_eq!(send(&app, get(&auth, "/api/requests")).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(send(&app, get(&auth, "/api/requests")).await.0, StatusCode::UNAUTHORIZED);
}

/// A new request is explained as it arrives, before the phone asks (ADR-0013): once, and not again on the next poll.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn new_requests_are_explained_as_they_arrive() {
    let r = rig("prefetch");
    let sock = r.dir.join("explain.sock");
    let seen = fake_explainer(&sock, "{\"risk\":\"low\",\"summary\":\"Zeigt den Status.\",\"concerns\":[]}");
    let explainer = Arc::new(rootnod_hub::explain::Explainer::new(sock, "de".into()));
    tokio::spawn(rootnod_hub::push::watch(
        rootnod_hub::client::ApproverClient::new(r.sock.clone()),
        r.push.clone(),
        Some(explainer.clone()),
    ));
    ask(&r.approver, "sudo systemctl restart nginx");
    for _ in 0..100 {
        if !seen.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
    let seen = seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert!(seen[0].contains("\"restart\",\"nginx\""), "{}", seen[0]);
}

/// P8-01: a request still pending after `remind_after_secs` gets one more push (`"again":true`), once; a request
/// decided before then gets none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_missed_request_gets_one_reminder_and_a_decided_one_none() {
    let mut r = rig_with("remind", "remind_after_secs = 1\n");
    let auth = sign_in(&mut r).await;
    let (sub, secret, auth_secret) = device(8);
    assert_eq!(send(&r.app, post(&auth, "/api/push/subscribe", &sub)).await.0, StatusCode::OK);
    tokio::spawn(rootnod_hub::push::watch(
        rootnod_hub::client::ApproverClient::new(r.sock.clone()),
        r.push.clone(),
        None,
    ));
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let waiting = ask(&r.approver, "sudo systemctl restart a");
    let decided = ask(&r.approver, "sudo systemctl restart b");
    wait_sent(&r, 2).await;
    r.approver.deny(&decided, "terminal").unwrap();
    // Well past the reminder, several polls: exactly one more push, for the request still waiting.
    tokio::time::sleep(std::time::Duration::from_millis(3500)).await;
    let sent = std::mem::take(&mut *r.service.sent.lock().unwrap());
    let payloads: Vec<Value> = sent
        .iter()
        .map(|req| {
            serde_json::from_slice(&rootnod_hub::ece::decrypt(req.body(), &secret, &auth_secret).unwrap()).unwrap()
        })
        .collect();
    let again: Vec<&Value> = payloads.iter().filter(|p| p.get("again").is_some()).collect();
    assert_eq!(payloads.len(), 3, "{payloads:?}");
    assert_eq!(again, vec![&json!({ "id": waiting, "kind": "sudo", "host": "box", "again": true })]);
}

// ---------------------------------------------------------------------------------------------------------------
// ADR-0016: judgements on cards and in history, the pause, the daily digest. These run the hub against a scripted
// approver (the feed and the replies are whatever the test says), so they can also play an approver from before
// the milestone.

type Script = Arc<dyn Fn(&Value) -> Value + Send + Sync>;

/// An approver's hub socket that answers every request with `script` and records the ops it was asked.
fn scripted_approver(path: &std::path::Path, script: Script) -> Arc<Mutex<Vec<String>>> {
    use std::io::{Read, Write};
    let ops = Arc::new(Mutex::new(Vec::new()));
    let listener = UnixListener::bind(path).unwrap();
    let log = ops.clone();
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let mut c = conn.unwrap();
            let (script, log) = (script.clone(), log.clone());
            std::thread::spawn(move || {
                let mut len = [0u8; 4];
                if c.read_exact(&mut len).is_err() {
                    return;
                }
                let mut buf = vec![0u8; u32::from_be_bytes(len) as usize];
                c.read_exact(&mut buf).unwrap();
                let req: Value = serde_json::from_slice(&buf).unwrap();
                log.lock().unwrap().push(req["op"].as_str().unwrap_or("?").to_string());
                let reply = serde_json::to_vec(&script(&req)).unwrap();
                c.write_all(&(reply.len() as u32).to_be_bytes()).unwrap();
                c.write_all(&reply).unwrap();
            });
        }
    });
    ops
}

struct Scripted {
    app: axum::Router,
    push: Arc<Pusher>,
    service: Arc<FakePushService>,
    ops: Arc<Mutex<Vec<String>>>,
    sock: PathBuf,
    auth: Auth,
    dir: PathBuf,
}

/// The hub in front of a scripted approver, with a signed-in session (the sign-in itself is tested above) and
/// `extra` appended to its config. `credentials` answers as the real approver does.
fn scripted(name: &str, extra: &str, script: impl Fn(&Value) -> Value + Send + Sync + 'static) -> Scripted {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("hub-script-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let sock = dir.join("hub.sock");
    let script: Script = Arc::new(move |req| match req["op"].as_str() {
        Some("credentials") => json!({"v":1,"ok":true,"credentials":[{"id":"cred","alg":-7}]}),
        _ => script(req),
    });
    let ops = scripted_approver(&sock, script);
    let config = Config::parse(&format!(
        "origin = \"{ORIGIN}\"\nowner_logins = [\"{OWNER}\"]\napprover_socket = \"{}\"\nstate_dir = \"{}\"\n{}",
        sock.display(),
        dir.join("hub-state").display(),
        extra.replace("{dir}", &dir.display().to_string())
    ))
    .unwrap();
    let service = Arc::new(FakePushService { sent: Mutex::default(), status: Mutex::new(201) });
    let push = Arc::new(rootnod_hub::push::open(&config, service.clone()).unwrap());
    let sessions = rootnod_hub::session::Sessions::open(&dir.join("sessions.db")).unwrap();
    let (token, sess) = sessions.create("cred".into()).unwrap();
    let auth = Auth { cookie: format!("__Host-rootnod={token}"), csrf: sess.csrf };
    let app = router(AppState::new(config).with_push(push.clone()).with_sessions(sessions));
    Scripted { app, push, service, ops, sock, auth, dir }
}

/// The approver's real feed entries for `cmds` (valid C and D), to dress up with a judgement.
async fn real_feed(name: &str, cmds: &[&str]) -> Vec<Value> {
    let r = rig(name);
    for c in cmds {
        ask(&r.approver, c);
    }
    let reply =
        rootnod_hub::client::ApproverClient::new(r.sock.clone()).call(&json!({"v":1,"op":"pending"})).await.unwrap();
    reply["requests"].as_array().unwrap().clone()
}

fn subscribe(r: &Scripted, n: u8) -> ([u8; 32], [u8; 16]) {
    let (sub, secret, auth) = device(n);
    r.push.store.add(&serde_json::from_value(sub).unwrap(), 1).unwrap();
    (secret, auth)
}

/// ADR-0016 §5: a request the approver judged shows that judgement as its AI check, and the hub starts no explainer
/// run for it, neither as it arrives nor when the phone asks.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_with_a_judgement_is_not_explained_again() {
    let mut feed = real_feed("judged-feed", &["sudo systemctl restart nginx", "sudo systemctl restart other"]).await;
    // (The approver holds only so many pending requests of one process at a time: two feeds.)
    feed.extend(real_feed("judged-feed2", &["sudo systemctl restart quiet"]).await);
    feed.sort_by_key(|e| e["id"].as_str().unwrap().to_string());
    // Which entry is which, by what C says (hex of the argv).
    let is = |e: &Value, word: &str| {
        let c = e["c"].as_str().unwrap();
        let bytes: Vec<u8> = (0..c.len()).step_by(2).map(|i| u8::from_str_radix(&c[i..i + 2], 16).unwrap()).collect();
        String::from_utf8_lossy(&bytes).contains(word)
    };
    let a = feed.iter().position(|e| is(e, "nginx")).unwrap();
    let b = feed.iter().position(|e| is(e, "other")).unwrap();
    let q = feed.iter().position(|e| is(e, "quiet")).unwrap();
    let quiet_id = feed[q]["id"].as_str().unwrap().to_string();
    // A risk but no usable summary: still the approver's verdict, with a fixed line, and no second model run.
    feed[q]["judgement"] = json!({ "risk": "medium", "summary": "  ", "reason": "take_a_look", "note": "not automatic: rated take a look", "observe": true });
    let judged_id = feed[a]["id"].as_str().unwrap().to_string();
    let plain_id = feed[b]["id"].as_str().unwrap().to_string();
    feed[a]["judgement"] = json!({
        "risk": "high", "summary": "Restarts nginx <b>and more</b>.", "concerns": ["reads a file it cannot see"],
        "files": ["/srv/app/deploy.sh"], "unread": [{"path": "/srv/app/.env", "why": "secret-name"}],
        "reason": "critical", "note": "not automatic: rated critical", "from_the_future": 1
    });
    let feed2 = feed.clone();
    let s = scripted("judged", "explain_socket = \"{dir}/explain.sock\"\n", move |req| match req["op"].as_str() {
        Some("pending") => json!({"v":1,"ok":true,"requests":feed2}),
        _ => json!({"v":1,"ok":false,"error":"bad request"}),
    });
    let seen = fake_explainer(
        &s.dir.join("explain.sock"),
        "{\"risk\":\"low\",\"summary\":\"Zeigt den Status.\",\"concerns\":[]}",
    );
    let explainer = Arc::new(rootnod_hub::explain::Explainer::new(s.dir.join("explain.sock"), "en".into()));
    tokio::spawn(rootnod_hub::push::watch(
        rootnod_hub::client::ApproverClient::new(s.sock.clone()),
        s.push.clone(),
        Some(explainer),
    ));

    // The inbox carries the judgement as the explanation, and the note as the reason, as plain strings.
    let (status, list, _) = send(&s.app, get(&s.auth, "/api/requests")).await;
    assert_eq!(status, StatusCode::OK, "{list}");
    let item = list["requests"].as_array().unwrap().iter().find(|x| x["id"] == judged_id.as_str()).unwrap().clone();
    assert_eq!(item["explanation"]["risk"], "high");
    assert_eq!(item["explanation"]["summary"], "Restarts nginx <b>and more</b>.");
    assert_eq!(item["explanation"]["files"], json!(["/srv/app/deploy.sh"]));
    assert_eq!(item["auto_reason"], "not automatic: rated critical");
    // Only an observed judgement says so (M-6): the phone then words the note as what would have happened.
    assert!(item.get("auto_observe").is_none(), "{item}");

    let quiet = list["requests"].as_array().unwrap().iter().find(|x| x["id"] == quiet_id.as_str()).unwrap();
    assert_eq!(quiet["explanation"]["risk"], "medium");
    assert_eq!(quiet["explanation"]["summary"], "The AI check gave no summary.");
    assert_eq!(
        (quiet["auto_reason"].as_str(), quiet["auto_observe"].as_bool()),
        (Some("not automatic: rated take a look"), Some(true))
    );

    // Asking for an explanation returns the judgement's, with no run.
    let (status, body, _) =
        send(&s.app, post(&s.auth, &format!("/api/requests/{judged_id}/explain"), &json!({}))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["explanation"]["risk"], "high");

    // The other request has none: the watcher asks the explainer for it, once, and only for it.
    for _ in 0..100 {
        if !seen.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
    let seen = seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert!(seen[0].contains("other") && !seen[0].contains("nginx") && !seen[0].contains("quiet"), "{}", seen[0]);
    let item = list["requests"].as_array().unwrap().iter().find(|x| x["id"] == plain_id.as_str()).unwrap();
    assert!(item.get("explanation").is_none() && item.get("auto_reason").is_none());
}

/// ADR-0016 §5: one push a day, only with automatic approvals, with the two counts and nothing else; a second look
/// the same day, or after a restart, sends nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_digest_goes_out_once_a_day_and_only_with_auto_approvals() {
    use rootnod_hub::push::DigestOutcome::{AlreadySent, Nothing, Sent};
    let counts = Arc::new(Mutex::new((0u64, 4u64)));
    let c2 = counts.clone();
    let s = scripted("digest", "digest_at = \"20:00\"\n", move |req| match req["op"].as_str() {
        Some("auto_status") => {
            let (a, q) = *c2.lock().unwrap();
            json!({"v":1,"ok":true,"mode":"medium","paused":false,"suspended":0,"suspended_users":0,"today_auto":a,"today_asked":q})
        }
        _ => json!({"v":1,"ok":false,"error":"bad request"}),
    });
    let (secret, auth_secret) = subscribe(&s, 5);
    let approver = rootnod_hub::client::ApproverClient::new(s.sock.clone());

    // Nothing ran automatically: no push, and the day is not used up.
    assert_eq!(rootnod_hub::push::digest_step(&approver, &s.push, "2026-11-24").await, Nothing);
    assert!(s.service.sent.lock().unwrap().is_empty());
    *counts.lock().unwrap() = (7, 3);
    assert_eq!(rootnod_hub::push::digest_step(&approver, &s.push, "2026-11-24").await, Sent(1));
    assert_eq!(rootnod_hub::push::digest_step(&approver, &s.push, "2026-11-24").await, AlreadySent);
    // A restart is a new handle on the same database: still once.
    let cfg = Config::parse(&format!(
        "origin = \"{ORIGIN}\"\nowner_logins = [\"{OWNER}\"]\nstate_dir = \"{}\"\n",
        s.dir.join("hub-state").display()
    ))
    .unwrap();
    let again = Arc::new(rootnod_hub::push::open(&cfg, s.service.clone()).unwrap());
    assert_eq!(rootnod_hub::push::digest_step(&approver, &again, "2026-11-24").await, AlreadySent);
    assert_eq!(s.service.sent.lock().unwrap().len(), 1);
    // The next day is a new one.
    assert_eq!(rootnod_hub::push::digest_step(&approver, &s.push, "2026-11-25").await, Sent(1));

    let sent = s.service.sent.lock().unwrap().clone();
    let plain = rootnod_hub::ece::decrypt(sent[0].body(), &secret, &auth_secret).unwrap();
    assert_eq!(plain.len(), rootnod_hub::push::PAYLOAD_SIZE);
    assert_eq!(serde_json::from_slice::<Value>(&plain).unwrap(), json!({"kind":"digest","auto":7,"asked":3}));
}

/// The digest says requests ran automatically, so it goes out only when they can: mode `low` or `medium`. In
/// `observe` the approver counts requests that would have run (nothing did); in any other mode, or without one,
/// nothing is sent and the day is not claimed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_digest_is_sent_only_when_requests_can_run_automatically() {
    use rootnod_hub::push::DigestOutcome::{Nothing, Sent};
    let mode: Arc<Mutex<Option<&'static str>>> = Arc::new(Mutex::new(Some("observe")));
    let m2 = mode.clone();
    let s = scripted("digest-mode", "digest_at = \"20:00\"\n", move |req| match req["op"].as_str() {
        Some("auto_status") => {
            let mut st = json!({"v":1,"ok":true,"paused":false,"suspended":0,"suspended_users":0,"today_auto":5,"today_asked":2});
            if let Some(m) = *m2.lock().unwrap() {
                st["mode"] = m.into();
            }
            st
        }
        _ => json!({"v":1,"ok":false,"error":"bad request"}),
    });
    let _keys = subscribe(&s, 7);
    let approver = rootnod_hub::client::ApproverClient::new(s.sock.clone());
    for m in [Some("observe"), Some("off"), None, Some("someday"), Some(""), Some("Medium")] {
        *mode.lock().unwrap() = m;
        assert_eq!(rootnod_hub::push::digest_step(&approver, &s.push, "2026-11-24").await, Nothing, "{m:?}");
    }
    assert!(s.service.sent.lock().unwrap().is_empty());
    // Nothing was claimed: in `medium` the same day's digest goes out, and in `low` the next day's.
    *mode.lock().unwrap() = Some("medium");
    assert_eq!(rootnod_hub::push::digest_step(&approver, &s.push, "2026-11-24").await, Sent(1));
    *mode.lock().unwrap() = Some("low");
    assert_eq!(rootnod_hub::push::digest_step(&approver, &s.push, "2026-11-25").await, Sent(1));
}

/// A digest that reached no device (nobody subscribed, push service down) does not use up the day: a later look in
/// the same minute sends it once, and then no more.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_digest_that_reached_no_device_is_tried_again() {
    use rootnod_hub::push::DigestOutcome::{AlreadySent, NotDelivered, Sent};
    let s = scripted("digest-retry", "digest_at = \"20:00\"\n", |req| match req["op"].as_str() {
        Some("auto_status") => {
            json!({"v":1,"ok":true,"mode":"medium","paused":false,"suspended":0,"suspended_users":0,"today_auto":2,"today_asked":1})
        }
        _ => json!({"v":1,"ok":false,"error":"bad request"}),
    });
    let approver = rootnod_hub::client::ApproverClient::new(s.sock.clone());
    // No device at all.
    assert_eq!(rootnod_hub::push::digest_step(&approver, &s.push, "2026-11-24").await, NotDelivered);
    // A device, but the push service is down.
    let (secret, auth_secret) = subscribe(&s, 6);
    *s.service.status.lock().unwrap() = 503;
    assert_eq!(rootnod_hub::push::digest_step(&approver, &s.push, "2026-11-24").await, NotDelivered);
    // The service is back: sent once, then nothing more that day.
    *s.service.status.lock().unwrap() = 201;
    s.service.sent.lock().unwrap().clear();
    assert_eq!(rootnod_hub::push::digest_step(&approver, &s.push, "2026-11-24").await, Sent(1));
    assert_eq!(rootnod_hub::push::digest_step(&approver, &s.push, "2026-11-24").await, AlreadySent);
    let sent = s.service.sent.lock().unwrap().clone();
    assert_eq!(sent.len(), 1);
    let plain = rootnod_hub::ece::decrypt(sent[0].body(), &secret, &auth_secret).unwrap();
    assert_eq!(serde_json::from_slice::<Value>(&plain).unwrap(), json!({"kind":"digest","auto":2,"asked":1}));
}

/// ADR-0016 §5: the pause is the one thing the hub can do to automatic approval. It needs the owner login, a
/// session and the CSRF token like `deny`; and the only ops that reach the approver are `auto_status` and `auto_pause`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pause_needs_a_session_and_csrf() {
    let s = scripted("pause", "", |req| match req["op"].as_str() {
        Some("auto_status") => {
            json!({"v":1,"ok":true,"mode":"medium","paused":false,"suspended":1,"suspended_users":0,"today_auto":2,"today_asked":1})
        }
        Some("auto_pause") => json!({"v":1,"ok":true}),
        _ => json!({"v":1,"ok":false,"error":"bad request"}),
    });
    let none = Auth::default();
    let bad_csrf = Auth { csrf: "x".repeat(43), ..s.auth.clone() };
    let no_csrf = Auth { csrf: String::new(), ..s.auth.clone() };
    let path = "/api/auto/pause";
    assert_eq!(send(&s.app, post(&none, path, &json!({}))).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(send(&s.app, post(&bad_csrf, path, &json!({}))).await.0, StatusCode::FORBIDDEN);
    assert_eq!(send(&s.app, post(&no_csrf, path, &json!({}))).await.0, StatusCode::FORBIDDEN);
    // Not a GET, not cross-origin, not without the owner's login.
    assert_eq!(send(&s.app, get(&s.auth, path)).await.0, StatusCode::METHOD_NOT_ALLOWED);
    let mut cross = post(&s.auth, path, &json!({}));
    cross.headers_mut().insert("origin", "https://evil.example".parse().unwrap());
    assert_eq!(send(&s.app, cross).await.0, StatusCode::FORBIDDEN);
    let mut stranger = post(&s.auth, path, &json!({}));
    stranger.headers_mut().insert("tailscale-user-login", "someone@else".parse().unwrap());
    assert_eq!(send(&s.app, stranger).await.0, StatusCode::FORBIDDEN);
    assert_eq!(send(&s.app, get(&none, "/api/auto")).await.0, StatusCode::UNAUTHORIZED);
    assert!(!s.ops.lock().unwrap().iter().any(|o| o.starts_with("auto_")), "nothing reached the approver: {:?}", s.ops);

    let (status, st, _) = send(&s.app, get(&s.auth, "/api/auto")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        st,
        json!({"mode":"medium","paused":false,"suspended":1,"suspended_users":0,"today_auto":2,"today_asked":1})
    );
    let (status, body, _) = send(&s.app, post(&s.auth, path, &json!({}))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let ops = s.ops.lock().unwrap().clone();
    assert!(ops.iter().filter(|o| o.starts_with("auto_")).all(|o| o == "auto_status" || o == "auto_pause"), "{ops:?}");
    assert_eq!(ops.iter().filter(|o| *o == "auto_pause").count(), 1);
}

/// An approver from before ADR-0016: a feed without judgements parses, `auto_status` is refused as unknown and
/// reads as mode off (200, not an error), and history without judgements is unchanged.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_old_approver_feed_without_judgement_still_parses() {
    let feed = real_feed("old-feed", &["sudo systemctl restart nginx"]).await;
    assert!(feed[0].get("judgement").is_none());
    let hist = json!([{ "seq": 1, "id": feed[0]["id"], "c": feed[0]["c"], "rule": "r", "verdict": "ask", "requested_at": 1,
        "state": "ran", "via": "approval", "scope": "once", "reason": null, "decided_at": 2 }]);
    let s = scripted("old", "", move |req| match req["op"].as_str() {
        Some("pending") => json!({"v":1,"ok":true,"requests":feed}),
        Some("history") => json!({"v":1,"ok":true,"items":hist,"more":false}),
        _ => json!({"v":1,"ok":false,"error":"bad request"}),
    });
    let (_, list, _) = send(&s.app, get(&s.auth, "/api/requests")).await;
    assert_eq!(list["requests"].as_array().unwrap().len(), 1);
    assert!(list["requests"][0].get("explanation").is_none());
    let (_, h, _) = send(&s.app, get(&s.auth, "/api/history")).await;
    assert_eq!(h["items"].as_array().unwrap().len(), 1);
    assert!(h["items"][0].get("judgement").is_none());
    let (status, st, _) = send(&s.app, get(&s.auth, "/api/auto")).await;
    assert_eq!((status, st), (StatusCode::OK, json!({"mode":"off"})));
    // An approver that is not there at all is still an error, not "off".
    let _ = std::fs::remove_file(&s.sock);
    assert_eq!(send(&s.app, get(&s.auth, "/api/auto")).await.0, StatusCode::BAD_GATEWAY);
}

/// History carries the judgement (never the note), leniently: an unknown risk word or a wrong type drops that part.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn history_shows_the_judgement_of_an_automatic_approval() {
    let feed = real_feed("hist-feed", &["sudo systemctl restart nginx", "sudo systemctl restart b"]).await;
    let item = |n: usize, j: Value| {
        json!({ "seq": n + 1, "id": feed[n]["id"], "c": feed[n]["c"], "rule": "r", "verdict": "ask",
        "requested_at": 1, "state": "ran", "via": "auto", "scope": null, "reason": null, "decided_at": 2, "judgement": j })
    };
    let items = json!([
        item(
            0,
            json!({"risk":"medium","summary":"Restarts nginx.","concerns":[],"files":["/srv/a.sh"],"note":"leak","observe":true})
        ),
        item(1, json!({"risk":"catastrophic","summary":7,"concerns":"no"})),
    ]);
    let s = scripted("hist", "", move |req| match req["op"].as_str() {
        Some("history") => json!({"v":1,"ok":true,"items":items,"more":false}),
        _ => json!({"v":1,"ok":false,"error":"bad request"}),
    });
    let (_, h, _) = send(&s.app, get(&s.auth, "/api/history")).await;
    let items = h["items"].as_array().unwrap();
    assert_eq!(items.len(), 2, "a judgement that makes no sense never hides the request");
    assert_eq!(items[0]["via"], "auto");
    assert_eq!(items[0]["judgement"]["risk"], "medium");
    assert_eq!(items[0]["judgement"]["files"], json!(["/srv/a.sh"]));
    assert!(items[0]["judgement"]["note"].is_null());
    assert_eq!(items[0]["judgement"]["observe"], true);
    assert!(items[1].get("judgement").is_none());
}
