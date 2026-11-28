//! P2-05: root's enrolment page server against the real approver over the real admin socket, with a software passkey
//! on the enrolment origin. (The browser version of this runs in web/e2e.)
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::Arc;

use rootnod_approver::server::{PolicySource, Server};
use rootnod_approver::state::{Approver, Config, EnrolStatus, SystemClock};
use rootnod_cli::enroll_web::{EnrollWeb, Listener, PAGE_BUILT};
use rootnod_passkey::soft_authenticator::SoftAuthenticator;
use rootnod_passkey::{b64url, b64url_decode};
use rootnod_policy::Policy;
use serde_json::{Value, json};

const ORIGIN: &str = "https://rootnod.tail1234.ts.net";
const EORIGIN: &str = "https://rootnod.tail1234.ts.net:8443";

struct Rig {
    approver: Arc<Approver>,
    addr: std::net::SocketAddr,
}

fn rig(name: &str) -> Rig {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("enroll-web-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let cfg = Config {
        host_id: "h".into(),
        rp_id: "rootnod.tail1234.ts.net".into(),
        origin: ORIGIN.into(),
        enroll_origin: EORIGIN.into(),
        ..Config::default()
    };
    let approver = Arc::new(Approver::open(cfg, &dir.join("journal"), vec![], Box::new(SystemClock), [1; 16]).unwrap());
    let policy = Policy::parse("version = 1\ndefault = \"ask\"\n").unwrap();
    let server =
        Arc::new(Server::new(approver.clone(), PolicySource::Fixed(Arc::new(policy)), nix::unistd::getuid().as_raw()));
    let admin = dir.join("admin.sock");
    let l = UnixListener::bind(&admin).unwrap();
    std::thread::spawn(move || server.serve_admin(l));
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = tcp.local_addr().unwrap();
    let web = Arc::new(EnrollWeb::new(admin, EORIGIN.into()));
    std::thread::spawn(move || web.serve(Listener::Tcp(tcp)));
    Rig { approver, addr }
}

/// One raw HTTP exchange: (status, headers, body).
fn http(r: &Rig, raw: &str) -> (u16, String, Vec<u8>) {
    let mut s = TcpStream::connect(r.addr).unwrap();
    s.write_all(raw.as_bytes()).unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).unwrap();
    let split = out.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = String::from_utf8(out[..split].to_vec()).unwrap();
    let status = head[9..12].parse().unwrap();
    (status, head, out[split + 4..].to_vec())
}

fn post(r: &Rig, path: &str, body: &Value) -> (u16, Value) {
    let b = body.to_string();
    let (st, _, body) = http(
        r,
        &format!(
            "POST {path} HTTP/1.1\r\nHost: x\r\nOrigin: {EORIGIN}\r\nSec-Fetch-Site: same-origin\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{b}",
            b.len()
        ),
    );
    (st, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

#[test]
fn the_page_is_served_with_a_strict_policy() {
    let r = rig("page");
    let (st, head, body) = http(&r, "GET / HTTP/1.1\r\nHost: x\r\n\r\n");
    if PAGE_BUILT {
        assert_eq!(st, 200);
        assert!(String::from_utf8_lossy(&body).contains("/enroll.js"));
    } else {
        assert_eq!(st, 404);
    }
    let head = head.to_ascii_lowercase();
    assert!(head.contains("content-security-policy: default-src 'self'; script-src 'self'"));
    assert!(head.contains("cache-control: no-store") && head.contains("referrer-policy: no-referrer"));
    assert_eq!(http(&r, "GET /index.html HTTP/1.1\r\n\r\n").0, 404, "only the enrolment page, not the PWA");
    assert_eq!(http(&r, "GET /../journal HTTP/1.1\r\n\r\n").0, 404);
    assert_eq!(http(&r, "garbage\r\n\r\n").0, 400);
}

#[test]
fn a_device_enrols_through_roots_page() {
    let r = rig("flow");
    let (token, _) = r.approver.enrol_issue().unwrap();
    let t: String = token.iter().map(|b| format!("{b:02x}")).collect();

    // A cross-origin page (for example the hub's) cannot drive it.
    let b = json!({ "token": t }).to_string();
    let (st, _, _) = http(
        &r,
        &format!(
            "POST /api/begin HTTP/1.1\r\nOrigin: {ORIGIN}\r\nSec-Fetch-Site: same-site\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\n\r\n{b}",
            b.len()
        ),
    );
    assert_eq!(st, 403);

    let (st, begin) = post(&r, "/api/begin", &json!({ "token": t }));
    assert_eq!(st, 200, "{begin}");
    let d = |k: &str| b64url_decode(begin[k].as_str().unwrap()).unwrap();
    let mut phone = SoftAuthenticator::es256(EORIGIN);
    let reg = phone.register(&d("challenge"), &d("user_id"));
    let (st, again) = post(&r, "/api/begin", &json!({ "token": t }));
    assert_eq!((st, again["error"].as_str()), (409, Some("enrolment token already used")));
    let body = json!({"nonce": begin["nonce"], "client_data_json": b64url(&reg.client_data_json),
        "attestation_object": b64url(&reg.attestation_object)});
    let (st, fin) = post(&r, "/api/finish", &body);
    assert_eq!(st, 200, "{fin}");
    let fp = fin["fingerprint"].as_str().unwrap();
    assert!(
        matches!(r.approver.enrol_status(&token), Ok(EnrolStatus::Registered { fingerprint, .. }) if fingerprint == fp)
    );
    assert!(r.approver.credential_list().is_empty(), "nothing pinned before root confirms");
    r.approver.enrol_confirm(&token, Some(fp)).unwrap();
    assert_eq!(r.approver.credential_list().len(), 1);

    // Bad bodies never reach the approver.
    let (st, _) = post(&r, "/api/finish", &json!({"nonce": "a b", "client_data_json": "x", "attestation_object": "y"}));
    assert_eq!(st, 400);
    let (st, _) =
        post(&r, "/api/finish", &json!({"nonce": "a", "client_data_json": "x", "attestation_object": "y", "z": 1}));
    assert_eq!(st, 400);
}
