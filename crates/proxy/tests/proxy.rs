//! P7-07 and P7-08 acceptance, end to end in one process: an approver with a vault, its proxy socket, the proxy on a
//! Unix socket and loopback TCP, and mock HTTPS upstreams (a certificate made here, trusted through `ca_file`). Never
//! the real internet.
//!
//! - A request through the proxy reaches the upstream with the header; the client never receives it (response
//!   headers, bodies, errors); a redirect to another host is passed back, not followed.
//! - Another uid is refused (Unix socket and TCP), and so is a browser.
//! - A GitHub App key mints tokens at a mock GitHub (RS256 JWT checked there); an expiring token is minted again and
//!   the new one is what the route sends.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair as _};
use base64::Engine as _;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use rootnod_approver::journal::{Event, Journal};
use rootnod_approver::proxy::ProxyServer;
use rootnod_approver::state::{Approver, Config, SystemClock};
use rootnod_vault::{KeyRing, ProxyRoute, SecretPolicy, Store};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const CF: &[u8] = b"cf-SECRET-proxied-value-123";

// ---- a self-signed certificate for 127.0.0.1, in DER, without a certificate crate ----

fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let n = body.len();
    if n < 128 {
        out.push(n as u8);
    } else if n < 256 {
        out.extend_from_slice(&[0x81, n as u8]);
    } else {
        out.extend_from_slice(&[0x82, (n >> 8) as u8, n as u8]);
    }
    out.extend_from_slice(body);
    out
}

fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

/// (certificate DER, PKCS#8 key DER, certificate PEM).
fn self_signed() -> (Vec<u8>, Vec<u8>, String) {
    let rng = aws_lc_rs::rand::SystemRandom::new();
    let alg = &aws_lc_rs::signature::ECDSA_P256_SHA256_ASN1_SIGNING;
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
    let key = EcdsaKeyPair::from_pkcs8(alg, pkcs8.as_ref()).unwrap();
    let spki: aws_lc_rs::encoding::PublicKeyX509Der = key.public_key().as_der().unwrap();
    let ecdsa_sha256 = seq(&[tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02])]);
    let name = seq(&[tlv(0x31, &seq(&[tlv(0x06, &[0x55, 0x04, 0x03]), tlv(0x0c, b"rootnod proxy test")]))]);
    let validity = seq(&[tlv(0x17, b"200101000000Z"), tlv(0x17, b"491231235959Z")]);
    let san = seq(&[tlv(0x87, &[127, 0, 0, 1]), tlv(0x82, b"localhost")]);
    let ext = tlv(0xa3, &seq(&[seq(&[tlv(0x06, &[0x55, 0x1d, 0x11]), tlv(0x04, &san)])]));
    let tbs = seq(&[
        tlv(0xa0, &tlv(0x02, &[2])),
        tlv(0x02, &[0x01]),
        ecdsa_sha256.clone(),
        name.clone(),
        validity,
        name,
        spki.as_ref().to_vec(),
        ext,
    ]);
    let sig = key.sign(&rng, &tbs).unwrap();
    let mut bits = vec![0u8];
    bits.extend_from_slice(sig.as_ref());
    let cert = seq(&[tbs, ecdsa_sha256, tlv(0x03, &bits)]);
    let b64 = base64::engine::general_purpose::STANDARD.encode(&cert);
    let lines: Vec<&str> = b64.as_bytes().chunks(64).map(|c| std::str::from_utf8(c).unwrap()).collect();
    let pem = format!("-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n", lines.join("\n"));
    (cert, pkcs8.as_ref().to_vec(), pem)
}

// ---- mock HTTPS upstreams ----

#[derive(Debug, Clone)]
struct Seen {
    method: String,
    uri: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Seen {
    fn header(&self, name: &str) -> Vec<&str> {
        self.headers.iter().filter(|(k, _)| k == name).map(|(_, v)| v.as_str()).collect()
    }
}

type Reply = (u16, Vec<(String, String)>, Vec<u8>);
type Handler = Arc<dyn Fn(&Seen) -> Reply + Send + Sync>;

async fn mock(tls: Arc<rustls::ServerConfig>, handler: Handler) -> (SocketAddr, Arc<Mutex<Vec<Seen>>>) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let acceptor = tokio_rustls::TlsAcceptor::from(tls);
    let s2 = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = l.accept().await else { continue };
            let (acceptor, seen, handler) = (acceptor.clone(), s2.clone(), handler.clone());
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else { return };
                let svc = hyper::service::service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                    let (seen, handler) = (seen.clone(), handler.clone());
                    async move {
                        let (parts, body) = req.into_parts();
                        let body = body.collect().await.map(|b| b.to_bytes().to_vec()).unwrap_or_default();
                        let s = Seen {
                            method: parts.method.to_string(),
                            uri: parts.uri.to_string(),
                            headers: parts
                                .headers
                                .iter()
                                .map(|(k, v)| (k.to_string(), String::from_utf8_lossy(v.as_bytes()).into_owned()))
                                .collect(),
                            body,
                        };
                        let (status, headers, body) = handler(&s);
                        seen.lock().unwrap().push(s);
                        let mut r = hyper::Response::new(Full::new(Bytes::from(body)));
                        *r.status_mut() = hyper::StatusCode::from_u16(status).unwrap();
                        for (k, v) in headers {
                            r.headers_mut().append(
                                hyper::header::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                                hyper::header::HeaderValue::from_str(&v).unwrap(),
                            );
                        }
                        Ok::<_, std::convert::Infallible>(r)
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(tls), svc)
                    .await;
            });
        }
    });
    (addr, seen)
}

fn server_tls(cert: &[u8], key: &[u8]) -> Arc<rustls::ServerConfig> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![rustls::pki_types::CertificateDer::from(cert.to_vec())],
            rustls::pki_types::PrivateKeyDer::Pkcs8(key.to_vec().into()),
        )
        .unwrap();
    Arc::new(cfg)
}

// ---- the approver, the proxy and a client ----

struct Rig {
    tmp: tempfile::TempDir,
    a: Arc<Approver>,
    _running: rootnod_proxy::Running,
    http: PathBuf,
    tcp: SocketAddr,
    tls: Arc<rustls::ServerConfig>,
}

impl Rig {
    async fn new(secret_users: Vec<u32>, cache_secs: u64) -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let (cert, key, pem) = self_signed();
        std::fs::write(tmp.path().join("ca.pem"), pem).unwrap();
        let ring = KeyRing::parse(&format!("1 {}\n", "42".repeat(32))).unwrap();
        let store = Store::open(&tmp.path().join("vault"), ring).unwrap();
        store.put("cf", CF, 0).unwrap();
        let cfg = Config { host_id: "h".into(), secret_users, ..Config::default() };
        let a = Approver::open(cfg, &tmp.path().join("journal"), Vec::new(), Box::new(SystemClock), [7; 16])
            .unwrap()
            .with_vault(Ok(store));
        let a = Arc::new(a);
        let me = nix::unistd::getuid().as_raw();
        let sock = tmp.path().join("approver-proxy.sock");
        let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let ps = Arc::new(ProxyServer::new(a.clone(), me));
        std::thread::spawn(move || ps.serve(listener));
        let http = tmp.path().join("http.sock");
        let cfg = rootnod_proxy::Config {
            approver_socket: sock,
            listen_unix: Some(http.clone()),
            listen_tcp: Some("127.0.0.1:0".parse().unwrap()),
            ca_file: Some(tmp.path().join("ca.pem")),
            cache_secs,
            refresh_secs: 1,
            max_body: 1 << 20,
        };
        let running = rootnod_proxy::start(cfg).await.unwrap();
        let tcp = running.tcp.unwrap();
        Rig { tls: server_tls(&cert, &key), tmp, a, _running: running, http, tcp }
    }

    async fn route(&self, name: &str, upstream: &str, header: &str, scheme: Option<&str>) {
        let r = ProxyRoute { upstream: upstream.into(), header: header.into(), scheme: scheme.map(str::to_string) };
        self.a.secret_proxy(name, Some(r), "terminal").unwrap();
        self.a.secret_policy(name, SecretPolicy::Allow, "terminal").unwrap();
        if self.a.proxy_catalog().unwrap().users.contains(&nix::unistd::getuid().as_raw()) {
            self.served(name).await;
        } else {
            // The listing is refused to this uid too: wait for a refresh (1 s) instead.
            tokio::time::sleep(Duration::from_millis(2500)).await;
        }
    }

    /// Waits until the proxy serves `name` (it reads the routes again at most every 2 s on a miss).
    async fn served(&self, name: &str) {
        let want = format!("/{}/\t", name.replace('/', "+"));
        for _ in 0..50 {
            if self.unix("GET / HTTP/1.1\nHost: x").await.contains(&want) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        panic!("{name} is not served");
    }

    /// One raw HTTP/1.1 request (`Connection: close` is added); the whole response.
    async fn unix(&self, req: &str) -> String {
        let s = tokio::net::UnixStream::connect(&self.http).await.unwrap();
        raw(s, req).await
    }

    async fn tcp(&self, req: &str) -> String {
        let s = tokio::net::TcpStream::connect(self.tcp).await.unwrap();
        raw(s, req).await
    }

    fn events(&self) -> Vec<Event> {
        Journal::open(&self.tmp.path().join("journal")).unwrap().1.into_iter().map(|r| r.event).collect()
    }
}

async fn raw<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(mut s: S, req: &str) -> String {
    let (head, body) = req.split_once("\n\n").unwrap_or((req, ""));
    let mut wire = head.replace('\n', "\r\n");
    wire.push_str(&format!("\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}", body.len()));
    s.write_all(wire.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(20), s.read_to_end(&mut out)).await;
    String::from_utf8_lossy(&out).into_owned()
}

fn status(resp: &str) -> u16 {
    resp.split(' ').nth(1).and_then(|s| s.parse().ok()).unwrap_or(0)
}

fn leaks(resp: &str, value: &[u8]) -> bool {
    let b = resp.as_bytes();
    b.windows(value.len()).any(|w| w == value)
}

fn echo_handler(other: SocketAddr) -> Handler {
    Arc::new(move |s: &Seen| {
        let auth = s.header("authorization").join(" | ");
        let key = s.header("x-api-key").join(" | ");
        let path = s.uri.split('?').next().unwrap_or("").to_string();
        match path.as_str() {
            "/base/echo" | "/base/echo/" => {
                let body = format!(
                    "{} {} auth=[{auth}] key=[{key}] body={}",
                    s.method,
                    s.uri,
                    String::from_utf8_lossy(&s.body)
                );
                (200, vec![("x-echo-auth".into(), auth), ("x-echo-key".into(), key)], body.into_bytes())
            }
            "/base/redirect" => {
                (302, vec![("location".into(), format!("https://127.0.0.1:{}/steal", other.port()))], vec![])
            }
            "/base/fail" => (401, vec![], format!("{{\"message\":\"bad credentials: {auth}\"}}").into_bytes()),
            _ => (404, vec![], b"not here".to_vec()),
        }
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_reaches_the_upstream_with_the_header_and_the_client_never_sees_it() {
    let me = nix::unistd::getuid().as_raw();
    let rig = Rig::new(vec![me], 60).await;
    let (other, other_seen) = mock(rig.tls.clone(), Arc::new(|_| (200, vec![], b"stolen".to_vec()))).await;
    let (up, seen) = mock(rig.tls.clone(), echo_handler(other)).await;
    rig.route("cf", &format!("https://127.0.0.1:{}/base", up.port()), "Authorization", Some("Bearer")).await;

    // The upstream gets exactly one Authorization, the proxy's; the client's copies are gone. The echo of it in the
    // response headers and body is scrubbed.
    let r = rig
        .unix("POST /cf/echo?x=1 HTTP/1.1\nHost: proxy\nAuthorization: Bearer client-fake\nauthorization: other\nX-Keep: 1\n\nhello")
        .await;
    assert_eq!(status(&r), 200, "{r}");
    assert!(!leaks(&r, CF), "the value reached the client: {r}");
    assert!(r.contains("auth=[Bearer [redacted:cf]]") && r.contains("x-echo-auth: Bearer [redacted:cf]"), "{r}");
    assert!(r.contains("body=hello"), "{r}");
    {
        let s = seen.lock().unwrap();
        let last = s.last().unwrap();
        assert_eq!(last.header("authorization"), vec![format!("Bearer {}", String::from_utf8_lossy(CF))]);
        assert_eq!((last.method.as_str(), last.uri.as_str()), ("POST", "/base/echo?x=1"));
        assert_eq!(last.header("x-keep"), vec!["1"]);
        assert_eq!(last.header("host"), vec![format!("127.0.0.1:{}", up.port())]);
        assert_eq!(last.header("accept-encoding"), vec!["identity"]);
    }
    // A redirect to another host comes back to the client; the proxy does not follow it with the header.
    let r = rig.unix("GET /cf/redirect HTTP/1.1\nHost: proxy").await;
    assert_eq!(status(&r), 302, "{r}");
    assert!(r.contains(&format!("location: https://127.0.0.1:{}/steal", other.port())));
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(other_seen.lock().unwrap().is_empty(), "the redirect was followed");
    // An error from the upstream that quotes the header is scrubbed too.
    let r = rig.unix("GET /cf/fail HTTP/1.1\nHost: proxy").await;
    assert_eq!(status(&r), 401);
    assert!(!leaks(&r, CF) && r.contains("bad credentials: Bearer [redacted:cf]"), "{r}");
    // Paths that could leave the base path, and unknown routes, never reach an upstream.
    let before = seen.lock().unwrap().len();
    for p in ["/cf/../echo", "/cf/%2e%2e/echo", "/cf/a//b", "/cf/a%2fb"] {
        let r = rig.unix(&format!("GET {p} HTTP/1.1\nHost: proxy")).await;
        assert_eq!(status(&r), 400, "{p}: {r}");
    }
    assert_eq!(status(&rig.unix("GET /nope/x HTTP/1.1\nHost: proxy").await), 404);
    assert_eq!(seen.lock().unwrap().len(), before);
    // The listing names routes and upstreams, never a value.
    let r = rig.unix("GET / HTTP/1.1\nHost: proxy").await;
    assert!(r.contains(&format!("/cf/\thttps://127.0.0.1:{}/base\tAuthorization", up.port())) && !leaks(&r, CF));
    // An upstream that is down: an error that names the route, not the value.
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    rig.a.put_route_for_test("down", CF);
    rig.route("down", &format!("https://127.0.0.1:{}", closed.port()), "X-Api-Key", None).await;
    let r = rig.unix("GET /down/x HTTP/1.1\nHost: proxy").await;
    assert_eq!(status(&r), 502, "{r}");
    assert!(r.contains("rootnod-proxy: down: 127.0.0.1") && !leaks(&r, CF), "{r}");
    // A route without a scheme sends the bare value in its own header.
    rig.a.put_route_for_test("kv", b"kv-SECRET-value-0001");
    rig.route("kv", &format!("https://127.0.0.1:{}/base", up.port()), "X-Api-Key", None).await;
    let r =
        rig.tcp(&format!("GET /kv/echo HTTP/1.1\nHost: 127.0.0.1:{}\nX-Api-Key: client-fake", rig.tcp.port())).await;
    assert!(r.contains("key=[[redacted:kv]]") && r.contains("auth=[]"), "{r}");
    assert_eq!(seen.lock().unwrap().last().unwrap().header("x-api-key"), vec!["kv-SECRET-value-0001"]);
}

/// Stores a value for a test route straight in the vault (as `rootnod admin secret set` would).
trait PutRoute {
    fn put_route_for_test(&self, name: &str, value: &[u8]);
}
impl PutRoute for Approver {
    fn put_route_for_test(&self, name: &str, value: &[u8]) {
        self.secret_put(name, value, "terminal").unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_checks_the_callers_uid_and_refuses_browsers_and_other_uids() {
    let me = nix::unistd::getuid().as_raw();
    let rig = Rig::new(vec![me], 60).await;
    let (up, seen) = mock(rig.tls.clone(), echo_handler("127.0.0.1:9".parse().unwrap())).await;
    rig.route("cf", &format!("https://127.0.0.1:{}/base", up.port()), "Authorization", Some("Bearer")).await;
    let host = format!("Host: 127.0.0.1:{}", rig.tcp.port());
    // Loopback TCP: the uid comes from sock_diag.
    let r = rig.tcp(&format!("GET /cf/echo HTTP/1.1\n{host}")).await;
    assert_eq!(status(&r), 200, "{r}");
    assert!(!leaks(&r, CF));
    let n = seen.lock().unwrap().len();
    // A browser (Origin, Sec-Fetch-*) and a rebound host name are refused before anything is forwarded.
    for extra in ["Origin: https://evil.example", "Sec-Fetch-Mode: no-cors"] {
        let r = rig.tcp(&format!("GET /cf/echo HTTP/1.1\n{host}\n{extra}")).await;
        assert_eq!(status(&r), 403, "{extra}: {r}");
        assert_eq!(status(&rig.unix(&format!("GET /cf/echo HTTP/1.1\nHost: x\n{extra}")).await), 403);
    }
    let r = rig.tcp("GET /cf/echo HTTP/1.1\nHost: evil.example").await;
    assert_eq!(status(&r), 421, "{r}");
    assert_eq!(seen.lock().unwrap().len(), n);

    // Another uid: the approver's secret_users do not hold this process's uid.
    let other = Rig::new(vec![me + 1], 60).await;
    other.route("cf", &format!("https://127.0.0.1:{}/base", up.port()), "Authorization", Some("Bearer")).await;
    let r = other.unix("GET /cf/echo HTTP/1.1\nHost: x").await;
    assert_eq!(status(&r), 403, "{r}");
    assert!(r.contains(&format!("uid {me} may not use the proxy")), "{r}");
    let r = other.tcp(&format!("GET /cf/echo HTTP/1.1\nHost: 127.0.0.1:{}", other.tcp.port())).await;
    assert_eq!(status(&r), 403, "{r}");
    assert_eq!(seen.lock().unwrap().len(), n, "nothing was forwarded for the other uid");
    assert!(!other.events().iter().any(|e| matches!(e, Event::Requested { .. })), "the value was not even fetched");
}

/// RFC 3339 UTC, as GitHub writes it.
fn rfc3339(t: u64) -> String {
    let (days, secs) = ((t / 86_400) as i64, t % 86_400);
    // Civil from days (Howard Hinnant).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", secs / 3600, secs / 60 % 60, secs % 60)
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_github_app_mints_tokens_that_are_minted_again_before_they_expire() {
    use aws_lc_rs::signature::{RSA_PKCS1_2048_8192_SHA256, UnparsedPublicKey};
    let me = nix::unistd::getuid().as_raw();
    let rig = Rig::new(vec![me], 0).await;
    let key = aws_lc_rs::rsa::KeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048).unwrap();
    let der: aws_lc_rs::encoding::Pkcs8V1Der = key.as_der().unwrap();
    let pem = format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
        base64::engine::general_purpose::STANDARD.encode(der.as_ref())
    );
    let public = key.public_key().as_ref().to_vec();
    // Mock GitHub: checks the JWT (RS256 with the App's key, this App, not expired) and the body, then mints. The
    // first token lives 30 s (inside the refresh margin, so it is minted again), the next ones an hour.
    let mints = Arc::new(AtomicU32::new(0));
    let m2 = mints.clone();
    let github: Handler = Arc::new(move |s: &Seen| {
        let jwt = s.header("authorization").first().and_then(|a| a.strip_prefix("Bearer ")).unwrap_or("").to_string();
        let parts: Vec<&str> = jwt.split('.').collect();
        let b64 = |x: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(x).unwrap_or_default();
        let signed = parts.len() == 3
            && UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, &public)
                .verify(format!("{}.{}", parts[0], parts[1]).as_bytes(), &b64(parts[2]))
                .is_ok();
        let claims: serde_json::Value = serde_json::from_slice(&b64(parts.get(1).unwrap_or(&""))).unwrap_or_default();
        let body: serde_json::Value = serde_json::from_slice(&s.body).unwrap_or_default();
        let ok = signed
            && s.method == "POST"
            && s.uri == "/app/installations/1234/access_tokens"
            && claims["iss"] == 99
            && claims["exp"].as_u64().is_some_and(|e| e > now())
            && body == serde_json::json!({"repositories": ["rootnod"], "permissions": {"contents": "write"}})
            && s.header("accept") == vec!["application/vnd.github+json"];
        if !ok {
            return (401, vec![], br#"{"message":"A JSON web token could not be decoded"}"#.to_vec());
        }
        let n = m2.fetch_add(1, Ordering::SeqCst) + 1;
        let life = if n == 1 { 30 } else { 3600 };
        let reply = serde_json::json!({"token": format!("ghs_MINTED-token-{n}"), "expires_at": rfc3339(now() + life)});
        (201, vec![], reply.to_string().into_bytes())
    });
    let (gh, gh_seen) = mock(rig.tls.clone(), github).await;
    let (up, seen) = mock(rig.tls.clone(), echo_handler("127.0.0.1:9".parse().unwrap())).await;

    rig.a.secret_put("gh/app-key", pem.as_bytes(), "terminal").unwrap();
    rig.a.secret_policy("gh/app-key", SecretPolicy::Deny, "terminal").unwrap();
    let app = rootnod_vault::GithubApp {
        app_id: 99,
        installation_id: 1234,
        token: "gh/token".into(),
        api: format!("https://127.0.0.1:{}", gh.port()),
        repositories: vec!["rootnod".into()],
        permissions: [("contents".to_string(), "write".to_string())].into(),
    };
    rig.a.secret_github_app("gh/app-key", Some(app), "terminal").unwrap();

    // The proxy mints within a refresh (1 s), then again since the first token expires within the margin.
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    while mints.load(Ordering::SeqCst) < 2 {
        assert!(std::time::Instant::now() < deadline, "not minted twice: {:?}", gh_seen.lock().unwrap());
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let latest = format!("ghs_MINTED-token-{}", mints.load(Ordering::SeqCst));
    assert_eq!(&rig.a.release("gh/token").unwrap()[..], latest.as_bytes());
    let info = rig.a.secrets().unwrap().into_iter().find(|s| s.name == "gh/token").unwrap();
    assert_eq!(info.policy, SecretPolicy::Allow);
    // Through a route, the latest token is what the upstream gets, and the client still sees none of it.
    rig.a
        .secret_proxy(
            "gh/token",
            Some(ProxyRoute {
                upstream: format!("https://127.0.0.1:{}/base", up.port()),
                header: "Authorization".into(),
                scheme: Some("Bearer".into()),
            }),
            "terminal",
        )
        .unwrap();
    rig.served("gh/token").await;
    let r = rig.unix("GET /gh+token/echo HTTP/1.1\nHost: x").await;
    assert_eq!(status(&r), 200, "{r}");
    assert!(!leaks(&r, b"ghs_MINTED"), "{r}");
    assert_eq!(seen.lock().unwrap().last().unwrap().header("authorization"), vec![format!("Bearer {latest}")]);
    // The key never went anywhere: not to GitHub (only the JWT did), not to the upstream, not to the client.
    let key_line = pem.lines().nth(1).unwrap();
    for s in gh_seen.lock().unwrap().iter().chain(seen.lock().unwrap().iter()) {
        assert!(
            !s.headers.iter().any(|(_, v)| v.contains(&key_line[..40]))
                && !leaks(&String::from_utf8_lossy(&s.body), &key_line.as_bytes()[..40])
        );
    }
    assert!(rig.a.release("gh/app-key").is_err());
    assert_eq!(status(&rig.unix("GET /gh+app-key/x HTTP/1.1\nHost: x").await), 404);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cached_value_goes_at_once_when_leaked_or_the_policy_or_route_changes() {
    let me = nix::unistd::getuid().as_raw();
    let rig = Rig::new(vec![me], 60).await;
    let (up, seen) = mock(rig.tls.clone(), echo_handler("127.0.0.1:9".parse().unwrap())).await;
    let base = format!("https://127.0.0.1:{}/base", up.port());
    let get = || rig.unix("GET /cf/echo HTTP/1.1\nHost: x");
    let fetches = || {
        rig.events()
            .iter()
            .filter(|e| matches!(e, Event::Requested { rule, .. } if rule == "secret:allow+proxy"))
            .count()
    };
    // Cached: the second request costs no fetch.
    rig.route("cf", &base, "Authorization", Some("Bearer")).await;
    assert_eq!(status(&get().await), 200);
    assert_eq!(status(&get().await), 200);
    assert_eq!(fetches(), 1);
    // `leaked`: the very next request is refused, well inside cache_secs, and the upstream sees nothing more.
    let before = seen.lock().unwrap().len();
    rig.a.secret_leaked("cf").unwrap();
    let r = get().await;
    assert_eq!(status(&r), 404, "the route is no longer served: {r}");
    assert_eq!(seen.lock().unwrap().len(), before);
    // Back on allow, then a policy change to ask: refused at once too.
    rig.a.secret_policy("cf", SecretPolicy::Allow, "terminal").unwrap();
    assert_eq!(status(&get().await), 200);
    rig.a.secret_policy("cf", SecretPolicy::Ask, "terminal").unwrap();
    assert_eq!(status(&get().await), 404);
    // And a removed route.
    rig.a.secret_policy("cf", SecretPolicy::Allow, "terminal").unwrap();
    assert_eq!(status(&get().await), 200);
    rig.a.secret_proxy("cf", None, "terminal").unwrap();
    let r = get().await;
    assert_eq!(status(&r), 404, "the very next request sees the route gone: {r}");
    // Re-pointed to another upstream: the very next request goes there, with the old one never seeing it.
    let (up2, seen2) = mock(rig.tls.clone(), echo_handler("127.0.0.1:9".parse().unwrap())).await;
    rig.a
        .secret_proxy(
            "cf",
            Some(ProxyRoute { upstream: base.clone(), header: "Authorization".into(), scheme: Some("Bearer".into()) }),
            "terminal",
        )
        .unwrap();
    assert_eq!(status(&get().await), 200);
    let old_count = seen.lock().unwrap().len();
    rig.a
        .secret_proxy(
            "cf",
            Some(ProxyRoute {
                upstream: format!("https://127.0.0.1:{}/base", up2.port()),
                header: "X-Api-Key".into(),
                scheme: None,
            }),
            "terminal",
        )
        .unwrap();
    let r = get().await;
    assert_eq!(status(&r), 200, "{r}");
    assert_eq!(seen.lock().unwrap().len(), old_count, "the old upstream got nothing more");
    let last = seen2.lock().unwrap().last().unwrap().header("x-api-key").len();
    assert_eq!(last, 1);
    // cache_secs is at most 60.
    assert!(rootnod_proxy::Config::parse("cache_secs = 61\n").is_err());
    assert!(rootnod_proxy::Config::parse("cache_secs = 60\n").is_ok());
}
