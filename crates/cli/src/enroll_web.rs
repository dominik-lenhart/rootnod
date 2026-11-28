//! Root's enrolment page (P2-05, ADR-0003 amendment). `rootnod admin enroll` runs this server, as root, only for the
//! length of one enrolment, on a root-only unix socket that `tailscale serve` exposes on the enrolment port. The hub is
//! not involved, so a compromised hub can neither substitute the key nor the fingerprint the device shows.
//!
//! A deliberately small HTTP/1.1 server: one request per connection (`Connection: close`), bounded head and body,
//! read timeouts, no chunked bodies. Routes:
//! - `GET /` (the page), `/enroll.js`, `/shared.js`, `/app.css`, `/icon.svg`, `/inter.woff2`, all embedded at build time;
//! - `POST /api/begin {token}` → the approver's `enroll-begin`;
//! - `POST /api/finish {nonce, client_data_json, attestation_object, assertion?}` → the approver's `enroll-finish`.
//!
//! POSTs need the exact enrolment `Origin`, `Sec-Fetch-Site: same-origin` and a JSON content type. The approver checks
//! everything that matters (token, challenge, origin, vouching); this server only relays to the root-only admin socket.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::admin;

pub const MAX_HEAD: usize = 16 * 1024;
pub const MAX_BODY: usize = 64 * 1024;
pub const MAX_CONNECTIONS: usize = 8;
/// Per read or write; [`DEADLINE`] bounds the whole connection, so a client trickling bytes cannot hold a slot.
const TIMEOUT: Duration = Duration::from_secs(5);
const DEADLINE: Duration = Duration::from_secs(15);

const CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; \
                   object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

macro_rules! asset {
    ($name:literal, $type:literal) => {
        (concat!("/", $name), $type, include_bytes!(concat!(env!("OUT_DIR"), "/web/", $name)) as &[u8])
    };
}

static ASSETS: &[(&str, &str, &[u8])] = &[
    asset!("enroll.html", "text/html; charset=utf-8"),
    asset!("enroll.js", "text/javascript; charset=utf-8"),
    asset!("shared.js", "text/javascript; charset=utf-8"),
    asset!("app.css", "text/css; charset=utf-8"),
    asset!("icon.svg", "image/svg+xml"),
    asset!("inter.woff2", "font/woff2"),
];

/// Whether the enrolment page is embedded (a build without `web/dist` has none).
pub const PAGE_BUILT: bool = matches!(env!("ROOTNOD_ENROLL_PAGE_BUILT").as_bytes(), b"1");

#[derive(Debug)]
pub enum Listener {
    Unix(UnixListener),
    /// For tests only (the browser tests need TCP); production uses the unix socket.
    Tcp(TcpListener),
}

#[derive(Debug)]
pub struct EnrollWeb {
    pub admin_socket: PathBuf,
    /// The enrolment origin, exactly as the approver has it (`enroll_origin`).
    pub origin: String,
    active: AtomicUsize,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Begin {
    token: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Assertion {
    credential_id: String,
    client_data_json: String,
    authenticator_data: String,
    signature: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Finish {
    nonce: String,
    client_data_json: String,
    attestation_object: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    assertion: Option<Assertion>,
}

/// One parsed request.
#[derive(Debug, Default)]
pub struct Request {
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Request {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }
}

fn b64url_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_BODY && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Reads and parses one request. `None` on anything malformed, oversized or slow.
pub fn read_request(stream: &mut (impl Read + ?Sized)) -> Option<Request> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 2048];
    let head_end = loop {
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            if p > MAX_HEAD {
                return None;
            }
            break p;
        }
        if buf.len() > MAX_HEAD {
            return None;
        }
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = std::str::from_utf8(&buf[..head_end]).ok()?;
    let mut lines = head.split("\r\n");
    let mut first = lines.next()?.split(' ');
    let (method, path, version) = (first.next()?, first.next()?, first.next()?);
    if first.next().is_some() || !version.starts_with("HTTP/1.") {
        return None;
    }
    let mut headers = Vec::new();
    for l in lines {
        let (k, v) = l.split_once(':')?;
        headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
    }
    let mut req = Request { method: method.into(), path: path.into(), headers, body: Vec::new() };
    if req.header("transfer-encoding").is_some() {
        return None;
    }
    let len: usize = match req.header("content-length") {
        Some(v) => v.parse().ok()?,
        None => 0,
    };
    if len > MAX_BODY {
        return None;
    }
    let mut body = buf[head_end + 4..].to_vec();
    if body.len() > len {
        return None;
    }
    while body.len() < len {
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        body.extend_from_slice(&chunk[..n]);
        if body.len() > len {
            return None;
        }
    }
    req.body = body;
    Some(req)
}

fn respond(status: u16, ctype: &str, body: &[u8]) -> Vec<u8> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        415 => "Unsupported Media Type",
        _ => "Bad Gateway",
    };
    let mut out = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nContent-Security-Policy: {CSP}\r\n\
         Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\n\
         Cross-Origin-Opener-Policy: same-origin\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}

fn json_response(status: u16, v: &Value) -> Vec<u8> {
    respond(status, "application/json", v.to_string().as_bytes())
}

fn error(status: u16, msg: &str) -> Vec<u8> {
    json_response(status, &json!({ "error": msg }))
}

/// Fails every read once the connection's deadline has passed.
struct Deadline<'a> {
    inner: &'a mut dyn ReadWrite,
    until: std::time::Instant,
}

impl Read for Deadline<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if std::time::Instant::now() >= self.until {
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        self.inner.read(buf)
    }
}

impl EnrollWeb {
    pub fn new(admin_socket: PathBuf, origin: String) -> Self {
        EnrollWeb { admin_socket, origin, active: AtomicUsize::new(0) }
    }

    /// Serves until the listener fails. Each connection gets its own thread, at most [`MAX_CONNECTIONS`] at once.
    pub fn serve(self: Arc<Self>, listener: Listener) {
        loop {
            let stream: Box<dyn ReadWrite> = match &listener {
                Listener::Unix(l) => match l.accept() {
                    Ok((s, _))
                        if s.set_read_timeout(Some(TIMEOUT)).is_ok() && s.set_write_timeout(Some(TIMEOUT)).is_ok() =>
                    {
                        Box::new(s)
                    }
                    Ok(_) => continue,
                    Err(_) => return,
                },
                Listener::Tcp(l) => match l.accept() {
                    Ok((s, _))
                        if s.set_read_timeout(Some(TIMEOUT)).is_ok() && s.set_write_timeout(Some(TIMEOUT)).is_ok() =>
                    {
                        Box::new(s)
                    }
                    Ok(_) => continue,
                    Err(_) => return,
                },
            };
            if self.active.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
                self.active.fetch_sub(1, Ordering::SeqCst);
                continue;
            }
            let me = self.clone();
            let spawned = std::thread::Builder::new().name("enroll-web".into()).spawn(move || {
                let mut stream = stream;
                me.handle(&mut stream);
                me.active.fetch_sub(1, Ordering::SeqCst);
            });
            if spawned.is_err() {
                self.active.fetch_sub(1, Ordering::SeqCst);
            }
        }
    }

    fn handle(&self, stream: &mut dyn ReadWrite) {
        let mut timed = Deadline { inner: &mut *stream, until: std::time::Instant::now() + DEADLINE };
        let reply = match read_request(&mut timed) {
            Some(req) => self.answer(&req),
            None => error(400, "bad request"),
        };
        let _ = stream.write_all(&reply);
        let _ = stream.flush();
    }

    /// The response bytes for one request (public for tests).
    pub fn answer(&self, req: &Request) -> Vec<u8> {
        let path = req.path.split('?').next().unwrap_or_default();
        match (req.method.as_str(), path) {
            ("GET", _) => {
                if !PAGE_BUILT {
                    return error(404, "the enrolment page was not built into this binary");
                }
                let name = if path == "/" { "/enroll.html" } else { path };
                match ASSETS.iter().find(|(n, _, _)| *n == name) {
                    Some((_, t, b)) => respond(200, t, b),
                    None => error(404, "not found"),
                }
            }
            ("POST", "/api/begin" | "/api/finish") => {
                if let Some(e) = self.guard(req) {
                    return e;
                }
                if path == "/api/begin" { self.begin(&req.body) } else { self.finish(&req.body) }
            }
            ("POST", _) => error(404, "not found"),
            _ => error(405, "method not allowed"),
        }
    }

    fn guard(&self, req: &Request) -> Option<Vec<u8>> {
        if req.header("origin") != Some(self.origin.as_str()) {
            return Some(error(403, "cross-origin request"));
        }
        if req.header("sec-fetch-site") != Some("same-origin") {
            return Some(error(403, "cross-site request"));
        }
        let ct = req.header("content-type").unwrap_or_default();
        if !(ct == "application/json" || ct.starts_with("application/json;")) {
            return Some(error(415, "expected application/json"));
        }
        None
    }

    fn admin(&self, line: &str) -> Result<String, Vec<u8>> {
        match admin::call(&self.admin_socket, line) {
            Ok(mut lines) => match lines.pop() {
                Some(l) if l == "OK" => lines.pop().ok_or_else(|| error(502, "no answer")),
                Some(l) => Err(error(409, l.strip_prefix("ERR ").unwrap_or("refused"))),
                None => Err(error(502, "no answer")),
            },
            Err(_) => Err(error(502, "rootnod is not answering")),
        }
    }

    fn begin(&self, body: &[u8]) -> Vec<u8> {
        let Ok(b) = serde_json::from_slice::<Begin>(body) else { return error(400, "bad body") };
        if b.token.len() != 32 || !b.token.bytes().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()) {
            return error(400, "bad token");
        }
        let line = match self.admin(&format!("enroll-begin {}", b.token)) {
            Ok(l) => l,
            Err(e) => return e,
        };
        match line.strip_prefix("BEGIN ").and_then(|j| serde_json::from_str::<Value>(j).ok()) {
            Some(v) => json_response(200, &v),
            None => error(502, "unexpected answer"),
        }
    }

    fn finish(&self, body: &[u8]) -> Vec<u8> {
        let Ok(f) = serde_json::from_slice::<Finish>(body) else { return error(400, "bad body") };
        let mut fields = vec![&f.nonce, &f.client_data_json, &f.attestation_object];
        if let Some(a) = &f.assertion {
            fields.extend([&a.credential_id, &a.client_data_json, &a.authenticator_data, &a.signature]);
        }
        if !fields.iter().all(|s| b64url_ok(s)) {
            return error(400, "bad encoding");
        }
        let Ok(line) = serde_json::to_string(&f) else { return error(400, "bad body") };
        let line = match self.admin(&format!("enroll-finish {line}")) {
            Ok(l) => l,
            Err(e) => return e,
        };
        match line.strip_prefix("FINGERPRINT ") {
            Some(fp) => json_response(200, &json!({ "fingerprint": fp })),
            None => error(502, "unexpected answer"),
        }
    }
}

/// A connection of either kind.
pub trait ReadWrite: Read + Write + Send {}
impl<T: Read + Write + Send> ReadWrite for T {}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn parse(s: &str) -> Option<Request> {
        read_request(&mut s.as_bytes())
    }

    #[test]
    fn a_connection_past_its_deadline_reads_nothing() {
        let mut s = std::os::unix::net::UnixStream::pair().unwrap().0;
        let past = std::time::Instant::now().checked_sub(Duration::from_secs(1)).unwrap();
        let mut d = Deadline { inner: &mut s, until: past };
        assert_eq!(d.read(&mut [0u8; 8]).unwrap_err().kind(), std::io::ErrorKind::TimedOut);
        assert!(read_request(&mut d).is_none());
    }

    #[test]
    fn requests_are_bounded_and_strict() {
        let r = parse("POST /api/begin HTTP/1.1\r\nContent-Length: 2\r\nOrigin: x\r\n\r\n{}").unwrap();
        assert_eq!((r.method.as_str(), r.path.as_str(), r.body.as_slice()), ("POST", "/api/begin", b"{}".as_slice()));
        assert_eq!(r.header("origin"), Some("x"));
        assert!(parse("GET / HTTP/1.1\r\n\r\n").is_some());
        // Malformed, chunked, oversized, a body longer than declared, a truncated body.
        assert!(parse("GET /\r\n\r\n").is_none());
        assert!(parse("GET / HTTP/1.1 x\r\n\r\n").is_none());
        assert!(parse("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n").is_none());
        assert!(parse(&format!("POST / HTTP/1.1\r\nContent-Length: {}\r\n\r\n", MAX_BODY + 1)).is_none());
        assert!(parse("POST / HTTP/1.1\r\nContent-Length: 1\r\n\r\n{}").is_none());
        assert!(parse("POST / HTTP/1.1\r\nContent-Length: 5\r\n\r\n{}").is_none());
        assert!(parse(&format!("GET / HTTP/1.1\r\nX: {}\r\n\r\n", "a".repeat(MAX_HEAD))).is_none());
        assert!(parse("GET / HTTP/1.1\r\nno colon\r\n\r\n").is_none());
    }

    #[test]
    fn posts_need_the_exact_origin_and_json() {
        let w = EnrollWeb::new("/nonexistent".into(), "https://h:8443".into());
        let req = |h: &[(&str, &str)]| Request {
            method: "POST".into(),
            path: "/api/begin".into(),
            headers: h.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
            body: br#"{"token":"00112233445566778899aabbccddeeff"}"#.to_vec(),
        };
        let status = |b: Vec<u8>| String::from_utf8_lossy(&b[9..12]).into_owned();
        let ok =
            [("origin", "https://h:8443"), ("sec-fetch-site", "same-origin"), ("content-type", "application/json")];
        assert_eq!(status(w.answer(&req(&ok[1..]))), "403");
        assert_eq!(status(w.answer(&req(&[("origin", "https://h"), ok[1], ok[2]]))), "403");
        assert_eq!(status(w.answer(&req(&[ok[0], ("sec-fetch-site", "cross-site"), ok[2]]))), "403");
        assert_eq!(status(w.answer(&req(&[ok[0], ok[1], ("content-type", "text/plain")]))), "415");
        // Passes the guard; the approver is not there.
        assert_eq!(status(w.answer(&req(&ok))), "502");
        let mut bad = req(&ok);
        bad.body = br#"{"token":"00112233445566778899aabbccddeeff","x":1}"#.to_vec();
        assert_eq!(status(w.answer(&bad)), "400");
        bad.body = br#"{"token":"0011 2233445566778899aabbccddeeff"}"#.to_vec();
        assert_eq!(status(w.answer(&bad)), "400");
        let mut get = req(&[]);
        get.method = "DELETE".into();
        assert_eq!(status(w.answer(&get)), "405");
    }
}
