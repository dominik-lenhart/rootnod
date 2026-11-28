//! rootnod-proxy (P7-07, P7-08, ADR-0015): lets an agent use an `allow` secret without ever holding it.
//!
//! A client sends `METHOD /<route>/<path>` (the route is the secret's name, `/` written as `+`) over the Unix socket
//! or loopback TCP. The proxy checks the caller's uid (the kernel's: `SO_PEERCRED`, or `sock_diag` for TCP) against
//! `secret_users`, fetches the value from the approver (cached for `cache_secs`, at most 60, and only while the
//! approver's vault generation stays the same: a `leaked`, a policy, value or route change empties the cache at the
//! next request), and forwards the request to the
//! route's fixed `https` upstream with `<header>: [<scheme> ]<value>`. It never follows a redirect, strips every
//! client copy of that header, and scrubs the value from response headers and bodies. Errors name the route, never
//! the value. It runs under its own system user, never the agents' (who could read its memory).
//!
//! It also mints GitHub App installation tokens ([`github`]).
#![forbid(unsafe_code)]

pub mod approver;
pub mod forward;
pub mod github;
pub mod peer;

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::header::{CONTENT_TYPE, HeaderName, HeaderValue};
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use serde::Deserialize;
use tokio::sync::{Mutex, RwLock, Semaphore};
use zeroize::Zeroizing;

use crate::approver::{Approver, Catalog};

pub const DEFAULT_CONFIG: &str = "/etc/rootnod/proxy.toml";

/// A fetched value, when it was fetched, the approver's vault generation just before, and the route the approver
/// released it for.
type Cached = (Zeroizing<Vec<u8>>, Instant, u64, rootnod_vault::ProxyRoute);
/// The longest `cache_secs`.
pub const MAX_CACHE_SECS: u64 = 60;
const MAX_CONNECTIONS: usize = 256;
const HEADER_TIMEOUT: Duration = Duration::from_secs(10);

/// `/etc/rootnod/proxy.toml`. Every key is optional.
#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct File {
    /// The approver's proxy socket, default `/run/rootnod/proxy.sock`.
    approver_socket: Option<PathBuf>,
    /// The Unix socket clients use, default `/run/rootnod-proxy/http.sock` (0666; the uid decides).
    listen_unix: Option<PathBuf>,
    /// A loopback address for clients that cannot use a Unix socket (`127.0.0.1:8436`). Off by default.
    listen_tcp: Option<SocketAddr>,
    /// PEM roots to trust instead of the system's (a private upstream, tests).
    ca_file: Option<PathBuf>,
    /// How long a fetched value is kept in memory, default 30 s, at most 60.
    cache_secs: Option<u64>,
    /// How often the routes are read again and tokens checked, default 30 s.
    refresh_secs: Option<u64>,
    /// The largest request or response body, default 16 MiB.
    max_body: Option<usize>,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub approver_socket: PathBuf,
    pub listen_unix: Option<PathBuf>,
    pub listen_tcp: Option<SocketAddr>,
    pub ca_file: Option<PathBuf>,
    pub cache_secs: u64,
    pub refresh_secs: u64,
    pub max_body: usize,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            approver_socket: "/run/rootnod/proxy.sock".into(),
            listen_unix: Some("/run/rootnod-proxy/http.sock".into()),
            listen_tcp: None,
            ca_file: None,
            cache_secs: 30,
            refresh_secs: 30,
            max_body: 16 << 20,
        }
    }
}

impl Config {
    pub fn parse(text: &str) -> Result<Self, String> {
        let f: File = toml::from_str(text).map_err(|e| e.to_string())?;
        let d = Config::default();
        let cfg = Config {
            approver_socket: f.approver_socket.unwrap_or(d.approver_socket),
            listen_unix: f.listen_unix.or(d.listen_unix),
            listen_tcp: f.listen_tcp,
            ca_file: f.ca_file,
            cache_secs: f.cache_secs.unwrap_or(d.cache_secs),
            refresh_secs: f.refresh_secs.unwrap_or(d.refresh_secs),
            max_body: f.max_body.unwrap_or(d.max_body),
        };
        cfg.check()?;
        Ok(cfg)
    }

    pub fn load(path: &Path) -> Result<Self, String> {
        match std::fs::read_to_string(path) {
            Ok(t) => Self::parse(&t).map_err(|e| format!("{}: {e}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Config::default()),
            Err(e) => Err(format!("{}: {e}", path.display())),
        }
    }

    fn check(&self) -> Result<(), String> {
        if self.listen_tcp.is_some_and(|a| !a.ip().is_loopback()) {
            return Err("listen_tcp must be a loopback address".into());
        }
        if self.cache_secs > MAX_CACHE_SECS {
            return Err(format!("cache_secs is at most {MAX_CACHE_SECS}"));
        }
        if !(1..=3600).contains(&self.refresh_secs) {
            return Err("refresh_secs is 1 to 3600".into());
        }
        Ok(())
    }
}

/// The running proxy's shared state.
#[derive(Debug)]
pub struct Proxy {
    pub cfg: Config,
    pub approver: Approver,
    pub client: reqwest::Client,
    catalog: RwLock<Option<(Catalog, Instant)>>,
    /// Fetched values by (route, caller uid), wiped when dropped.
    values: Mutex<HashMap<(String, u32), Cached>>,
    /// The expiry of the last token minted per App key.
    pub minted: Mutex<HashMap<String, u64>>,
}

/// What [`start`] bound; the tasks stop when it is dropped.
#[derive(Debug)]
pub struct Running {
    pub tcp: Option<SocketAddr>,
    pub proxy: Arc<Proxy>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Drop for Running {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

impl Running {
    /// Waits until a task ends (they run forever unless something failed).
    pub async fn wait(mut self) {
        if let Some(t) = self.tasks.pop() {
            let _ = t.await;
        }
    }
}

/// The HTTPS client for upstreams: no redirects followed, no proxy from the environment, https only.
pub fn client(cfg: &Config) -> Result<reqwest::Client, String> {
    let mut b = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .https_only(true)
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(120));
    if let Some(ca) = &cfg.ca_file {
        let pem = std::fs::read(ca).map_err(|e| format!("{}: {e}", ca.display()))?;
        let certs = reqwest::Certificate::from_pem_bundle(&pem).map_err(|e| format!("{}: {e}", ca.display()))?;
        b = b.tls_certs_only(certs);
    }
    b.build().map_err(|e| format!("the HTTPS client: {e}"))
}

/// Binds the listeners and starts serving and refreshing. Must run inside a Tokio runtime.
pub async fn start(cfg: Config) -> Result<Running, String> {
    cfg.check()?;
    let proxy = Arc::new(Proxy {
        client: client(&cfg)?,
        approver: Approver { socket: cfg.approver_socket.clone() },
        catalog: RwLock::new(None),
        values: Mutex::new(HashMap::new()),
        minted: Mutex::new(HashMap::new()),
        cfg,
    });
    let limit = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let mut tasks = Vec::new();
    let mut tcp = None;
    if let Some(addr) = proxy.cfg.listen_tcp {
        let l = tokio::net::TcpListener::bind(addr).await.map_err(|e| format!("{addr}: {e}"))?;
        tcp = Some(l.local_addr().map_err(|e| e.to_string())?);
        tasks.push(tokio::spawn(accept_tcp(proxy.clone(), l, limit.clone())));
    }
    if let Some(path) = &proxy.cfg.listen_unix {
        let l = bind_unix(path)?;
        tasks.push(tokio::spawn(accept_unix(proxy.clone(), l, limit.clone())));
    }
    let p = proxy.clone();
    tasks.push(tokio::spawn(async move {
        loop {
            if let Ok(c) = p.catalog(true).await {
                github::refresh(&p, &c.apps).await;
            }
            tokio::time::sleep(Duration::from_secs(p.cfg.refresh_secs)).await;
        }
    }));
    Ok(Running { tcp, proxy, tasks })
}

fn bind_unix(path: &Path) -> Result<tokio::net::UnixListener, String> {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_socket() => std::fs::remove_file(path).map_err(|e| e.to_string())?,
        Ok(_) => return Err(format!("{} exists and is not a socket", path.display())),
        Err(_) => {}
    }
    let l = tokio::net::UnixListener::bind(path).map_err(|e| format!("{}: {e}", path.display()))?;
    // Every local user may connect; the uid from the kernel decides what they get.
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666)).map_err(|e| e.to_string())?;
    Ok(l)
}

async fn accept_unix(proxy: Arc<Proxy>, l: tokio::net::UnixListener, limit: Arc<Semaphore>) {
    loop {
        let Ok((s, _)) = l.accept().await else { continue };
        let Ok(permit) = limit.clone().try_acquire_owned() else { continue };
        let caller = s.peer_cred().map(|c| c.uid()).map_err(|e| format!("cannot identify the caller: {e}"));
        let p = proxy.clone();
        tokio::spawn(async move {
            p.connection(s, caller, None).await;
            drop(permit);
        });
    }
}

async fn accept_tcp(proxy: Arc<Proxy>, l: tokio::net::TcpListener, limit: Arc<Semaphore>) {
    loop {
        let Ok((s, peer)) = l.accept().await else { continue };
        let Ok(permit) = limit.clone().try_acquire_owned() else { continue };
        let p = proxy.clone();
        tokio::spawn(async move {
            let Ok(local) = s.local_addr() else { return };
            let caller = tokio::task::spawn_blocking(move || peer::tcp_peer_uid(peer, local))
                .await
                .unwrap_or_else(|e| Err(e.to_string()));
            p.connection(s, caller, Some(local)).await;
            drop(permit);
        });
    }
}

/// A plain-text reply from the proxy itself.
fn text(status: StatusCode, msg: &str) -> Response<Full<Bytes>> {
    let mut r = Response::new(Full::new(Bytes::from(format!("rootnod-proxy: {msg}\n"))));
    *r.status_mut() = status;
    r.headers_mut().insert(CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8"));
    r.headers_mut().insert(HeaderName::from_static("x-rootnod-proxy"), HeaderValue::from_static("refused"));
    r
}

/// What went wrong with an upstream request, without the URL or anything the upstream said.
pub(crate) fn error_kind(e: &reqwest::Error) -> &'static str {
    if e.is_timeout() {
        "timed out"
    } else if e.is_connect() {
        "cannot connect"
    } else if e.is_body() || e.is_decode() {
        "the body failed"
    } else {
        "the request failed"
    }
}

/// The response body, at most `max` bytes.
pub(crate) async fn read_limited(mut resp: reqwest::Response, max: usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| error_kind(&e).to_string())? {
        if out.len() + chunk.len() > max {
            return Err("the response is too large".into());
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

impl Proxy {
    async fn connection<S>(self: Arc<Self>, io: S, caller: Result<u32, String>, tcp: Option<SocketAddr>)
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let me = self.clone();
        let svc = hyper::service::service_fn(move |req| {
            let (me, caller) = (me.clone(), caller.clone());
            async move { Ok::<_, Infallible>(me.handle(req, caller, tcp).await) }
        });
        let _ = hyper::server::conn::http1::Builder::new()
            .timer(TokioTimer::new())
            .header_read_timeout(HEADER_TIMEOUT)
            .serve_connection(TokioIo::new(io), svc)
            .await;
    }

    /// The catalog, read again when older than `refresh_secs` (or when `force`d and older than 2 s).
    async fn catalog(&self, force: bool) -> Result<Catalog, String> {
        if let Some((c, at)) = &*self.catalog.read().await {
            let age = at.elapsed();
            if age < Duration::from_secs(if force { 2 } else { self.cfg.refresh_secs }) {
                return Ok(c.clone());
            }
        }
        let a = self.approver.clone();
        match tokio::task::spawn_blocking(move || a.catalog()).await.map_err(|e| e.to_string())? {
            Ok(c) => {
                // A value whose route is gone (or no longer allow: the catalog lists allow routes only) goes now; all
                // of them go when the generation moved or is unknown.
                {
                    let mut values = self.values.lock().await;
                    values
                        .retain(|(name, _), (_, _, g, r)| c.routes.get(name) == Some(&*r) && Some(*g) == c.generation);
                }
                *self.catalog.write().await = Some((c.clone(), Instant::now()));
                Ok(c)
            }
            Err(e) => {
                eprintln!("rootnod-proxy: cannot read the routes: {e}");
                Err(e)
            }
        }
    }

    /// The catalog for a request: read again at once when `generation` (just asked) is not the one it was listed under,
    /// or unknown, so a removed or re-pointed route reaches the very next request.
    async fn catalog_at(&self, generation: Option<u64>) -> Result<Catalog, String> {
        let current = match &*self.catalog.read().await {
            Some((c, at)) if generation.is_some() && c.generation == generation => {
                (at.elapsed() < Duration::from_secs(self.cfg.refresh_secs)).then(|| c.clone())
            }
            _ => None,
        };
        if let Some(c) = current {
            return Ok(c);
        }
        let a = self.approver.clone();
        let c = tokio::task::spawn_blocking(move || a.catalog()).await.map_err(|e| e.to_string())??;
        {
            let mut values = self.values.lock().await;
            values.retain(|(name, _), (_, _, g, r)| c.routes.get(name) == Some(&*r) && Some(*g) == c.generation);
        }
        *self.catalog.write().await = Some((c.clone(), Instant::now()));
        Ok(c)
    }

    /// The approver's vault generation, or `None` when it cannot say (then nothing is served from the cache).
    async fn generation(&self) -> Option<u64> {
        let a = self.approver.clone();
        tokio::task::spawn_blocking(move || a.generation()).await.ok().and_then(Result::ok)
    }

    /// The value of secret `name` for `caller`, to be sent along `route`, from the cache or the approver. A cached
    /// value is served only while the approver's generation (`gen_now`, asked for this request) is the one it was
    /// fetched under; otherwise the whole cache goes and the value is fetched again, which reads the policy and route
    /// afresh. Either way the value is used only with the route the approver released it for: any other is refused.
    async fn value(
        &self,
        name: &str,
        route: &rootnod_vault::ProxyRoute,
        caller: u32,
        gen_now: Option<u64>,
    ) -> Result<Zeroizing<Vec<u8>>, String> {
        let key = (name.to_string(), caller);
        let ttl = Duration::from_secs(self.cfg.cache_secs);
        {
            let mut cache = self.values.lock().await;
            cache.retain(|_, (_, at, g, _)| at.elapsed() < ttl && Some(*g) == gen_now);
            if let Some((v, _, _, r)) = cache.get(&key)
                && r == route
            {
                return Ok(v.clone());
            }
        }
        let (a, n) = (self.approver.clone(), name.to_string());
        let (v, released_for) =
            tokio::task::spawn_blocking(move || a.value(&n, caller)).await.map_err(|e| e.to_string())??;
        if &released_for != route {
            // The route changed between the catalog and the fetch: read the catalog again, send nothing now.
            *self.catalog.write().await = None;
            return Err("the route changed just now; try again".into());
        }
        // Cached under the generation read before the fetch: a change in between makes the next request fetch again.
        if let Some(g) = gen_now.filter(|_| !ttl.is_zero()) {
            self.values.lock().await.insert(key, (v.clone(), Instant::now(), g, released_for));
        }
        Ok(v)
    }

    async fn handle(
        &self,
        req: Request<Incoming>,
        caller: Result<u32, String>,
        tcp: Option<SocketAddr>,
    ) -> Response<Full<Bytes>> {
        let caller = match caller {
            Ok(u) => u,
            Err(e) => return text(StatusCode::FORBIDDEN, &e),
        };
        // A web page in the owner's browser runs as the owner's uid too: anything a browser sends is refused, and on
        // TCP the Host must be the loopback address itself (no DNS rebinding).
        let h = req.headers();
        if h.contains_key("origin") || h.keys().any(|k| k.as_str().starts_with("sec-fetch-")) {
            return text(StatusCode::FORBIDDEN, "requests from a web browser are refused");
        }
        if let Some(local) = tcp {
            let port = local.port();
            let ok = h.get(hyper::header::HOST).and_then(|v| v.to_str().ok()).is_some_and(|host| {
                [format!("127.0.0.1:{port}"), format!("localhost:{port}"), format!("[::1]:{port}")]
                    .iter()
                    .any(|a| a == host)
            });
            if !ok {
                return text(StatusCode::MISDIRECTED_REQUEST, "the Host must be this loopback address and port");
            }
        }
        // One cheap call: the generation decides whether the catalog and the cached values still hold.
        let gen_now = self.generation().await;
        let catalog = match self.catalog_at(gen_now).await {
            Ok(c) => c,
            Err(_) => return text(StatusCode::SERVICE_UNAVAILABLE, "the approver is unreachable"),
        };
        if !catalog.users.contains(&caller) {
            return text(StatusCode::FORBIDDEN, &format!("uid {caller} may not use the proxy (secret_users)"));
        }
        let path = req.uri().path().to_string();
        if path == "/" {
            let list: String = catalog
                .routes
                .iter()
                .map(|(n, r)| format!("/{}/\t{}\t{}\n", n.replace('/', "+"), r.upstream, r.header))
                .collect();
            let mut r = Response::new(Full::new(Bytes::from(list)));
            r.headers_mut().insert(CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8"));
            return r;
        }
        let Some((name, rest)) = forward::split_path(&path) else {
            return text(StatusCode::BAD_REQUEST, "the path is /<route>/<path>, without . or .. segments");
        };
        let route = match catalog.routes.get(&name) {
            Some(r) => r.clone(),
            // A route bound a moment ago: read the catalog again (at most every 2 s).
            None => match self.catalog(true).await.ok().and_then(|c| c.routes.get(&name).cloned()) {
                Some(r) => r,
                None => return text(StatusCode::NOT_FOUND, &format!("no route {name} (GET / lists them)")),
            },
        };
        self.forward(req, caller, &name, &route, rest, gen_now).await
    }

    async fn forward(
        &self,
        req: Request<Incoming>,
        caller: u32,
        name: &str,
        route: &rootnod_vault::ProxyRoute,
        rest: Option<&str>,
        gen_now: Option<u64>,
    ) -> Response<Full<Bytes>> {
        let url = forward::upstream_url(&route.upstream, rest, req.uri().query());
        // The URL must still name the route's host and port after parsing (defence in depth: the path was checked).
        let same_host =
            |u: &reqwest::Url| (u.scheme().to_string(), u.host_str().map(str::to_string), u.port_or_known_default());
        let (Ok(url), Ok(base)) = (reqwest::Url::parse(&url), reqwest::Url::parse(&route.upstream)) else {
            return text(StatusCode::BAD_REQUEST, "not a valid path");
        };
        if same_host(&url) != same_host(&base) || url.scheme() != "https" {
            return text(StatusCode::BAD_REQUEST, "the path leaves the route's host");
        }
        let value = match self.value(name, route, caller, gen_now).await {
            Ok(v) => v,
            Err(e) => return text(StatusCode::FORBIDDEN, &format!("{name}: {e}")),
        };
        let Some(auth) = forward::auth_value(route.scheme.as_deref(), &value) else {
            return text(StatusCode::BAD_GATEWAY, &format!("{name}: the value cannot be a header"));
        };
        let (parts, body) = req.into_parts();
        let body = match Limited::new(body, self.cfg.max_body).collect().await {
            Ok(b) => b.to_bytes(),
            Err(_) => return text(StatusCode::PAYLOAD_TOO_LARGE, "the request body is too large or broken"),
        };
        let Ok(header) = HeaderName::from_bytes(route.header.as_bytes()) else {
            return text(StatusCode::BAD_GATEWAY, &format!("{name}: bad header name"));
        };
        let mut headers = forward::request_headers(&parts.headers, &route.header);
        headers.insert(header, auth);
        let sent = self.client.request(parts.method, url).headers(headers).body(body).send().await;
        let resp = match sent {
            Ok(r) => r,
            Err(e) => {
                return text(StatusCode::BAD_GATEWAY, &format!("{name}: {} {}", route.authority(), error_kind(&e)));
            }
        };
        let (status, up_headers) = (resp.status(), resp.headers().clone());
        let out_headers = match forward::response_headers(&up_headers, &value, name) {
            Ok(h) => h,
            Err(e) => return text(StatusCode::BAD_GATEWAY, &format!("{name}: {e}")),
        };
        let body = match read_limited(resp, self.cfg.max_body).await {
            // Wiped once scrubbed: the upstream may have echoed the value.
            Ok(b) => Zeroizing::new(b),
            Err(e) => return text(StatusCode::BAD_GATEWAY, &format!("{name}: {e}")),
        };
        let mut out = Response::new(Full::new(Bytes::from(forward::scrub(&body, &value, name))));
        *out.status_mut() = status;
        *out.headers_mut() = out_headers;
        out
    }
}
