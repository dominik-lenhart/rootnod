//! P2-06: Web Push to every subscribed device (RFC 8030 delivery, RFC 8291 encryption, RFC 8292 VAPID).
//!
//! The payload names a request and nothing about it beyond its kind and host: `{"id","kind","host"}`, padded to a
//! fixed size. No command text, no cwd, no user, because the push service and the lock screen see it. Tapping the
//! notification opens the request in the PWA, the only place it can be approved (iOS has no action buttons).
//!
//! Push is availability only. A lost, delayed or forged push cannot approve anything; the inbox works without it.
//! Endpoints must be on a known push service (`push_services`), so a session cannot point the hub at arbitrary URLs.
//! All crypto is aws-lc-rs: the VAPID JWT (ES256) here, the RFC 8291 encryption in `ece`.

use std::collections::HashMap;
use std::future::Future;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use axum::http::{HeaderValue, Request, Uri};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::client::ApproverClient;
use crate::view::{PendingEntry, RequestView};

/// Every payload is padded to this size, so its length says nothing about the request.
pub const PAYLOAD_SIZE: usize = 256;
pub const MAX_SUBSCRIPTIONS: usize = 16;
const MAX_ENDPOINT: usize = 2048;
/// A push that arrives later than this is useless: the request has expired.
const TTL: Duration = Duration::from_secs(300);
const POLL: Duration = Duration::from_secs(1);

/// The push services browsers use (Safari, Chrome, Firefox, Edge); a host matches exactly or as a subdomain.
pub fn default_services() -> Vec<String> {
    ["web.push.apple.com", "fcm.googleapis.com", "push.services.mozilla.com", "notify.windows.com"]
        .map(String::from)
        .to_vec()
}

/// The hub's VAPID key (PKCS#8, created once, 0600 in the hub's state directory).
pub struct Vapid {
    key: EcdsaKeyPair,
}

impl std::fmt::Debug for Vapid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Vapid").field("public", &self.public_b64()).finish_non_exhaustive()
    }
}

impl Vapid {
    pub fn load_or_create(path: &Path) -> Result<Self, String> {
        let err = |e: std::io::Error| format!("{}: {e}", path.display());
        let der = match std::fs::read(path) {
            Ok(der) => der,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new())
                    .map_err(|_| "cannot generate the VAPID key")?;
                let mut f =
                    std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path).map_err(err)?;
                std::io::Write::write_all(&mut f, doc.as_ref()).map_err(err)?;
                f.sync_all().map_err(err)?;
                doc.as_ref().to_vec()
            }
            Err(e) => return Err(err(e)),
        };
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &der)
            .map_err(|_| format!("{}: not a P-256 PKCS#8 key", path.display()))?;
        Ok(Vapid { key })
    }

    /// The `applicationServerKey` the browser subscribes with (uncompressed point, base64url).
    pub fn public_b64(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.key.public_key().as_ref())
    }

    /// `Authorization: vapid t=<JWT>, k=<key>` for one endpoint (RFC 8292). `subject` is a contact URL.
    pub fn authorization(&self, endpoint: &Uri, subject: &str, now: u64) -> Result<String, String> {
        let aud = format!("{}://{}", endpoint.scheme_str().ok_or("no scheme")?, endpoint.authority().ok_or("no host")?);
        let header = URL_SAFE_NO_PAD.encode(br#"{"typ":"JWT","alg":"ES256"}"#);
        let claims = URL_SAFE_NO_PAD.encode(json!({ "aud": aud, "exp": now + 12 * 3600, "sub": subject }).to_string());
        let input = format!("{header}.{claims}");
        let sig = self.key.sign(&SystemRandom::new(), input.as_bytes()).map_err(|_| "cannot sign")?;
        Ok(format!("vapid t={input}.{}, k={}", URL_SAFE_NO_PAD.encode(sig.as_ref()), self.public_b64()))
    }
}

/// One browser subscription, as `PushSubscription.toJSON()` gives it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Subscription {
    pub endpoint: String,
    pub keys: Keys,
    #[serde(default, rename = "expirationTime", skip_serializing)]
    pub expiration_time: Option<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Keys {
    pub p256dh: String,
    pub auth: String,
}

/// Parsed and checked: an https endpoint on a known push service, a P-256 key and a 16-byte secret.
#[derive(Debug)]
pub struct Target {
    pub endpoint: Uri,
    pub public: Vec<u8>,
    pub auth: [u8; 16],
}

impl Subscription {
    pub fn check(&self, services: &[String]) -> Result<Target, String> {
        if self.endpoint.len() > MAX_ENDPOINT {
            return Err("endpoint too long".into());
        }
        let endpoint: Uri = self.endpoint.parse().map_err(|_| "bad endpoint")?;
        let host = endpoint.host().unwrap_or_default().to_ascii_lowercase();
        let known = services.iter().any(|s| host == *s || host.ends_with(&format!(".{s}")));
        if endpoint.scheme_str() != Some("https") || endpoint.port().is_some() || !known {
            return Err("endpoint is not on a known push service".into());
        }
        let d = |s: &str| URL_SAFE_NO_PAD.decode(s.trim_end_matches('=')).map_err(|_| "bad key encoding".to_string());
        let public = d(&self.keys.p256dh)?;
        if !crate::ece::valid_public_key(&public) {
            return Err("bad p256dh key".into());
        }
        let auth: [u8; 16] = d(&self.keys.auth)?.try_into().map_err(|_| "bad auth secret")?;
        Ok(Target { endpoint, public, auth })
    }
}

/// The subscriptions, in the hub's SQLite database.
pub struct Store {
    db: Mutex<rusqlite::Connection>,
}

impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Store").finish_non_exhaustive()
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum AddError {
    TooMany,
    Db(String),
}

impl Store {
    pub fn open(path: &Path) -> Result<Self, String> {
        let db = rusqlite::Connection::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
        db.execute_batch(
            "PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL;
             CREATE TABLE IF NOT EXISTS push_subscription (
                 endpoint TEXT PRIMARY KEY, p256dh TEXT NOT NULL, auth TEXT NOT NULL, created_at INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS digest_sent (day TEXT PRIMARY KEY);",
        )
        .map_err(|e| format!("{}: {e}", path.display()))?;
        Ok(Store { db: Mutex::new(db) })
    }

    fn db(&self) -> std::sync::MutexGuard<'_, rusqlite::Connection> {
        self.db.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Adds or refreshes a subscription (same endpoint: new keys).
    pub fn add(&self, s: &Subscription, now: u64) -> Result<(), AddError> {
        let db = self.db();
        let db_err = |e: rusqlite::Error| AddError::Db(e.to_string());
        let exists: bool = db
            .query_row("SELECT 1 FROM push_subscription WHERE endpoint = ?1", [&s.endpoint], |_| Ok(()))
            .map(|()| true)
            .or_else(|e| if e == rusqlite::Error::QueryReturnedNoRows { Ok(false) } else { Err(e) })
            .map_err(db_err)?;
        let count: i64 = db.query_row("SELECT count(*) FROM push_subscription", [], |r| r.get(0)).map_err(db_err)?;
        if !exists && usize::try_from(count).unwrap_or(usize::MAX) >= MAX_SUBSCRIPTIONS {
            return Err(AddError::TooMany);
        }
        db.execute(
            "INSERT INTO push_subscription (endpoint, p256dh, auth, created_at) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(endpoint) DO UPDATE SET p256dh = excluded.p256dh, auth = excluded.auth",
            rusqlite::params![s.endpoint, s.keys.p256dh, s.keys.auth, i64::try_from(now).unwrap_or(i64::MAX)],
        )
        .map_err(db_err)?;
        Ok(())
    }

    /// The host's local date and time of day now (`YYYY-MM-DD`, hour, minute), from SQLite's own clock and the host's
    /// time zone: the hub needs no unsafe code or time crate for it.
    pub fn local_now(&self) -> Result<(String, u32, u32), String> {
        self.db()
            .query_row(
                "SELECT strftime('%Y-%m-%d', 'now', 'localtime'), strftime('%H', 'now', 'localtime'), \
                 strftime('%M', 'now', 'localtime')",
                [],
                |r| {
                    let part = |i: usize| -> rusqlite::Result<u32> {
                        r.get::<_, String>(i)?.parse().map_err(|_| rusqlite::Error::InvalidQuery)
                    };
                    Ok((r.get::<_, String>(0)?, part(1)?, part(2)?))
                },
            )
            .map_err(|e| e.to_string())
    }

    /// Whether the digest of `day` went out already.
    pub fn digest_sent(&self, day: &str) -> Result<bool, String> {
        self.db()
            .query_row("SELECT 1 FROM digest_sent WHERE day = ?1", [day], |_| Ok(()))
            .map(|()| true)
            .or_else(|e| if e == rusqlite::Error::QueryReturnedNoRows { Ok(false) } else { Err(e.to_string()) })
    }

    /// Claims the digest of `day` (`YYYY-MM-DD`, host local) once it went out: true the first time, also across a hub restart.
    pub fn claim_digest(&self, day: &str) -> Result<bool, String> {
        let db = self.db();
        let n = db.execute("INSERT OR IGNORE INTO digest_sent (day) VALUES (?1)", [day]).map_err(|e| e.to_string())?;
        // A few weeks are plenty: the table only has to remember today.
        let _ = db.execute("DELETE FROM digest_sent WHERE day < date(?1, '-30 days')", [day]);
        Ok(n > 0)
    }

    pub fn remove(&self, endpoint: &str) -> Result<bool, String> {
        self.db()
            .execute("DELETE FROM push_subscription WHERE endpoint = ?1", [endpoint])
            .map(|n| n > 0)
            .map_err(|e| e.to_string())
    }

    pub fn all(&self) -> Result<Vec<Subscription>, String> {
        let db = self.db();
        let mut st = db.prepare("SELECT endpoint, p256dh, auth FROM push_subscription").map_err(|e| e.to_string())?;
        let rows = st
            .query_map([], |r| {
                Ok(Subscription {
                    endpoint: r.get(0)?,
                    keys: Keys { p256dh: r.get(1)?, auth: r.get(2)? },
                    expiration_time: None,
                })
            })
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<_, _>>().map_err(|e| e.to_string())
    }
}

/// The plaintext for one request: id, kind and host, padded with spaces (still valid JSON) to [`PAYLOAD_SIZE`].
pub fn payload(view: &RequestView) -> Vec<u8> {
    payload_for(view, Push::First)
}

/// The same, for the first push or the reminder (P8-01); a reminder adds `"again":true` and nothing else.
pub fn payload_for(view: &RequestView, push: Push) -> Vec<u8> {
    let host: String = view.host.chars().filter(|c| !c.is_control()).take(64).collect();
    // `kind` is the PAM service for sudo (`sudo`, `sudo-i`); the push only says which family.
    let kind = if view.kind == "secret" { "secret" } else { "sudo" };
    let mut v = json!({ "id": view.id, "kind": kind, "host": host });
    if push == Push::Again {
        v["again"] = json!(true);
    }
    let mut p = v.to_string().into_bytes();
    p.resize(PAYLOAD_SIZE.max(p.len()), b' ');
    p
}

/// The digest's plaintext (ADR-0016): the kind and the two counts, padded to [`PAYLOAD_SIZE`] like every payload. No
/// command, no host, nothing the approver's counts do not already say.
pub fn digest_payload(auto: u32, asked: u32) -> Vec<u8> {
    let mut p =
        json!({ "kind": "digest", "auto": auto.min(99_999), "asked": asked.min(99_999) }).to_string().into_bytes();
    p.resize(PAYLOAD_SIZE.max(p.len()), b' ');
    p
}

pub type SendFuture = Pin<Box<dyn Future<Output = Result<u16, String>> + Send>>;

/// Delivers one encrypted push request and returns the push service's status.
pub trait Transport: Send + Sync {
    fn send(&self, req: Request<Vec<u8>>) -> SendFuture;
}

/// HTTPS to the push service: rustls, no redirects, no proxy, 10 s.
#[derive(Debug, Clone)]
pub struct Https(reqwest::Client);

impl Https {
    pub fn new() -> Result<Self, String> {
        reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .timeout(Duration::from_secs(10))
            .https_only(true)
            .build()
            .map(Https)
            .map_err(|e| e.to_string())
    }
}

impl Transport for Https {
    fn send(&self, req: Request<Vec<u8>>) -> SendFuture {
        let client = self.0.clone();
        Box::pin(async move {
            let req = reqwest::Request::try_from(req).map_err(|e| e.to_string())?;
            client.execute(req).await.map(|r| r.status().as_u16()).map_err(|e| e.without_url().to_string())
        })
    }
}

/// Sends a payload to every subscription; drops the ones the push service says are gone (404, 410).
pub struct Pusher {
    pub vapid: Vapid,
    pub store: Store,
    pub services: Vec<String>,
    /// The VAPID contact (`sub`): the hub's origin, an https URL as Apple requires.
    pub subject: String,
    pub transport: Arc<dyn Transport>,
    /// P8-01: a request still pending this long after its first push gets one more (`remind_after_secs`).
    pub remind_after: Option<Duration>,
}

impl std::fmt::Debug for Pusher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pusher").field("vapid", &self.vapid).finish_non_exhaustive()
    }
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

impl Pusher {
    /// One request per subscription, all at once; returns how many the push services accepted.
    pub async fn notify(self: &Arc<Self>, body: &[u8]) -> usize {
        let subs = match self.store.all() {
            Ok(s) => s,
            Err(e) => {
                eprintln!("rootnod-hub: push: {e}");
                return 0;
            }
        };
        let mut tasks = Vec::new();
        for sub in subs {
            let (me, body) = (self.clone(), body.to_vec());
            tasks.push(tokio::spawn(async move { me.send_one(&sub, body).await }));
        }
        let mut ok = 0;
        for t in tasks {
            ok += usize::from(matches!(t.await, Ok(true)));
        }
        ok
    }

    async fn send_one(&self, sub: &Subscription, body: Vec<u8>) -> bool {
        let built = (|| {
            let t = sub.check(&self.services)?;
            let auth = self.vapid.authorization(&t.endpoint, &self.subject, now())?;
            Request::post(t.endpoint.clone())
                .header("ttl", TTL.as_secs())
                .header("urgency", "high")
                .header("content-encoding", "aes128gcm")
                .header("content-type", "application/octet-stream")
                .header("authorization", HeaderValue::from_str(&auth).map_err(|e| e.to_string())?)
                .body(crate::ece::encrypt(&body, &t.public, &t.auth)?)
                .map_err(|e| e.to_string())
        })();
        let req = match built {
            Ok(r) => r,
            Err(e) => {
                eprintln!("rootnod-hub: push: dropping a subscription that no longer checks out: {e}");
                let _ = self.store.remove(&sub.endpoint);
                return false;
            }
        };
        match self.transport.send(req).await {
            Ok(200..=299) => true,
            Ok(404 | 410) => {
                let _ = self.store.remove(&sub.endpoint);
                false
            }
            Ok(status) => {
                eprintln!("rootnod-hub: push: the push service answered {status}");
                false
            }
            Err(e) => {
                eprintln!("rootnod-hub: push: {e}");
                false
            }
        }
    }
}

/// Opens (creating if needed) the state directory, the VAPID key and the database. The directory must be the hub
/// user's and closed to everyone else: the VAPID key lets its holder push to the owner's devices.
pub fn open(config: &crate::config::Config, transport: Arc<dyn Transport>) -> Result<Pusher, String> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    let dir = &config.state_dir;
    let err = |e: std::io::Error| format!("{}: {e}", dir.display());
    if !dir.exists() {
        std::fs::DirBuilder::new().mode(0o700).create(dir).map_err(err)?;
    }
    let m = std::fs::symlink_metadata(dir).map_err(err)?;
    if !m.is_dir() || m.uid() != nix::unistd::geteuid().as_raw() || m.permissions().mode() & 0o077 != 0 {
        return Err(format!("{} must be a directory owned by the hub user with mode 0700", dir.display()));
    }
    Ok(Pusher {
        vapid: Vapid::load_or_create(&dir.join("vapid.pk8"))?,
        store: Store::open(&dir.join("hub.db"))?,
        services: config.push_services.clone(),
        subject: config.origin.clone(),
        transport,
        remind_after: config.remind_after(),
    })
}

/// What one look at the digest found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DigestOutcome {
    /// Sent to this many devices (at least one); the day is used up.
    Sent(usize),
    /// Nothing ran automatically, or nothing can (the approver's mode is not `low` or `medium`: `observe`, `off`,
    /// unknown or missing): no push, and no claim on the day.
    Nothing,
    /// Today's digest went out already (also before a restart).
    AlreadySent,
    /// It was due but reached no device (none subscribed, or the push service is down): the day stays open, so a
    /// later look inside the same minute tries again.
    NotDelivered,
    /// The approver did not answer, or does not know `auto_status` (an approver from before ADR-0016).
    Unknown,
}

/// The digest for `day`: one push if the approver's mode lets requests run automatically (`low` or `medium`), something
/// ran automatically in the last 24 hours and none went out yet today.
/// Called every few seconds during the configured minute. The day is claimed only once a device got the push.
pub async fn digest_step(approver: &ApproverClient, pusher: &Arc<Pusher>, day: &str) -> DigestOutcome {
    let Ok(st) = approver.call(&json!({"v":1,"op":"auto_status"})).await else { return DigestOutcome::Unknown };
    // The push says requests ran automatically: only true where they can. In `observe` the counts are what would have
    // happened; in `off`, an unknown mode or none at all nothing is claimed.
    if !matches!(st.get("mode").and_then(serde_json::Value::as_str), Some("low" | "medium")) {
        return DigestOutcome::Nothing;
    }
    let count = |k: &str| u32::try_from(st.get(k).and_then(serde_json::Value::as_u64).unwrap_or(0)).unwrap_or(u32::MAX);
    let (auto, asked) = (count("today_auto"), count("today_asked"));
    if auto == 0 {
        return DigestOutcome::Nothing;
    }
    match pusher.store.digest_sent(day) {
        Ok(true) => return DigestOutcome::AlreadySent,
        Ok(false) => {}
        Err(e) => {
            eprintln!("rootnod-hub: digest: {e}");
            return DigestOutcome::Unknown;
        }
    }
    let reached = pusher.notify(&digest_payload(auto, asked)).await;
    if reached == 0 {
        return DigestOutcome::NotDelivered;
    }
    if let Err(e) = pusher.store.claim_digest(day) {
        eprintln!("rootnod-hub: digest: {e}");
    }
    DigestOutcome::Sent(reached)
}

/// Whether the host's local time of day is the digest's minute. Exactly that minute, so a hub that was not running
/// then sends nothing that day and never sends late at start.
pub fn due(now: (u32, u32), at: (u32, u32)) -> bool {
    now == at
}

/// Looks at the clock every few seconds and, during the minute `at` (host local time), runs [`digest_step`].
pub async fn digest_loop(approver: ApproverClient, pusher: Arc<Pusher>, at: (u32, u32)) {
    loop {
        match pusher.store.local_now() {
            Ok((day, h, m)) if due((h, m), at) => {
                digest_step(&approver, &pusher, &day).await;
            }
            Ok(_) => {}
            Err(e) => eprintln!("rootnod-hub: digest: {e}"),
        }
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
}

/// Which push a request gets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Push {
    /// The request newly appeared in the pending list.
    First,
    /// P8-01: it is still pending `remind_after` later; sent once per request.
    Again,
}

/// What the watcher remembers per pending request: when this hub first saw it and whether it reminded already.
/// Only requests in the latest pending list are kept, so a decided, expired or abandoned request (gone from the list)
/// is forgotten and can never get a reminder.
#[derive(Debug, Default)]
pub struct Tracker {
    seen: HashMap<String, (std::time::Instant, bool)>,
}

impl Tracker {
    /// One poll: `pending` is the approver's current list (id and expiry, unix seconds). Returns the pushes due now.
    pub fn step(
        &mut self,
        pending: &[(String, u64)],
        now: std::time::Instant,
        unix_now: u64,
        remind_after: Option<Duration>,
    ) -> Vec<(String, Push)> {
        let mut due = Vec::new();
        let mut next = HashMap::with_capacity(pending.len());
        for (id, expires_at) in pending {
            let entry = match self.seen.remove(id) {
                None => {
                    // Also at start: a request a previous hub already announced only replaces its notification.
                    due.push((id.clone(), Push::First));
                    (now, false)
                }
                Some((first, reminded)) => {
                    let late = remind_after.is_some_and(|d| now.saturating_duration_since(first) >= d);
                    if !reminded && late && *expires_at > unix_now {
                        due.push((id.clone(), Push::Again));
                        (first, true)
                    } else {
                        (first, reminded)
                    }
                }
            };
            next.insert(id.clone(), entry);
        }
        self.seen = next;
        due
    }
}

/// Polls the approver's pending list and pushes once for every request that newly appears, and once more for one that
/// is still pending after `remind_after` (P8-01).
/// With an explainer, each new request is also explained right away (ADR-0013), so the hint is usually ready when the
/// owner opens it; the phone's ask then finds it in the cache.
pub async fn watch(approver: ApproverClient, pusher: Arc<Pusher>, explainer: Option<Arc<crate::explain::Explainer>>) {
    let mut tracker = Tracker::default();
    loop {
        if let Ok(reply) = approver.call(&json!({"v":1,"op":"pending"})).await {
            let entries: Vec<PendingEntry> =
                reply.get("requests").cloned().and_then(|r| serde_json::from_value(r).ok()).unwrap_or_default();
            let views: Vec<RequestView> = entries.iter().filter_map(RequestView::from_entry).collect();
            let pending: Vec<(String, u64)> = views.iter().map(|v| (v.id.clone(), v.expires_at)).collect();
            for (id, push) in tracker.step(&pending, std::time::Instant::now(), now(), pusher.remind_after) {
                let Some(v) = views.iter().find(|v| v.id == id) else { continue };
                let (p, body) = (pusher.clone(), payload_for(v, push));
                tokio::spawn(async move { p.notify(&body).await });
                if push == Push::Again {
                    continue;
                }
                // The approver's own verdict stands in for the explainer's (ADR-0016): no second model run.
                if let Some(x) = explainer.clone().filter(|_| !v.too_large && v.explanation.is_none()) {
                    let v = v.clone();
                    tokio::spawn(async move {
                        if let Err(crate::explain::ExplainError::Failed(m)) = x.explain(&v).await {
                            eprintln!("rootnod-hub: explain {}: {m}", v.id);
                        }
                    });
                }
            }
        }
        tokio::time::sleep(POLL).await;
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn sub(endpoint: &str, p256dh: &str, auth: &str) -> Subscription {
        Subscription {
            endpoint: endpoint.into(),
            keys: Keys { p256dh: p256dh.into(), auth: auth.into() },
            expiration_time: None,
        }
    }

    #[test]
    fn only_https_endpoints_on_known_push_services_with_valid_keys() {
        let p = URL_SAFE_NO_PAD.encode(crate::ece::public_key(&[7; 32]).unwrap());
        let a = URL_SAFE_NO_PAD.encode([9u8; 16]);
        let services = default_services();
        for ok in [
            "https://web.push.apple.com/QF8x",
            "https://fcm.googleapis.com/fcm/send/x",
            "https://wns2-par02p.notify.windows.com/w/?token=x",
        ] {
            assert!(sub(ok, &p, &a).check(&services).is_ok(), "{ok}");
        }
        for bad in [
            "http://web.push.apple.com/x",
            "https://web.push.apple.com:8443/x",
            "https://evil.example/x",
            "https://web.push.apple.com.evil.example/x",
            "https://xweb.push.apple.com/x",
            "https://127.0.0.1/x",
            "not a url",
        ] {
            assert!(sub(bad, &p, &a).check(&services).is_err(), "{bad}");
        }
        let long = format!("https://web.push.apple.com/{}", "a".repeat(MAX_ENDPOINT));
        assert!(sub(&long, &p, &a).check(&services).is_err());
        assert!(sub("https://web.push.apple.com/x", "AAAA", &a).check(&services).is_err());
        assert!(sub("https://web.push.apple.com/x", &p, &URL_SAFE_NO_PAD.encode([9u8; 15])).check(&services).is_err());
    }

    fn sample_view() -> RequestView {
        RequestView {
            id: "0011223344556677".into(),
            code: "ab12".into(),
            d: "00".into(),
            host: "box\n".into(),
            created_at: 1,
            expires_at: 2,
            uid: 1000,
            kind: "sudo-i".into(),
            target_user: "root".into(),
            argv: vec!["rm".into(), "-rf".into(), "/srv/secret-project".into()],
            cwd: "/home/owner/private".into(),
            ancestry: vec!["bash".into()],
            rule: "r".into(),
            max_command_grant_secs: None,
            max_rule_grant_secs: None,
            max_group_grant_secs: None,
            root_equivalent: true,
            secret: None,
            env: None,
            session: None,
            too_large: false,
            labels: None,
            explanation: None,
            auto_reason: None,
            auto_observe: false,
        }
    }

    #[test]
    fn the_digest_minute_is_exactly_that_minute() {
        assert!(due((20, 0), (20, 0)));
        for other in [(19, 59), (20, 1), (8, 0), (0, 0), (20, 30)] {
            assert!(!due(other, (20, 0)), "{other:?}");
        }
        // A hub that starts at 20:07 does not send the 20:00 digest late.
        assert!(!due((20, 7), (20, 0)));
    }

    #[test]
    fn local_time_comes_from_sqlite() {
        let dir = std::env::temp_dir().join(format!("rootnod-localnow-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (day, h, m) = Store::open(&dir.join("hub.db")).unwrap().local_now().unwrap();
        assert!(h < 24 && m < 60, "{h}:{m}");
        assert!(day.len() == 10 && day.as_bytes()[4] == b'-' && day.as_bytes()[7] == b'-', "{day}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_payload_is_fixed_size_and_carries_no_command() {
        let view = sample_view();
        let p = payload(&view);
        assert_eq!(p.len(), PAYLOAD_SIZE);
        let v: serde_json::Value = serde_json::from_slice(&p).unwrap();
        assert_eq!(v, json!({ "id": "0011223344556677", "kind": "sudo", "host": "box" }));
        let text = String::from_utf8(p).unwrap();
        for leak in ["rm", "secret-project", "private", "root", "1000", "bash"] {
            assert!(!text.contains(leak), "{leak}");
        }
        // A secret request: the kind only, never the secret's name, variable or command.
        let secret = RequestView {
            kind: "secret".into(),
            secret: Some("github-deploy".into()),
            env: Some("GH_TOKEN".into()),
            session: Some("claude (pid 5)".into()),
            argv: vec!["git".into(), "push".into()],
            ..view
        };
        let p = payload(&secret);
        assert_eq!(p.len(), PAYLOAD_SIZE);
        let text = String::from_utf8(p).unwrap();
        assert_eq!(serde_json::from_str::<serde_json::Value>(&text).unwrap()["kind"], "secret");
        for leak in ["github", "GH_TOKEN", "claude", "git", "push"] {
            assert!(!text.contains(leak), "{leak}");
        }
    }

    #[test]
    fn a_still_pending_request_gets_exactly_one_reminder() {
        let t0 = std::time::Instant::now();
        let after = Some(Duration::from_secs(90));
        let at = |s: u64| t0 + Duration::from_secs(s);
        let mut t = Tracker::default();
        let a = ("aaaaaaaaaaaaaaaa".to_string(), 10_000);
        let b = ("bbbbbbbbbbbbbbbb".to_string(), 10_000);
        assert_eq!(t.step(std::slice::from_ref(&a), at(0), 1000, after), vec![(a.0.clone(), Push::First)]);
        assert!(t.step(std::slice::from_ref(&a), at(89), 1089, after).is_empty(), "not before 90 s");
        assert_eq!(
            t.step(&[a.clone(), b.clone()], at(90), 1090, after),
            vec![(a.0.clone(), Push::Again), (b.0.clone(), Push::First)]
        );
        assert!(t.step(&[a.clone(), b.clone()], at(170), 1170, after).is_empty(), "a once only, b not yet");
        assert_eq!(t.step(&[a.clone(), b.clone()], at(180), 1180, after), vec![(b.0.clone(), Push::Again)]);
        assert!(t.step(&[a.clone(), b.clone()], at(5000), 1180, after).is_empty(), "never a third");

        // Decided, expired or abandoned: gone from the pending list, so no reminder, and it is forgotten.
        let mut t = Tracker::default();
        t.step(std::slice::from_ref(&a), at(0), 1000, after);
        assert!(t.step(&[], at(60), 1060, after).is_empty());
        assert!(t.step(&[], at(120), 1120, after).is_empty());
        assert!(t.seen.is_empty());

        // Past its expiry (the approver has not swept it yet): no reminder.
        let mut t = Tracker::default();
        let short = ("cccccccccccccccc".to_string(), 1050);
        t.step(std::slice::from_ref(&short), at(0), 1000, after);
        assert!(t.step(std::slice::from_ref(&short), at(95), 1095, after).is_empty());

        // Off: only the first push.
        let mut t = Tracker::default();
        t.step(std::slice::from_ref(&a), at(0), 1000, None);
        assert!(t.step(std::slice::from_ref(&a), at(1000), 2000, None).is_empty());
    }

    #[test]
    fn the_reminder_payload_adds_only_again() {
        let view = RequestView { kind: "secret".into(), secret: Some("gh-token".into()), ..sample_view() };
        let p = payload_for(&view, Push::Again);
        assert_eq!(p.len(), PAYLOAD_SIZE);
        let v: serde_json::Value = serde_json::from_slice(&p).unwrap();
        assert_eq!(v, json!({ "id": "0011223344556677", "kind": "secret", "host": "box", "again": true }));
        assert_eq!(payload(&view), payload_for(&view, Push::First));
        assert!(!String::from_utf8(payload(&view)).unwrap().contains("again"));
    }

    #[test]
    fn the_vapid_key_is_created_once_private_and_signs_a_valid_jwt() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("rootnod-vapid-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("vapid.pk8");
        let a = Vapid::load_or_create(&path).unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        let b = Vapid::load_or_create(&path).unwrap();
        assert_eq!(a.public_b64(), b.public_b64());
        let key = URL_SAFE_NO_PAD.decode(a.public_b64()).unwrap();
        assert_eq!((key.len(), key[0]), (65, 4));

        let uri: Uri = "https://web.push.apple.com/QF8x?y=1".parse().unwrap();
        let auth = a.authorization(&uri, "https://box.ts.net", 1000).unwrap();
        let (t, k) = auth.strip_prefix("vapid t=").unwrap().split_once(", k=").unwrap();
        assert_eq!(k, a.public_b64());
        let parts: Vec<&str> = t.split('.').collect();
        let claims: serde_json::Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
        assert_eq!(
            claims,
            json!({ "aud": "https://web.push.apple.com", "exp": 1000 + 12 * 3600, "sub": "https://box.ts.net" })
        );
        let sig = URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
        aws_lc_rs::signature::UnparsedPublicKey::new(&aws_lc_rs::signature::ECDSA_P256_SHA256_FIXED, &key)
            .verify(format!("{}.{}", parts[0], parts[1]).as_bytes(), &sig)
            .unwrap();
        std::fs::write(dir.join("junk.pk8"), b"junk").unwrap();
        assert!(Vapid::load_or_create(&dir.join("junk.pk8")).is_err());
    }
}
