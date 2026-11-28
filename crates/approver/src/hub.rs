//! The hub socket (`/run/rootnod/hub.sock`, ADR-0004, trust boundary B2).
//!
//! The hub is untrusted for authorization. This socket gives it the pending feed, the public ids
//! of the pinned credentials, relaying an owner assertion (verified here, against the pinned keys, over the challenge
//! this process derives from its own D and the claimed scope) and denying. There is no verb that creates a request,
//! approves without an assertion, or changes policy, grants or credentials. Enrolment does not go through the hub at all
//! (P2-05): root's `rootnod admin enroll` serves its own page and talks to the admin socket.
//!
//! Auto-approval (ADR-0016): the hub may read its status and pause it, which only tightens. There is no resume op, and
//! a request being judged is not in the pending feed, so the hub can neither decide it nor see it before the verdict.
//!
//! The vault (P3-03): the hub may list secret names and policies and read a secret's access log, never a value. A
//! vault change (add, rotate, delete, policy) counts only with a fresh owner assertion over exactly that change
//! ([`rootnod_core::secret_admin_challenge`] of a single-use step-up nonce), verified here.
//!
//! # Framing
//! Each message is a 4-byte big-endian length followed by JSON: at most [`MAX_FRAME`] from the hub, [`MAX_REPLY`] back.
//! A request whose encoding exceeds [`SHOW_LIMIT`] is listed without `c` and with `"too_large":true` (pending and
//! history alike): the agent chooses the size, and one huge request must not crowd every other one out of the feed.
//! The phone can deny it; approving it needs the root terminal, which shows it in full. Requests carry `"v": 1` and an
//! `"op"`; unknown fields or ops are refused. Several requests may share one connection; it closes after
//! [`IDLE_TIMEOUT`] without a request. Every connection is checked against the hub uid (`SO_PEERCRED`).
//!
//! ```text
//! {"v":1,"op":"pending"}
//!   → {"v":1,"ok":true,"requests":[{"id","code","expires_at","c","d","rule","max_command_grant_secs","max_rule_grant_secs","max_group_grant_secs"?,
//!      "labels"?: {"session","repo","wait_secs","uses":[{"name","env","delivery","file","description","usage"}],"group"?:{"name","secrets"}},
//!      "judgement"?: {"risk"?,"summary"?,"concerns"?,"files"?:["<path>"],"unread"?:[{"path","why"}],"reason"?,"note"?,
//!      "observe"?:true}}]}   (`observe`: judged in mode observe, where nothing runs by itself)
//! {"v":1,"op":"credentials"}
//!   → {"v":1,"ok":true,"credentials":[{"id":"<b64url>","alg":-7}]}
//! {"v":1,"op":"approve","id":"<16 hex>","scope":{"kind":"once"|"grant_command"|"grant_rule"|"grant_group","secs":N},
//!  "assertion":{"credential_id","client_data_json","authenticator_data","signature"}}     (all base64url)
//!   → {"v":1,"ok":true} | {"v":1,"ok":false,"error":"..."}
//! {"v":1,"op":"deny","id":"<16 hex>"}
//!   → {"v":1,"ok":true} | {"v":1,"ok":false,"error":"..."}
//! {"v":1,"op":"history","before":<seq>|null}
//!   → {"v":1,"ok":true,"items":[{"seq","id","c","rule","verdict","requested_at","state","via","scope","reason",
//!      "decided_at","judgement"?}],"more":bool}   (decided requests, newest first, read-only; see `crate::history`;
//!      an automatic approval is `"via":"auto"`, from the journal; `judgement` as in the feed, without `note`)
//! {"v":1,"op":"login_begin"}
//!   → {"v":1,"ok":true,"nonce":"<b64url>","challenge":"<b64url of login_challenge(nonce)>","unlock_secs":N}
//! {"v":1,"op":"login_finish","nonce":"<b64url>","assertion":{...}}
//!   → {"v":1,"ok":true,"credential_id":"<b64url>"}       (sign-in for the hub's view-and-deny session only)
//! {"v":1,"op":"unlock","nonce":"<b64url>","key":"<b64url SEC1 P-256>","assertion":{...}}
//!   → {"v":1,"ok":true,"credential_id":"<b64url>","expires_at":N}   (a sign-in that also unlocks the key, ADR-0014;
//!      the assertion is over unlock_challenge(nonce, key, unlock_secs), computed by the PWA)
//! {"v":1,"op":"approve_device","id":"<16 hex>","key":"<b64url>","signature":"<b64url r||s>"}
//!   → {"v":1,"ok":true} | {"v":1,"ok":false,"error":"locked"|...}   (once, over device_approval_message(d))
//! {"v":1,"op":"lock","key":"<b64url>"}
//!   → {"v":1,"ok":true}
//! {"v":1,"op":"secrets"}
//!   → {"v":1,"ok":true,"vault":true,"secrets":[{"group","name","policy","description","created_at","updated_at",
//!      "usage":{"first_seen","last_release","releases_7d","asked_7d","rotate_by"},"hints":["unused"|...]}]}
//!     (names and numbers only; hints never change a policy)
//! {"v":1,"op":"secret_log","name":"<name>","before":<seq>|null}
//!   → {"v":1,"ok":true,"items":[{"seq","at","kind","id"?,"uid"?,"env"?,"command"?,"state"?,"via"?,"detail"?}],"more"}
//! {"v":1,"op":"step_up_begin"}
//!   → {"v":1,"ok":true,"nonce":"<b64url>"}
//! {"v":1,"op":"secret_change","nonce":"<b64url>","change":{"kind":"add","name","policy","value":"<b64url>"}
//!   | {"kind":"rotate","name","value"} | {"kind":"delete","name"} | {"kind":"policy","name","policy"},"assertion":{...}}
//!   → {"v":1,"ok":true} | {"v":1,"ok":false,"error":"..."}
//! {"v":1,"op":"auto_status"}
//!   → {"v":1,"ok":true,"mode":"off"|"observe"|"low"|"medium","paused":bool,"suspended":N,"suspended_users":N,
//!      "today_auto":N,"today_asked":N}  (both over the last 24 hours)
//! {"v":1,"op":"auto_pause"}
//!   → {"v":1,"ok":true} | {"v":1,"ok":false,"error":"..."}   (paused in memory even when the pause file failed)
//! ```
//! `c` and `d` are hex. The PWA renders the request from `c` (decoded with `rootnod-core`) and signs
//! `approval_challenge(d, scope)`; this process recomputes both and never trusts the hub's copy.

use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use rootnod_core::Scope;
use rootnod_passkey::{AssertionResponse, b64url, b64url_decode};
use serde::{Deserialize, Serialize};

use rootnod_vault::SecretPolicy;
use zeroize::Zeroizing;

use crate::state::{Approver, PhoneChange, VaultOpError};

pub const HUB_PROTOCOL_VERSION: u32 = 1;
pub const MAX_FRAME: usize = 64 * 1024;
/// Replies: the pending feed holds up to `MAX_PENDING` (256) requests of at most [`SHOW_LIMIT`] each.
pub const MAX_REPLY: usize = 16 * 1024 * 1024;
/// The largest encoding C sent to the hub (bytes, before hex).
pub const SHOW_LIMIT: usize = 16 * 1024;
pub const MAX_HUB_CONNECTIONS: usize = 8;
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// Requests per history page.
pub const HISTORY_PAGE: usize = 20;
/// Entries per page of a secret's access log.
pub const SECRET_LOG_PAGE: usize = 30;

/// What the hub may ask. `AutoPause` only tightens: there is deliberately no resume op (root's terminal resumes,
/// ADR-0016 §5).
#[derive(Debug, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum HubRequest {
    Pending { v: u32 },
    Credentials { v: u32 },
    Approve { v: u32, id: String, scope: ScopeJson, assertion: AssertionJson },
    Deny { v: u32, id: String },
    History { v: u32, before: Option<u64> },
    LoginBegin { v: u32 },
    LoginFinish { v: u32, nonce: String, assertion: AssertionJson },
    Unlock { v: u32, nonce: String, key: String, assertion: AssertionJson },
    ApproveDevice { v: u32, id: String, key: String, signature: String },
    Lock { v: u32, key: String },
    Secrets { v: u32 },
    SecretLog { v: u32, name: String, before: Option<u64> },
    StepUpBegin { v: u32 },
    SecretChange { v: u32, nonce: String, change: ChangeJson, assertion: AssertionJson },
    AutoStatus { v: u32 },
    AutoPause { v: u32 },
}

/// A vault change as the phone sends it; `value` is base64url, `policy` canonical. Never printed with its value.
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ChangeJson {
    Add { name: String, policy: String, value: String },
    Rotate { name: String, value: String },
    Delete { name: String },
    Policy { name: String, policy: String },
}

impl std::fmt::Debug for ChangeJson {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ChangeJson::Add { name, policy, .. } => {
                write!(f, "Add {{ name: {name:?}, policy: {policy:?}, value: <redacted> }}")
            }
            ChangeJson::Rotate { name, .. } => write!(f, "Rotate {{ name: {name:?}, value: <redacted> }}"),
            ChangeJson::Delete { name } => write!(f, "Delete {{ name: {name:?} }}"),
            ChangeJson::Policy { name, policy } => write!(f, "Policy {{ name: {name:?}, policy: {policy:?} }}"),
        }
    }
}

impl ChangeJson {
    /// The change, or why not. A policy must be given in its canonical form, which is what the phone signed.
    fn decode(self) -> Result<PhoneChange, &'static str> {
        let policy = |p: &str| -> Result<SecretPolicy, &'static str> {
            let parsed: SecretPolicy = p.parse().map_err(|_| "bad policy")?;
            if parsed.to_string() == p { Ok(parsed) } else { Err("policy not in canonical form") }
        };
        // The encoded copy is wiped once decoded.
        let value = |mut v: String| -> Result<Zeroizing<Vec<u8>>, &'static str> {
            let out = b64url_decode(&v).map(Zeroizing::new).ok_or("bad value encoding");
            zeroize::Zeroize::zeroize(&mut v);
            out
        };
        Ok(match self {
            ChangeJson::Add { name, policy: p, value: v } => {
                let value = value(v)?;
                PhoneChange::Add { policy: policy(&p)?, value, name }
            }
            ChangeJson::Rotate { name, value: v } => PhoneChange::Rotate { value: value(v)?, name },
            ChangeJson::Delete { name } => PhoneChange::Delete { name },
            ChangeJson::Policy { name, policy: p } => PhoneChange::Policy { policy: policy(&p)?, name },
        })
    }
}

impl HubRequest {
    fn version(&self) -> u32 {
        match self {
            HubRequest::Pending { v }
            | HubRequest::Credentials { v }
            | HubRequest::LoginBegin { v }
            | HubRequest::Secrets { v }
            | HubRequest::StepUpBegin { v }
            | HubRequest::AutoStatus { v }
            | HubRequest::AutoPause { v } => *v,
            HubRequest::Approve { v, .. }
            | HubRequest::Deny { v, .. }
            | HubRequest::History { v, .. }
            | HubRequest::LoginFinish { v, .. }
            | HubRequest::Unlock { v, .. }
            | HubRequest::ApproveDevice { v, .. }
            | HubRequest::Lock { v, .. }
            | HubRequest::SecretLog { v, .. }
            | HubRequest::SecretChange { v, .. } => *v,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ScopeJson {
    /// A struct variant, not a unit one: serde ignores unknown fields on unit variants of internally tagged enums.
    Once {},
    GrantCommand {
        secs: u32,
    },
    GrantRule {
        secs: u32,
    },
    GrantGroup {
        secs: u32,
    },
}

impl From<ScopeJson> for Scope {
    fn from(s: ScopeJson) -> Scope {
        match s {
            ScopeJson::Once {} => Scope::Once,
            ScopeJson::GrantCommand { secs } => Scope::GrantCommand { secs },
            ScopeJson::GrantRule { secs } => Scope::GrantRule { secs },
            ScopeJson::GrantGroup { secs } => Scope::GrantGroup { secs },
        }
    }
}

/// The raw WebAuthn assertion fields, base64url, exactly as the browser returned them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssertionJson {
    pub credential_id: String,
    pub client_data_json: String,
    pub authenticator_data: String,
    pub signature: String,
}

/// Decoded assertion fields.
#[derive(Debug)]
pub struct RawAssertion {
    credential_id: Vec<u8>,
    client_data_json: Vec<u8>,
    authenticator_data: Vec<u8>,
    signature: Vec<u8>,
}

impl RawAssertion {
    pub fn response(&self) -> AssertionResponse<'_> {
        AssertionResponse {
            credential_id: &self.credential_id,
            client_data_json: &self.client_data_json,
            authenticator_data: &self.authenticator_data,
            signature: &self.signature,
        }
    }
}

impl AssertionJson {
    pub fn decode(&self) -> Option<RawAssertion> {
        let d = |s: &str| b64url_decode(s).filter(|b| b.len() <= MAX_FRAME);
        Some(RawAssertion {
            credential_id: d(&self.credential_id)?,
            client_data_json: d(&self.client_data_json)?,
            authenticator_data: d(&self.authenticator_data)?,
            signature: d(&self.signature)?,
        })
    }
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PendingJson {
    pub id: String,
    pub code: String,
    pub expires_at: u64,
    /// Empty when `too_large`.
    pub c: String,
    pub d: String,
    pub rule: String,
    pub max_command_grant_secs: Option<u32>,
    pub max_rule_grant_secs: Option<u32>,
    /// The longest group grant (P8-05), if offered; the group and its secrets are in `labels`. Absent from an older
    /// approver.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_group_grant_secs: Option<u32>,
    #[serde(default)]
    pub too_large: bool,
    /// The card's labels of a secret request (P7-06): per secret its variable, delivery, description and recent use;
    /// the session label (from the agent's environment: unverified), the repository and the wait. Not part of C or
    /// D; the PWA matches them to the secrets C names and shows them as labels.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub labels: Option<serde_json::Value>,
    /// The judge's verdict and why the request was not automatic (ADR-0016 §5), for a request that took that path;
    /// see [`judgement_json`]. Absent otherwise; an older hub ignores it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub judgement: Option<serde_json::Value>,
}

/// The judgement as the hub gets it: `{risk?, summary?, concerns?, files?: [path], unread?: [{path, why}], reason?:
/// code, note?: text, observe?: true}`, empty parts left out (`observe` only when judged in `observe`, where nothing
/// runs by itself); `None` when nothing is known yet.
pub fn judgement_json(
    j: Option<&rootnod_judge::Judgement>,
    reason: Option<&str>,
    note: Option<&str>,
    observe: bool,
) -> Option<serde_json::Value> {
    let mut m = serde_json::Map::new();
    if let Some(j) = j {
        m.insert("risk".into(), serde_json::to_value(j.risk).ok()?);
        m.insert("summary".into(), j.summary.clone().into());
        parts(&mut m, &j.concerns, &j.files, &j.unread);
    }
    if let Some(r) = reason {
        m.insert("reason".into(), r.into());
    }
    if let Some(n) = note {
        m.insert("note".into(), n.into());
    }
    if observe && !m.is_empty() {
        m.insert("observe".into(), true.into());
    }
    (!m.is_empty()).then_some(serde_json::Value::Object(m))
}

/// The judgement of a history item, from its `auto.log` line (details only; the state is the journal's).
pub fn record_json(r: &crate::auto::AutoRecord) -> Option<serde_json::Value> {
    let mut m = serde_json::Map::new();
    if let Some(risk) = r.risk {
        m.insert("risk".into(), serde_json::to_value(risk).ok()?);
    }
    if let Some(s) = &r.summary {
        m.insert("summary".into(), s.clone().into());
    }
    parts(
        &mut m,
        r.concerns.as_deref().unwrap_or_default(),
        r.files.as_deref().unwrap_or_default(),
        r.unread.as_deref().unwrap_or_default(),
    );
    if let Some(reason) = &r.reason {
        m.insert("reason".into(), reason.clone().into());
    }
    if r.mode.as_deref() == Some("observe") && !m.is_empty() {
        m.insert("observe".into(), true.into());
    }
    (!m.is_empty()).then_some(serde_json::Value::Object(m))
}

fn parts(
    m: &mut serde_json::Map<String, serde_json::Value>,
    concerns: &[String],
    files: &[rootnod_judge::FileRead],
    unread: &[rootnod_judge::Unread],
) {
    if !concerns.is_empty() {
        m.insert("concerns".into(), concerns.into());
    }
    if !files.is_empty() {
        m.insert("files".into(), files.iter().map(|f| f.path.clone()).collect::<Vec<_>>().into());
    }
    if !unread.is_empty() {
        m.insert("unread".into(), serde_json::to_value(unread).unwrap_or_default());
    }
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CredentialJson {
    pub id: String,
    pub alg: i64,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn valid_id(id: &str) -> bool {
    id.len() == 16 && id.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// Reads one frame. `None` on EOF, timeout, an oversized length or a short read.
pub fn read_frame(stream: &mut impl Read) -> Option<Vec<u8>> {
    let mut len = [0u8; 4];
    stream.read_exact(&mut len).ok()?;
    let len = u32::from_be_bytes(len) as usize;
    if len == 0 || len > MAX_FRAME {
        return None;
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).ok()?;
    Some(buf)
}

pub fn write_frame(stream: &mut impl Write, body: &[u8]) -> std::io::Result<()> {
    let len = u32::try_from(body.len()).map_err(|_| std::io::Error::other("frame too large"))?;
    if body.len() > MAX_REPLY {
        return Err(std::io::Error::other("frame too large"));
    }
    stream.write_all(&len.to_be_bytes())?;
    stream.write_all(body)
}

fn err(msg: &str) -> serde_json::Value {
    serde_json::json!({ "v": HUB_PROTOCOL_VERSION, "ok": false, "error": msg })
}

fn ok(mut extra: serde_json::Value) -> serde_json::Value {
    if let Some(m) = extra.as_object_mut() {
        m.insert("v".into(), HUB_PROTOCOL_VERSION.into());
        m.insert("ok".into(), true.into());
    }
    extra
}

/// Serves the hub socket.
#[derive(Debug)]
pub struct HubServer {
    pub approver: Arc<Approver>,
    /// The only uid allowed to connect.
    pub hub_uid: u32,
    active: AtomicUsize,
}

impl HubServer {
    pub fn new(approver: Arc<Approver>, hub_uid: u32) -> Self {
        HubServer { approver, hub_uid, active: AtomicUsize::new(0) }
    }

    pub fn serve(self: &Arc<Self>, listener: UnixListener) {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { continue };
            if self.active.fetch_add(1, Ordering::SeqCst) >= MAX_HUB_CONNECTIONS {
                self.active.fetch_sub(1, Ordering::SeqCst);
                continue;
            }
            let me = self.clone();
            let spawned = std::thread::Builder::new().name("hub".into()).spawn(move || {
                me.handle(stream);
                me.active.fetch_sub(1, Ordering::SeqCst);
            });
            if spawned.is_err() {
                self.active.fetch_sub(1, Ordering::SeqCst);
            }
        }
    }

    /// One connection: requests until EOF, an invalid frame or the idle timeout.
    pub fn handle(&self, mut stream: UnixStream) {
        let peer = nix::sys::socket::getsockopt(&stream, nix::sys::socket::sockopt::PeerCredentials);
        if !peer.is_ok_and(|c| c.uid() == self.hub_uid) {
            return;
        }
        if stream.set_read_timeout(Some(IDLE_TIMEOUT)).is_err() || stream.set_write_timeout(Some(IDLE_TIMEOUT)).is_err()
        {
            return;
        }
        while let Some(frame) = read_frame(&mut stream) {
            // A frame may carry a value the owner is storing: wiped after use.
            let frame = Zeroizing::new(frame);
            let reply = self.dispatch(&frame);
            let Ok(body) = serde_json::to_vec(&reply) else { return };
            if write_frame(&mut stream, &body).is_err() {
                return;
            }
        }
    }

    /// Answers one request body (public for tests).
    pub fn dispatch(&self, frame: &[u8]) -> serde_json::Value {
        let req: HubRequest = match serde_json::from_slice(frame) {
            Ok(r) => r,
            Err(_) => return err("bad request"),
        };
        if req.version() != HUB_PROTOCOL_VERSION {
            return err("unsupported version");
        }
        match req {
            HubRequest::Pending { .. } => {
                let requests: Vec<PendingJson> = self
                    .approver
                    .pending()
                    .into_iter()
                    .map(|p| PendingJson {
                        id: p.id,
                        code: p.code,
                        expires_at: p.request.expires_at,
                        too_large: p.c.len() > SHOW_LIMIT,
                        c: if p.c.len() > SHOW_LIMIT { String::new() } else { hex(&p.c) },
                        d: hex(&p.d),
                        rule: p.rule_id,
                        max_command_grant_secs: p.max_command_grant_secs,
                        max_rule_grant_secs: p.max_rule_grant_secs,
                        max_group_grant_secs: p.max_group_grant_secs,
                        labels: p.labels.as_ref().and_then(|l| serde_json::to_value(l).ok()),
                        judgement: p.judgement.as_ref().and_then(|j| {
                            judgement_json(j.judgement.as_ref(), j.reason.as_deref(), j.note.as_deref(), j.observe)
                        }),
                    })
                    .collect();
                ok(serde_json::json!({ "requests": requests }))
            }
            HubRequest::Credentials { .. } => {
                let credentials: Vec<CredentialJson> = self
                    .approver
                    .credentials()
                    .into_iter()
                    .map(|(id, alg)| CredentialJson { id: b64url(&id), alg })
                    .collect();
                ok(serde_json::json!({ "credentials": credentials }))
            }
            HubRequest::Approve { id, scope, assertion, .. } => {
                if !valid_id(&id) {
                    return err("bad request id");
                }
                let Some(raw) = assertion.decode() else { return err("bad assertion encoding") };
                match self.approver.approve(&id, scope.into(), raw.response()) {
                    Ok(()) => ok(serde_json::json!({})),
                    Err(e) => err(&e.to_string()),
                }
            }
            HubRequest::History { before, .. } => {
                let (items, more) = self.approver.history(before, HISTORY_PAGE, SHOW_LIMIT);
                ok(serde_json::json!({ "items": items, "more": more }))
            }
            HubRequest::LoginBegin { .. } => match self.approver.login_begin() {
                Some(nonce) => ok(serde_json::json!({
                    "nonce": b64url(&nonce),
                    "challenge": b64url(&rootnod_core::login_challenge(&nonce)),
                    "unlock_secs": self.approver.unlock_secs(),
                })),
                None => err("no randomness"),
            },
            HubRequest::LoginFinish { nonce, assertion, .. } => {
                let Some(nonce) = b64url_decode(&nonce).and_then(|n| <[u8; 32]>::try_from(n).ok()) else {
                    return err("bad nonce");
                };
                let Some(raw) = assertion.decode() else { return err("bad assertion encoding") };
                match self.approver.login_finish(&nonce, raw.response()) {
                    Ok(cred) => ok(serde_json::json!({ "credential_id": b64url(&cred) })),
                    Err(e) => err(&e.to_string()),
                }
            }
            HubRequest::Unlock { nonce, key, assertion, .. } => {
                let Some(nonce) = b64url_decode(&nonce).and_then(|n| <[u8; 32]>::try_from(n).ok()) else {
                    return err("bad nonce");
                };
                let Some(key) = b64url_decode(&key) else { return err("bad device key") };
                let Some(raw) = assertion.decode() else { return err("bad assertion encoding") };
                match self.approver.unlock(&nonce, &key, raw.response()) {
                    Ok((cred, expires_at)) => {
                        ok(serde_json::json!({ "credential_id": b64url(&cred), "expires_at": expires_at }))
                    }
                    Err(e) => err(&e.to_string()),
                }
            }
            HubRequest::ApproveDevice { id, key, signature, .. } => {
                if !valid_id(&id) {
                    return err("bad request id");
                }
                let (Some(key), Some(sig)) = (b64url_decode(&key), b64url_decode(&signature)) else {
                    return err("bad device signature encoding");
                };
                match self.approver.approve_device(&id, &key, &sig) {
                    Ok(()) => ok(serde_json::json!({})),
                    Err(e) => err(&e.to_string()),
                }
            }
            HubRequest::Lock { key, .. } => {
                let Some(key) = b64url_decode(&key) else { return err("bad device key") };
                match self.approver.lock_device(&key) {
                    Ok(()) => ok(serde_json::json!({})),
                    Err(e) => err(&e.to_string()),
                }
            }
            HubRequest::Deny { id, .. } => {
                if !valid_id(&id) {
                    return err("bad request id");
                }
                match self.approver.deny(&id, "hub") {
                    Ok(()) => ok(serde_json::json!({})),
                    Err(e) => err(&e.to_string()),
                }
            }
            HubRequest::Secrets { .. } => match self.approver.secrets() {
                Ok(list) => {
                    let now = self.approver.now();
                    let secrets: Vec<serde_json::Value> = list
                        .into_iter()
                        .map(|s| {
                            serde_json::json!({
                                "group": rootnod_vault::group(&s.name), "name": s.name,
                                "policy": s.policy.to_string(), "helper": s.helper, "description": s.description,
                                "created_at": s.created_at, "updated_at": s.updated_at,
                                "usage": s.usage, "hints": s.hints(now),
                            })
                        })
                        .collect();
                    ok(serde_json::json!({ "vault": true, "secrets": secrets }))
                }
                Err(VaultOpError::Off(_)) => ok(serde_json::json!({ "vault": false, "secrets": [] })),
                Err(e) => err(&e.to_string()),
            },
            HubRequest::SecretLog { name, before, .. } => {
                if !rootnod_vault::valid_name(&name) {
                    return err("bad name");
                }
                let (items, more) = self.approver.secret_log(&name, before, SECRET_LOG_PAGE);
                ok(serde_json::json!({ "items": items, "more": more }))
            }
            HubRequest::AutoStatus { .. } => {
                let st = self.approver.auto_status();
                ok(serde_json::json!({
                    "mode": st.mode.name(), "paused": st.paused, "suspended": st.suspended,
                    "suspended_users": st.suspended_users, "today_auto": st.today_auto, "today_asked": st.today_asked,
                }))
            }
            HubRequest::AutoPause { .. } => match self.approver.auto_pause("hub") {
                Ok(()) => ok(serde_json::json!({})),
                Err(e) => err(&e),
            },
            HubRequest::StepUpBegin { .. } => match self.approver.step_up_begin() {
                Some(nonce) => ok(serde_json::json!({ "nonce": b64url(&nonce) })),
                None => err("no randomness"),
            },
            HubRequest::SecretChange { nonce, change, assertion, .. } => {
                let Some(nonce) = b64url_decode(&nonce).and_then(|n| <[u8; 32]>::try_from(n).ok()) else {
                    return err("bad nonce");
                };
                let change = match change.decode() {
                    Ok(c) => c,
                    Err(e) => return err(e),
                };
                let Some(raw) = assertion.decode() else { return err("bad assertion encoding") };
                match self.approver.secret_change(&nonce, &change, raw.response()) {
                    Ok(()) => ok(serde_json::json!({})),
                    Err(e) => err(&e.to_string()),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn frames() {
        let mut buf = Vec::new();
        write_frame(&mut buf, b"{}").unwrap();
        assert_eq!(read_frame(&mut buf.as_slice()), Some(b"{}".to_vec()));
        // Zero, oversized and truncated frames are refused.
        assert_eq!(read_frame(&mut [0u8, 0, 0, 0].as_slice()), None);
        assert_eq!(read_frame(&mut (MAX_FRAME as u32 + 1).to_be_bytes().as_slice()), None);
        assert_eq!(read_frame(&mut [0u8, 0, 0, 5, b'{'].as_slice()), None);
        assert!(write_frame(&mut Vec::new(), &vec![0; MAX_REPLY + 1]).is_err());
    }

    #[test]
    fn requests_are_strict() {
        let p = |s: &str| serde_json::from_str::<HubRequest>(s).is_ok();
        assert!(p(r#"{"v":1,"op":"pending"}"#));
        assert!(!p(r#"{"v":1,"op":"pending","extra":1}"#));
        assert!(!p(r#"{"v":1,"op":"approve_terminal","id":"0011223344556677"}"#));
        assert!(!p(r#"{"v":1,"op":"create","argv":["id"]}"#));
        assert!(!p(r#"{"op":"pending"}"#));
        assert!(p(r#"{"v":1,"op":"deny","id":"0011223344556677"}"#));
        assert!(p(r#"{"v":1,"op":"history"}"#) && p(r#"{"v":1,"op":"history","before":7}"#));
        assert!(!p(r#"{"v":1,"op":"history","before":"x"}"#) && !p(r#"{"v":1,"op":"history","limit":1000}"#));
        assert!(!p(
            r#"{"v":1,"op":"approve","id":"0011223344556677","scope":{"kind":"once","secs":5},"assertion":{"credential_id":"","client_data_json":"","authenticator_data":"","signature":""}}"#
        ));
        assert!(p(r#"{"v":1,"op":"secrets"}"#) && p(r#"{"v":1,"op":"step_up_begin"}"#));
        assert!(p(r#"{"v":1,"op":"lock","key":"BA"}"#) && !p(r#"{"v":1,"op":"lock"}"#));
        assert!(p(r#"{"v":1,"op":"approve_device","id":"0011223344556677","key":"BA","signature":"AA"}"#));
        assert!(!p(
            r#"{"v":1,"op":"approve_device","id":"0011223344556677","key":"BA","signature":"AA","scope":{"kind":"once"}}"#
        ));
        assert!(p(r#"{"v":1,"op":"secret_log","name":"a","before":null}"#));
        // No way to read a value, and no vault change without a nonce and an assertion.
        for op in [
            "secret_get",
            "release",
            "secret_value",
            "secret_set",
            "secret_policy",
            "secret_delete",
            "secret_rename",
            "secret_group_grant",
            "secret-group-grant",
            "secret-rename",
        ] {
            assert!(!p(&format!(r#"{{"v":1,"op":"{op}","name":"a"}}"#)), "{op}");
        }
        assert!(!p(r#"{"v":1,"op":"secret_change","change":{"kind":"delete","name":"a"}}"#));
        assert!(!p(
            r#"{"v":1,"op":"secret_change","nonce":"","change":{"kind":"delete","name":"a","value":"x"},"assertion":{"credential_id":"","client_data_json":"","authenticator_data":"","signature":""}}"#
        ));
        // Auto-approval: status and pause, never resume (ADR-0016 §5).
        assert!(p(r#"{"v":1,"op":"auto_status"}"#) && p(r#"{"v":1,"op":"auto_pause"}"#));
        for bad in [
            r#"{"v":1,"op":"auto_resume"}"#,
            r#"{"v":1,"op":"auto_pause","on":false}"#,
            r#"{"v":1,"op":"auto_status","mode":"off"}"#,
            r#"{"op":"auto_pause"}"#,
        ] {
            assert!(!p(bad), "{bad}");
        }
        // No enrolment of any kind through the hub.
        for op in ["enroll_begin", "enroll_finish", "enroll_confirm", "enroll", "revoke"] {
            assert!(!p(&format!(r#"{{"v":1,"op":"{op}","token":"00112233445566778899aabbccddeeff"}}"#)), "{op}");
        }
        assert!(valid_id("0011223344556677"));
        assert!(!valid_id("0011223344556677 "));
        assert!(!valid_id("00112233445566AA"));
    }
}
