//! HTTP routes. Every response carries a strict CSP and no-store. Every request must come from an owner login
//! (`Tailscale-User-Login`, defense in depth only: any local process can reach loopback and set it). State-changing
//! requests must carry the exact `Origin` and a JSON body. Everything except sign-in needs a session created by a
//! passkey sign-in the approver verified, and POSTs need its CSRF token. None of this is the security boundary for
//! approval: an approval only counts if the approver verifies the owner's assertion over its own D.

use std::sync::Arc;

use axum::Json;
use axum::Router;
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::client::{ApproverClient, ClientError};
use crate::config::Config;
use crate::explain::{ExplainError, Explainer};
use crate::push::{AddError, Pusher, Subscription};
use crate::session::{self, Sessions};
use crate::view::{HistoryEntry, HistoryView, PendingEntry, RequestView};

pub const TAILSCALE_LOGIN: &str = "tailscale-user-login";
const MAX_BODY: usize = 32 * 1024;

#[derive(Debug, Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub approver: ApproverClient,
    pub sessions: Arc<Sessions>,
    /// Web Push (P2-06); `None` turns the push routes off. The inbox works either way.
    pub push: Option<Arc<Pusher>>,
    /// Explanations (ADR-0013); `None` unless `explain_socket` is set.
    pub explainer: Option<Arc<Explainer>>,
    /// The approver's unrevoked credential ids and when they were fetched: a session whose passkey was revoked ends.
    live_credentials: Arc<tokio::sync::Mutex<CredentialCache>>,
}

/// The unrevoked credential ids and when they were fetched.
type CredentialCache = Option<(std::time::Instant, Vec<String>)>;

/// How long the list of unrevoked credentials is reused before asking the approver again.
const CREDENTIALS_TTL: std::time::Duration = std::time::Duration::from_secs(30);

impl AppState {
    /// Whether the passkey a session was signed in with is still pinned and unrevoked. While the approver cannot be
    /// reached this says yes: every route needs the approver anyway, and fails there.
    async fn credential_live(&self, id: &str) -> bool {
        let mut cache = self.live_credentials.lock().await;
        let fresh = |c: &CredentialCache| c.as_ref().is_some_and(|(at, _)| at.elapsed() <= CREDENTIALS_TTL);
        let known = |c: &CredentialCache| c.as_ref().is_some_and(|(_, ids)| ids.iter().any(|x| x == id));
        // A passkey enrolled since the last look is not in the list yet: an unknown id always asks again.
        if fresh(&cache) && known(&cache) {
            return true;
        }
        match self.approver.call(&json!({"v":1,"op":"credentials"})).await {
            Ok(r) => {
                let ids = r
                    .get("credentials")
                    .and_then(Value::as_array)
                    .map(|a| a.iter().filter_map(|c| c.get("id").and_then(Value::as_str).map(String::from)).collect())
                    .unwrap_or_default();
                *cache = Some((std::time::Instant::now(), ids));
                known(&cache)
            }
            Err(_) => true,
        }
    }
}

impl AppState {
    pub fn new(config: Config) -> Self {
        let explainer =
            config.explain_socket.clone().map(|p| Arc::new(Explainer::new(p, config.explain_language.clone())));
        AppState {
            approver: ApproverClient::new(&config.approver_socket),
            config: Arc::new(config),
            sessions: Arc::new(Sessions::default()),
            push: None,
            explainer,
            live_credentials: Arc::default(),
        }
    }

    /// Sessions that outlive a restart (`Sessions::open`).
    pub fn with_sessions(mut self, sessions: Sessions) -> Self {
        self.sessions = Arc::new(sessions);
        self
    }

    pub fn with_push(mut self, push: Arc<Pusher>) -> Self {
        self.push = Some(push);
        self
    }
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/api/requests", get(list))
        .route("/api/credentials", get(credentials))
        .route("/api/history", get(history))
        .route("/api/requests/{id}/approve", post(approve))
        .route("/api/requests/{id}/deny", post(deny))
        .route("/api/requests/{id}/explain", post(explain))
        .route("/api/auto", get(auto_status))
        .route("/api/auto/pause", post(auto_pause))
        .route("/api/session", get(session_info))
        .route("/api/push", get(push_key))
        .route("/api/push/subscribe", post(push_subscribe))
        .route("/api/push/unsubscribe", post(push_unsubscribe))
        .route("/api/login/begin", post(login_begin))
        .route("/api/login/finish", post(login_finish))
        .route("/api/logout", post(logout))
        .route("/api/lock", post(lock))
        .route("/api/secrets", get(secrets))
        .route("/api/secrets/{name}/log", get(secret_log))
        .route("/api/step-up/begin", post(step_up_begin))
        .route("/api/secrets/change", post(secret_change))
        .route("/", get(static_file))
        .route("/{file}", get(static_file))
        .layer(middleware::from_fn_with_state(state.clone(), guard))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .layer(middleware::from_fn(security_headers))
        .with_state(state)
}

fn error(status: StatusCode, msg: &str) -> Response {
    (status, Json(json!({ "error": msg }))).into_response()
}

async fn security_headers(req: Request, next: Next) -> Response {
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    let set = |h: &mut HeaderMap, k: header::HeaderName, v: &'static str| {
        h.insert(k, HeaderValue::from_static(v));
    };
    set(
        h,
        header::CONTENT_SECURITY_POLICY,
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; \
         object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
    );
    set(h, header::X_CONTENT_TYPE_OPTIONS, "nosniff");
    set(h, header::REFERRER_POLICY, "no-referrer");
    set(h, header::CACHE_CONTROL, "no-store");
    set(h, header::X_FRAME_OPTIONS, "DENY");
    set(h, header::STRICT_TRANSPORT_SECURITY, "max-age=31536000");
    res
}

/// The owner check for every request, plus Origin, Sec-Fetch-Site and content type for state-changing ones.
async fn guard(State(s): State<AppState>, req: Request<Body>, next: Next) -> Response {
    let h = req.headers();
    let login = h.get(TAILSCALE_LOGIN).and_then(|v| v.to_str().ok());
    if !login.is_some_and(|l| s.config.owner_logins.iter().any(|o| o == l)) {
        return error(StatusCode::FORBIDDEN, "not an owner login");
    }
    if req.method() != Method::GET && req.method() != Method::HEAD {
        if h.get(header::ORIGIN).and_then(|v| v.to_str().ok()) != Some(s.config.origin.as_str()) {
            return error(StatusCode::FORBIDDEN, "cross-origin request");
        }
        if h.get("sec-fetch-site").is_some_and(|v| v != "same-origin") {
            return error(StatusCode::FORBIDDEN, "cross-site request");
        }
        let json = h
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.split(';').next().is_some_and(|t| t.trim().eq_ignore_ascii_case("application/json")));
        if !json {
            return error(StatusCode::UNSUPPORTED_MEDIA_TYPE, "expected application/json");
        }
    }
    let path = req.uri().path();
    // Sign-in comes before any session: the passkey is the credential. (Enrolment never goes through the hub.)
    if path.starts_with("/api/") && !path.starts_with("/api/login/") {
        let Some(sess) = s.sessions.lookup(h) else { return error(StatusCode::UNAUTHORIZED, "sign in first") };
        if !s.credential_live(&sess.credential_id).await {
            s.sessions.remove(h);
            return error(StatusCode::UNAUTHORIZED, "sign in first");
        }
        if req.method() != Method::GET && req.method() != Method::HEAD && !session::csrf_ok(&sess, h) {
            return error(StatusCode::FORBIDDEN, "bad csrf token");
        }
    }
    next.run(req).await
}

fn upstream(e: &ClientError) -> Response {
    match e {
        ClientError::Unavailable(_) => error(StatusCode::BAD_GATEWAY, "approver unavailable"),
        ClientError::Refused(m) => error(StatusCode::CONFLICT, m),
    }
}

fn valid_id(id: &str) -> bool {
    id.len() == 16 && id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

async fn list(State(s): State<AppState>) -> Response {
    match s.approver.call(&json!({"v":1,"op":"pending"})).await {
        Ok(reply) => {
            let entries: Vec<PendingEntry> =
                reply.get("requests").cloned().and_then(|r| serde_json::from_value(r).ok()).unwrap_or_default();
            let views: Vec<Value> = entries
                .iter()
                .filter_map(RequestView::from_entry)
                .map(|v| {
                    // The approver's own verdict (already in `v.explanation`) wins over the explainer's cache.
                    let cached = s.explainer.as_ref().filter(|_| v.explanation.is_none()).and_then(|x| x.cached(&v.d));
                    let mut j = serde_json::to_value(&v).unwrap_or(Value::Null);
                    if let (Some(x), Some(o)) = (cached, j.as_object_mut()) {
                        o.insert("explanation".into(), serde_json::to_value(x).unwrap_or(Value::Null));
                    }
                    j
                })
                .collect();
            Json(json!({ "requests": views })).into_response()
        }
        Err(e) => upstream(&e),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct HistoryQuery {
    before: Option<u64>,
}

/// Decided requests, newest first, a page at a time (`before` is the last page's smallest `seq`).
async fn history(State(s): State<AppState>, Query(q): Query<HistoryQuery>) -> Response {
    match s.approver.call(&json!({"v":1,"op":"history","before":q.before})).await {
        Ok(reply) => {
            let entries: Vec<HistoryEntry> =
                reply.get("items").cloned().and_then(|r| serde_json::from_value(r).ok()).unwrap_or_default();
            let items: Vec<HistoryView> = entries.iter().filter_map(HistoryView::from_entry).collect();
            let more = reply.get("more").and_then(Value::as_bool).unwrap_or(false);
            Json(json!({ "items": items, "more": more })).into_response()
        }
        Err(e) => upstream(&e),
    }
}

async fn credentials(State(s): State<AppState>) -> Response {
    match s.approver.call(&json!({"v":1,"op":"credentials"})).await {
        Ok(reply) => {
            Json(json!({ "credentials": reply.get("credentials").cloned().unwrap_or(Value::Null) })).into_response()
        }
        Err(e) => upstream(&e),
    }
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum ApproveBody {
    /// A passkey assertion over the approval challenge for `scope`.
    Passkey { scope: Value, assertion: Value },
    /// An unlocked device key's signature (ADR-0014), scope once.
    Device { device: DeviceSignature },
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DeviceSignature {
    key: String,
    signature: String,
}

/// Relays the owner's assertion, or an unlocked device key's signature. The approver checks the scope, recomputes the
/// challenge and verifies the signature; this handler adds nothing to the decision.
async fn approve(State(s): State<AppState>, Path(id): Path<String>, body: Option<Json<Value>>) -> Response {
    let Some(body) = body.and_then(|Json(v)| strict_approve_body(v)) else {
        return error(StatusCode::BAD_REQUEST, "bad body");
    };
    if !valid_id(&id) {
        return error(StatusCode::NOT_FOUND, "no such request");
    }
    let req = match body {
        ApproveBody::Passkey { scope, assertion } => {
            json!({"v":1,"op":"approve","id":id,"scope":scope,"assertion":assertion})
        }
        ApproveBody::Device { device } => {
            json!({"v":1,"op":"approve_device","id":id,"key":device.key,"signature":device.signature})
        }
    };
    match s.approver.call(&req).await {
        Ok(_) => Json(json!({ "approved": true })).into_response(),
        Err(e) => upstream(&e),
    }
}

/// An approve body with exactly the fields of one form (untagged serde enums ignore unknown fields).
fn strict_approve_body(v: Value) -> Option<ApproveBody> {
    let keys: Vec<&str> = v.as_object()?.keys().map(String::as_str).collect();
    let ok = matches!(keys.as_slice(), ["assertion", "scope"] | ["scope", "assertion"] | ["device"]);
    if ok { serde_json::from_value(v).ok() } else { None }
}

async fn deny(State(s): State<AppState>, Path(id): Path<String>) -> Response {
    if !valid_id(&id) {
        return error(StatusCode::NOT_FOUND, "no such request");
    }
    match s.approver.call(&json!({"v":1,"op":"deny","id":id})).await {
        Ok(_) => Json(json!({ "denied": true })).into_response(),
        Err(e) => upstream(&e),
    }
}

/// A plain-language hint about a pending request (ADR-0013), from the explainer. A POST, as each one costs a model
/// run. It reads the request from the approver's pending feed, so it explains what the phone shows and nothing else.
async fn explain(State(s): State<AppState>, Path(id): Path<String>) -> Response {
    if !valid_id(&id) {
        return error(StatusCode::NOT_FOUND, "no such request");
    }
    // A request the approver already judged (ADR-0016) is not explained again: its verdict is the answer, whether or
    // not an explainer is set up.
    let reply = match s.approver.call(&json!({"v":1,"op":"pending"})).await {
        Ok(r) => r,
        Err(e) if s.explainer.is_some() => return upstream(&e),
        Err(_) => return error(StatusCode::NOT_FOUND, "explanations are off"),
    };
    let entries: Vec<PendingEntry> =
        reply.get("requests").cloned().and_then(|r| serde_json::from_value(r).ok()).unwrap_or_default();
    let Some(view) = entries.iter().filter(|e| e.id == id).find_map(RequestView::from_entry) else {
        return error(StatusCode::NOT_FOUND, "no such request");
    };
    if let Some(x) = &view.explanation {
        return Json(json!({ "explanation": x })).into_response();
    }
    let Some(explainer) = s.explainer.clone() else { return error(StatusCode::NOT_FOUND, "explanations are off") };
    if view.too_large {
        return error(StatusCode::UNPROCESSABLE_ENTITY, "too large to explain; review it at the root terminal");
    }
    match explainer.explain(&view).await {
        Ok(e) => Json(json!({ "explanation": e })).into_response(),
        Err(ExplainError::TooLarge) => error(StatusCode::UNPROCESSABLE_ENTITY, "too long to explain"),
        Err(ExplainError::Failed(m)) => {
            eprintln!("rootnod-hub: explain {id}: {m}");
            error(StatusCode::BAD_GATEWAY, "no explanation right now")
        }
    }
}

/// Automatic approval as the approver reports it (ADR-0016): mode, pause, suspensions and today's two counts. An
/// approver from before it refuses the op as unknown; that reads as "off", so Settings simply has no such section.
async fn auto_status(State(s): State<AppState>) -> Response {
    match s.approver.call(&json!({"v":1,"op":"auto_status"})).await {
        Ok(r) => {
            let n = |k: &str| r.get(k).and_then(Value::as_u64).unwrap_or(0);
            let mode = r
                .get("mode")
                .and_then(Value::as_str)
                .filter(|m| matches!(*m, "observe" | "low" | "medium"))
                .unwrap_or("off");
            Json(json!({
                "mode": mode,
                "paused": r.get("paused").and_then(Value::as_bool).unwrap_or(false),
                "suspended": n("suspended"), "suspended_users": n("suspended_users"),
                "today_auto": n("today_auto"), "today_asked": n("today_asked"),
            }))
            .into_response()
        }
        Err(ClientError::Refused(_)) => Json(json!({ "mode": "off" })).into_response(),
        Err(e) => upstream(&e),
    }
}

/// Pauses automatic approval for everyone. The only thing the hub can do to it: it only tightens, so it needs no
/// passkey, but it sits behind the owner check, a session and the CSRF token like `deny`. Resuming is at root's
/// terminal (`rootnod admin auto resume`); there is no route for it here.
async fn auto_pause(State(s): State<AppState>) -> Response {
    match s.approver.call(&json!({"v":1,"op":"auto_pause"})).await {
        Ok(_) => Json(json!({ "paused": true })).into_response(),
        Err(e) => upstream(&e),
    }
}

async fn session_info(State(s): State<AppState>, headers: HeaderMap) -> Response {
    match s.sessions.lookup(&headers) {
        Some(sess) => Json(json!({ "csrf": sess.csrf, "expires_at": sess.expires_at })).into_response(),
        None => error(StatusCode::UNAUTHORIZED, "sign in first"),
    }
}

/// Starts a passkey sign-in: the approver's nonce and the challenge to sign, plus the credential ids to offer.
async fn login_begin(State(s): State<AppState>) -> Response {
    let begin = match s.approver.call(&json!({"v":1,"op":"login_begin"})).await {
        Ok(r) => r,
        Err(e) => return upstream(&e),
    };
    let creds = match s.approver.call(&json!({"v":1,"op":"credentials"})).await {
        Ok(r) => r.get("credentials").cloned().unwrap_or(Value::Null),
        Err(e) => return upstream(&e),
    };
    Json(json!({
        "nonce": begin["nonce"], "challenge": begin["challenge"], "credentials": creds,
        "unlock_secs": begin.get("unlock_secs").cloned().unwrap_or(json!(0)),
    }))
    .into_response()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LoginBody {
    nonce: String,
    assertion: Value,
    /// A device key to unlock with this sign-in (ADR-0014); the assertion is then over the unlock challenge.
    key: Option<String>,
}

/// A passkey sign-in, optionally unlocking a device key. Either way it starts a fresh session (and ends the one the
/// request came with, if any).
async fn login_finish(State(s): State<AppState>, headers: HeaderMap, body: Option<Json<LoginBody>>) -> Response {
    let Some(Json(body)) = body else { return error(StatusCode::BAD_REQUEST, "bad body") };
    let req = match &body.key {
        None => json!({"v":1,"op":"login_finish","nonce":body.nonce,"assertion":body.assertion}),
        Some(key) => json!({"v":1,"op":"unlock","nonce":body.nonce,"key":key,"assertion":body.assertion}),
    };
    let (cred, unlocked_until) = match s.approver.call(&req).await {
        Ok(r) => (
            r.get("credential_id").and_then(Value::as_str).unwrap_or_default().to_string(),
            r.get("expires_at").and_then(Value::as_u64),
        ),
        Err(ClientError::Refused(_)) => return error(StatusCode::UNAUTHORIZED, "sign-in failed"),
        Err(e) => return upstream(&e),
    };
    s.sessions.remove(&headers);
    let Some((token, sess)) = s.sessions.create(cred) else {
        return error(StatusCode::SERVICE_UNAVAILABLE, "no session");
    };
    let mut res = Json(json!({ "csrf": sess.csrf, "expires_at": sess.expires_at, "unlocked_until": unlocked_until }))
        .into_response();
    res.headers_mut().insert(header::SET_COOKIE, session::set_cookie(&token));
    res
}

/// The vault's secrets: names, policies and dates. The approver never sends a value here.
async fn secrets(State(s): State<AppState>) -> Response {
    match s.approver.call(&json!({"v":1,"op":"secrets"})).await {
        Ok(r) => Json(json!({ "vault": r["vault"], "secrets": r["secrets"] })).into_response(),
        Err(e) => upstream(&e),
    }
}

/// One secret's access log, newest first, a page at a time.
async fn secret_log(State(s): State<AppState>, Path(name): Path<String>, Query(q): Query<HistoryQuery>) -> Response {
    match s.approver.call(&json!({"v":1,"op":"secret_log","name":name,"before":q.before})).await {
        Ok(r) => Json(json!({ "items": r["items"], "more": r["more"] })).into_response(),
        Err(e) => upstream(&e),
    }
}

/// Starts a step-up for one vault change: the approver's nonce, plus the credential ids to offer. The phone computes
/// the challenge itself from the change the owner made.
async fn step_up_begin(State(s): State<AppState>) -> Response {
    let begin = match s.approver.call(&json!({"v":1,"op":"step_up_begin"})).await {
        Ok(r) => r,
        Err(e) => return upstream(&e),
    };
    let creds = match s.approver.call(&json!({"v":1,"op":"credentials"})).await {
        Ok(r) => r.get("credentials").cloned().unwrap_or(Value::Null),
        Err(e) => return upstream(&e),
    };
    Json(json!({ "nonce": begin["nonce"], "credentials": creds })).into_response()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChangeBody {
    nonce: String,
    change: Value,
    assertion: Value,
}

/// Relays a vault change and the owner's step-up. The approver checks the change and verifies the assertion over
/// it; this handler adds nothing to the decision, keeps nothing and logs nothing (the change may carry a new value).
async fn secret_change(State(s): State<AppState>, body: Option<Json<ChangeBody>>) -> Response {
    let Some(Json(body)) = body else { return error(StatusCode::BAD_REQUEST, "bad body") };
    let req = json!({"v":1,"op":"secret_change","nonce":body.nonce,"change":body.change,"assertion":body.assertion});
    match s.approver.call(&req).await {
        Ok(_) => Json(json!({ "changed": true })).into_response(),
        Err(e) => upstream(&e),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LockBody {
    /// The phone's device key, locked again (ADR-0014).
    key: Option<String>,
}

/// Locks the phone's device key: approving needs the passkey again.
async fn lock(State(s): State<AppState>, body: Option<Json<LockBody>>) -> Response {
    let Some(key) = body.and_then(|Json(b)| b.key) else { return error(StatusCode::BAD_REQUEST, "bad body") };
    match s.approver.call(&json!({"v":1,"op":"lock","key":key})).await {
        Ok(_) => Json(json!({ "locked": true })).into_response(),
        Err(e) => upstream(&e),
    }
}

/// Signs out, and locks the device key the phone names.
async fn logout(State(s): State<AppState>, headers: HeaderMap, body: Option<Json<LockBody>>) -> Response {
    let locked = match body.and_then(|Json(b)| b.key) {
        Some(key) => Some(s.approver.call(&json!({"v":1,"op":"lock","key":key})).await.is_ok()),
        None => None,
    };
    s.sessions.remove(&headers);
    let mut res = Json(json!({ "signed_out": true, "locked": locked })).into_response();
    res.headers_mut().insert(header::SET_COOKIE, session::clear_cookie());
    res
}

fn push_off() -> Response {
    error(StatusCode::NOT_FOUND, "push is not set up on this hub")
}

/// The key the browser subscribes with.
async fn push_key(State(s): State<AppState>) -> Response {
    match &s.push {
        Some(p) => Json(json!({ "key": p.vapid.public_b64() })).into_response(),
        None => push_off(),
    }
}

async fn push_subscribe(State(s): State<AppState>, body: Option<Json<Subscription>>) -> Response {
    let Some(p) = &s.push else { return push_off() };
    let Some(Json(sub)) = body else { return error(StatusCode::BAD_REQUEST, "bad subscription") };
    if let Err(e) = sub.check(&p.services) {
        return error(StatusCode::BAD_REQUEST, &e);
    }
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    match p.store.add(&sub, now) {
        Ok(()) => Json(json!({})).into_response(),
        Err(AddError::TooMany) => error(StatusCode::CONFLICT, "too many devices have notifications on"),
        Err(AddError::Db(_)) => error(StatusCode::SERVICE_UNAVAILABLE, "cannot store the subscription"),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Unsubscribe {
    endpoint: String,
}

async fn push_unsubscribe(State(s): State<AppState>, body: Option<Json<Unsubscribe>>) -> Response {
    let Some(p) = &s.push else { return push_off() };
    let Some(Json(u)) = body else { return error(StatusCode::BAD_REQUEST, "bad request") };
    match p.store.remove(&u.endpoint) {
        Ok(removed) => Json(json!({ "removed": removed })).into_response(),
        Err(_) => error(StatusCode::SERVICE_UNAVAILABLE, "cannot remove the subscription"),
    }
}

/// The embedded PWA. Static files need no session (the sign-in page is one of them), only the owner check.
async fn static_file(path: Option<Path<String>>) -> Response {
    let name = path.map(|Path(p)| p).unwrap_or_default();
    match crate::assets::get(&name) {
        Some((ctype, body)) => ([(header::CONTENT_TYPE, ctype)], body).into_response(),
        None => error(StatusCode::NOT_FOUND, "not found"),
    }
}
