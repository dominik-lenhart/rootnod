//! The approver's side of `rootnod-proxy` (P7-07, P7-08, ADR-0015).
//!
//! The proxy runs under its own system user and reaches the approver over its own socket (`crate::proxy`). It may
//! have a value only for a secret the owner bound to a proxy route at root's terminal, with policy `allow`, and only
//! for a caller uid in `secret_users`; each fetch is journaled like an allowed secret request. A GitHub App key is
//! never released: the approver signs a short JWT with it, the proxy exchanges that for an installation token and
//! hands the token back, and the approver stores it as an ordinary, expiring secret.

use aws_lc_rs::signature::{RSA_PKCS1_SHA256, RsaKeyPair};
use base64::Engine as _;
use rootnod_vault::{GithubApp, ProxyRoute};
use zeroize::Zeroizing;

use super::*;

/// How long a JWT for GitHub is valid, in seconds after it is issued (GitHub allows 10 minutes; the proxy uses it at
/// once). Its `iat` lies 60 s back for clock drift, as GitHub recommends.
pub const JWT_SECS: u64 = 120;
/// The longest a minted token may claim to live (GitHub's are 1 hour), in seconds from now.
pub const MAX_TOKEN_SECS: u64 = 3600 + 300;
/// A minted token's largest size (GitHub's are about 40 to 100 bytes).
const MAX_TOKEN_LEN: usize = 1024;
/// Values the proxy may fetch per minute, for all callers together (it caches them, so it needs few).
const PROXY_RELEASES_PER_MINUTE: u32 = 120;
/// JWTs per GitHub App key within [`JWT_WINDOW`] seconds. A token lives an hour and is minted again 10 minutes before
/// it runs out, so one JWT in about 50 minutes is normal; three in ten minutes leave room for a retry or two, and no
/// more: a JWT carries the whole App's power.
pub const JWTS_PER_WINDOW: usize = 3;
pub const JWT_WINDOW: u64 = 600;

/// What the proxy serves: who may use it, the routes, and the GitHub App keys it mints tokens for. Never a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyCatalog {
    pub users: Vec<u32>,
    /// Secrets with a route and policy `allow`, sorted by name.
    pub routes: Vec<(String, ProxyRoute)>,
    /// The names of the records that are GitHub App keys.
    pub apps: Vec<String>,
}

/// An RSA private key from PEM (`RSA PRIVATE KEY`, PKCS#1, as GitHub hands it out, or `PRIVATE KEY`, PKCS#8).
pub(crate) fn rsa_key(pem: &[u8]) -> Option<RsaKeyPair> {
    let text = std::str::from_utf8(pem).ok()?;
    for (label, pkcs8) in [("RSA PRIVATE KEY", false), ("PRIVATE KEY", true)] {
        let begin = format!("-----BEGIN {label}-----");
        let end = format!("-----END {label}-----");
        let Some(start) = text.find(&begin) else { continue };
        let body = &text[start + begin.len()..];
        let body = &body[..body.find(&end)?];
        let b64: Zeroizing<String> = Zeroizing::new(body.chars().filter(|c| !c.is_ascii_whitespace()).collect());
        let der = Zeroizing::new(base64::engine::general_purpose::STANDARD.decode(b64.as_bytes()).ok()?);
        return if pkcs8 { RsaKeyPair::from_pkcs8(&der).ok() } else { RsaKeyPair::from_der(&der).ok() };
    }
    None
}

/// A JWT (RS256) for GitHub App `app_id`, issued at `now`.
pub(crate) fn github_jwt(key: &RsaKeyPair, app_id: u64, now: u64) -> Option<String> {
    let header = rootnod_passkey::b64url(br#"{"alg":"RS256","typ":"JWT"}"#);
    let claims = serde_json::json!({"iat": now.saturating_sub(60), "exp": now + JWT_SECS, "iss": app_id});
    let payload = rootnod_passkey::b64url(claims.to_string().as_bytes());
    let signing_input = format!("{header}.{payload}");
    let mut sig = vec![0u8; key.public_modulus_len()];
    key.sign(&RSA_PKCS1_SHA256, &aws_lc_rs::rand::SystemRandom::new(), signing_input.as_bytes(), &mut sig).ok()?;
    Some(format!("{signing_input}.{}", rootnod_passkey::b64url(&sig)))
}

/// A token as GitHub mints it: printable ASCII without spaces, 1 to [`MAX_TOKEN_LEN`] bytes.
fn valid_token(t: &[u8]) -> bool {
    (1..=MAX_TOKEN_LEN).contains(&t.len()) && t.iter().all(u8::is_ascii_graphic)
}

impl Approver {
    /// The proxy's catalog (names, routes and users; never a value).
    pub fn proxy_catalog(&self) -> Result<ProxyCatalog, VaultOpError> {
        let (v, _g) = self.vault()?;
        let (mut routes, mut apps) = (Vec::new(), Vec::new());
        for name in v.list().map_err(VaultOpError::Vault)? {
            // One damaged record does not take the other routes down.
            let Ok(r) = v.record(&name) else { continue };
            if r.github_app.is_some() {
                apps.push(name);
            } else if let Some(route) = r.proxy.filter(|p| p.valid() && r.policy == SecretPolicy::Allow) {
                routes.push((name, route));
            }
        }
        Ok(ProxyCatalog { users: self.cfg.secret_users.clone(), routes, apps })
    }

    /// The value of `name` for the proxy (`peer`, already checked to be the proxy's user), which forwards a request of
    /// `caller` with it. Only for a caller in `secret_users` and a secret with a proxy route and policy `allow`;
    /// journaled like an allowed secret request (requester: the proxy; the command line names the caller and the
    /// upstream), then released as usual (the policy is read again). Returns the route too, read in the same step as
    /// the policy: the proxy uses the value only with exactly that route.
    pub fn proxy_release(
        &self,
        peer: &PeerInfo,
        name: &str,
        caller: u32,
    ) -> Result<(zeroize::Zeroizing<Vec<u8>>, ProxyRoute), VaultOpError> {
        let now = self.clock.now();
        let refused = |reason: String| {
            let e = Event::SecretRefused { name: name.into(), uid: caller, pid: peer.pid, reason: reason.clone() };
            match self.lock().log(now, e) {
                Ok(_) => VaultOpError::Refused(reason),
                Err(_) => VaultOpError::Journal,
            }
        };
        if !self.may_ask_secrets(caller) {
            // Not journaled, as at the secret socket: the proxy refuses such callers before it asks.
            return Err(VaultOpError::Refused(format!("uid {caller} may not ask for secrets (secret_users)")));
        }
        {
            let minute = now / 60;
            let mut rate = self.proxy_rate.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if rate.0 != minute {
                *rate = (minute, 0);
            }
            if rate.1 >= PROXY_RELEASES_PER_MINUTE {
                return Err(VaultOpError::Refused("too many proxy fetches, try again in a minute".into()));
            }
            rate.1 += 1;
        }
        // The guard is dropped before `release`, which takes the vault lock itself.
        let route = {
            let (v, _g) = self.vault()?;
            match v.record(name) {
                Err(VaultError::NotFound(_)) => return Err(refused(format!("no secret named {name}"))),
                Err(e) => return Err(refused(e.to_string())),
                Ok(r) if r.github_app.is_some() => {
                    return Err(refused(format!("secret {name} is a GitHub App key; it is never released")));
                }
                Ok(r) if r.policy != SecretPolicy::Allow => {
                    return Err(refused(format!("secret {name} has policy {}; the proxy needs allow", r.policy)));
                }
                Ok(r) => match r.proxy {
                    Some(p) if p.valid() => p,
                    _ => return Err(refused(format!("secret {name} has no proxy route"))),
                },
            }
        };
        // P8-04 (review L4): the proxy serves many callers from its cache and the approver cannot tell the caller's
        // working directory (sock_diag gives the uid, not the process), so a bound secret is never served through it:
        // refused, not released unbound.
        if !self.lock().secret_log.binding(name).is_empty() {
            return Err(refused(format!(
                "secret {name} is bound to its project; the proxy cannot tell where a caller runs, so it does not serve it"
            )));
        }
        let mut nonce = [0u8; 32];
        getrandom::fill(&mut nonce).map_err(|_| VaultOpError::Refused("no randomness".into()))?;
        let label = "allow+proxy";
        let mut ph = Sha256::new();
        ph.update(b"rootnod/v1/secret-policy\0");
        ph.update(name.as_bytes());
        ph.update(b"\0");
        ph.update(label.as_bytes());
        let mut argv = vec![b"rootnod-proxy".to_vec(), format!("--for-uid={caller}").into_bytes()];
        argv.push(route.upstream.clone().into_bytes());
        let request = Request {
            host_id: self.cfg.host_id.clone(),
            requester: Requester { uid: peer.uid, pid: peer.pid, start_time: peer.start_time, boot_id: self.boot_id },
            ancestry: peer.ancestry.clone(),
            action: Action::Secret(SecretAction { name: name.into(), env: None, argv, cwd: peer.cwd.clone() }),
            rule: RuleRef { id: format!("secret:{label}"), policy_hash: ph.finalize().into() },
            nonce,
            created_at: now,
            expires_at: now + self.ttl(),
        };
        let a = Admit {
            verdict: Verdict::Allow,
            rule_id: request.rule.id.clone(),
            deny_reason: None,
            rule_grantable: false,
            command_grantable: false,
            grant_keys: Vec::new(),
            max_grant_secs: 0,
            group_keys: Vec::new(),
        };
        match self.admit_with(request, a, &|_, _| false) {
            // The route goes with the value: the proxy refuses to use it with any other.
            Admission::Allow { id, .. } => self.release_for(name, Some(&id)).map(|v| (v, route)),
            Admission::Deny { reason, .. } => Err(VaultOpError::Refused(reason)),
            Admission::Ask { .. } | Admission::Judge { .. } => Err(VaultOpError::Refused("not allowed".into())),
        }
    }

    /// Binds `name` to a proxy route, or unbinds it (`None`). Root's terminal only (the admin socket): neither the
    /// phone nor the proxy can set a route. Journaled as a policy change (`proxy <upstream> <header> <scheme>`,
    /// `proxy off`), so an older approver still reads the journal.
    pub fn secret_proxy(&self, name: &str, route: Option<ProxyRoute>, via: &str) -> Result<(), VaultOpError> {
        if route.as_ref().is_some_and(|r| !r.valid()) {
            return Err(VaultOpError::Refused(
                "a route is https://<host>[:<port>][/<path>], a header name and an optional scheme".into(),
            ));
        }
        let (v, _g) = self.vault()?;
        let r = v.record(name).map_err(VaultOpError::Vault)?;
        if route.is_some() && r.github_app.is_some() {
            return Err(VaultOpError::Refused(format!("{name} is a GitHub App key; it is never sent anywhere")));
        }
        let label = match &route {
            Some(p) => format!("proxy {} {} {}", p.upstream, p.header, p.scheme.as_deref().unwrap_or("-")),
            None => "proxy off".into(),
        };
        self.journal(Event::SecretPolicy { name: name.into(), policy: label, via: via.into() })?;
        self.change(name, "proxy", || v.set_proxy(name, route, self.clock.now()))
    }

    /// Marks `key` as a GitHub App's private key that mints tokens into `app.token`, or unmarks it (`None`). Root's
    /// terminal only. The key must have policy `deny`, must parse as an RSA key, and may have no proxy route or helper
    /// mark; the token record may not be a key itself. Journaled as a policy change (`github-app ...`).
    pub fn secret_github_app(&self, key: &str, app: Option<GithubApp>, via: &str) -> Result<(), VaultOpError> {
        if app.as_ref().is_some_and(|a| !a.valid(key)) {
            return Err(VaultOpError::Refused("not a valid GitHub App binding".into()));
        }
        let (v, _g) = self.vault()?;
        let r = v.record(key).map_err(VaultOpError::Vault)?;
        let label = match &app {
            None => "github-app off".to_string(),
            Some(a) => {
                if r.policy != SecretPolicy::Deny {
                    return Err(VaultOpError::Refused(format!(
                        "{key} has policy {}; a GitHub App key needs deny first: rootnod admin secret policy {key} deny",
                        r.policy
                    )));
                }
                if r.proxy.is_some() || r.helper {
                    return Err(VaultOpError::Refused(format!("{key} has a proxy route or a helper mark; remove it")));
                }
                if rsa_key(&v.get(key).map_err(VaultOpError::Vault)?).is_none() {
                    return Err(VaultOpError::Refused(format!("{key} is not an RSA private key in PEM")));
                }
                match v.record(&a.token) {
                    Ok(t) if t.github_app.is_some() => {
                        return Err(VaultOpError::Refused(format!("{} is a GitHub App key itself", a.token)));
                    }
                    Ok(_) | Err(VaultError::NotFound(_)) => {}
                    Err(e) => return Err(VaultOpError::Vault(e)),
                }
                format!("github-app app={} installation={} token={}", a.app_id, a.installation_id, a.token)
            }
        };
        self.journal(Event::SecretPolicy { name: key.into(), policy: label, via: via.into() })?;
        self.change(key, "github-app", || v.set_github_app(key, app, self.clock.now()))
    }

    /// A JWT for the GitHub App whose key is `key`, and the binding (for the proxy, `peer`, which exchanges it for an
    /// installation token at once). The key itself stays here. A JWT is as strong as the App, so: refused for a key
    /// reported leaked (`rootnod admin secret leaked <key>`, until a new key is stored), at most [`JWTS_PER_WINDOW`]
    /// per [`JWT_WINDOW`] per key, and journaled before it is signed, like an allowed secret request for the key
    /// (rule `secret:jwt`; the command line names the App and the installation), so it shows in the key's log and in
    /// the leak report.
    pub fn github_jwt(&self, peer: &PeerInfo, key: &str) -> Result<(String, GithubApp), VaultOpError> {
        let now = self.clock.now();
        let app = {
            let (v, _g) = self.vault()?;
            let r = v.record(key).map_err(VaultOpError::Vault)?;
            let Some(app) = r.github_app.filter(|a| a.valid(key)) else {
                return Err(VaultOpError::Refused(format!("{key} is not a GitHub App key")));
            };
            app
        };
        if self.reported_leaked(key) {
            return Err(VaultOpError::Refused(format!(
                "{key} was reported leaked; it signs nothing until a new key is stored (rootnod admin secret set {key})"
            )));
        }
        {
            let mut issued = self.jwt_issued.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            let recent = issued.entry(key.to_string()).or_default();
            recent.retain(|t| t + JWT_WINDOW > now);
            if recent.len() >= JWTS_PER_WINDOW {
                return Err(VaultOpError::Refused(format!(
                    "{key}: {JWTS_PER_WINDOW} JWTs in {} minutes already; try again later",
                    JWT_WINDOW / 60
                )));
            }
            recent.push(now);
        }
        let mut nonce = [0u8; 32];
        getrandom::fill(&mut nonce).map_err(|_| VaultOpError::Refused("no randomness".into()))?;
        let mut ph = Sha256::new();
        ph.update(b"rootnod/v1/secret-policy\0");
        ph.update(key.as_bytes());
        ph.update(b"\0jwt");
        let argv = vec![
            b"rootnod-proxy".to_vec(),
            b"--github-jwt".to_vec(),
            format!("app={}", app.app_id).into_bytes(),
            format!("installation={}", app.installation_id).into_bytes(),
        ];
        let request = Request {
            host_id: self.cfg.host_id.clone(),
            requester: Requester { uid: peer.uid, pid: peer.pid, start_time: peer.start_time, boot_id: self.boot_id },
            ancestry: peer.ancestry.clone(),
            action: Action::Secret(SecretAction { name: key.into(), env: None, argv, cwd: peer.cwd.clone() }),
            rule: RuleRef { id: "secret:jwt".into(), policy_hash: ph.finalize().into() },
            nonce,
            created_at: now,
            expires_at: now + self.ttl(),
        };
        let a = Admit {
            verdict: Verdict::Allow,
            rule_id: request.rule.id.clone(),
            deny_reason: None,
            rule_grantable: false,
            command_grantable: false,
            grant_keys: Vec::new(),
            max_grant_secs: 0,
            group_keys: Vec::new(),
        };
        let id = match self.admit_with(request, a, &|_, _| false) {
            Admission::Allow { id, .. } => id,
            Admission::Deny { reason, .. } => return Err(VaultOpError::Refused(reason)),
            Admission::Ask { .. } | Admission::Judge { .. } => {
                return Err(VaultOpError::Refused("not allowed".into()));
            }
        };
        let signed = (|| {
            let (v, _g) = self.vault()?;
            // Read again: unbound or reported leaked while this was journaled signs nothing.
            let r = v.record(key).map_err(VaultOpError::Vault)?;
            if r.github_app.as_ref() != Some(&app) || self.reported_leaked(key) {
                return Err(VaultOpError::Refused(format!("{key} changed; nothing signed")));
            }
            let pem = v.get(key).map_err(VaultOpError::Vault)?;
            let signer =
                rsa_key(&pem).ok_or_else(|| VaultOpError::Refused(format!("{key} is not an RSA private key")))?;
            github_jwt(&signer, app.app_id, now).ok_or_else(|| VaultOpError::Refused("signing failed".into()))
        })();
        match signed {
            Ok(jwt) => Ok((jwt, app)),
            Err(e) => {
                self.not_released(&[(id, vec![key.to_string()])], &e.to_string());
                Err(e)
            }
        }
    }

    /// Stores a token the proxy minted with `key`'s App, valid until `expires_at`, as the record the binding names.
    /// A new record gets policy `allow` (the owner chose this when binding the App at root's terminal); an existing one
    /// keeps its policy, helper mark and route. Journaled as `secret_stored` via `github-app`.
    pub fn github_token(&self, key: &str, token: &[u8], expires_at: u64) -> Result<(), VaultOpError> {
        let now = self.clock.now();
        if !valid_token(token) {
            return Err(VaultOpError::Refused("not a token".into()));
        }
        if expires_at <= now || expires_at > now + MAX_TOKEN_SECS {
            return Err(VaultOpError::Refused("the token's expiry is not within the next hour".into()));
        }
        let (v, _g) = self.vault()?;
        let r = v.record(key).map_err(VaultOpError::Vault)?;
        let Some(app) = r.github_app.filter(|a| a.valid(key)) else {
            return Err(VaultOpError::Refused(format!("{key} is not a GitHub App key")));
        };
        match v.record(&app.token) {
            Ok(t) if t.github_app.is_some() => {
                return Err(VaultOpError::Refused(format!("{} is a GitHub App key itself", app.token)));
            }
            Ok(_) | Err(VaultError::NotFound(_)) => {}
            Err(e) => return Err(VaultOpError::Vault(e)),
        }
        self.journal(Event::SecretStored { name: app.token.clone(), via: "github-app".into() })?;
        self.change(&app.token, "store", || v.put_expiring(&app.token, token, expires_at, SecretPolicy::Allow, now))
    }
}
