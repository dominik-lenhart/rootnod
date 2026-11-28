//! Hub sessions (P2-02, ported in spirit from Dove's `admin_ui/auth.rs`).
//!
//! - A session is created only by a passkey sign-in that the approver verified ([`rootnod_core::login_challenge`]).
//!   It allows viewing and denying; approving always needs a fresh request-bound assertion (ADR-0006).
//! - The cookie (`__Host-rootnod`, Secure, HttpOnly, SameSite=Strict) carries 32 random bytes; the store keeps only
//!   their SHA-256, in memory and, when opened with a path, in SQLite, so a hub restart (an update) does not sign the
//!   phone out. A session lasts [`SESSION_TTL_SECS`]: it can view and deny, never approve.
//! - The CSRF token is a one-way hash of the cookie token, so it needs no storage and reveals nothing about the
//!   cookie. Every state-changing request must send it in `x-csrf-token`.

use std::collections::HashMap;
use std::sync::Mutex;

use axum::http::{HeaderMap, HeaderValue, header};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

pub const COOKIE: &str = "__Host-rootnod";
pub const CSRF_HEADER: &str = "x-csrf-token";
pub const SESSION_TTL_SECS: u64 = 7 * 24 * 3600;
pub const MAX_SESSIONS: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    pub credential_id: String,
    pub expires_at: u64,
    pub csrf: String,
}

/// SHA-256 of the cookie token → (credential id, expiry, creation order).
type Store = HashMap<[u8; 32], (String, u64, u64)>;

#[derive(Default)]
pub struct Sessions {
    map: Mutex<(Store, u64)>,
    /// Where sessions outlive a restart; `None` keeps them in memory only.
    db: Option<Mutex<rusqlite::Connection>>,
}

impl std::fmt::Debug for Sessions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sessions").field("persistent", &self.db.is_some()).finish_non_exhaustive()
    }
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn hash(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

/// The CSRF token of the session whose cookie token is `token`.
pub fn csrf_for(token: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"rootnod-hub-csrf\0");
    h.update(token.as_bytes());
    URL_SAFE_NO_PAD.encode(h.finalize())
}

/// A cookie token is 32 random bytes in base64url (43 characters).
fn plausible(t: &str) -> bool {
    t.len() == 43 && t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// The session cookie's value. Two cookies of that name (one planted) count as none.
pub fn cookie_token(headers: &HeaderMap) -> Option<String> {
    let mut found = None;
    for v in headers.get_all(header::COOKIE) {
        let Ok(s) = v.to_str() else { continue };
        for part in s.split(';') {
            if let Some((k, v)) = part.trim().split_once('=')
                && k == COOKIE
            {
                if found.is_some() {
                    return None;
                }
                found = Some(v.to_string());
            }
        }
    }
    found.filter(|t| plausible(t))
}

pub fn set_cookie(token: &str) -> HeaderValue {
    HeaderValue::from_str(&format!(
        "{COOKIE}={token}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age={SESSION_TTL_SECS}"
    ))
    .unwrap_or_else(|_| HeaderValue::from_static(""))
}

pub fn clear_cookie() -> HeaderValue {
    HeaderValue::from_static("__Host-rootnod=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0")
}

impl Sessions {
    /// Sessions kept in SQLite at `path` (only the token hashes), loading the live ones.
    pub fn open(path: &std::path::Path) -> Result<Self, String> {
        let e = |e: rusqlite::Error| format!("{}: {e}", path.display());
        let db = rusqlite::Connection::open(path).map_err(e)?;
        db.execute_batch(
            "PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL;
             CREATE TABLE IF NOT EXISTS session (
                 hash BLOB PRIMARY KEY, credential TEXT NOT NULL, expires_at INTEGER NOT NULL, seq INTEGER NOT NULL);",
        )
        .map_err(e)?;
        let now = i64::try_from(now()).unwrap_or(i64::MAX);
        db.execute("DELETE FROM session WHERE expires_at <= ?1", [now]).map_err(e)?;
        let mut store = Store::new();
        let mut max_seq = 0u64;
        {
            let mut stmt = db.prepare("SELECT hash, credential, expires_at, seq FROM session").map_err(e)?;
            let rows = stmt
                .query_map([], |r| {
                    Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?, r.get::<_, i64>(3)?))
                })
                .map_err(e)?;
            for row in rows {
                let (hash, cred, exp, seq) = row.map_err(e)?;
                let (Ok(hash), Ok(exp), Ok(seq)) = (<[u8; 32]>::try_from(hash), u64::try_from(exp), u64::try_from(seq))
                else {
                    continue;
                };
                max_seq = max_seq.max(seq);
                store.insert(hash, (cred, exp, seq));
            }
        }
        Ok(Sessions { map: Mutex::new((store, max_seq)), db: Some(Mutex::new(db)) })
    }

    /// Writes through to SQLite. A failed write leaves the session in memory: it then ends with the process.
    fn persist(&self, f: impl FnOnce(&rusqlite::Connection) -> rusqlite::Result<usize>) {
        if let Some(db) = &self.db {
            let db = db.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Err(e) = f(&db) {
                eprintln!("rootnod-hub: session store: {e}");
            }
        }
    }

    /// A new session for a verified sign-in: the cookie token and the session. The oldest session is dropped when
    /// the store is full.
    pub fn create(&self, credential_id: String) -> Option<(String, Session)> {
        let mut raw = [0u8; 32];
        getrandom::fill(&mut raw).ok()?;
        let token = URL_SAFE_NO_PAD.encode(raw);
        let now = now();
        let expires_at = now + SESSION_TTL_SECS;
        let mut guard = self.map.lock().ok()?;
        let (m, seq) = &mut *guard;
        m.retain(|_, (_, exp, _)| *exp > now);
        let mut evicted = None;
        if m.len() >= MAX_SESSIONS
            && let Some(oldest) = m.iter().min_by_key(|(_, (_, _, n))| *n).map(|(k, _)| *k)
        {
            m.remove(&oldest);
            evicted = Some(oldest);
        }
        *seq += 1;
        let h = hash(&token);
        m.insert(h, (credential_id.clone(), expires_at, *seq));
        let seq = *seq;
        drop(guard);
        let to_i64 = |v: u64| i64::try_from(v).unwrap_or(i64::MAX);
        self.persist(|db| {
            db.execute("DELETE FROM session WHERE expires_at <= ?1", [to_i64(now)])?;
            if let Some(old) = evicted {
                db.execute("DELETE FROM session WHERE hash = ?1", [old.as_slice()])?;
            }
            db.execute(
                "INSERT OR REPLACE INTO session (hash, credential, expires_at, seq) VALUES (?1, ?2, ?3, ?4)",
                rusqlite::params![h.as_slice(), credential_id, to_i64(expires_at), to_i64(seq)],
            )
        });
        let csrf = csrf_for(&token);
        Some((token, Session { credential_id, expires_at, csrf }))
    }

    /// The live session of the request's cookie.
    pub fn lookup(&self, headers: &HeaderMap) -> Option<Session> {
        let token = cookie_token(headers)?;
        let m = self.map.lock().ok()?;
        let (cred, exp, _) = m.0.get(&hash(&token))?;
        (*exp > now()).then(|| Session { credential_id: cred.clone(), expires_at: *exp, csrf: csrf_for(&token) })
    }

    pub fn remove(&self, headers: &HeaderMap) {
        let Some(t) = cookie_token(headers) else { return };
        let h = hash(&t);
        if let Ok(mut m) = self.map.lock() {
            m.0.remove(&h);
        }
        self.persist(|db| db.execute("DELETE FROM session WHERE hash = ?1", [h.as_slice()]));
    }
}

/// Constant-time comparison of the presented CSRF header with the session's token.
pub fn csrf_ok(s: &Session, headers: &HeaderMap) -> bool {
    let presented = headers.get(CSRF_HEADER).map(HeaderValue::as_bytes).unwrap_or_default();
    s.csrf.len() == presented.len() && bool::from(s.csrf.as_bytes().ct_eq(presented))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn with_cookie(v: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.append(header::COOKIE, HeaderValue::from_str(v).unwrap());
        h
    }

    #[test]
    fn sessions_and_csrf() {
        let s = Sessions::default();
        let (token, sess) = s.create("cred".into()).unwrap();
        let h = with_cookie(&format!("a=b; {COOKIE}={token}"));
        assert_eq!(s.lookup(&h).unwrap().credential_id, "cred");
        let mut post = h.clone();
        post.insert(CSRF_HEADER, HeaderValue::from_str(&sess.csrf).unwrap());
        assert!(csrf_ok(&sess, &post));
        post.insert(CSRF_HEADER, HeaderValue::from_static("x"));
        assert!(!csrf_ok(&sess, &post));
        assert!(!csrf_ok(&sess, &h));
        // A planted second cookie, or a malformed one, counts as none.
        assert!(s.lookup(&with_cookie(&format!("{COOKIE}={token}; {COOKIE}={token}"))).is_none());
        assert!(s.lookup(&with_cookie(&format!("{COOKIE}=short"))).is_none());
        // An unknown token of the right shape.
        assert!(s.lookup(&with_cookie(&format!("{COOKIE}={}", "A".repeat(43)))).is_none());
        s.remove(&h);
        assert!(s.lookup(&h).is_none());
        assert_ne!(csrf_for(&token), token);
    }

    #[test]
    fn sessions_outlive_a_restart() {
        let dir = std::env::temp_dir().join(format!("rootnod-sessions-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sessions.db");
        let _ = std::fs::remove_file(&path);
        let (kept, gone) = {
            let s = Sessions::open(&path).unwrap();
            let kept = s.create("cred".into()).unwrap().0;
            let gone = s.create("cred".into()).unwrap().0;
            s.remove(&with_cookie(&format!("{COOKIE}={gone}")));
            (kept, gone)
        };
        let s = Sessions::open(&path).unwrap();
        assert_eq!(s.lookup(&with_cookie(&format!("{COOKIE}={kept}"))).unwrap().credential_id, "cred");
        assert!(s.lookup(&with_cookie(&format!("{COOKIE}={gone}"))).is_none());
        // Only hashes are stored, never a token.
        let raw = std::fs::read(&path).unwrap();
        assert!(!raw.windows(kept.len()).any(|w| w == kept.as_bytes()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_store_is_bounded() {
        let s = Sessions::default();
        let first = s.create("c".into()).unwrap().0;
        for _ in 0..MAX_SESSIONS {
            s.create("c".into()).unwrap();
        }
        assert!(s.lookup(&with_cookie(&format!("{COOKIE}={first}"))).is_none());
        assert!(s.map.lock().unwrap().0.len() <= MAX_SESSIONS);
    }
}
