//! GitHub App installation tokens (P7-08, ADR-0015). The approver signs a JWT with the App's key (which never leaves
//! it); the proxy exchanges it at `POST {api}/app/installations/{id}/access_tokens` for a token limited to the
//! owner's repositories and permissions, and hands the token back to the approver, which stores it as the App's
//! token record. A token is minted again [`REFRESH_BEFORE`] seconds before it expires, or when the last one failed.

use std::sync::Arc;

use hyper::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, USER_AGENT};
use zeroize::Zeroizing;

use crate::Proxy;

/// Mint again this long before the token expires (GitHub's live 1 hour).
pub const REFRESH_BEFORE: u64 = 600;
const MAX_REPLY: usize = 64 * 1024;

/// Seconds since the epoch of an RFC 3339 UTC time as GitHub writes it (`2026-11-20T13:00:00Z`).
pub fn parse_utc(t: &str) -> Option<u64> {
    let b = t.as_bytes();
    if b.len() != 20 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' || b[19] != b'Z'
    {
        return None;
    }
    let num = |r: std::ops::Range<usize>| -> Option<i64> {
        let s = t.get(r)?;
        if s.bytes().all(|c| c.is_ascii_digit()) { s.parse().ok() } else { None }
    };
    let (y, m, d, hh, mm, ss) = (num(0..4)?, num(5..7)?, num(8..10)?, num(11..13)?, num(14..16)?, num(17..19)?);
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) || hh > 23 || mm > 59 || ss > 60 {
        return None;
    }
    // Days from civil (Howard Hinnant), for the proleptic Gregorian calendar.
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    u64::try_from(days * 86_400 + hh * 3600 + mm * 60 + ss).ok()
}

/// The token and its expiry from GitHub's answer.
pub fn parse_token(body: &[u8]) -> Option<(Zeroizing<String>, u64)> {
    #[derive(serde::Deserialize)]
    struct Minted {
        token: String,
        expires_at: String,
    }
    let m: Minted = serde_json::from_slice(body).ok()?;
    let token = Zeroizing::new(m.token);
    Some((token, parse_utc(&m.expires_at)?))
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// Mints a token for every App key whose last token runs out within [`REFRESH_BEFORE`] (or that has none yet).
pub async fn refresh(proxy: &Arc<Proxy>, apps: &[String]) {
    for key in apps {
        let due = proxy.minted.lock().await.get(key).is_none_or(|exp| exp.saturating_sub(now()) < REFRESH_BEFORE);
        if !due {
            continue;
        }
        match mint(proxy, key).await {
            Ok(exp) => {
                proxy.minted.lock().await.insert(key.clone(), exp);
                eprintln!("rootnod-proxy: minted a token with {key}, valid until {exp}");
            }
            Err(e) => eprintln!("rootnod-proxy: minting with {key} failed: {e}"),
        }
    }
}

/// One token for `key`'s App, handed to the approver; its expiry.
async fn mint(proxy: &Arc<Proxy>, key: &str) -> Result<u64, String> {
    let (approver, k) = (proxy.approver.clone(), key.to_string());
    let (jwt, app) = tokio::task::spawn_blocking(move || approver.jwt(&k)).await.map_err(|e| e.to_string())??;
    let url = format!("{}/app/installations/{}/access_tokens", app.api, app.installation_id);
    let mut auth = Zeroizing::new(String::with_capacity(7 + jwt.len()));
    auth.push_str("Bearer ");
    auth.push_str(&jwt);
    let mut auth = hyper::header::HeaderValue::from_str(&auth).map_err(|_| "bad JWT")?;
    auth.set_sensitive(true);
    let body = serde_json::to_vec(&app.token_request()).map_err(|e| e.to_string())?;
    let resp = proxy
        .client
        .post(&url)
        .header(AUTHORIZATION, auth)
        .header(ACCEPT, "application/vnd.github+json")
        .header("x-github-api-version", "2022-11-28")
        .header(USER_AGENT, "rootnod-proxy")
        .header(CONTENT_TYPE, "application/json")
        .body(body)
        .send()
        .await
        .map_err(|e| format!("{} unreachable: {}", app.api, crate::error_kind(&e)))?;
    let status = resp.status();
    let body = crate::read_limited(resp, MAX_REPLY).await.map_err(|e| format!("{}: {e}", app.api))?;
    // GitHub's error body never holds the token, but it is not shown either: the status says enough.
    if status != hyper::StatusCode::CREATED {
        return Err(format!("{} answered {status}", app.api));
    }
    let body = Zeroizing::new(body);
    let (token, exp) = parse_token(&body).ok_or("GitHub's answer has no token and expiry")?;
    let (approver, k) = (proxy.approver.clone(), key.to_string());
    tokio::task::spawn_blocking(move || approver.token(&k, exp, token.as_bytes()))
        .await
        .map_err(|e| e.to_string())??;
    Ok(exp)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn times() {
        assert_eq!(parse_utc("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_utc("2026-11-20T13:00:00Z"), Some(1_795_179_600));
        assert_eq!(parse_utc("2000-02-29T23:59:59Z"), Some(951_868_799));
        for bad in ["2026-11-20T13:00:00", "2026-11-20 13:00:00Z", "2026-13-01T00:00:00Z", "2026-11-20T13:00:00+01:00"]
        {
            assert_eq!(parse_utc(bad), None, "{bad}");
        }
        let (t, e) = parse_token(br#"{"token":"ghs_x","expires_at":"1970-01-01T01:00:00Z","permissions":{}}"#).unwrap();
        assert_eq!((t.as_str(), e), ("ghs_x", 3600));
        assert!(parse_token(br#"{"message":"Bad credentials"}"#).is_none());
    }
}
