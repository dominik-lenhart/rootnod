//! What the owner binds to a secret at root's terminal for `rootnod-proxy` (P7-07, P7-08, ADR-0015): a proxy route
//! (the upstream that receives the value as a header) and a GitHub App (a private key that mints installation tokens
//! into another record). Both are fields of the record, left out when unset, so a vault without them reads as before;
//! an older approver refuses a record that carries one (`deny_unknown_fields`, fail closed).
//!
//! Like the policy, neither is authenticated: the directory is root's.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// The upstream a secret is sent to, and how. The proxy adds `<header>: [<scheme> ]<value>` to requests for this
/// route and to nothing else.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyRoute {
    /// `https://<host>[:<port>][/<base path>]`, see [`valid_upstream`].
    pub upstream: String,
    /// The header that carries the value, see [`valid_header`].
    pub header: String,
    /// Put before the value with one space (`Bearer`, `token`), or none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheme: Option<String>,
}

impl ProxyRoute {
    pub fn valid(&self) -> bool {
        valid_upstream(&self.upstream) && valid_header(&self.header) && self.scheme.as_deref().is_none_or(valid_scheme)
    }

    /// The host (and port) the value may go to: the authority of [`Self::upstream`].
    pub fn authority(&self) -> &str {
        authority(&self.upstream)
    }
}

/// A GitHub App whose private key is the record's value. The key never leaves the approver: it signs a short JWT that
/// `rootnod-proxy` exchanges for an installation token (1 hour), which is stored as the record `token`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GithubApp {
    pub app_id: u64,
    pub installation_id: u64,
    /// The record the minted token is stored in (an ordinary secret: policy, helper mark and proxy route as usual).
    pub token: String,
    /// The API base, `https://api.github.com` unless GitHub Enterprise.
    pub api: String,
    /// The repositories the token is limited to (names without the owner); empty: all of the installation's.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub repositories: Vec<String>,
    /// The permissions the token is limited to (`contents` → `write`); empty: all of the App's.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub permissions: BTreeMap<String, String>,
}

/// The most repositories and permissions one App binding names.
pub const MAX_APP_REPOSITORIES: usize = 500;
pub const MAX_APP_PERMISSIONS: usize = 64;

impl GithubApp {
    pub fn valid(&self, key_name: &str) -> bool {
        self.app_id > 0
            && self.installation_id > 0
            && crate::valid_name(&self.token)
            && self.token != key_name
            && valid_upstream(&self.api)
            && self.repositories.len() <= MAX_APP_REPOSITORIES
            && self.repositories.iter().all(|r| valid_repository(r))
            && self.permissions.len() <= MAX_APP_PERMISSIONS
            && self.permissions.iter().all(|(k, v)| valid_permission(k, v))
    }

    /// The body of `POST /app/installations/<id>/access_tokens`.
    pub fn token_request(&self) -> serde_json::Value {
        let mut body = serde_json::Map::new();
        if !self.repositories.is_empty() {
            body.insert("repositories".into(), self.repositories.clone().into());
        }
        if !self.permissions.is_empty() {
            let p: serde_json::Map<String, serde_json::Value> =
                self.permissions.iter().map(|(k, v)| (k.clone(), v.clone().into())).collect();
            body.insert("permissions".into(), p.into());
        }
        body.into()
    }
}

/// `https://<host>[:<port>][/<path>]`: lower-case host of `a-z 0-9 . -` (a DNS name or an IPv4 address), an optional
/// port 1-65535, and an optional base path of `A-Z a-z 0-9 - . _ ~` segments without `.` or `..`, no trailing `/`,
/// query, fragment, user info or percent sign. At most 200 bytes. Plain `http` is never a route.
pub fn valid_upstream(u: &str) -> bool {
    let Some(rest) = u.strip_prefix("https://") else { return false };
    if u.len() > 200 {
        return false;
    }
    let (auth, path) = match rest.find('/') {
        Some(i) => rest.split_at(i),
        None => (rest, ""),
    };
    let (host, port) = match auth.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (auth, None),
    };
    let host_ok = !host.is_empty()
        && host.len() <= 253
        && host.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'.' || c == b'-')
        && host.split('.').all(|l| !l.is_empty() && !l.starts_with('-') && !l.ends_with('-'));
    let port_ok = port.is_none_or(|p| {
        !p.is_empty() && !p.starts_with('0') && p.bytes().all(|c| c.is_ascii_digit()) && p.parse::<u16>().is_ok()
    });
    let path_ok = path.is_empty()
        || (path.len() > 1
            && path[1..].split('/').all(|s| {
                !s.is_empty()
                    && s != "."
                    && s != ".."
                    && s.bytes().all(|c| c.is_ascii_alphanumeric() || b"-._~".contains(&c))
            }));
    host_ok && port_ok && path_ok
}

fn authority(u: &str) -> &str {
    let rest = u.strip_prefix("https://").unwrap_or(u);
    rest.split('/').next().unwrap_or(rest)
}

/// Request headers a route may not carry the value in: they frame the request or are owned by the proxy.
const RESERVED_HEADERS: &[&str] = &[
    "host",
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "content-length",
    "content-type",
    "content-encoding",
    "accept-encoding",
    "cookie",
];

/// A header name of `A-Z a-z 0-9 -`, 1 to 64 bytes, not a reserved one (`Host`, `Content-Length`, the hop-by-hop
/// headers, `Cookie`).
pub fn valid_header(h: &str) -> bool {
    (1..=64).contains(&h.len())
        && h.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
        && !h.starts_with('-')
        && !RESERVED_HEADERS.contains(&h.to_ascii_lowercase().as_str())
}

/// A scheme of `A-Z a-z 0-9 - _`, 1 to 32 bytes (`Bearer`, `token`, `Basic`).
pub fn valid_scheme(s: &str) -> bool {
    (1..=32).contains(&s.len()) && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
}

/// A repository name: `A-Z a-z 0-9 . _ -`, 1 to 100 bytes, not `.` or `..`.
pub fn valid_repository(r: &str) -> bool {
    (1..=100).contains(&r.len())
        && r != "."
        && r != ".."
        && r.bytes().all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
}

/// A permission: a name of `a-z _` (1 to 64 bytes) and `read`, `write` or `admin`.
pub fn valid_permission(name: &str, level: &str) -> bool {
    (1..=64).contains(&name.len())
        && name.bytes().all(|c| c.is_ascii_lowercase() || c == b'_')
        && matches!(level, "read" | "write" | "admin")
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn upstreams() {
        for ok in [
            "https://api.cloudflare.com/client/v4",
            "https://api.github.com",
            "https://127.0.0.1:8443",
            "https://a.b-c.example:1/x/y_z~1.2",
        ] {
            assert!(valid_upstream(ok), "{ok}");
        }
        for bad in [
            "http://api.github.com",
            "https://",
            "https://API.github.com",
            "https://api.github.com/",
            "https://api.github.com//x",
            "https://api.github.com/a/../b",
            "https://api.github.com/./b",
            "https://api.github.com/%2e%2e",
            "https://api.github.com?x=1",
            "https://api.github.com#x",
            "https://user@api.github.com",
            "https://api.github.com:0",
            "https://api.github.com:65536",
            "https://api.github.com:08",
            "https://api.github.com:",
            "https://[::1]",
            "https://.example",
            "https://-a.example",
            "https://a..example",
            &format!("https://{}.example", "a".repeat(200)),
        ] {
            assert!(!valid_upstream(bad), "{bad}");
        }
        let r =
            ProxyRoute { upstream: "https://h.example:8443/v1".into(), header: "Authorization".into(), scheme: None };
        assert_eq!(r.authority(), "h.example:8443");
    }

    #[test]
    fn headers_schemes_repositories_permissions() {
        for ok in ["Authorization", "X-Api-Key", "PRIVATE-TOKEN", "x-auth-token"] {
            assert!(valid_header(ok), "{ok}");
        }
        for bad in ["", "Host", "content-length", "Cookie", "Transfer-Encoding", "X Key", "X:Y", "-x", "ü"] {
            assert!(!valid_header(bad), "{bad}");
        }
        assert!(valid_scheme("Bearer") && valid_scheme("token") && !valid_scheme("a b") && !valid_scheme(""));
        assert!(valid_repository("rootnod") && valid_repository("a.b_c-1"));
        assert!(!valid_repository("..") && !valid_repository("a/b") && !valid_repository(""));
        assert!(valid_permission("contents", "write") && valid_permission("pull_requests", "read"));
        assert!(!valid_permission("contents", "owner") && !valid_permission("Contents", "read"));
    }

    #[test]
    fn apps_and_the_token_request() {
        let mut app = GithubApp {
            app_id: 1,
            installation_id: 2,
            token: "github/token".into(),
            api: "https://api.github.com".into(),
            repositories: vec!["rootnod".into()],
            permissions: [("contents".to_string(), "write".to_string())].into(),
        };
        assert!(app.valid("github/app-key"));
        assert!(!app.valid("github/token"), "the token record is not the key record");
        assert_eq!(
            app.token_request(),
            serde_json::json!({"repositories": ["rootnod"], "permissions": {"contents": "write"}})
        );
        app.repositories.clear();
        app.permissions.clear();
        assert_eq!(app.token_request(), serde_json::json!({}));
        assert!(!GithubApp { app_id: 0, ..app.clone() }.valid("k"));
        assert!(!GithubApp { api: "http://api.github.com".into(), ..app.clone() }.valid("k"));
        // Records round-trip and refuse unknown fields.
        let j = serde_json::to_string(&app).unwrap();
        assert_eq!(serde_json::from_str::<GithubApp>(&j).unwrap(), app);
        assert!(serde_json::from_str::<GithubApp>(&j.replace('}', ",\"x\":1}")).is_err());
    }
}
