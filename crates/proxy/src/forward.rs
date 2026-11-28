//! The pure parts of forwarding: which route a path names, which client headers pass, and scrubbing the value out of
//! whatever comes back.

use hyper::header::{HeaderMap, HeaderName, HeaderValue};

/// Headers that never pass in either direction: hop-by-hop headers (RFC 9110 7.6.1) and those the proxy sets itself.
const DROPPED: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "host",
    "content-length",
    // The body is scrubbed, so it must arrive uncompressed.
    "accept-encoding",
];

/// The route and the rest of the path from a request path `/<route>/<rest>`, where the route is a secret name with
/// its `/` written as `+` (`/shop+crm/v1/x` → `shop/crm`, `v1/x`). `None` for a path that could leave the
/// route's base path: a `.` or `..` segment, an empty segment, a backslash, or any of them percent-encoded.
pub fn split_path(path: &str) -> Option<(String, Option<&str>)> {
    let rest = path.strip_prefix('/')?;
    let (route, rest) = match rest.split_once('/') {
        Some((r, rest)) => (r, Some(rest)),
        None => (rest, None),
    };
    let name = route.replace('+', "/");
    if !rootnod_vault::valid_name(&name) {
        return None;
    }
    let Some(rest) = rest else { return Some((name, None)) };
    let lower = rest.to_ascii_lowercase();
    if rest.contains('\\') || ["%2e", "%2f", "%5c", "%00"].iter().any(|p| lower.contains(p)) {
        return None;
    }
    // An empty segment only at the end (the trailing slash some APIs want).
    let segments: Vec<&str> = rest.split('/').collect();
    let last = segments.len() - 1;
    if segments.iter().enumerate().any(|(i, s)| (s.is_empty() && i != last) || *s == "." || *s == "..") {
        return None;
    }
    Some((name, Some(rest)))
}

/// The upstream URL for `rest` (`None`: the base itself) and the query (as the client sent it) under `base`.
pub fn upstream_url(base: &str, rest: Option<&str>, query: Option<&str>) -> String {
    let mut u = String::from(base);
    if let Some(rest) = rest {
        u.push('/');
        u.push_str(rest);
    }
    if let Some(q) = query {
        u.push('?');
        u.push_str(q);
    }
    u
}

/// The headers that pass from the client to the upstream: all but [`DROPPED`], those the client's `Connection`
/// header names, and every copy of the route's header (`route_header`, any case), which the proxy then adds itself.
pub fn request_headers(client: &HeaderMap, route_header: &str) -> HeaderMap {
    let named: Vec<String> = client
        .get_all(hyper::header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(|s| s.trim().to_ascii_lowercase())
        .collect();
    let mut out = HeaderMap::new();
    for (k, v) in client {
        let n = k.as_str();
        if DROPPED.contains(&n) || named.iter().any(|x| x == n) || n.eq_ignore_ascii_case(route_header) {
            continue;
        }
        out.append(k.clone(), v.clone());
    }
    out.insert(hyper::header::ACCEPT_ENCODING, HeaderValue::from_static("identity"));
    out
}

/// `[<scheme> ]<value>` as a header value marked sensitive (never printed by the HTTP stack), or `None` if the value
/// cannot be one (a control character).
pub fn auth_value(scheme: Option<&str>, value: &[u8]) -> Option<HeaderValue> {
    let mut v = zeroize::Zeroizing::new(Vec::with_capacity(value.len() + 33));
    if let Some(s) = scheme {
        v.extend_from_slice(s.as_bytes());
        v.push(b' ');
    }
    v.extend_from_slice(value);
    let mut h = HeaderValue::from_bytes(&v).ok()?;
    h.set_sensitive(true);
    Some(h)
}

/// Every occurrence of `value` in `data` replaced by `[redacted:<name>]`. Values under 4 bytes are left alone (they
/// would match everywhere and cannot be told apart from content).
pub fn scrub(data: &[u8], value: &[u8], name: &str) -> Vec<u8> {
    if value.len() < 4 || data.len() < value.len() {
        return data.to_vec();
    }
    let mark = format!("[redacted:{name}]");
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0;
    while i < data.len() {
        if data[i..].starts_with(value) {
            out.extend_from_slice(mark.as_bytes());
            i += value.len();
        } else {
            out.push(data[i]);
            i += 1;
        }
    }
    out
}

/// The headers that pass from the upstream to the client: all but [`DROPPED`] and `content-encoding`, each scrubbed
/// of `value`. A header whose scrubbed form is no valid header value is dropped. A body in any `content-encoding` but
/// `identity` (asked for, yet sent compressed) could hide the value from the scrubber: the whole response is refused.
pub fn response_headers(upstream: &HeaderMap, value: &[u8], name: &str) -> Result<HeaderMap, String> {
    let mut out = HeaderMap::new();
    for (k, v) in upstream {
        let n = k.as_str();
        if n == "content-encoding" {
            let identity = v.to_str().is_ok_and(|e| e.split(',').all(|p| p.trim().eq_ignore_ascii_case("identity")));
            if !identity {
                return Err("the upstream sent a compressed body, which cannot be scrubbed".into());
            }
            continue;
        }
        if DROPPED.contains(&n) {
            continue;
        }
        if let Ok(v) = HeaderValue::from_bytes(&scrub(v.as_bytes(), value, name)) {
            out.append(HeaderName::from(k), v);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn paths() {
        assert_eq!(split_path("/cf/client/v4/user"), Some(("cf".into(), Some("client/v4/user"))));
        assert_eq!(split_path("/shop+crm/x"), Some(("shop/crm".into(), Some("x"))));
        assert_eq!(split_path("/cf"), Some(("cf".into(), None)));
        assert_eq!(split_path("/cf/"), Some(("cf".into(), Some(""))));
        assert_eq!(split_path("/cf/zones/"), Some(("cf".into(), Some("zones/"))));
        for bad in [
            "/",
            "",
            "cf/x",
            "/CF/x",
            "/a+b+c/x",
            "/cf/../x",
            "/cf/./x",
            "/cf/a//b",
            "/cf//",
            "/cf/x/..",
            "/cf/%2e%2e/x",
            "/cf/%2E./x",
            "/cf/a%2fb",
            "/cf/a\\b",
            "/cf/a%5Cb",
        ] {
            assert_eq!(split_path(bad), None, "{bad}");
        }
        assert_eq!(upstream_url("https://h/v4", Some("user"), Some("a=1")), "https://h/v4/user?a=1");
        assert_eq!(upstream_url("https://h", None, None), "https://h");
        assert_eq!(upstream_url("https://h", Some(""), None), "https://h/");
    }

    #[test]
    fn headers_and_scrubbing() {
        let mut h = HeaderMap::new();
        h.append("authorization", HeaderValue::from_static("Bearer client"));
        h.append("Authorization", HeaderValue::from_static("Bearer client-2"));
        h.append("x-keep", HeaderValue::from_static("1"));
        h.append("x-drop", HeaderValue::from_static("1"));
        h.append("connection", HeaderValue::from_static("x-drop, keep-alive"));
        h.append("accept-encoding", HeaderValue::from_static("gzip"));
        h.append("host", HeaderValue::from_static("evil"));
        let out = request_headers(&h, "Authorization");
        assert!(out.get("authorization").is_none() && out.get("x-drop").is_none() && out.get("host").is_none());
        assert_eq!(out.get("x-keep").unwrap(), "1");
        assert_eq!(out.get("accept-encoding").unwrap(), "identity");
        let out = request_headers(&h, "X-Keep");
        assert!(out.get("x-keep").is_none() && out.get_all("authorization").iter().count() == 2);

        let v = auth_value(Some("Bearer"), b"tok-123").unwrap();
        assert!(v.is_sensitive() && v == "Bearer tok-123");
        assert!(auth_value(None, b"a\nb").is_none());
        assert_eq!(scrub(b"x tok-123 y tok-123", b"tok-123", "cf"), b"x [redacted:cf] y [redacted:cf]");
        assert_eq!(scrub(b"abc", b"abc", "cf"), b"abc", "too short to scrub");
        let mut up = HeaderMap::new();
        up.append("x-echo", HeaderValue::from_static("Bearer tok-123"));
        up.append("content-encoding", HeaderValue::from_static("identity"));
        up.append("transfer-encoding", HeaderValue::from_static("chunked"));
        let out = response_headers(&up, b"tok-123", "cf").unwrap();
        assert_eq!(out.get("x-echo").unwrap(), "Bearer [redacted:cf]");
        assert!(out.get("content-encoding").is_none() && out.get("transfer-encoding").is_none());
    }

    #[test]
    fn a_compressed_response_is_refused() {
        for enc in ["gzip", "br", "deflate", "identity, gzip", "x-unknown"] {
            let mut up = HeaderMap::new();
            up.append("content-encoding", HeaderValue::from_bytes(enc.as_bytes()).unwrap());
            assert!(response_headers(&up, b"tok-123", "cf").is_err(), "{enc}");
        }
        let mut up = HeaderMap::new();
        up.append("content-encoding", HeaderValue::from_static("Identity"));
        assert!(response_headers(&up, b"tok-123", "cf").is_ok());
    }
}
