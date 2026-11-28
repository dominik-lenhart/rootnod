//! The approver's proxy socket (`rootnod-proxy/1`, see `rootnod_approver::proxy`), blocking: one command per
//! connection. Callers run it on a blocking thread.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::Duration;

use rootnod_vault::{GithubApp, ProxyRoute};
use zeroize::Zeroizing;

const PROTOCOL: &str = "rootnod-proxy/1";
const TIMEOUT: Duration = Duration::from_secs(10);
const MAX_REPLY: u64 = 1 << 20;

/// What the approver says the proxy serves.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Catalog {
    /// The uids that may use the proxy (`secret_users`).
    pub users: Vec<u32>,
    pub routes: BTreeMap<String, ProxyRoute>,
    /// GitHub App keys to mint tokens with.
    pub apps: Vec<String>,
    /// The approver's vault generation when it listed these (`None`: an approver without generations).
    pub generation: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct Approver {
    pub socket: PathBuf,
}

impl Approver {
    /// One command; the whole reply (wiped when dropped: it may carry a value).
    fn call(&self, line: &str) -> Result<Zeroizing<String>, String> {
        let unreachable = |e: std::io::Error| format!("the approver is unreachable at {}: {e}", self.socket.display());
        let mut s = UnixStream::connect(&self.socket).map_err(unreachable)?;
        s.set_read_timeout(Some(TIMEOUT)).and_then(|()| s.set_write_timeout(Some(TIMEOUT))).map_err(unreachable)?;
        let mut req = Zeroizing::new(String::with_capacity(PROTOCOL.len() + line.len() + 2));
        req.push_str(PROTOCOL);
        req.push(' ');
        req.push_str(line);
        req.push('\n');
        s.write_all(req.as_bytes()).map_err(unreachable)?;
        let mut out = Zeroizing::new(Vec::new());
        (&mut s).take(MAX_REPLY).read_to_end(&mut out).map_err(unreachable)?;
        let text = std::str::from_utf8(&out).map_err(|_| "the approver's reply is not text".to_string())?;
        if text.is_empty() {
            return Err("the approver refused the connection (is proxy_user this user?)".into());
        }
        if let Some(why) = text.strip_prefix("DENY ") {
            return Err(why.trim_end().to_string());
        }
        Ok(Zeroizing::new(text.to_string()))
    }

    pub fn catalog(&self) -> Result<Catalog, String> {
        let reply = self.call("catalog")?;
        let mut c = Catalog::default();
        let mut ended = false;
        for l in reply.lines() {
            if let Some(u) = l.strip_prefix("USER ") {
                c.users.push(u.parse().map_err(|_| "bad catalog".to_string())?);
            } else if let Some(r) = l.strip_prefix("ROUTE ") {
                let f: Vec<&str> = r.split('\t').collect();
                let [name, upstream, header, scheme] = f.as_slice() else { return Err("bad catalog".into()) };
                let route = ProxyRoute {
                    upstream: (*upstream).into(),
                    header: (*header).into(),
                    scheme: (*scheme != "-").then(|| (*scheme).to_string()),
                };
                // Checked again here: a route this version cannot vouch for is not served.
                if route.valid() && rootnod_vault::valid_name(name) {
                    c.routes.insert((*name).into(), route);
                }
            } else if let Some(a) = l.strip_prefix("APP ") {
                c.apps.push(a.into());
            } else if let Some(g) = l.strip_prefix("GEN ") {
                c.generation = Some(g.parse().map_err(|_| "bad catalog".to_string())?);
            } else if l == "END" {
                ended = true;
            }
        }
        if !ended {
            return Err("the catalog was cut short".into());
        }
        Ok(c)
    }

    /// The approver's vault generation: it moves after every change to a value, policy, route or App binding.
    pub fn generation(&self) -> Result<u64, String> {
        let reply = self.call("gen")?;
        reply.strip_prefix("GEN ").and_then(|g| g.trim_end().parse().ok()).ok_or_else(|| "bad reply".into())
    }

    /// The value of `name` for a request of `caller`, and the route the approver released it for. A reply without the
    /// route (an older approver) is refused: the value is never used with a route the approver did not name.
    pub fn value(&self, name: &str, caller: u32) -> Result<(Zeroizing<Vec<u8>>, ProxyRoute), String> {
        let reply = self.call(&format!("value {name} {caller}"))?;
        let rest = reply.strip_prefix("VALUE ").map(str::trim_end).ok_or("bad reply")?;
        let f: Vec<&str> = rest.split('\t').collect();
        let [hex, upstream, header, scheme] = f.as_slice() else {
            return Err("the approver did not name the route (update it)".into());
        };
        let route = ProxyRoute {
            upstream: (*upstream).into(),
            header: (*header).into(),
            scheme: (*scheme != "-").then(|| (*scheme).to_string()),
        };
        let value = rootnod_vault::hex::decode(hex).ok_or("bad reply")?;
        Ok((value, route))
    }

    /// A JWT for the App whose key is `key`, and its binding.
    pub fn jwt(&self, key: &str) -> Result<(Zeroizing<String>, GithubApp), String> {
        let reply = self.call(&format!("jwt {key}"))?;
        let (jwt, app) = reply.strip_prefix("JWT ").and_then(|r| r.trim_end().split_once('\t')).ok_or("bad reply")?;
        let app = rootnod_vault::hex::decode(app)
            .and_then(|b| serde_json::from_slice::<GithubApp>(&b).ok())
            .filter(|a| a.valid(key))
            .ok_or("bad reply")?;
        Ok((Zeroizing::new(jwt.to_string()), app))
    }

    /// Hands a minted token back; the approver stores it as the App's token record.
    pub fn token(&self, key: &str, expires_at: u64, token: &[u8]) -> Result<(), String> {
        let hex = rootnod_vault::hex::encode(token);
        let mut line = Zeroizing::new(String::with_capacity(32 + key.len() + hex.len()));
        line.push_str("token ");
        line.push_str(key);
        line.push(' ');
        line.push_str(&expires_at.to_string());
        line.push(' ');
        line.push_str(&hex);
        let reply = self.call(&line)?;
        if reply.as_str() == "OK\n" { Ok(()) } else { Err("bad reply".into()) }
    }
}
