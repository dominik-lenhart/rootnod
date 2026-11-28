//! The proxy socket (P7-07, P7-08, ADR-0015): `/run/rootnod/proxy.sock`, root:<proxy group> 0660, and every
//! connection's uid (`SO_PEERCRED`) must be `proxy_user`. One command per connection, one line each way:
//!
//! - `rootnod-proxy/1 catalog` → `USER <uid>` lines, `ROUTE <name>\t<upstream>\t<header>\t<scheme|->` lines (secrets
//!   with a route and policy `allow`), `APP <name>` lines (GitHub App keys), `GEN <generation>`, then `END`. Never a
//!   value.
//! - `rootnod-proxy/1 gen` → `GEN <generation>` ([`Approver::proxy_generation`]): the proxy asks before it serves a
//!   cached value and drops its cache when the generation moved (a `leaked`, a policy, value or route change).
//! - `rootnod-proxy/1 value <name> <caller uid>` → `VALUE <hex>\t<upstream>\t<header>\t<scheme|->` (the route the value
//!   is released for; the proxy refuses to use it with another) or `DENY <reason>` ([`Approver::proxy_release`]).
//! - `rootnod-proxy/1 jwt <name>` → `JWT <jwt>\t<hex binding JSON>` ([`Approver::github_jwt`]).
//! - `rootnod-proxy/1 token <name> <expires_at> <hex token>` → `OK` ([`Approver::github_token`]).
//!
//! Nothing here sets a route or binds an App: that is the admin socket's (root's terminal), see [`admin`].

use std::io::Write;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use nix::sys::socket::{getsockopt, sockopt};
use rootnod_vault::{GithubApp, ProxyRoute};
use zeroize::Zeroizing;

use crate::peer::read_peer;
use crate::state::{Approver, VaultOpError};

pub const PROXY_PROTOCOL: &str = "rootnod-proxy/1";
const MAX_PROXY_CONNECTIONS: usize = 16;
const MAX_LINE: usize = 4096;
const TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug)]
pub struct ProxyServer {
    approver: Arc<Approver>,
    proxy_uid: u32,
    pub proc_root: PathBuf,
    active: AtomicUsize,
}

impl ProxyServer {
    pub fn new(approver: Arc<Approver>, proxy_uid: u32) -> Self {
        ProxyServer { approver, proxy_uid, proc_root: crate::peer::proc_root(), active: AtomicUsize::new(0) }
    }

    /// Accepts proxy connections forever.
    pub fn serve(self: &Arc<Self>, listener: UnixListener) {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { continue };
            if self.active.fetch_add(1, Ordering::SeqCst) >= MAX_PROXY_CONNECTIONS {
                self.active.fetch_sub(1, Ordering::SeqCst);
                continue;
            }
            let me = self.clone();
            let spawned = std::thread::Builder::new().name("proxy".into()).spawn(move || {
                me.handle(stream);
                me.active.fetch_sub(1, Ordering::SeqCst);
            });
            if spawned.is_err() {
                self.active.fetch_sub(1, Ordering::SeqCst);
            }
        }
    }

    /// One command. A peer that is not the proxy's user gets nothing, not even a reply.
    pub fn handle(&self, mut stream: UnixStream) {
        if !getsockopt(&stream, sockopt::PeerCredentials).is_ok_and(|c| c.uid() == self.proxy_uid) {
            return;
        }
        if stream.set_read_timeout(Some(TIMEOUT)).is_err() || stream.set_write_timeout(Some(TIMEOUT)).is_err() {
            return;
        }
        let Some(line) = read_line(&mut stream) else { return };
        let reply = self.dispatch(&stream, &line);
        let _ = stream.write_all(reply.as_bytes());
    }

    fn dispatch(&self, stream: &UnixStream, line: &str) -> Zeroizing<String> {
        let deny = |e: &dyn std::fmt::Display| Zeroizing::new(format!("DENY {}\n", sanitize(&e.to_string())));
        let Some(rest) = line.strip_prefix(PROXY_PROTOCOL).and_then(|r| r.strip_prefix(' ')) else {
            return deny(&"bad request");
        };
        let words: Vec<&str> = rest.split(' ').collect();
        match words.as_slice() {
            ["gen"] => Zeroizing::new(format!("GEN {}\n", self.approver.proxy_generation())),
            // The generation is read before the catalog: a change in between makes the proxy read it again.
            ["catalog"] => {
                let gen_before = self.approver.proxy_generation();
                match self.approver.proxy_catalog() {
                    Ok(c) => {
                        let mut out = String::new();
                        for u in &c.users {
                            out.push_str(&format!("USER {u}\n"));
                        }
                        for (name, r) in &c.routes {
                            let scheme = r.scheme.as_deref().unwrap_or("-");
                            out.push_str(&format!("ROUTE {name}\t{}\t{}\t{scheme}\n", r.upstream, r.header));
                        }
                        for a in &c.apps {
                            out.push_str(&format!("APP {a}\n"));
                        }
                        out.push_str(&format!("GEN {}\n", gen_before));
                        out.push_str("END\n");
                        Zeroizing::new(out)
                    }
                    Err(e) => deny(&e),
                }
            }
            ["value", name, caller] => {
                let Ok(caller) = caller.parse::<u32>() else { return deny(&"bad uid") };
                let peer = match read_peer(stream, &self.proc_root) {
                    Ok(p) => p,
                    Err(_) => return deny(&"cannot identify the proxy"),
                };
                match self.approver.proxy_release(&peer, name, caller) {
                    Ok((value, route)) => {
                        let hex = rootnod_vault::hex::encode(&value);
                        let scheme = route.scheme.as_deref().unwrap_or("-");
                        let tail = format!("\t{}\t{}\t{scheme}\n", route.upstream, route.header);
                        let mut out = Zeroizing::new(String::with_capacity(6 + hex.len() + tail.len()));
                        out.push_str("VALUE ");
                        out.push_str(&hex);
                        out.push_str(&tail);
                        out
                    }
                    Err(e) => deny(&e),
                }
            }
            ["jwt", name] => {
                let peer = match read_peer(stream, &self.proc_root) {
                    Ok(p) => p,
                    Err(_) => return deny(&"cannot identify the proxy"),
                };
                match self.approver.github_jwt(&peer, name) {
                    Ok((jwt, app)) => {
                        let app = serde_json::to_vec(&app).unwrap_or_default();
                        Zeroizing::new(format!("JWT {jwt}\t{}\n", rootnod_vault::hex::encode(&app).as_str()))
                    }
                    Err(e) => deny(&e),
                }
            }
            ["token", name, expires_at, hex] => {
                let (Ok(exp), Some(token)) = (expires_at.parse::<u64>(), rootnod_vault::hex::decode(hex)) else {
                    return deny(&"bad token line");
                };
                match self.approver.github_token(name, &token, exp) {
                    Ok(()) => Zeroizing::new("OK\n".into()),
                    Err(e) => deny(&e),
                }
            }
            _ => deny(&"unknown command"),
        }
    }
}

fn sanitize(s: &str) -> String {
    s.chars().map(|c| if c.is_ascii_graphic() || c == ' ' { c } else { '?' }).collect()
}

/// One line of at most [`MAX_LINE`] bytes (a token line carries a value: wiped after use).
fn read_line(stream: &mut UnixStream) -> Option<Zeroizing<String>> {
    use std::io::Read;
    let mut buf = Zeroizing::new(Vec::with_capacity(MAX_LINE));
    let mut b = [0u8; 1];
    loop {
        match stream.read(&mut b) {
            Ok(1) if b[0] == b'\n' => break,
            Ok(1) if buf.len() < MAX_LINE => buf.push(b[0]),
            _ => return None,
        }
    }
    let s = std::str::from_utf8(&buf).ok()?;
    Some(Zeroizing::new(s.to_string()))
}

/// The admin commands for routes and Apps (root's terminal, through the admin socket, which only root can use):
/// `secret-proxy <name> off`, `secret-proxy <name> <upstream> <header> <scheme|->`, `secret-github-app <name> off`
/// and `secret-github-app <name> <hex binding JSON>`. `None` for any other command.
pub fn admin(approver: &Approver, cmd: &str, rest: Option<&str>) -> Option<String> {
    let words: Vec<&str> = rest.unwrap_or("").split(' ').collect();
    let res: Result<(), VaultOpError> = match (cmd, words.as_slice()) {
        ("secret-proxy", [name, "off"]) => approver.secret_proxy(name, None, "terminal"),
        ("secret-proxy", [name, upstream, header, scheme]) => {
            let route = ProxyRoute {
                upstream: (*upstream).into(),
                header: (*header).into(),
                scheme: (*scheme != "-").then(|| (*scheme).to_string()),
            };
            approver.secret_proxy(name, Some(route), "terminal")
        }
        ("secret-github-app", [name, "off"]) => approver.secret_github_app(name, None, "terminal"),
        ("secret-github-app", [name, hex]) => {
            let app = rootnod_vault::hex::decode(hex).and_then(|b| serde_json::from_slice::<GithubApp>(&b).ok());
            match app {
                Some(app) => approver.secret_github_app(name, Some(app), "terminal"),
                None => return Some("ERR not a GitHub App binding\n".into()),
            }
        }
        ("secret-proxy" | "secret-github-app", _) => return Some(format!("ERR usage: {cmd} <name> ...\n")),
        _ => return None,
    };
    Some(match res {
        Ok(()) => "OK\n".into(),
        Err(e) => format!("ERR {e}\n"),
    })
}
