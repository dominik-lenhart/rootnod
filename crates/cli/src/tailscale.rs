//! P2-07: `rootnod admin tailscale setup`, publishing the hub on this node's MagicDNS name (ADR-0006).
//!
//! Adapted from Dove (github.com/dominik-lenhart/dove) src/tailscale.rs @ 9a0bc1a, relicensed MIT OR Apache-2.0 by
//! the copyright holder.
//!
//! The hub takes one port (443 by default, `--port` for another: the passkeys' relying party is the bare host, so the
//! port is only part of the origin) and serves everything at `/` from its loopback listener. Setup is idempotent and
//! only ever adds or confirms that one handler:
//! - a foreign handler on the port (another path, another target, a TCP forward) is an error, never removed;
//! - a server on this host that already listens on the port on all addresses (a web server on 443) is an error:
//!   tailscale serve would then answer the tailnet but not the host itself, and log a failure every few seconds;
//! - the port root's enrolment page uses (`enroll_port`, 8443) is refused;
//! - Funnel on the port is an error: the hub is tailnet-only, and setup never turns Funnel on or off;
//! - `tailscale serve reset` is never run, and nothing else is touched;
//! - the config files keep their comments and layout; only `origin` (both) and `rp_id` (approver) are set.
//!
//! It never restarts anything: it prints which services to restart.

use std::collections::BTreeMap;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use serde_json::Value;

/// Where `tailscale` may be: fixed absolute paths, never PATH.
pub const TAILSCALE: &[&str] = &["/usr/bin/tailscale", "/usr/sbin/tailscale", "/usr/local/bin/tailscale"];

/// The hub's default port (an origin without a port).
pub const HUB_PORT: u16 = 443;
/// The default `enroll_port` of the approver.
pub const ENROLL_PORT: u16 = 8443;

/// Runs the `tailscale` CLI (a fake in tests).
pub trait Tailscale {
    /// stdout on success, a one-line message otherwise.
    fn run(&self, args: &[String]) -> Result<String, String>;
}

/// The real CLI at a fixed path.
#[derive(Debug)]
pub struct Cli(pub &'static str);

impl Cli {
    pub fn find() -> Result<Self, String> {
        TAILSCALE.iter().copied().find(|p| Path::new(p).is_file()).map(Cli).ok_or_else(|| "tailscale not found".into())
    }
}

impl Tailscale for Cli {
    fn run(&self, args: &[String]) -> Result<String, String> {
        let out = std::process::Command::new(self.0)
            .args(args)
            .stdin(std::process::Stdio::null())
            .output()
            .map_err(|e| format!("tailscale: {e}"))?;
        if out.status.success() {
            return Ok(String::from_utf8_lossy(&out.stdout).into_owned());
        }
        let msg = String::from_utf8_lossy(&out.stderr);
        Err(format!("tailscale {}: {}", args.first().map_or("", String::as_str), first_line(&msg)))
    }
}

fn first_line(s: &str) -> String {
    s.trim().lines().next().unwrap_or("failed").chars().take(300).collect()
}

fn json(ts: &dyn Tailscale, args: &[&str]) -> Result<Value, String> {
    let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    let text = ts.run(&args)?;
    serde_json::from_str(&text).map_err(|_| format!("`tailscale {}` did not print JSON", args.join(" ")))
}

/// This node's MagicDNS name (lower case, no trailing dot), if it is connected and has HTTPS certificates.
pub fn node_name(status: &Value) -> Result<String, String> {
    let state = status["BackendState"].as_str().unwrap_or("unknown");
    if state != "Running" {
        return Err(format!("Tailscale is not connected (state: {state}); run `tailscale up` first"));
    }
    let name = status["Self"]["DNSName"].as_str().unwrap_or_default().trim_end_matches('.').to_ascii_lowercase();
    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.') {
        return Err("this node has no usable MagicDNS name; enable MagicDNS in the Tailscale admin console".into());
    }
    if !status["CertDomains"].as_array().is_some_and(|a| !a.is_empty()) {
        return Err("HTTPS certificates are off for this tailnet; enable HTTPS in the Tailscale admin console".into());
    }
    Ok(name)
}

#[derive(Debug, PartialEq, Eq, Clone)]
pub enum Handler {
    Proxy(String),
    /// Files, text, redirects: anything but a plain proxy.
    Other,
}

/// What `tailscale serve status --json` says about one port.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Current {
    /// Path → handler, for `host:port`.
    pub handlers: BTreeMap<String, Handler>,
    /// Handlers on the same port for another name (the node's other DNS names).
    pub other_hosts: Vec<String>,
    /// The port is a raw TCP forward rather than HTTPS.
    pub tcp_forward: bool,
    pub funnel: bool,
    /// A foreground `tailscale serve` (one that lives only while its command runs, such as an enrolment) holds the
    /// port. Its config is listed under `Foreground`, per session, not at the top level.
    pub foreground: bool,
}

/// Whether one serve config (the top level, or one foreground session) has the port.
fn config_has_port(c: &Value, port: &str) -> bool {
    c["TCP"].as_object().is_some_and(|t| t.contains_key(port))
        || c["Web"].as_object().is_some_and(|w| w.keys().any(|k| k.rsplit(':').next() == Some(port)))
}

/// Whether a foreground session of `tailscale serve status --json` has the port.
fn foreground_has_port(serve: &Value, port: &str) -> bool {
    serve["Foreground"].as_object().is_some_and(|f| f.values().any(|c| config_has_port(c, port)))
}

/// Whether the port appears anywhere in `tailscale serve status --json`: the persistent config at the top level or
/// any foreground session.
pub fn serves_port(serve: &Value, port: u16) -> bool {
    let p = port.to_string();
    config_has_port(serve, &p) || foreground_has_port(serve, &p)
}

pub fn read_current(serve: &Value, host: &str, port: u16) -> Current {
    let key = format!("{host}:{port}");
    let suffix = format!(":{port}");
    let mut cur = Current { foreground: foreground_has_port(serve, &port.to_string()), ..Current::default() };
    let tcp = &serve["TCP"][port.to_string()];
    cur.tcp_forward = tcp.is_object() && tcp["HTTPS"].as_bool() != Some(true);
    if let Some(f) = serve["AllowFunnel"].as_object() {
        cur.funnel = f.iter().any(|(k, v)| k.ends_with(&suffix) && v.as_bool() == Some(true));
    }
    if let Some(web) = serve["Web"].as_object() {
        for (k, w) in web.iter().filter(|(k, _)| k.ends_with(&suffix)) {
            if *k != key {
                cur.other_hosts.push(k.clone());
                continue;
            }
            for (path, h) in w["Handlers"].as_object().into_iter().flatten() {
                let handler = match h["Proxy"].as_str() {
                    Some(p) => Handler::Proxy(p.trim_end_matches('/').to_string()),
                    None => Handler::Other,
                };
                cur.handlers.insert(path.clone(), handler);
            }
        }
    }
    cur
}

/// The `tailscale` arguments that publish `upstream` at `/` of `port`, or none if that is already so. Refuses
/// whenever the port has anything else on it.
pub fn plan(host: &str, upstream: &str, cur: &Current, port: u16) -> Result<Option<Vec<String>>, String> {
    if cur.funnel {
        return Err(format!(
            "Funnel is on for port {port}: the hub must be reachable from the tailnet only. Setup does not change \
             Funnel; turn it off yourself (tailscale funnel --https={port} off) if nothing else needs it"
        ));
    }
    let foreign: Vec<String> = cur
        .handlers
        .iter()
        .filter(|(path, h)| !(path.as_str() == "/" && **h == Handler::Proxy(upstream.to_string())))
        .map(|(path, h)| match h {
            Handler::Proxy(t) => format!("{path} → {t}"),
            Handler::Other => format!("{path} (not a proxy)"),
        })
        .chain(cur.other_hosts.iter().map(|h| format!("{h} (another name)")))
        .chain(cur.tcp_forward.then(|| "a TCP forward".to_string()))
        .chain(cur.foreground.then(|| "a foreground tailscale serve, such as a running enrolment".to_string()))
        .collect();
    if !foreign.is_empty() {
        return Err(format!(
            "port {port} of {host} already serves something else ({}). The hub needs the port to itself; setup never \
             removes a handler it did not create (choose another with --port)",
            foreign.join(", ")
        ));
    }
    if cur.handlers.contains_key("/") {
        return Ok(None);
    }
    Ok(Some(["serve", "--bg", "--yes", &format!("--https={port}"), upstream].iter().map(|s| s.to_string()).collect()))
}

/// `text` with each `(key, value)` string set at the top level, comments and layout kept. `None` if all already are.
pub fn set_keys(text: &str, keys: &[(&str, &str)]) -> Result<Option<String>, String> {
    use toml_edit::{DocumentMut, Value, value};
    let mut doc: DocumentMut = text.parse().map_err(|e| format!("not valid TOML ({e}); not modified"))?;
    let mut changed = false;
    for (k, want) in keys {
        match doc.get_mut(k) {
            Some(item) => {
                let Some(v) = item.as_value_mut().filter(|v| v.is_str()) else {
                    return Err(format!("`{k}` is not a string; not modified"));
                };
                if v.as_str() == Some(want) {
                    continue;
                }
                let decor = v.decor().clone();
                *v = Value::from(*want);
                *v.decor_mut() = decor;
            }
            // Top-level keys go before the first table.
            None => {
                doc.insert(k, value(*want));
            }
        }
        changed = true;
    }
    if !changed {
        return Ok(None);
    }
    let out = doc.to_string();
    let back: toml::Table = toml::from_str(&out).map_err(|e| format!("internal: generated invalid TOML ({e})"))?;
    if keys.iter().any(|(k, v)| back.get(*k).and_then(|x| x.as_str()) != Some(v)) {
        return Err("internal: could not set the keys; not modified".into());
    }
    Ok(Some(out))
}

/// Writes `text` over `path` atomically, keeping its mode and owner (a new file: root, 0644).
fn write_config(path: &Path, text: &str) -> Result<(), String> {
    let meta = std::fs::metadata(path).ok();
    let mode = meta.as_ref().map_or(0o644, |m| m.permissions().mode() & 0o7777);
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let tmp = path.with_file_name(format!(".{name}.rootnod-{}.tmp", std::process::id()));
    let res = (|| -> std::io::Result<()> {
        // Never wider than the original while half written.
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(mode & 0o770).open(&tmp)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
        if let Some(m) = &meta {
            std::os::unix::fs::chown(&tmp, Some(m.uid()), Some(m.gid()))?;
        }
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode))?;
        std::fs::rename(&tmp, path)?;
        if let Some(dir) = path.parent() {
            std::fs::File::open(dir)?.sync_all()?;
        }
        Ok(())
    })();
    if let Err(e) = res {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("cannot write {}: {e}", path.display()));
    }
    Ok(())
}

#[derive(Debug)]
pub struct Opts {
    pub hub_config: PathBuf,
    pub approver_config: PathBuf,
    pub dry_run: bool,
    /// The hub's port on the tailnet name.
    pub port: u16,
}

/// Whether something on this host already listens on `port` of the tailnet address `ip` (a server bound to all
/// addresses): binding it then fails with "address in use". Any other bind error (no permission in a dry run as a
/// user) says nothing.
pub fn port_in_use(ip: &str, port: u16) -> bool {
    let Ok(ip) = ip.parse::<std::net::IpAddr>() else { return false };
    matches!(std::net::TcpListener::bind((ip, port)), Err(e) if e.kind() == std::io::ErrorKind::AddrInUse)
}

/// `rootnod admin tailscale setup`. With `dry_run` it only reads and prints what it would do.
pub fn setup(
    opts: &Opts,
    ts: &dyn Tailscale,
    in_use: &dyn Fn(&str, u16) -> bool,
    out: &mut dyn Write,
) -> Result<(), String> {
    let io = |e: std::io::Error| e.to_string();
    let hub_text =
        std::fs::read_to_string(&opts.hub_config).map_err(|e| format!("{}: {e}", opts.hub_config.display()))?;
    // Parsed as the hub would, minus `origin`, which this sets.
    let hub: toml::Table = toml::from_str(&hub_text).map_err(|e| format!("{}: {e}", opts.hub_config.display()))?;
    let listen: std::net::SocketAddr = match hub.get("listen") {
        None => std::net::SocketAddr::from(([127, 0, 0, 1], 8433)),
        Some(v) => v
            .as_str()
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| format!("{}: listen is not an address", opts.hub_config.display()))?,
    };
    if !listen.ip().is_loopback() {
        return Err(format!("{}: listen {listen} is not a loopback address", opts.hub_config.display()));
    }
    let approver_text = match std::fs::read_to_string(&opts.approver_config) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(format!("{}: {e}", opts.approver_config.display())),
    };
    if let Ok(p) = json(ts, &["debug", "prefs"])
        && p["OperatorUser"].as_str().is_some_and(|o| !o.is_empty())
    {
        writeln!(
            out,
            "WARNING: tailscale has an operator user, who can change what this port serves without root. Approvals stay \
             safe (the approver checks every passkey itself), but enrolment refuses to run until it is removed:\n  \
             tailscale set --operator="
        )
        .map_err(io)?;
    }

    let port = opts.port;
    let approver: toml::Table =
        toml::from_str(&approver_text).map_err(|e| format!("{}: {e}", opts.approver_config.display()))?;
    let enroll_port = match approver.get("enroll_port") {
        None => ENROLL_PORT,
        Some(v) => v
            .as_integer()
            .and_then(|p| u16::try_from(p).ok())
            .ok_or_else(|| format!("{}: enroll_port is not a port", opts.approver_config.display()))?,
    };
    if port == 0 || port == enroll_port {
        return Err(format!("port {port} is not available to the hub (enroll_port is {enroll_port})"));
    }
    let status = json(ts, &["status", "--json"])?;
    let host = node_name(&status)?;
    let upstream = format!("http://{listen}");
    let origin = if port == HUB_PORT { format!("https://{host}") } else { format!("https://{host}:{port}") };
    let serve = json(ts, &["serve", "status", "--json"])?;
    let step = plan(&host, &upstream, &read_current(&serve, &host, port), port)?;
    if step.is_some() {
        let ips: Vec<&str> =
            status["Self"]["TailscaleIPs"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
        if let Some(ip) = ips.iter().find(|ip| in_use(ip, port)) {
            return Err(format!(
                "port {port} is already taken on this host ({ip}:{port} is in use, e.g. a web server listening on all \
                 addresses). tailscale serve would answer the tailnet but not this host; choose another with --port"
            ));
        }
    }
    let hub_new =
        set_keys(&hub_text, &[("origin", &origin)]).map_err(|e| format!("{}: {e}", opts.hub_config.display()))?;
    let approver_new = set_keys(&approver_text, &[("origin", &origin), ("rp_id", &host)])
        .map_err(|e| format!("{}: {e}", opts.approver_config.display()))?;

    writeln!(out, "Hub:        {origin} → {upstream} (tailnet only, never Funnel)").map_err(io)?;
    match &step {
        None => writeln!(out, "Serve:      already set up; nothing to change").map_err(io)?,
        Some(s) => {
            writeln!(out, "Serve:      {}tailscale {}", if opts.dry_run { "would run " } else { "" }, s.join(" "))
                .map_err(io)?
        }
    }
    for (path, new, what) in
        [(&opts.hub_config, &hub_new, "origin"), (&opts.approver_config, &approver_new, "origin and rp_id")]
    {
        match new {
            None => writeln!(out, "Config:     {} already has this {what}", path.display()).map_err(io)?,
            Some(_) => writeln!(
                out,
                "Config:     {}set {what} in {}",
                if opts.dry_run { "would " } else { "" },
                path.display()
            )
            .map_err(io)?,
        }
    }
    if opts.dry_run {
        return Ok(());
    }

    // Config first: if serve then fails, the configs only name an origin that is not up yet.
    if let Some(t) = &hub_new {
        write_config(&opts.hub_config, t)?;
    }
    if let Some(t) = &approver_new {
        write_config(&opts.approver_config, t)?;
    }
    if let Some(s) = &step {
        ts.run(s)?;
        let after = read_current(&json(ts, &["serve", "status", "--json"])?, &host, port);
        if after.handlers.get("/") != Some(&Handler::Proxy(upstream.clone())) || after.funnel {
            return Err("tailscale serve did not take the port as asked; check `tailscale serve status`".into());
        }
    }
    if hub_new.is_some() || approver_new.is_some() {
        writeln!(out, "\nRestart to apply: systemctl restart rootnod-approver rootnod-hub").map_err(io)?;
    }
    // Only a different relying party invalidates passkeys; a new port in the origin does not.
    if approver.get("rp_id").and_then(toml::Value::as_str).is_some_and(|old| old != host) {
        writeln!(
            out,
            "NOTE: rp_id changed. Passkeys enrolled for the old one will no longer work; enrol again with \
             `rootnod admin enroll`."
        )
        .map_err(io)?;
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use serde_json::json;

    const UP: &str = "http://127.0.0.1:8433";

    #[test]
    fn node_needs_running_magicdns_and_https() {
        let ok = json!({"BackendState": "Running", "Self": {"DNSName": "Box.tail1.ts.net."}, "CertDomains": ["x"]});
        assert_eq!(node_name(&ok).unwrap(), "box.tail1.ts.net");
        assert!(node_name(&json!({"BackendState": "Stopped"})).is_err());
        assert!(node_name(&json!({"BackendState": "Running", "Self": {"DNSName": "b.ts.net"}})).is_err(), "no HTTPS");
        assert!(
            node_name(&json!({"BackendState": "Running", "Self": {"DNSName": "a b"}, "CertDomains": ["x"]})).is_err()
        );
    }

    fn cur(serve: Value) -> Current {
        read_current(&serve, "h.ts.net", 443)
    }

    #[test]
    fn only_our_one_handler_is_ever_planned() {
        assert_eq!(
            plan("h.ts.net", UP, &cur(json!({})), 443).unwrap().unwrap(),
            ["serve", "--bg", "--yes", "--https=443", UP]
        );
        let ours =
            json!({"TCP": {"443": {"HTTPS": true}}, "Web": {"h.ts.net:443": {"Handlers": {"/": {"Proxy": UP}}}}});
        assert_eq!(plan("h.ts.net", UP, &cur(ours), 443).unwrap(), None, "idempotent");
        // Other ports and their handlers are not ours to judge.
        let elsewhere = json!({"Web": {"h.ts.net:8443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:1"}}}}});
        assert!(plan("h.ts.net", UP, &cur(elsewhere), 443).unwrap().is_some());
        // A foreground serve holds the port while its command runs; it is listed per session, not at the top.
        let fg = json!({"Foreground": {"abc": {"TCP": {"443": {"HTTPS": true}},
            "Web": {"h.ts.net:443": {"Handlers": {"/": {"Proxy": "unix:/run/x.sock"}}}}}}});
        assert!(serves_port(&fg, 443) && !serves_port(&fg, 8443));
        assert!(plan("h.ts.net", UP, &cur(fg), 443).unwrap_err().contains("foreground"));
    }

    #[test]
    fn anything_foreign_or_funnel_on_the_port_is_refused() {
        for serve in [
            json!({"Web": {"h.ts.net:443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:9999"}}}}}),
            json!({"Web": {"h.ts.net:443": {"Handlers": {"/": {"Proxy": UP}, "/x": {"Proxy": UP}}}}}),
            json!({"Web": {"h.ts.net:443": {"Handlers": {"/": {"Path": "/srv"}}}}}),
            json!({"Web": {"other.ts.net:443": {"Handlers": {"/": {"Proxy": UP}}}}}),
            json!({"TCP": {"443": {"TCPForward": "127.0.0.1:22"}}}),
            json!({"Web": {"h.ts.net:443": {"Handlers": {"/": {"Proxy": UP}}}}, "AllowFunnel": {"h.ts.net:443": true}}),
        ] {
            assert!(plan("h.ts.net", UP, &cur(serve.clone()), 443).is_err(), "{serve}");
        }
    }

    /// A tailscale whose serve state changes when `serve --bg` runs.
    struct Fake {
        serve: std::cell::RefCell<Value>,
        ran: std::cell::RefCell<Vec<Vec<String>>>,
        operator: &'static str,
    }

    impl Tailscale for Fake {
        fn run(&self, args: &[String]) -> Result<String, String> {
            let a: Vec<&str> = args.iter().map(String::as_str).collect();
            Ok(match a.as_slice() {
                ["debug", "prefs"] => json!({ "OperatorUser": self.operator }).to_string(),
                ["status", "--json"] => json!({
                    "BackendState": "Running",
                    "Self": {"DNSName": "box.t.ts.net.", "TailscaleIPs": ["100.1.2.3"]},
                    "CertDomains": ["box.t.ts.net"]
                })
                .to_string(),
                ["serve", "status", "--json"] => self.serve.borrow().to_string(),
                ["serve", "--bg", "--yes", https, up] if https.starts_with("--https=") => {
                    let port = &https["--https=".len()..];
                    self.ran.borrow_mut().push(args.to_vec());
                    let mut v = self.serve.borrow_mut();
                    v["TCP"][port] = json!({"HTTPS": true});
                    v["Web"][format!("box.t.ts.net:{port}")] = json!({"Handlers": {"/": {"Proxy": up}}});
                    String::new()
                }
                _ => return Err(format!("unexpected {a:?}")),
            })
        }
    }

    #[test]
    fn setup_publishes_the_hub_and_sets_both_origins_once() {
        let dir = std::env::temp_dir().join(format!("rootnod-ts-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let hub = dir.join("hub.toml");
        std::fs::write(&hub, "# hub\nlisten = \"127.0.0.1:8433\"\norigin = \"https://x\"\nowner_logins = [\"me\"]\n")
            .unwrap();
        std::fs::set_permissions(&hub, std::fs::Permissions::from_mode(0o640)).unwrap();
        let approver = dir.join("approver.toml");
        let foreign = json!({"Web": {"box.t.ts.net:8443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:1"}}}}});
        let ts = Fake { serve: foreign.clone().into(), ran: Vec::new().into(), operator: "" };
        let opts = Opts { hub_config: hub.clone(), approver_config: approver.clone(), dry_run: true, port: 443 };
        let mut out = Vec::new();
        setup(&opts, &ts, &free, &mut out).unwrap();
        assert!(ts.ran.borrow().is_empty() && !approver.exists(), "a dry run changes nothing");
        assert!(String::from_utf8_lossy(&out).contains("would run tailscale serve --bg --yes --https=443"));

        let opts = Opts { dry_run: false, ..opts };
        setup(&opts, &ts, &free, &mut Vec::new()).unwrap();
        assert_eq!(ts.ran.borrow().len(), 1);
        let h = std::fs::read_to_string(&hub).unwrap();
        assert!(h.starts_with("# hub\n") && h.contains("origin = \"https://box.t.ts.net\""), "{h}");
        assert_eq!(std::fs::metadata(&hub).unwrap().permissions().mode() & 0o7777, 0o640, "mode kept");
        let a: toml::Table = toml::from_str(&std::fs::read_to_string(&approver).unwrap()).unwrap();
        assert_eq!((a["origin"].as_str(), a["rp_id"].as_str()), (Some("https://box.t.ts.net"), Some("box.t.ts.net")));
        assert_eq!(ts.serve.borrow()["Web"]["box.t.ts.net:8443"], foreign["Web"]["box.t.ts.net:8443"], "untouched");

        // Again: nothing to do.
        let mut out = Vec::new();
        // Our own handler holds the port now; that is not "in use".
        setup(&opts, &ts, &taken, &mut out).unwrap();
        assert_eq!(ts.ran.borrow().len(), 1);
        assert!(String::from_utf8_lossy(&out).contains("already set up"));

        // An operator user is reported; a non-loopback listen is refused before tailscale is asked anything.
        let ts2 = Fake { serve: ts.serve.borrow().clone().into(), ran: Vec::new().into(), operator: "owner" };
        let mut out = Vec::new();
        setup(&opts, &ts2, &free, &mut out).unwrap();
        assert!(String::from_utf8_lossy(&out).contains("WARNING: tailscale has an operator user"));
        std::fs::write(&hub, "listen = \"0.0.0.0:8433\"\nowner_logins = [\"me\"]\n").unwrap();
        assert!(setup(&opts, &ts2, &free, &mut Vec::new()).unwrap_err().contains("not a loopback"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_port_someone_listens_on_is_in_use() {
        let l = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
        let port = l.local_addr().unwrap().port();
        assert!(port_in_use("127.0.0.1", port), "a listener on all addresses holds every address");
        drop(l);
        assert!(!port_in_use("127.0.0.1", port));
        assert!(!port_in_use("not an ip", port));
    }

    fn free(_: &str, _: u16) -> bool {
        false
    }

    fn taken(_: &str, _: u16) -> bool {
        true
    }

    #[test]
    fn another_port_a_taken_port_and_the_enrolment_port() {
        let dir = std::env::temp_dir().join(format!("rootnod-ts-port-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let hub = dir.join("hub.toml");
        std::fs::write(&hub, "origin = \"https://x\"\nowner_logins = [\"me\"]\n").unwrap();
        let approver = dir.join("approver.toml");
        std::fs::write(&approver, "enroll_port = 9443\n").unwrap();
        let ts = Fake { serve: json!({}).into(), ran: Vec::new().into(), operator: "" };
        let opts = Opts { hub_config: hub.clone(), approver_config: approver.clone(), dry_run: false, port: 443 };
        // A web server on 443 of this host: refused, nothing changed.
        let err = setup(&opts, &ts, &|ip, p| ip == "100.1.2.3" && p == 443, &mut Vec::new()).unwrap_err();
        assert!(err.contains("already taken on this host") && err.contains("--port"), "{err}");
        assert!(ts.ran.borrow().is_empty() && std::fs::read_to_string(&approver).unwrap() == "enroll_port = 9443\n");
        // The enrolment page's port: refused.
        let opts = Opts { port: 9443, ..opts };
        assert!(setup(&opts, &ts, &free, &mut Vec::new()).unwrap_err().contains("enroll_port is 9443"));
        // Another port: published there, and the origins carry it; rp_id stays the bare host.
        let opts = Opts { port: 8444, ..opts };
        setup(&opts, &ts, &free, &mut Vec::new()).unwrap();
        assert_eq!(ts.ran.borrow()[0][3], "--https=8444");
        assert!(std::fs::read_to_string(&hub).unwrap().contains("origin = \"https://box.t.ts.net:8444\""));
        let a: toml::Table = toml::from_str(&std::fs::read_to_string(&approver).unwrap()).unwrap();
        assert_eq!(
            (a["origin"].as_str(), a["rp_id"].as_str()),
            (Some("https://box.t.ts.net:8444"), Some("box.t.ts.net"))
        );
        // Moving to another port keeps the passkeys; only another relying party is reported.
        let opts = Opts { port: 8445, ..opts };
        let mut out = Vec::new();
        setup(&opts, &ts, &free, &mut out).unwrap();
        assert!(!String::from_utf8_lossy(&out).contains("rp_id changed"));
        std::fs::write(&approver, "rp_id = \"old.t.ts.net\"\n").unwrap();
        let mut out = Vec::new();
        setup(&opts, &ts, &free, &mut out).unwrap();
        assert!(String::from_utf8_lossy(&out).contains("rp_id changed"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn config_keys_keep_comments_and_layout() {
        let text = "# the hub\norigin = \"https://old\" # set by setup\nowner_logins = [\"me\"]\n\n[x]\ny = 1\n";
        let new = set_keys(text, &[("origin", "https://h.ts.net")]).unwrap().unwrap();
        assert_eq!(new, text.replace("https://old", "https://h.ts.net"));
        assert_eq!(set_keys(&new, &[("origin", "https://h.ts.net")]).unwrap(), None);
        let added = set_keys("[x]\ny = 1\n", &[("origin", "o"), ("rp_id", "h")]).unwrap().unwrap();
        let t: toml::Table = toml::from_str(&added).unwrap();
        assert_eq!(
            (t["origin"].as_str(), t["rp_id"].as_str(), t["x"]["y"].as_integer()),
            (Some("o"), Some("h"), Some(1))
        );
        assert!(set_keys("origin = 1\n", &[("origin", "o")]).is_err());
        assert!(set_keys("not toml [", &[("origin", "o")]).is_err());
    }
}
