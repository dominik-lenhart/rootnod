//! rootnod-approver: binds the PAM and admin sockets and serves them. Root only.
//!
//! Usage: `rootnod-approver [--config /etc/rootnod/approver.toml]`. Every config key is optional.
#![forbid(unsafe_code)]

use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use rootnod_approver::auto::{AutoConfig, AutoMode, MAX_JUDGE_SECS, MAX_PER_HOUR_USER, SocketJudge, rehash_self_check};
use rootnod_approver::peer::boot_id;
use rootnod_approver::server::{PolicySource, Server};
use rootnod_approver::state::{Approver, Config, MAX_TTL_SECS, SystemClock};
use serde::Deserialize;

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct File {
    host_id: Option<String>,
    rp_id: Option<String>,
    origin: Option<String>,
    /// The port `rootnod admin enroll` serves the enrolment page on (via `tailscale serve`), default 8443. Not the
    /// hub's port (the one in `origin`, 443 without one).
    enroll_port: Option<u16>,
    ttl_secs: Option<u64>,
    max_command_grant_secs: Option<u32>,
    max_rule_grant_secs: Option<u32>,
    /// Enables "this exact command for a while" grants (off by default, ADR-0011).
    command_grants: Option<bool>,
    /// Seconds one passkey unlock lets the phone approve with a tap alone (ADR-0014), at most 3600. Off (0) by default.
    unlock_secs: Option<u32>,
    /// The longest `rootnod run --wait` a secret request may ask for (P7-06): default 300, at most 7200.
    max_wait_secs: Option<u64>,
    /// Must equal sudo's `secure_path` (colon-separated); used to resolve bare names for command grants.
    secure_path: Option<String>,
    policy: Option<PathBuf>,
    journal: Option<PathBuf>,
    pam_socket: Option<PathBuf>,
    admin_socket: Option<PathBuf>,
    /// The hub's system user (ADR-0004). Without it there is no hub socket and only the root terminal can approve.
    hub_user: Option<String>,
    hub_socket: Option<PathBuf>,
    /// Where `rootnod run --secret` and `rootnod secret get` ask (P3-02), default `/run/rootnod/secret.sock`.
    secret_socket: Option<PathBuf>,
    /// The users that may ask for secrets (the owner's agent accounts). None: secret release is off.
    secret_users: Option<Vec<String>>,
    /// The proxy's system user (P7-07, ADR-0015). Without it there is no proxy socket and no route is served.
    proxy_user: Option<String>,
    /// Where `rootnod-proxy` asks, default `/run/rootnod/proxy.sock` (root:<proxy group> 0660).
    proxy_socket: Option<PathBuf>,
    /// The vault directory (P3-01), default `/var/lib/rootnod/vault`.
    vault: Option<PathBuf>,
    /// The KEK file. By default the systemd credential `vault-kek` (`LoadCredentialEncrypted=` or
    /// `ImportCredential=`); without either the vault is off and approvals work as before.
    vault_key: Option<PathBuf>,
    /// Auto-approval (ADR-0016): `off` (default), `observe`, `low` or `medium`.
    auto_approve: Option<String>,
    /// The judge's socket, default `/run/rootnod-judge/judge.sock`.
    judge_socket: Option<PathBuf>,
    /// How long a request waits for the judge, 1 to 60 seconds (default 20).
    auto_judge_secs: Option<u64>,
    /// Auto-approvals per session in a rolling hour, at least 1 (default 30).
    auto_per_hour: Option<u32>,
    /// Auto-approvals per user in a rolling hour, 1 to 10000 and at least `auto_per_hour` (default 120).
    auto_per_hour_user: Option<u32>,
    /// The language of the judge's summary and concerns (default `en`).
    auto_language: Option<String>,
}

/// The auto-approval keys, checked before anything is bound. Returns the configuration and the judge's socket, or
/// why there is no judge (the daemon then runs with auto-approval off).
fn auto_config(file: &File, state_dir: PathBuf) -> Result<(AutoConfig, Result<PathBuf, String>), String> {
    let d = AutoConfig::default();
    let mode = match file.auto_approve.as_deref() {
        None => d.mode,
        Some(m) => AutoMode::parse(m).ok_or("auto_approve is one of off, observe, low, medium")?,
    };
    let judge_secs = file.auto_judge_secs.unwrap_or(d.judge_secs);
    if !(1..=MAX_JUDGE_SECS).contains(&judge_secs) {
        return Err(format!("auto_judge_secs is 1 to {MAX_JUDGE_SECS}"));
    }
    let per_hour = file.auto_per_hour.unwrap_or(d.per_hour);
    if per_hour == 0 {
        return Err("auto_per_hour is at least 1".into());
    }
    let per_hour_user = file.auto_per_hour_user.unwrap_or(d.per_hour_user);
    if !(1..=MAX_PER_HOUR_USER).contains(&per_hour_user) || per_hour_user < per_hour {
        return Err(format!("auto_per_hour_user is 1 to {MAX_PER_HOUR_USER} and at least auto_per_hour"));
    }
    let language = file.auto_language.clone().unwrap_or(d.language);
    if language.is_empty() || language.len() > 16 || !language.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        return Err("auto_language must be a language tag such as en or de".into());
    }
    let socket = file.judge_socket.clone().unwrap_or_else(|| "/run/rootnod-judge/judge.sock".into());
    // A socket that does not exist yet is fine (the judge is socket-activated): every ask then goes to the owner.
    let socket = if socket.is_absolute() {
        Ok(socket)
    } else {
        Err(format!("judge_socket must be an absolute path, not {}", socket.display()))
    };
    Ok((AutoConfig { mode, judge_secs, per_hour, per_hour_user, language, state_dir }, socket))
}

/// Opens the vault, or says why it is off. A vault that fails never stops the approver: sudo approvals do not
/// depend on it, and `rootnod admin vault status` shows the reason.
fn open_vault(dir: Option<PathBuf>, key: Option<PathBuf>) -> Result<rootnod_vault::Store, String> {
    use rootnod_vault::{CREDENTIAL, KeyRing, Store};
    let key = match key {
        Some(k) => k,
        None => match std::env::var_os("CREDENTIALS_DIRECTORY") {
            Some(d) if Path::new(&d).join(CREDENTIAL).exists() => Path::new(&d).join(CREDENTIAL),
            _ => return Err(format!("no {CREDENTIAL} credential")),
        },
    };
    let keys = KeyRing::load(&key).map_err(|e| e.to_string())?;
    Store::open(&dir.unwrap_or_else(|| rootnod_vault::DEFAULT_DIR.into()), keys).map_err(|e| e.to_string())
}

fn bind(path: &Path) -> std::io::Result<std::os::unix::net::UnixListener> {
    if let Some(dir) = path.parent() {
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    }
    match std::fs::symlink_metadata(path) {
        Ok(m) if std::os::unix::fs::FileTypeExt::is_socket(&m.file_type()) => std::fs::remove_file(path)?,
        Ok(_) => return Err(std::io::Error::other(format!("{} exists and is not a socket", path.display()))),
        Err(_) => {}
    }
    let l = std::os::unix::net::UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(l)
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().collect();
    let config_path = match args.as_slice() {
        [_] => PathBuf::from("/etc/rootnod/approver.toml"),
        [_, flag, p] if flag == "--config" => PathBuf::from(p),
        _ => return Err("usage: rootnod-approver [--config <path>]".into()),
    };
    if !nix::unistd::geteuid().is_root() {
        return Err("must run as root".into());
    }
    let file: File = match std::fs::read_to_string(&config_path) {
        Ok(t) => toml::from_str(&t).map_err(|e| format!("{}: {e}", config_path.display()))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => File::default(),
        Err(e) => return Err(format!("{}: {e}", config_path.display())),
    };
    // Validated before anything is bound, so a bad config never touches a running instance's sockets.
    let hub_user = match &file.hub_user {
        Some(name) => {
            let user = nix::unistd::User::from_name(name)
                .map_err(|e| format!("hub_user {name}: {e}"))?
                .ok_or_else(|| format!("hub_user {name} does not exist"))?;
            if user.uid.is_root() {
                return Err("hub_user must not be root".into());
            }
            Some(user)
        }
        None => None,
    };
    let proxy_user = match &file.proxy_user {
        Some(name) => {
            let user = nix::unistd::User::from_name(name)
                .map_err(|e| format!("proxy_user {name}: {e}"))?
                .ok_or_else(|| format!("proxy_user {name} does not exist"))?;
            if user.uid.is_root() || hub_user.as_ref().is_some_and(|h| h.uid == user.uid) {
                return Err("proxy_user must be its own user, neither root nor the hub's".into());
            }
            Some(user)
        }
        None => None,
    };
    let mut secret_users = Vec::new();
    for name in file.secret_users.iter().flatten() {
        let user = nix::unistd::User::from_name(name)
            .map_err(|e| format!("secret_users {name}: {e}"))?
            .ok_or_else(|| format!("secret_users: {name} does not exist"))?;
        secret_users.push(user.uid.as_raw());
    }
    // The proxy holds values the agents may not see; it must not run as one of them (ADR-0015).
    if let Some(p) = &proxy_user
        && secret_users.contains(&p.uid.as_raw())
    {
        return Err("proxy_user must not be one of secret_users".into());
    }
    let journal = file.journal.clone().unwrap_or_else(|| "/var/lib/rootnod/journal".into());
    // `auto.log` and the pause file live beside the journal.
    let state_dir = journal.parent().map_or_else(|| PathBuf::from("/var/lib/rootnod"), Path::to_path_buf);
    let (mut auto, judge_socket) = auto_config(&file, state_dir)?;
    // Without a judge nothing can be judged: auto-approval is off, and everything behaves as before it existed.
    let judge = match judge_socket {
        Ok(socket) if auto.mode != AutoMode::Off => Some(SocketJudge { socket }),
        Ok(_) => None,
        Err(why) => {
            if auto.mode != AutoMode::Off {
                eprintln!("rootnod-approver: {why}; auto-approval is off");
                auto.mode = AutoMode::Off;
            }
            None
        }
    };
    let d = Config::default();
    let origin = file.origin.unwrap_or(d.origin);
    // The hub's origin; the passkeys' relying party is the bare host, so the hub may take any port.
    let authority = origin.strip_prefix("https://").ok_or("origin must be https://<host>[:<port>]")?;
    let (host, hub_port) = match authority.split_once(':') {
        None => (authority, 443),
        Some((h, p)) => (h, p.parse::<u16>().ok().filter(|p| *p > 0).ok_or("origin has a bad port")?),
    };
    if host.is_empty() || host.contains(['/', ':']) || authority.ends_with(':') {
        return Err("origin must be https://<host>[:<port>] without a path".into());
    }
    let enroll_port = file.enroll_port.unwrap_or(8443);
    if enroll_port == hub_port {
        return Err(format!("enroll_port {enroll_port} is the hub's port; root's enrolment page needs its own"));
    }
    let enroll_origin = format!("https://{host}:{enroll_port}");
    let cfg = Config {
        host_id: file.host_id.unwrap_or_else(|| {
            std::fs::read_to_string("/etc/hostname").map(|s| s.trim().to_string()).unwrap_or(d.host_id.clone())
        }),
        rp_id: file.rp_id.unwrap_or(d.rp_id),
        origin,
        enroll_origin,
        ttl_secs: file.ttl_secs.unwrap_or(d.ttl_secs).clamp(1, MAX_TTL_SECS),
        max_command_grant_secs: file.max_command_grant_secs.unwrap_or(d.max_command_grant_secs),
        max_rule_grant_secs: file.max_rule_grant_secs.unwrap_or(d.max_rule_grant_secs),
        command_grants: file.command_grants.unwrap_or(d.command_grants),
        unlock_secs: match file.unlock_secs.unwrap_or(d.unlock_secs) {
            s if s > rootnod_approver::state::MAX_UNLOCK_SECS => {
                return Err(format!("unlock_secs is at most {}", rootnod_approver::state::MAX_UNLOCK_SECS));
            }
            s => s,
        },
        max_wait_secs: match file.max_wait_secs.unwrap_or(d.max_wait_secs) {
            s if s == 0 || s > rootnod_approver::state::MAX_WAIT_SECS => {
                return Err(format!("max_wait_secs is 1 to {}", rootnod_approver::state::MAX_WAIT_SECS));
            }
            s => s,
        },
        trust: match file.secure_path {
            Some(sp) => {
                let dirs: Vec<PathBuf> = sp.split(':').map(PathBuf::from).collect();
                if dirs.iter().any(|d| !d.is_absolute()) {
                    return Err("secure_path entries must be absolute".into());
                }
                rootnod_approver::trust::Trust { secure_path: dirs, ..d.trust }
            }
            None => d.trust,
        },
        secret_users,
        auto,
    };
    if let Some(dir) = journal.parent() {
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir).map_err(|e| e.to_string())?;
    }
    let boot = boot_id().map_err(|e| format!("boot id: {e}"))?;
    // The pinned credentials come from the journal (enrolled with `rootnod admin enroll`, P2-05). With none, only the
    // root terminal can approve.
    let vault = open_vault(file.vault, file.vault_key);
    match &vault {
        Ok(v) => eprintln!("rootnod-approver: vault on, key versions {:?}", v.vault().keys().versions()),
        Err(why) => eprintln!("rootnod-approver: vault off: {why}"),
    }
    let approver = Approver::open(cfg, &journal, Vec::new(), Box::new(SystemClock), boot)
        .map_err(|e| e.to_string())?
        .with_vault(vault);
    let st = approver.auto_status();
    match approver.auto_state_error() {
        Some(why) => eprintln!("rootnod-approver: auto-approval {}: {why}", st.mode.name()),
        None => {
            eprintln!("rootnod-approver: auto-approval {}{}", st.mode.name(), if st.paused { ", paused" } else { "" })
        }
    }
    // The re-hash must work in this sandbox; if it cannot read its own config file again, say so once. The daemon
    // starts either way: every request whose judgement read a file then goes to the owner, one by one.
    if st.mode != AutoMode::Off {
        let own = std::fs::canonicalize(&config_path).unwrap_or_else(|_| config_path.clone());
        if !rehash_self_check(&own) {
            eprintln!(
                "rootnod-approver: auto-approval: files cannot be re-checked in this sandbox; every request that read a file goes to the owner"
            );
        }
    }
    let policy = PolicySource::File(file.policy.unwrap_or_else(|| "/etc/rootnod/policy.toml".into()));
    let mut server = Server::new(Arc::new(approver), policy, 0);
    if let Some(j) = judge {
        server = server.with_judge(Arc::new(j));
    }
    let server = Arc::new(server);
    let pam =
        bind(&file.pam_socket.unwrap_or_else(|| "/run/rootnod/approver.sock".into())).map_err(|e| e.to_string())?;
    let admin =
        bind(&file.admin_socket.unwrap_or_else(|| "/run/rootnod/admin.sock".into())).map_err(|e| e.to_string())?;
    // Open to every local user (0666): who asks comes from SO_PEERCRED and the pidfd, only `secret_users` get past the
    // first check, and every release still follows the secret's policy. The directory must be traversable for that.
    let secret_path = file.secret_socket.clone().unwrap_or_else(|| "/run/rootnod/secret.sock".into());
    let secret = bind(&secret_path).map_err(|e| e.to_string())?;
    std::fs::set_permissions(&secret_path, std::fs::Permissions::from_mode(0o666)).map_err(|e| e.to_string())?;
    if let Some(dir) = secret_path.parent() {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o711)).map_err(|e| e.to_string())?;
    }
    let s = server.clone();
    std::thread::Builder::new()
        .name("secret-accept".into())
        .spawn(move || s.serve_secret(secret))
        .map_err(|e| e.to_string())?;
    let s = server.clone();
    std::thread::Builder::new().name("admin".into()).spawn(move || s.serve_admin(admin)).map_err(|e| e.to_string())?;
    if let Some(user) = hub_user {
        let path = file.hub_socket.clone().unwrap_or_else(|| "/run/rootnod/hub.sock".into());
        let hub = bind(&path).map_err(|e| e.to_string())?;
        // root:<hub group> 0660 plus the uid check on every connection; the directory must be traversable.
        std::os::unix::fs::chown(&path, Some(0), Some(user.gid.as_raw())).map_err(|e| e.to_string())?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o660)).map_err(|e| e.to_string())?;
        if let Some(dir) = path.parent() {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o711)).map_err(|e| e.to_string())?;
        }
        let hs = Arc::new(rootnod_approver::hub::HubServer::new(server.approver.clone(), user.uid.as_raw()));
        std::thread::Builder::new().name("hub".into()).spawn(move || hs.serve(hub)).map_err(|e| e.to_string())?;
    }
    if let Some(user) = proxy_user {
        let path = file.proxy_socket.clone().unwrap_or_else(|| "/run/rootnod/proxy.sock".into());
        let proxy = bind(&path).map_err(|e| e.to_string())?;
        // root:<proxy group> 0660 plus the uid check on every connection, as for the hub.
        std::os::unix::fs::chown(&path, Some(0), Some(user.gid.as_raw())).map_err(|e| e.to_string())?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o660)).map_err(|e| e.to_string())?;
        if let Some(dir) = path.parent() {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o711)).map_err(|e| e.to_string())?;
        }
        let ps = Arc::new(rootnod_approver::proxy::ProxyServer::new(server.approver.clone(), user.uid.as_raw()));
        std::thread::Builder::new().name("proxy".into()).spawn(move || ps.serve(proxy)).map_err(|e| e.to_string())?;
    }
    eprintln!("rootnod-approver: ready");
    server.serve_pam(pam);
    Ok(())
}

fn main() -> ExitCode {
    // Defence in depth (ADR-0016): if a requester ever got one of its terminals to become the approver's controlling
    // tty (a pty swapped in under a path root opens), closing its end would send SIGHUP to the approver, a session
    // leader whose default action is to die, and every sudo would be denied until someone restarts it by hand.
    // SIGHUP is blocked here, before any thread exists, so every thread inherits the mask and it is never delivered.
    // (Blocked rather than ignored: nix's `signal()` is unsafe and this binary forbids unsafe code.)
    let mut hup = nix::sys::signal::SigSet::empty();
    hup.add(nix::sys::signal::Signal::SIGHUP);
    if let Err(e) = hup.thread_block() {
        eprintln!("rootnod-approver: cannot block SIGHUP: {e}");
        return ExitCode::FAILURE;
    }
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("rootnod-approver: {e}");
            ExitCode::FAILURE
        }
    }
}
