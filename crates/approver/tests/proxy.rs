//! P7-07 and P7-08, the approver's side: a route can only be set at root's terminal (the admin socket); the proxy
//! socket serves only its own user, and a value only for a secret with a route and policy `allow`, for a caller in
//! `secret_users`; a GitHub App key mints tokens that reach `rootnod run` and the git-credential helper, is never
//! released itself, and an expired token is not handed out.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::signature::{KeyPair as _, RSA_PKCS1_2048_8192_SHA256, UnparsedPublicKey};
use base64::Engine as _;
use rootnod_approver::journal::{Event, Journal};
use rootnod_approver::peer::PeerInfo;
use rootnod_approver::proxy::ProxyServer;
use rootnod_approver::server::{PolicySource, Server};
use rootnod_approver::state::*;
use rootnod_core::Ancestor;
use rootnod_vault::{KeyRing, SecretPolicy, Store};

const CF: &[u8] = b"cf-SECRET-proxied-value";
const NOW: u64 = 1_800_000_000;

#[derive(Clone)]
struct Manual(Arc<AtomicU64>);
impl Clock for Manual {
    fn now(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

struct Rig {
    dir: PathBuf,
    clock: Manual,
    a: Arc<Approver>,
    /// The proxy socket for this process's uid (the proxy's user in the test).
    ps: Arc<ProxyServer>,
    me: u32,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

impl Rig {
    fn new(name: &str, secret_users: Vec<u32>) -> Self {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("proxy-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = Config { host_id: "h".into(), secret_users, ..Config::default() };
        let clock = Manual(Arc::new(AtomicU64::new(NOW)));
        let ring = KeyRing::parse(&format!("1 {}\n", "42".repeat(32))).unwrap();
        let store = Store::open(&dir.join("vault"), ring).unwrap();
        store.put("cf", CF, 0).unwrap();
        let a = Approver::open(cfg, &dir.join("journal"), Vec::new(), Box::new(clock.clone()), [7; 16])
            .unwrap()
            .with_vault(Ok(store));
        let a = Arc::new(a);
        let me = nix::unistd::getuid().as_raw();
        let ps = Arc::new(ProxyServer::new(a.clone(), me));
        Rig { dir, clock, a, ps, me }
    }

    /// One command on the proxy socket, as `ps`'s peer; the whole reply.
    fn proxy(&self, ps: &Arc<ProxyServer>, line: &str) -> String {
        let (server_end, mut client) = UnixStream::pair().unwrap();
        let ps = ps.clone();
        let h = std::thread::spawn(move || ps.handle(server_end));
        let _ = client.write_all(format!("{line}\n").as_bytes());
        let mut out = String::new();
        let _ = client.read_to_string(&mut out);
        h.join().unwrap();
        out
    }

    /// One command on the admin socket of a server whose admin peer must have `admin_uid`.
    fn admin(&self, admin_uid: u32, line: &str) -> String {
        let s = Server::new(self.a.clone(), PolicySource::Fixed(Arc::new(policy())), admin_uid);
        let (server_end, mut client) = UnixStream::pair().unwrap();
        let h = std::thread::spawn(move || s.handle_admin(server_end));
        let _ = client.write_all(format!("{line}\n").as_bytes());
        let mut out = String::new();
        let _ = client.read_to_string(&mut out);
        h.join().unwrap();
        out
    }

    fn events(&self) -> Vec<Event> {
        Journal::open(&self.dir.join("journal")).unwrap().1.into_iter().map(|r| r.event).collect()
    }

    fn journal_text(&self) -> Vec<u8> {
        std::fs::read(self.dir.join("journal")).unwrap()
    }
}

fn policy() -> rootnod_policy::Policy {
    rootnod_policy::Policy::parse("version = 1\ndefault = \"ask\"\n").unwrap()
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

const ROUTE: &str = "secret-proxy cf https://api.cloudflare.com/client/v4 Authorization Bearer";

#[test]
fn routes_are_set_only_at_roots_terminal_and_serve_allow_secrets_to_secret_users_only() {
    let me = nix::unistd::getuid().as_raw();
    let rig = Rig::new("routes", vec![me, 4321]);
    // The admin socket answers only its own peer uid (root in production): another uid sets no route.
    assert_eq!(rig.admin(me + 1, ROUTE), "");
    assert_eq!(rig.a.proxy_catalog().unwrap().routes, vec![]);
    // The proxy socket has no command that sets or changes a route.
    for cmd in ["route cf https://evil.example Authorization -", "secret-proxy cf https://evil.example X -"] {
        assert!(rig.proxy(&rig.ps, &format!("rootnod-proxy/1 {cmd}")).starts_with("DENY unknown command"));
    }
    // Bad routes are refused at the terminal too.
    for bad in [
        "secret-proxy cf http://api.cloudflare.com Authorization -",
        "secret-proxy cf https://api.cloudflare.com/ Authorization -",
        "secret-proxy cf https://api.cloudflare.com Host -",
        "secret-proxy cf https://api.cloudflare.com Authorization a:b",
        "secret-proxy nope https://api.cloudflare.com Authorization -",
    ] {
        assert!(rig.admin(me, bad).starts_with("ERR "), "{bad}");
    }
    assert_eq!(rig.admin(me, ROUTE), "OK\n");

    let value = |caller: u32| rig.proxy(&rig.ps, &format!("rootnod-proxy/1 value cf {caller}"));
    let value_line = format!("VALUE {}\thttps://api.cloudflare.com/client/v4\tAuthorization\tBearer\n", hex(CF));
    // Policy ask (the default): no route is served and no value is fetched.
    assert!(rig.a.proxy_catalog().unwrap().routes.is_empty());
    assert!(value(me).starts_with("DENY secret cf has policy ask"), "{}", value(me));
    rig.a.secret_policy("cf", SecretPolicy::Allow, "terminal").unwrap();
    let cat = rig.proxy(&rig.ps, "rootnod-proxy/1 catalog");
    assert_eq!(
        cat,
        format!(
            "USER {me}\nUSER 4321\nROUTE cf\thttps://api.cloudflare.com/client/v4\tAuthorization\tBearer\nGEN {}\nEND\n",
            rig.a.proxy_generation()
        )
    );
    assert_eq!(value(me), value_line);
    // A secret bound to its project (P8-04) is never served through the proxy, which cannot tell where a caller runs
    // (review L4); the generation moves with the binding, so a cached value is fetched again (and refused).
    let before = rig.a.proxy_generation();
    rig.a.secret_bind("cf", &["/srv/app".into()], "terminal").unwrap();
    assert!(rig.a.proxy_generation() > before);
    assert!(value(me).starts_with("DENY secret cf is bound to its project"), "{}", value(me));
    rig.a.secret_bind("cf", &[], "terminal").unwrap();
    assert_eq!(value(me), value_line);
    // A caller outside secret_users gets nothing, nor does a peer that is not the proxy's user.
    assert!(value(me + 7).starts_with("DENY uid"));
    let stranger = Arc::new(ProxyServer::new(rig.a.clone(), me + 1));
    assert_eq!(rig.proxy(&stranger, "rootnod-proxy/1 value cf 4321"), "");
    assert_eq!(rig.proxy(&stranger, "rootnod-proxy/1 catalog"), "");
    // Deny and unbinding end it at once.
    rig.a.secret_policy("cf", SecretPolicy::Deny, "terminal").unwrap();
    assert!(value(me).starts_with("DENY"));
    rig.a.secret_policy("cf", SecretPolicy::Allow, "terminal").unwrap();
    assert_eq!(rig.admin(me, "secret-proxy cf off"), "OK\n");
    assert!(value(me).starts_with("DENY secret cf has no proxy route"));
    assert!(rig.proxy(&rig.ps, "rootnod-proxy/1 value nope 4321").starts_with("DENY no secret named nope"));
    // Journaled: the route changes as policy changes from the terminal, each fetch as an allowed secret request for
    // the proxy that names the caller; never the value.
    let ev = rig.events();
    assert!(ev.iter().any(|e| matches!(e, Event::SecretPolicy { policy, via, .. }
        if policy == "proxy https://api.cloudflare.com/client/v4 Authorization Bearer" && via == "terminal")));
    assert!(ev.iter().any(|e| matches!(e, Event::SecretPolicy { policy, .. } if policy == "proxy off")));
    assert!(ev.iter().any(|e| matches!(e, Event::Requested { rule, verdict, .. }
        if rule == "secret:allow+proxy" && verdict == "allow")));
    assert!(ev.iter().any(|e| matches!(e, Event::Consumed { .. })));
    let j = rig.journal_text();
    assert!(contains(&j, hex(format!("--for-uid={me}").as_bytes()).as_bytes()), "the caller is in the record");
    assert!(!contains(&j, CF) && !contains(&j, hex(CF).as_bytes()));
}

/// A 2048-bit RSA key as PEM: PKCS#8, or PKCS#1 as GitHub hands it out. And its public key.
fn rsa_pem(pkcs1: bool) -> (Vec<u8>, Vec<u8>) {
    let k = aws_lc_rs::rsa::KeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048).unwrap();
    let der: aws_lc_rs::encoding::Pkcs8V1Der = k.as_der().unwrap();
    let der = der.as_ref();
    // PKCS#8 wraps the PKCS#1 key in a fixed 26-byte header for 2048-bit RSA (version, rsaEncryption, OCTET STRING).
    assert_eq!(&der[4..22], b"\x02\x01\x00\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00");
    let (label, body) = if pkcs1 { ("RSA PRIVATE KEY", &der[26..]) } else { ("PRIVATE KEY", der) };
    let b64 = base64::engine::general_purpose::STANDARD.encode(body);
    let lines: Vec<&str> = b64.as_bytes().chunks(64).map(|c| std::str::from_utf8(c).unwrap()).collect();
    let pem = format!("-----BEGIN {label}-----\n{}\n-----END {label}-----\n", lines.join("\n"));
    (pem.into_bytes(), k.public_key().as_ref().to_vec())
}

fn app_json(token: &str) -> String {
    hex(serde_json::json!({
        "app_id": 99, "installation_id": 1234, "token": token, "api": "https://api.github.com",
        "repositories": ["rootnod"], "permissions": {"contents": "write"}
    })
    .to_string()
    .as_bytes())
}

fn anc(pid: u32, exe: &str) -> Ancestor {
    Ancestor { pid, uid: 1000, comm: exe.rsplit('/').next().unwrap().as_bytes().to_vec(), exe: exe.as_bytes().to_vec() }
}

fn agent(cmdline: &str) -> PeerInfo {
    PeerInfo {
        euid: 1000,
        pid: 4242,
        uid: 1000,
        start_time: 99,
        cmdline: cmdline.split(' ').map(|a| a.as_bytes().to_vec()).collect(),
        cwd: b"/home/agent/repo".to_vec(),
        ancestry: vec![anc(4200, "/usr/bin/bash"), anc(500, "/usr/bin/claude"), anc(1, "/usr/lib/systemd/systemd")],
        ancestry_starts: vec![98, 50, 1],
        labels: Default::default(),
        started_at: None,
    }
}

#[test]
fn a_github_app_key_mints_tokens_for_run_and_the_helper_and_is_never_released() {
    let me = nix::unistd::getuid().as_raw();
    let rig = Rig::new("github", vec![1000, me]);
    let (pem, public) = rsa_pem(true);
    rig.a.secret_put("gh/app-key", &pem, "terminal").unwrap();
    let bind = format!("secret-github-app gh/app-key {}", app_json("gh/token"));
    // The key needs policy deny first; it must be an RSA key; the token record cannot be the key.
    assert!(rig.admin(me, &bind).starts_with("ERR gh/app-key has policy ask; a GitHub App key needs deny"));
    rig.a.secret_policy("gh/app-key", SecretPolicy::Deny, "terminal").unwrap();
    assert!(rig.admin(me, &format!("secret-github-app gh/app-key {}", app_json("gh/app-key"))).starts_with("ERR"));
    rig.a.secret_policy("cf", SecretPolicy::Deny, "terminal").unwrap();
    assert!(rig.admin(me, &format!("secret-github-app cf {}", app_json("x"))).contains("not an RSA private key"));
    // Not from another uid, and not through the proxy socket.
    assert_eq!(rig.admin(me + 1, &bind), "");
    assert!(rig.proxy(&rig.ps, &format!("rootnod-proxy/1 {bind}")).starts_with("DENY unknown command"));
    assert_eq!(rig.admin(me, &bind), "OK\n");
    assert_eq!(rig.a.proxy_catalog().unwrap().apps, vec!["gh/app-key".to_string()]);
    // A key gets no route.
    assert!(rig.admin(me, "secret-proxy gh/app-key https://api.github.com Authorization Bearer").starts_with("ERR"));

    // The JWT verifies with the App's public key and says: this App, valid for two minutes, issued a minute back.
    let reply = rig.proxy(&rig.ps, "rootnod-proxy/1 jwt gh/app-key");
    let (jwt, binding) = reply.strip_prefix("JWT ").unwrap().trim_end().split_once('\t').unwrap();
    let parts: Vec<&str> = jwt.split('.').collect();
    let b64 = |s: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(s).unwrap();
    let signed = format!("{}.{}", parts[0], parts[1]);
    UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, &public).verify(signed.as_bytes(), &b64(parts[2])).unwrap();
    let header: serde_json::Value = serde_json::from_slice(&b64(parts[0])).unwrap();
    let claims: serde_json::Value = serde_json::from_slice(&b64(parts[1])).unwrap();
    assert_eq!(header, serde_json::json!({"alg": "RS256", "typ": "JWT"}));
    assert_eq!(claims, serde_json::json!({"iat": NOW - 60, "exp": NOW + JWT_SECS, "iss": 99}));
    let binding: serde_json::Value =
        serde_json::from_slice(rootnod_vault::hex::decode(binding).unwrap().as_ref()).unwrap();
    assert_eq!(binding["installation_id"], 1234);
    assert_eq!(binding["permissions"], serde_json::json!({"contents": "write"}));
    // A PKCS#8 key works the same.
    let (pem8, _) = rsa_pem(false);
    rig.a.secret_put("gh/app-key", &pem8, "terminal").unwrap();
    assert!(rig.proxy(&rig.ps, "rootnod-proxy/1 jwt gh/app-key").starts_with("JWT "));

    // A minted token comes back and is stored as gh/token: policy allow, expiring.
    let push =
        |token: &[u8], exp: u64| rig.proxy(&rig.ps, &format!("rootnod-proxy/1 token gh/app-key {exp} {}", hex(token)));
    assert!(push(b"ghs_first", NOW + MAX_TOKEN_SECS + 1).starts_with("DENY the token's expiry"));
    assert!(push(b"ghs_first", NOW).starts_with("DENY the token's expiry"));
    assert!(push(b"ghs first", NOW + 3600).starts_with("DENY not a token"));
    assert!(
        rig.proxy(&rig.ps, "rootnod-proxy/1 token cf 1800003600 6768735f78").starts_with("DENY cf is not a GitHub")
    );
    assert_eq!(push(b"ghs_FIRST-minted-token", NOW + 3600), "OK\n");
    let info = rig.a.secrets().unwrap().into_iter().find(|s| s.name == "gh/token").unwrap();
    assert_eq!(info.policy, SecretPolicy::Allow);

    // It reaches `rootnod run` without a tap, and the git-credential helper once marked.
    let srv = |proc_root: Option<PathBuf>| {
        let mut s = Server::new(rig.a.clone(), PolicySource::Fixed(Arc::new(policy())), 0);
        if let Some(p) = proc_root {
            s.proc_root = p;
        }
        Arc::new(s)
    };
    let one = |s: &Arc<Server>, cmdline: &str, name: &str, env: Option<&str>| {
        let (mut server_end, client) = UnixStream::pair().unwrap();
        let (s, p, n, e) = (s.clone(), agent(cmdline), name.to_string(), env.map(str::to_string));
        let h = std::thread::spawn(move || s.decide_secret(&mut server_end, &p, &n, e.as_deref()));
        let mut l = String::new();
        BufReader::new(&client).read_line(&mut l).unwrap();
        h.join().unwrap();
        l.trim_end().to_string()
    };
    let plain = srv(None);
    let run = "/usr/bin/rootnod run --secret GH_TOKEN=gh/token -- git push";
    assert_eq!(one(&plain, run, "gh/token", Some("GH_TOKEN")), format!("VALUE {}", hex(b"ghs_FIRST-minted-token")));
    let proc_root = rig.dir.join("proc");
    std::fs::create_dir_all(proc_root.join("4242/fd")).unwrap();
    // A socket stands for the pipe git reads; in the temporary directory, whose path is short enough for one.
    let pipe = std::env::temp_dir().join(format!("rootnod-proxy-test-{}", std::process::id()));
    let _ = std::fs::remove_file(&pipe);
    let _listener = std::os::unix::net::UnixListener::bind(&pipe).unwrap();
    std::os::unix::fs::symlink(&pipe, proc_root.join("4242/fd/1")).unwrap();
    let helper = srv(Some(proc_root));
    let git = "/usr/bin/rootnod helper git-credential gh/token get";
    assert!(one(&helper, git, "gh/token", None).starts_with("DENY secret gh/token is not a helper secret"));
    rig.a.secret_helper("gh/token", true, "terminal").unwrap();
    assert_eq!(one(&helper, git, "gh/token", None), format!("VALUE {}", hex(b"ghs_FIRST-minted-token")));

    // An expired token is not handed out; the next one minted is.
    rig.clock.0.store(NOW + 3600, Ordering::SeqCst);
    assert!(one(&plain, run, "gh/token", Some("GH_TOKEN")).starts_with("DENY secret gh/token has expired"));
    assert_eq!(push(b"ghs_SECOND-minted-token", NOW + 7200), "OK\n");
    assert_eq!(one(&plain, run, "gh/token", Some("GH_TOKEN")), format!("VALUE {}", hex(b"ghs_SECOND-minted-token")));
    let r = rig.a.secrets().unwrap().into_iter().find(|s| s.name == "gh/token").unwrap();
    assert!(r.helper && r.policy == SecretPolicy::Allow, "a new token keeps the record's policy and mark");

    // The key itself is never released: not to run, get or the proxy, not even with policy allow.
    rig.a.secret_policy("gh/app-key", SecretPolicy::Allow, "terminal").unwrap();
    let run_key = "/usr/bin/rootnod run --secret K=gh/app-key -- sh";
    assert!(one(&plain, run_key, "gh/app-key", Some("K")).starts_with("DENY secret gh/app-key is a GitHub App key"));
    assert!(
        one(&plain, "/usr/bin/rootnod secret get gh/app-key", "gh/app-key", None)
            .starts_with("DENY secret gh/app-key is a GitHub App key")
    );
    assert!(rig.a.release("gh/app-key").is_err());
    assert!(rig.proxy(&rig.ps, &format!("rootnod-proxy/1 value gh/app-key {me}")).starts_with("DENY"));
    // Unbound, the token record stops being refreshed: jwt and token refuse.
    assert_eq!(rig.admin(me, "secret-github-app gh/app-key off"), "OK\n");
    assert!(rig.proxy(&rig.ps, "rootnod-proxy/1 jwt gh/app-key").starts_with("DENY gh/app-key is not a GitHub App"));
    // No key, JWT or token in the journal.
    let j = rig.journal_text();
    for v in [&pem[..], b"ghs_FIRST-minted-token", b"ghs_SECOND-minted-token", jwt.as_bytes()] {
        assert!(!contains(&j, &v[..40.min(v.len())]) && !contains(&j, hex(&v[..20]).as_bytes()));
    }
    assert!(
        rig.events()
            .iter()
            .any(|e| matches!(e, Event::SecretStored { name, via } if name == "gh/token" && via == "github-app"))
    );
    let _ = std::fs::remove_file(&pipe);
    let _ = rig.me;
}

#[test]
fn github_jwts_are_journaled_limited_and_stop_when_the_key_is_reported_leaked() {
    let me = nix::unistd::getuid().as_raw();
    let rig = Rig::new("github-jwt", vec![me]);
    let (pem, _) = rsa_pem(true);
    rig.a.secret_put("gh/app-key", &pem, "terminal").unwrap();
    rig.a.secret_policy("gh/app-key", SecretPolicy::Deny, "terminal").unwrap();
    assert_eq!(rig.admin(me, &format!("secret-github-app gh/app-key {}", app_json("gh/token"))), "OK\n");
    let jwt = || rig.proxy(&rig.ps, "rootnod-proxy/1 jwt gh/app-key");
    // Each JWT is journaled as a request for the key, naming the App and the installation.
    assert!(jwt().starts_with("JWT "));
    let issued = |rig: &Rig| {
        rig.events().into_iter().filter(|e| matches!(e, Event::Requested { rule, .. } if rule == "secret:jwt")).count()
    };
    assert_eq!(issued(&rig), 1);
    let (log, _) = rig.a.secret_log("gh/app-key", None, 10);
    let req = log.iter().find(|i| i.kind == rootnod_approver::secret_log::SecretLogKind::Requested).unwrap();
    assert_eq!(req.command.as_deref(), Some("rootnod-proxy --github-jwt app=99 installation=1234"));
    // At most JWTS_PER_WINDOW per JWT_WINDOW.
    for _ in 1..JWTS_PER_WINDOW {
        assert!(jwt().starts_with("JWT "));
    }
    let r = jwt();
    assert!(r.starts_with("DENY") && r.contains("JWTs in"), "{r}");
    assert_eq!(issued(&rig), JWTS_PER_WINDOW);
    rig.clock.0.fetch_add(JWT_WINDOW, Ordering::SeqCst);
    assert!(jwt().starts_with("JWT "));
    // `leaked` on the key: the leak report lists the JWTs, and no further JWT is signed, also after a restart.
    let report = rig.a.secret_leaked("gh/app-key").unwrap();
    assert_eq!(report.len(), JWTS_PER_WINDOW + 1);
    rig.clock.0.fetch_add(JWT_WINDOW, Ordering::SeqCst);
    let r = jwt();
    assert!(r.starts_with("DENY gh/app-key was reported leaked"), "{r}");
    let reopened = Approver::open(
        Config { host_id: "h".into(), secret_users: vec![me], ..Config::default() },
        &rig.dir.join("journal"),
        Vec::new(),
        Box::new(rig.clock.clone()),
        [7; 16],
    )
    .unwrap();
    assert!(reopened.reported_leaked("gh/app-key"));
    // A new key ends it.
    let (pem2, _) = rsa_pem(false);
    rig.a.secret_put("gh/app-key", &pem2, "terminal").unwrap();
    assert!(jwt().starts_with("JWT "));
}

#[test]
fn the_generation_moves_with_every_vault_change() {
    let me = nix::unistd::getuid().as_raw();
    let rig = Rig::new("generation", vec![me]);
    let generation = || {
        let r = rig.proxy(&rig.ps, "rootnod-proxy/1 gen");
        r.strip_prefix("GEN ").unwrap().trim_end().parse::<u64>().unwrap()
    };
    let g0 = generation();
    assert_eq!(generation(), g0, "nothing changed");
    assert!(rig.proxy(&rig.ps, "rootnod-proxy/1 catalog").contains(&format!("GEN {g0}\n")));
    let mut last = g0;
    let mut moved = |what: &str| {
        let g = generation();
        assert_ne!(g, last, "{what}");
        last = g;
    };
    assert_eq!(rig.admin(me, ROUTE), "OK\n");
    moved("route");
    rig.a.secret_policy("cf", SecretPolicy::Allow, "terminal").unwrap();
    moved("policy");
    rig.a.secret_put("cf", b"cf-ROTATED-value", "terminal").unwrap();
    moved("value");
    rig.a.secret_leaked("cf").unwrap();
    moved("leaked");
}

/// P8-02: a rename is root's at the admin socket (another uid and the proxy socket get nothing), and the record a
/// GitHub App mints its tokens into cannot be renamed while the binding names it; the key itself can.
#[test]
fn rename_is_roots_and_keeps_an_app_binding_whole() {
    let me = nix::unistd::getuid().as_raw();
    let rig = Rig::new("rename", vec![1000, me]);
    let (pem, _) = rsa_pem(true);
    rig.a.secret_put("gh/app-key", &pem, "terminal").unwrap();
    rig.a.secret_put("gh/token", b"ghs_placeholder-token-1", "terminal").unwrap();
    rig.a.secret_policy("gh/app-key", SecretPolicy::Deny, "terminal").unwrap();
    assert_eq!(rig.admin(me, &format!("secret-github-app gh/app-key {}", app_json("gh/token"))), "OK\n");
    assert!(rig.admin(me, "secret-rename gh/token gh/other").contains("mints its tokens into gh/token"));
    assert_eq!(rig.admin(me + 1, "secret-rename cf infra/cf"), "");
    assert!(rig.proxy(&rig.ps, "rootnod-proxy/1 secret-rename cf infra/cf").starts_with("DENY"));
    assert!(rig.admin(me, "secret-rename cf").starts_with("ERR"));
    assert!(rig.admin(me, "secret-rename cf a b").starts_with("ERR"));
    assert!(rig.a.secrets().unwrap().iter().any(|s| s.name == "cf"));
    assert_eq!(rig.admin(me, "secret-rename cf infra/cf"), "OK\n");
    assert_eq!(rig.admin(me, "secret-rename gh/app-key gh/app"), "OK\n");
    assert_eq!(rig.a.proxy_catalog().unwrap().apps, vec!["gh/app".to_string()]);
    let names: Vec<String> = rig.a.secrets().unwrap().into_iter().map(|s| s.name).collect();
    assert!(names.contains(&"infra/cf".to_string()) && !names.contains(&"cf".to_string()), "{names:?}");
}
