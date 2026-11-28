//! P3-02 acceptance: a denied request releases nothing (the CLI then starts no child, see the container suite); a
//! grant covers only the same secret for the same uid and agent session; an expired grant asks again. Plus the
//! per-secret policies, the command-line check, and that the value reaches only the requester.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{BufRead, BufReader};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use rootnod_approver::journal::{Event, Journal};
use rootnod_approver::peer::PeerInfo;
use rootnod_approver::server::{PolicySource, Server};
use rootnod_approver::state::*;
use rootnod_core::{Ancestor, Scope, approval_challenge};
use rootnod_passkey::soft_authenticator::SoftAuthenticator;
use rootnod_passkey::{AssertionResponse, PinnedCredential, RelyingParty, webauthn};
use rootnod_vault::{KeyRing, Store};

const ORIGIN: &str = "https://rootnod.tail1234.ts.net";
const RP_ID: &str = "rootnod.tail1234.ts.net";
const VALUE: &[u8] = b"ghp_SECRET-released-value";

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
    phone: SoftAuthenticator,
    a: Arc<Approver>,
    s: Arc<Server>,
    pinned: Vec<PinnedCredential>,
}

fn ring() -> KeyRing {
    KeyRing::parse(&format!("1 {}\n", "42".repeat(32))).unwrap()
}

impl Rig {
    fn new(name: &str) -> Self {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("secret-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut phone = SoftAuthenticator::es256(ORIGIN);
        let reg = phone.register(&[1; 32], &[9; 16]);
        let rp = RelyingParty { id: RP_ID, origin: ORIGIN };
        let cred = webauthn::verify_registration(rp, &[1; 32], &reg.client_data_json, &reg.attestation_object).unwrap();
        let cfg = Config {
            host_id: "h".into(),
            rp_id: RP_ID.into(),
            origin: ORIGIN.into(),
            secret_users: vec![1000, 1001],
            ..Config::default()
        };
        let clock = Manual(Arc::new(AtomicU64::new(1_800_000_000)));
        let store = Store::open(&dir.join("vault"), ring()).unwrap();
        for (n, v) in [("github", VALUE), ("cloudflare", &b"cf-OTHER-value"[..])] {
            store.put(n, v, 0).unwrap();
        }
        let pinned = vec![PinnedCredential::from_registration(cred)];
        let a = Approver::open(cfg, &dir.join("journal"), pinned.clone(), Box::new(clock.clone()), [7; 16])
            .unwrap()
            .with_vault(Ok(store));
        let a = Arc::new(a);
        let policy = rootnod_policy::Policy::parse("version = 1\ndefault = \"ask\"\n").unwrap();
        let s = Arc::new(Server::new(a.clone(), PolicySource::Fixed(Arc::new(policy)), 0));
        Rig { dir, clock, phone, a, s, pinned }
    }

    fn policy(&self, name: &str, p: &str) {
        self.a.secret_policy(name, p.parse().unwrap(), "terminal").unwrap();
    }

    /// Runs one request for `peer` and returns the reply lines. `decide` runs while the request is pending.
    fn ask(&self, peer: PeerInfo, name: &str, env: Option<&str>, decide: impl FnOnce(&str) + Send) -> Vec<String> {
        let (mut server_end, client) = UnixStream::pair().unwrap();
        let s = self.s.clone();
        let (name2, env2) = (name.to_string(), env.map(str::to_string));
        std::thread::scope(|scope| {
            let h = scope.spawn(move || s.decide_secret(&mut server_end, &peer, &name2, env2.as_deref()));
            let mut r = BufReader::new(&client);
            let mut out = Vec::new();
            let mut decide = Some(decide);
            loop {
                let mut l = String::new();
                if r.read_line(&mut l).unwrap() == 0 {
                    break;
                }
                let l = l.trim_end().to_string();
                let pending = l.starts_with("PENDING ");
                if pending {
                    let id = l.split(' ').nth(1).unwrap().to_string();
                    (decide.take().expect("pending once"))(&id);
                }
                out.push(l.clone());
                if !pending {
                    break;
                }
            }
            h.join().unwrap();
            out
        })
    }

    fn approve(&mut self, id: &str, scope: Scope) {
        let d = self.a.digest(id).unwrap();
        let asr = self.phone.assert(&approval_challenge(&d, scope));
        let resp = AssertionResponse {
            credential_id: &asr.credential_id,
            client_data_json: &asr.client_data_json,
            authenticator_data: &asr.authenticator_data,
            signature: &asr.signature,
        };
        self.a.approve(id, scope, resp).unwrap();
    }

    fn events(&self) -> Vec<Event> {
        Journal::open(&self.dir.join("journal")).unwrap().1.into_iter().map(|r| r.event).collect()
    }
}

fn anc(pid: u32, exe: &str) -> Ancestor {
    Ancestor { pid, uid: 1000, comm: exe.rsplit('/').next().unwrap().as_bytes().to_vec(), exe: exe.as_bytes().to_vec() }
}

/// `rootnod run --secret GH=github -- git push` from a fresh shell under the agent `claude` (pid 500).
fn peer(cmdline: &str) -> PeerInfo {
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

const RUN: &str = "/usr/bin/rootnod run --secret GH=github -- git push";

fn value_line() -> String {
    format!("VALUE {}", VALUE.iter().map(|b| format!("{b:02x}")).collect::<String>())
}

fn no_value(lines: &[String]) -> bool {
    lines.iter().all(|l| !l.starts_with("VALUE"))
}

#[test]
fn ask_then_approve_releases_once_and_deny_releases_nothing() {
    let mut rig = Rig::new("ask");
    let a = rig.a.clone();
    let lines = rig.ask(peer(RUN), "github", Some("GH"), |id| a.deny(id, "approval").unwrap());
    assert!(lines[0].starts_with("PENDING ") && lines[1] == "DENY denied", "{lines:?}");

    let id = std::sync::Mutex::new(None::<String>);
    let s = rig.s.clone();
    let p = peer(RUN);
    // Approve from another thread while the request waits.
    let (mut server_end, client) = UnixStream::pair().unwrap();
    let h = std::thread::spawn(move || s.decide_secret(&mut server_end, &p, "github", Some("GH")));
    let mut r = BufReader::new(&client);
    let mut l = String::new();
    r.read_line(&mut l).unwrap();
    *id.lock().unwrap() = l.split(' ').nth(1).map(str::to_string);
    let rid = id.lock().unwrap().clone().unwrap();
    rig.approve(&rid, Scope::Once);
    let mut v = String::new();
    r.read_line(&mut v).unwrap();
    h.join().unwrap();
    assert_eq!(v.trim_end(), value_line());
    // Journaled before the value left: allowed, then consumed, then nothing with the value in it.
    let ev = rig.events();
    let at = ev.iter().position(|e| matches!(e, Event::Consumed { id } if *id == rid)).unwrap();
    assert!(ev[..at].iter().any(|e| matches!(e, Event::Allowed { id, via, .. } if *id == rid && via == "approval")));
    let journal = std::fs::read(rig.dir.join("journal")).unwrap();
    for needle in [VALUE.to_vec(), value_line().as_bytes()[6..].to_vec()] {
        assert!(!journal.windows(needle.len()).any(|w| w == needle.as_slice()));
    }
    // A second approval of the same id is refused.
    let asr = rig.phone.assert(&approval_challenge(&rig.a.digest(&rid).unwrap_or([0; 32]), Scope::Once));
    let resp = AssertionResponse {
        credential_id: &asr.credential_id,
        client_data_json: &asr.client_data_json,
        authenticator_data: &asr.authenticator_data,
        signature: &asr.signature,
    };
    assert!(rig.a.approve(&rid, Scope::Once, resp).is_err());

    // The access log (P3-03) shows both requests: who, as which variable, for which command, and how each ended.
    use rootnod_approver::history::HistoryState;
    use rootnod_approver::secret_log::SecretLogKind;
    let (log, _) = rig.a.secret_log("github", None, 10);
    let got: Vec<_> = log.iter().map(|i| (i.kind, i.state, i.uid, i.env.as_deref(), i.via.as_deref())).collect();
    assert_eq!(
        got,
        [
            (SecretLogKind::Requested, Some(HistoryState::Ran), Some(1000), Some("GH"), Some("approval")),
            (SecretLogKind::Requested, Some(HistoryState::Denied), Some(1000), Some("GH"), Some("approval")),
        ]
    );
    assert!(log[0].command.as_deref().is_some_and(|c| !c.is_empty()), "{:?}", log[0].command);
    assert!(rig.a.secret_log("cloudflare", None, 10).0.is_empty());
}

#[test]
fn policies_unknown_names_and_the_command_line_check() {
    let rig = Rig::new("policies");
    let never = |_: &str| panic!("must not be pending");
    rig.policy("github", "deny");
    let l = rig.ask(peer(RUN), "github", Some("GH"), never);
    assert_eq!(l, ["DENY secret github is never released (policy deny)"]);
    rig.policy("github", "allow");
    assert_eq!(rig.ask(peer(RUN), "github", Some("GH"), never), [value_line()]);
    let ev = rig.events();
    assert!(ev.iter().any(|e| matches!(e, Event::Allowed { via, .. } if via == "policy")));
    assert!(
        ev.iter()
            .any(|e| matches!(e, Event::SecretPolicy { name, policy, .. } if name == "github" && policy == "allow"))
    );

    // Unknown secret, wrong variable, another secret than the command line names, not the rootnod grammar, setuid.
    assert_eq!(
        rig.ask(peer("/usr/bin/rootnod run --secret GH=nope -- x"), "nope", Some("GH"), never),
        ["DENY no secret named nope"]
    );
    for (cl, name, env) in [
        (RUN, "github", Some("OTHER")),
        (RUN, "cloudflare", Some("GH")),
        (RUN, "github", None),
        ("/usr/bin/rootnod secret get github", "github", Some("GH")),
    ] {
        let l = rig.ask(peer(cl), name, env, never);
        assert_eq!(l, ["DENY the requester's command line does not ask for this secret"], "{cl} {name} {env:?}");
    }
    let l = rig.ask(peer("/usr/bin/python3 steal.py"), "github", Some("GH"), never);
    assert!(l[0].starts_with("DENY the requester's command line is not rootnod"));
    let mut setuid = peer(RUN);
    setuid.euid = 0;
    assert!(rig.ask(setuid, "github", Some("GH"), never)[0].starts_with("DENY a setuid requester"));
    // `secret get` hands the agent the value itself: even with policy `allow` it asks the owner, once.
    let a = rig.a.clone();
    let l = rig.ask(peer("/usr/bin/rootnod secret get github"), "github", None, |id| {
        assert_eq!(a.pending().iter().find(|p| p.id == id).unwrap().max_command_grant_secs, None);
        a.deny(id, "approval").unwrap();
    });
    assert!(l[0].starts_with("PENDING ") && no_value(&l), "{l:?}");
}

#[test]
fn secret_get_always_asks_and_never_makes_or_uses_a_grant() {
    let mut rig = Rig::new("get");
    rig.policy("github", "ask+grant:10");
    const GET: &str = "/usr/bin/rootnod secret get github";
    // A grant from `run` in this session does not cover `get`.
    let (mut server_end, client) = UnixStream::pair().unwrap();
    let (s, p) = (rig.s.clone(), peer(RUN));
    let h = std::thread::spawn(move || s.decide_secret(&mut server_end, &p, "github", Some("GH")));
    let mut r = BufReader::new(&client);
    let mut l = String::new();
    r.read_line(&mut l).unwrap();
    let id = l.split(' ').nth(1).unwrap().to_string();
    rig.approve(&id, Scope::GrantCommand { secs: 600 });
    let mut v = String::new();
    r.read_line(&mut v).unwrap();
    h.join().unwrap();
    assert_eq!(v.trim_end(), value_line());
    let a = rig.a.clone();
    let l = rig.ask(peer(GET), "github", None, |id| {
        // No grant is offered for `get` either.
        assert_eq!(a.pending().iter().find(|p| p.id == id).unwrap().max_command_grant_secs, None);
        a.deny(id, "approval").unwrap();
    });
    assert!(l[0].starts_with("PENDING ") && no_value(&l), "{l:?}");
    // Approved once, it is released once; the next `get` asks again.
    let (mut server_end, client) = UnixStream::pair().unwrap();
    let (s, p) = (rig.s.clone(), peer(GET));
    let h = std::thread::spawn(move || s.decide_secret(&mut server_end, &p, "github", None));
    let mut r = BufReader::new(&client);
    let mut l = String::new();
    r.read_line(&mut l).unwrap();
    let id = l.split(' ').nth(1).unwrap().to_string();
    rig.approve(&id, Scope::Once);
    let mut v = String::new();
    r.read_line(&mut v).unwrap();
    h.join().unwrap();
    assert_eq!(v.trim_end(), value_line());
    let a = rig.a.clone();
    assert!(rig.ask(peer(GET), "github", None, |id| a.deny(id, "approval").unwrap())[0].starts_with("PENDING "));
    // `deny` stays `deny`.
    rig.policy("github", "deny");
    assert_eq!(
        rig.ask(peer(GET), "github", None, |_| panic!("must not be pending")),
        ["DENY secret github is never released (policy deny)"]
    );
}

#[test]
fn import_describe_verify_and_the_agent_list() {
    use std::io::{Read, Write};
    let rig = Rig::new("import");
    let p = |s: &str| s.parse::<rootnod_vault::SecretPolicy>().unwrap();
    rig.a
        .secret_import("infra/coolify", b"coolify-VALUE-1", p("ask"), "Coolify Cloud API: deploys", "terminal")
        .unwrap();
    rig.a.secret_import("tools/linear", b"lin_VALUE-2", p("allow"), "", "terminal").unwrap();
    // An import never replaces a value, and bad names or descriptions leave nothing behind.
    assert!(rig.a.secret_import("infra/coolify", b"other", p("allow"), "", "terminal").is_err());
    assert!(rig.a.secret_import("a/b/c", b"v", p("ask"), "", "terminal").is_err());
    assert!(rig.a.secret_import("tools/x", b"v", p("ask"), "two\nlines", "terminal").is_err());
    assert!(!rig.a.secrets().unwrap().iter().any(|s| s.name == "tools/x"));
    assert!(rig.a.secret_matches("infra/coolify", b"coolify-VALUE-1").unwrap());
    assert!(!rig.a.secret_matches("infra/coolify", b"coolify-VALUE-2").unwrap());
    assert!(!rig.a.secret_matches("infra/coolify", b"coolify-VALUE-").unwrap());
    rig.a.secret_describe("tools/linear", "Linear API, read and write issues").unwrap();
    assert!(rig.a.secret_describe("tools/linear", " padded").is_err());
    let ev = rig.events();
    assert!(ev.iter().any(
        |e| matches!(e, Event::SecretPolicy { name, policy, via } if name == "tools/linear" && policy == "allow" && via == "terminal")
    ));
    // A grouped secret is released like any other.
    let run = "/usr/bin/rootnod run --secret T=tools/linear -- curl";
    let never = |_: &str| panic!("must not be pending");
    assert_eq!(
        rig.ask(peer(run), "tools/linear", Some("T"), never)[0],
        format!("VALUE {}", b"lin_VALUE-2".iter().map(|b| format!("{b:02x}")).collect::<String>())
    );

    // The agent's list over the socket: names, policies and descriptions, never values; strangers get nothing.
    let me = nix::unistd::getuid().as_raw();
    let list = |users: Vec<u32>| {
        let users_empty = users.is_empty();
        let path = rig.dir.join(format!("list-{}.sock", users.len()));
        let cfg = Config { secret_users: users, ..Config::default() };
        let store = Store::open(&rig.dir.join("vault"), ring()).unwrap();
        let a = Arc::new(
            Approver::open(
                cfg,
                &rig.dir.join(format!("journal-{}", path.display().to_string().len())),
                Vec::new(),
                Box::new(SystemClock),
                [7; 16],
            )
            .unwrap()
            .with_vault(Ok(store)),
        );
        let policy = rootnod_policy::Policy::parse("version = 1\ndefault = \"ask\"\n").unwrap();
        let s = Arc::new(Server::new(a, PolicySource::Fixed(Arc::new(policy)), 0));
        let l = std::os::unix::net::UnixListener::bind(&path).unwrap();
        std::thread::spawn(move || s.serve_secret(l));
        let mut c = UnixStream::connect(&path).unwrap();
        // A stranger is refused before the request is read (writing first would reset the connection).
        if !users_empty {
            c.write_all(b"rootnod-secret/1 list\n").unwrap();
        }
        let mut out = String::new();
        c.read_to_string(&mut out).unwrap();
        out
    };
    let out = list(vec![me]);
    // Name, policy, description: no usage for agents (that is root's admin list and the phone, P7-05).
    assert_eq!(
        out,
        "SECRET cloudflare\task\t\nSECRET github\task\t\nSECRET infra/coolify\task\tCoolify Cloud API: deploys\n\
         SECRET tools/linear\tallow\tLinear API, read and write issues\nEND\n"
    );
    for v in ["coolify-VALUE-1", "lin_VALUE-2", "ghp_SECRET"] {
        assert!(!out.contains(v));
    }
    assert_eq!(list(Vec::new()), format!("DENY uid {me} may not ask for secrets (secret_users)\n"));
    // The record file of a grouped name maps `/` to `+`.
    assert!(rig.dir.join("vault/infra+coolify.sealed").exists());
}

#[test]
fn a_grant_covers_only_the_same_secret_uid_and_session_until_it_expires() {
    let mut rig = Rig::new("grant");
    rig.policy("github", "ask+grant:10");
    rig.policy("cloudflare", "ask+grant:10");
    // A grant longer than the policy allows is refused; ten minutes is fine.
    let (mut server_end, client) = UnixStream::pair().unwrap();
    let (s, p) = (rig.s.clone(), peer(RUN));
    let h = std::thread::spawn(move || s.decide_secret(&mut server_end, &p, "github", Some("GH")));
    let mut r = BufReader::new(&client);
    let mut l = String::new();
    r.read_line(&mut l).unwrap();
    let id = l.split(' ').nth(1).unwrap().to_string();
    let pending = rig.a.pending();
    assert_eq!(pending[0].max_command_grant_secs, Some(600));
    let d = rig.a.digest(&id).unwrap();
    let too_long = Scope::GrantCommand { secs: 601 };
    let asr = rig.phone.assert(&approval_challenge(&d, too_long));
    let resp = AssertionResponse {
        credential_id: &asr.credential_id,
        client_data_json: &asr.client_data_json,
        authenticator_data: &asr.authenticator_data,
        signature: &asr.signature,
    };
    assert_eq!(rig.a.approve(&id, too_long, resp), Err(ApproveError::ScopeNotAllowed));
    rig.approve(&id, Scope::GrantCommand { secs: 600 });
    let mut v = String::new();
    r.read_line(&mut v).unwrap();
    h.join().unwrap();
    assert_eq!(v.trim_end(), value_line());

    let never = |_: &str| panic!("must not be pending");
    let asks = |rig: &Rig, p: PeerInfo, name: &str| {
        let l = rig.ask(p, name, Some("GH"), |id| rig.a.deny(id, "approval").unwrap());
        l[0].starts_with("PENDING ")
    };
    // The same secret from the same session, through a new shell and another command: covered.
    let mut again = peer("/usr/bin/rootnod run --secret GH=github -- gh pr create");
    again.ancestry[0] = anc(4300, "/usr/bin/bash");
    again.ancestry_starts[0] = 120;
    again.pid = 4301;
    assert_eq!(rig.ask(again.clone(), "github", Some("GH"), never), [value_line()]);
    // Another secret, the same session: asks.
    assert!(asks(&rig, peer("/usr/bin/rootnod run --secret GH=cloudflare -- x"), "cloudflare"));
    // Another agent session (another claude process, or the same pid restarted): asks.
    let mut other = peer(RUN);
    other.ancestry[1] = anc(501, "/usr/bin/claude");
    assert!(asks(&rig, other, "github"));
    let mut restarted = peer(RUN);
    restarted.ancestry_starts[1] = 51;
    assert!(asks(&rig, restarted, "github"));
    // Another uid: asks.
    let mut stranger = peer(RUN);
    (stranger.uid, stranger.euid) = (1001, 1001);
    assert!(asks(&rig, stranger, "github"));
    // Without a session to bind to (only shells above it), there is no grant to offer.
    let mut bare = peer(RUN);
    bare.ancestry = vec![anc(10, "/bin/sh")];
    bare.ancestry_starts = vec![5];
    let l = rig.ask(bare, "github", Some("GH"), |id| {
        assert_eq!(rig.a.pending().iter().find(|p| p.id == id).unwrap().max_command_grant_secs, None);
        rig.a.deny(id, "approval").unwrap();
    });
    assert!(no_value(&l));
    // The policy back to plain ask: the grant no longer covers.
    rig.policy("github", "ask");
    assert!(asks(&rig, again.clone(), "github"));
    rig.policy("github", "ask+grant:10");
    assert_eq!(rig.ask(again.clone(), "github", Some("GH"), never), [value_line()]);
    // Expired: asks again.
    rig.clock.0.fetch_add(601, Ordering::SeqCst);
    assert!(asks(&rig, again, "github"));
    // The grant was journaled by kind and key only.
    assert!(rig.events().iter().any(|e| matches!(e, Event::GrantAdded { kind, .. } if kind == "secret")));
}

#[test]
fn secret_grants_survive_a_restart_and_never_cover_sudo() {
    let mut rig = Rig::new("restart");
    rig.policy("github", "ask+grant:10");
    let (mut server_end, client) = UnixStream::pair().unwrap();
    let (s, p) = (rig.s.clone(), peer(RUN));
    let h = std::thread::spawn(move || s.decide_secret(&mut server_end, &p, "github", Some("GH")));
    let mut r = BufReader::new(&client);
    let mut l = String::new();
    r.read_line(&mut l).unwrap();
    rig.approve(l.split(' ').nth(1).unwrap(), Scope::GrantCommand { secs: 600 });
    h.join().unwrap();
    // Reopen on the same journal and vault.
    let store = Store::open(&rig.dir.join("vault"), ring()).unwrap();
    let cfg = Config {
        host_id: "h".into(),
        rp_id: RP_ID.into(),
        origin: ORIGIN.into(),
        secret_users: vec![1000, 1001],
        ..Config::default()
    };
    let a = Arc::new(
        Approver::open(cfg, &rig.dir.join("journal"), rig.pinned.clone(), Box::new(rig.clock.clone()), [7; 16])
            .unwrap()
            .with_vault(Ok(store)),
    );
    let policy = rootnod_policy::Policy::parse("version = 1\ndefault = \"ask\"\n").unwrap();
    rig.s = Arc::new(Server::new(a.clone(), PolicySource::Fixed(Arc::new(policy.clone())), 0));
    rig.a = a.clone();
    assert_eq!(rig.ask(peer(RUN), "github", Some("GH"), |_| panic!("covered")), [value_line()]);
    // A sudo request from the same session is not covered by the secret grant.
    let mut sudo = peer("sudo git push");
    sudo.euid = 0;
    assert!(matches!(a.admit_sudo(&sudo, "sudo", &policy), Admission::Ask { .. }));
}

#[test]
fn one_user_cannot_crowd_out_the_queue() {
    let rig = Rig::new("cap");
    let mut held = Vec::new();
    for i in 0..MAX_PENDING_SECRETS_PER_UID {
        let mut p = peer(RUN);
        p.pid = 5000 + i as u32;
        assert!(matches!(rig.a.admit_secret(&p, "github", Some("GH"), vec![b"x".to_vec()]), Admission::Ask { .. }));
        held.push(p);
    }
    let mut p = peer(RUN);
    p.pid = 6000;
    assert!(matches!(
        rig.a.admit_secret(&p, "github", Some("GH"), vec![b"x".to_vec()]),
        Admission::Deny { reason, .. } if reason == "too many pending secret requests"
    ));
    // Another user still can ask.
    p.uid = 1001;
    assert!(matches!(rig.a.admit_secret(&p, "github", Some("GH"), vec![b"x".to_vec()]), Admission::Ask { .. }));
}

#[test]
fn only_secret_users_may_ask_refusals_are_compact_and_requests_are_rate_limited() {
    let rig = Rig::new("users");
    rig.policy("github", "allow");
    let never = |_: &str| panic!("must not be pending");
    // A uid outside `secret_users` gets the same answer for a secret that exists (even under allow) and one that
    // does not, and leaves no journal record.
    let before = rig.events().len();
    for (cl, name) in [(RUN, "github"), ("/usr/bin/rootnod run --secret GH=nope -- x", "nope")] {
        let mut stranger = peer(cl);
        (stranger.uid, stranger.euid) = (1002, 1002);
        assert_eq!(
            rig.ask(stranger, name, Some("GH"), never),
            ["DENY uid 1002 may not ask for secrets (secret_users)"]
        );
    }
    assert_eq!(rig.events().len(), before);
    // A request that can only be refused is journaled without its command line.
    let long = "x".repeat(10_000);
    let l = rig.ask(peer(&format!("/usr/bin/rootnod run --secret GH=nope -- {long}")), "nope", Some("GH"), never);
    assert_eq!(l, ["DENY no secret named nope"]);
    let ev = rig.events();
    assert!(ev.iter().any(|e| matches!(e, Event::SecretRefused { name, uid: 1000, .. } if name == "nope")));
    assert_eq!(ev.len(), before + 1);
    let journal = std::fs::read(rig.dir.join("journal")).unwrap();
    assert!(!journal.windows(100).any(|w| w.iter().all(|&b| b == b'x')));
    // Ten requests a minute per uid; the eleventh is refused, other users and the next minute are not affected.
    for _ in 1..SECRET_REQUESTS_PER_MINUTE {
        assert_eq!(rig.ask(peer(RUN), "github", Some("GH"), never), [value_line()]);
    }
    assert_eq!(
        rig.ask(peer(RUN), "github", Some("GH"), never),
        ["DENY too many secret requests, try again in a minute"]
    );
    let mut other = peer(RUN);
    (other.uid, other.euid) = (1001, 1001);
    assert_eq!(rig.ask(other, "github", Some("GH"), never), [value_line()]);
    rig.clock.0.fetch_add(60, Ordering::SeqCst);
    assert_eq!(rig.ask(peer(RUN), "github", Some("GH"), never), [value_line()]);
}

#[test]
fn a_policy_change_reaches_waiting_requests_and_earlier_grants() {
    let mut rig = Rig::new("change");
    rig.policy("github", "ask+grant:60");
    let start = |rig: &Rig| {
        let (mut server_end, client) = UnixStream::pair().unwrap();
        let (s, p) = (rig.s.clone(), peer(RUN));
        let h = std::thread::spawn(move || s.decide_secret(&mut server_end, &p, "github", Some("GH")));
        let mut l = String::new();
        BufReader::new(&client).read_line(&mut l).unwrap();
        (h, client, l.split(' ').nth(1).unwrap().to_string())
    };
    // Set to deny while the request waits: approving it afterwards releases nothing.
    let (h, client, id) = start(&rig);
    rig.policy("github", "deny");
    rig.approve(&id, Scope::Once);
    let mut l = String::new();
    BufReader::new(&client).read_line(&mut l).unwrap();
    h.join().unwrap();
    assert_eq!(l.trim_end(), "DENY secret github is now never released (policy deny)");
    assert!(rig.events().iter().any(
        |e| matches!(e, Event::VaultFailed { name, op, .. } if name == "github" && *op == format!("release {id}"))
    ));
    // A one-hour grant stops covering once the policy allows only five minutes.
    rig.policy("github", "ask+grant:60");
    let (h, client, id) = start(&rig);
    rig.approve(&id, Scope::GrantCommand { secs: 3600 });
    let mut v = String::new();
    BufReader::new(&client).read_line(&mut v).unwrap();
    h.join().unwrap();
    assert_eq!(v.trim_end(), value_line());
    assert_eq!(rig.ask(peer(RUN), "github", Some("GH"), |_| panic!("covered")), [value_line()]);
    rig.policy("github", "ask+grant:5");
    let l = rig.ask(peer(RUN), "github", Some("GH"), |id| rig.a.deny(id, "approval").unwrap());
    assert!(l[0].starts_with("PENDING ") && no_value(&l), "{l:?}");
}

/// Over the real socket: a uid outside `secret_users` is refused at once, and one uid holds at most
/// `MAX_SECRET_CONNECTIONS_PER_UID` connections.
#[test]
fn the_socket_refuses_strangers_at_once_and_caps_connections_per_uid() {
    use rootnod_approver::server::MAX_SECRET_CONNECTIONS_PER_UID;
    use std::io::{Read, Write};
    let me = nix::unistd::getuid().as_raw();
    let serve = |name: &str, users: Vec<u32>| {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("secret-sock-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = Config { secret_users: users, ..Config::default() };
        let a =
            Arc::new(Approver::open(cfg, &dir.join("journal"), Vec::new(), Box::new(SystemClock), [7; 16]).unwrap());
        let policy = rootnod_policy::Policy::parse("version = 1\ndefault = \"ask\"\n").unwrap();
        let s = Arc::new(Server::new(a, PolicySource::Fixed(Arc::new(policy)), 0));
        let path = dir.join("secret.sock");
        let l = std::os::unix::net::UnixListener::bind(&path).unwrap();
        std::thread::spawn(move || s.serve_secret(l));
        path
    };
    let reply = |c: &mut UnixStream| {
        let mut out = String::new();
        c.read_to_string(&mut out).unwrap();
        out
    };

    let closed = serve("closed", Vec::new());
    let mut c = UnixStream::connect(&closed).unwrap();
    assert_eq!(reply(&mut c), format!("DENY uid {me} may not ask for secrets (secret_users)\n"));

    let open = serve("open", vec![me]);
    let held: Vec<UnixStream> =
        (0..MAX_SECRET_CONNECTIONS_PER_UID).map(|_| UnixStream::connect(&open).unwrap()).collect();
    let mut extra = UnixStream::connect(&open).unwrap();
    assert_eq!(reply(&mut extra), "DENY busy\n");
    drop(held);
    // The slots come back once the held connections are gone.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let mut c = UnixStream::connect(&open).unwrap();
        c.write_all(b"nonsense\n").unwrap();
        let r = reply(&mut c);
        if r == "DENY bad request\n" {
            break;
        }
        assert_eq!(r, "DENY busy\n");
        assert!(std::time::Instant::now() < deadline, "slots never came back");
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

/// `rootnod helper …` (ADR-0012 amendment 2026-11-20): only a secret with policy allow that the owner marked, only
/// into a pipe or socket (the requester's fd 1 as the approver sees it), never asked, and `secret get` is unchanged.
#[test]
fn helpers_get_only_marked_allow_secrets_and_only_into_a_pipe() {
    let rig = Rig::new("helper");
    let proc_root = rig.dir.join("proc");
    let fd = proc_root.join("4242/fd");
    std::fs::create_dir_all(&fd).unwrap();
    // A socket stands for the pipe a program reads (both pass; `mkfifo` would need another nix feature here).
    let fifo = rig.dir.join("pipe");
    let _listener = std::os::unix::net::UnixListener::bind(&fifo).unwrap();
    let file = rig.dir.join("out.txt");
    std::fs::write(&file, b"").unwrap();
    let point = |to: &std::path::Path| {
        let _ = std::fs::remove_file(fd.join("1"));
        std::os::unix::fs::symlink(to, fd.join("1")).unwrap();
    };
    let mut srv = Server::new(
        rig.a.clone(),
        PolicySource::Fixed(Arc::new(rootnod_policy::Policy::parse("version = 1\ndefault = \"ask\"\n").unwrap())),
        0,
    );
    srv.proc_root = proc_root.clone();
    let srv = Arc::new(srv);
    // The first reply line; a helper request is never pending.
    let one = |cmdline: &str| {
        let (mut server_end, client) = UnixStream::pair().unwrap();
        let (s, p) = (srv.clone(), peer(cmdline));
        let h = std::thread::spawn(move || s.decide_secret(&mut server_end, &p, "github", None));
        let mut l = String::new();
        BufReader::new(&client).read_line(&mut l).unwrap();
        h.join().unwrap();
        l.trim_end().to_string()
    };
    const GIT: &str = "/usr/bin/rootnod helper git-credential github get";
    const HDR: &str = "/usr/bin/rootnod helper headers github --header X-Api-Key --no-scheme";
    point(&fifo);
    // policy ask (the default), allow without the mark, the mark with ask: refused, not asked.
    assert!(one(GIT).starts_with("DENY secret github is not a helper secret"));
    rig.a.secret_policy("github", "allow".parse().unwrap(), "terminal").unwrap();
    assert!(one(GIT).starts_with("DENY secret github is not a helper secret"));
    rig.a.secret_helper("github", true, "terminal").unwrap();
    assert_eq!(one(GIT), value_line());
    assert_eq!(one(HDR), value_line());
    assert!(rig.a.secret_catalog(1000).unwrap().iter().any(|s| s.name == "github" && s.helper));
    // Into a regular file (an agent's tool output) or somewhere it cannot see: refused.
    point(&file);
    assert!(one(GIT).starts_with("DENY rootnod helper writes only into a pipe"));
    let _ = std::fs::remove_file(fd.join("1"));
    assert!(one(GIT).starts_with("DENY rootnod helper: cannot see"));
    point(&fifo);
    // `secret get` of a helper secret still asks.
    let a = rig.a.clone();
    let l = rig.ask(peer("/usr/bin/rootnod secret get github"), "github", None, |id| a.deny(id, "approval").unwrap());
    assert!(l[0].starts_with("PENDING ") && no_value(&l), "{l:?}");
    // Back to ask: the mark alone no longer releases it; and unmarked, allow is no helper secret.
    rig.a.secret_policy("github", "ask".parse().unwrap(), "terminal").unwrap();
    assert!(one(GIT).starts_with("DENY secret github is not a helper secret"));
    rig.a.secret_policy("github", "allow".parse().unwrap(), "terminal").unwrap();
    rig.a.secret_helper("github", false, "terminal").unwrap();
    assert!(one(GIT).starts_with("DENY secret github is not a helper secret"));
    // A command line that is not the helper grammar is refused before any of this.
    assert!(
        one("/usr/bin/rootnod helper git-credential github store").starts_with("DENY the requester's command line")
    );
    // The mark is journaled like a policy change; no value is.
    let ev = rig.events();
    assert!(ev.iter().any(|e| matches!(e, Event::SecretPolicy { policy, .. } if policy == "helper on")));
    let text = std::fs::read(rig.dir.join("journal")).unwrap();
    assert!(!text.windows(VALUE.len()).any(|w| w == VALUE));
}

// ---- P7-02: several secrets of one `rootnod run`, one phone request ----

/// Runs one batch request for `peer`; `decide` runs for every PENDING line (with the request id). The reply lines.
fn batch(s: &Arc<Server>, peer: PeerInfo, uses: &[(&str, &str)], decide: &mut dyn FnMut(&str)) -> Vec<String> {
    let (mut server_end, client) = UnixStream::pair().unwrap();
    let s = s.clone();
    let uses: Vec<(String, String)> = uses.iter().map(|(n, e)| (n.to_string(), e.to_string())).collect();
    std::thread::scope(|scope| {
        let h = scope.spawn(move || s.decide_secret_batch(&mut server_end, &peer, &uses));
        let mut r = BufReader::new(&client);
        let mut out = Vec::new();
        let mut failed = None;
        loop {
            let mut l = String::new();
            if r.read_line(&mut l).unwrap() == 0 {
                break;
            }
            let l = l.trim_end().to_string();
            if l.starts_with("PENDING ") {
                let id = l.split(' ').nth(1).unwrap().to_string();
                // A failed check in `decide` hangs up, so the server's wait ends (abandoned) instead of the test.
                if let Err(p) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| decide(&id))) {
                    failed = Some(p);
                    let _ = client.shutdown(std::net::Shutdown::Both);
                    break;
                }
            }
            out.push(l);
        }
        drop(r);
        drop(client);
        h.join().unwrap();
        if let Some(p) = failed {
            std::panic::resume_unwind(p);
        }
        out
    })
}

fn approve_with(a: &Approver, phone: &mut SoftAuthenticator, id: &str, scope: Scope) {
    let d = a.digest(id).unwrap();
    let asr = phone.assert(&approval_challenge(&d, scope));
    let resp = AssertionResponse {
        credential_id: &asr.credential_id,
        client_data_json: &asr.client_data_json,
        authenticator_data: &asr.authenticator_data,
        signature: &asr.signature,
    };
    a.approve(id, scope, resp).unwrap();
}

fn hex_line(v: &[u8]) -> String {
    format!("VALUE {}", v.iter().map(|b| format!("{b:02x}")).collect::<String>())
}

const DB: &[u8] = b"db-THIRD-value-0123";
const BATCH: &str =
    "/usr/bin/rootnod run --secret GH=github --secret-file CF=cloudflare:cf.json --secret DB=db -- deploy";
const THREE: &[(&str, &str)] = &[("github", "GH"), ("cloudflare", "CF"), ("db", "DB")];

fn requested(rig: &Rig) -> Vec<rootnod_core::SecretAction> {
    rig.events()
        .into_iter()
        .filter_map(|e| match e {
            Event::Requested { c, .. } => {
                let c: Vec<u8> =
                    (0..c.len()).step_by(2).map(|i| u8::from_str_radix(&c[i..i + 2], 16).unwrap()).collect();
                match rootnod_core::Request::decode(&c).unwrap().action {
                    rootnod_core::Action::Secret(s) => Some(s),
                    rootnod_core::Action::Sudo(_) => None,
                }
            }
            _ => None,
        })
        .collect()
}

#[test]
fn three_ask_secrets_of_one_run_need_one_tap_and_a_denial_releases_none() {
    let mut rig = Rig::new("batch");
    rig.a.secret_put("db", DB, "terminal").unwrap();
    let a = rig.a.clone();
    // Denied: one request for all three, and no value at all.
    let mut taps = 0;
    let lines = batch(&rig.s, peer(BATCH), THREE, &mut |id| {
        taps += 1;
        // The owner sees every secret and variable in that one request, and no grant is offered (plain ask).
        let v = a.pending().into_iter().find(|p| p.id == id).unwrap();
        let rootnod_core::Action::Secret(s) = &v.request.action else { panic!() };
        assert_eq!((s.name.as_str(), s.env.as_deref()), ("github, cloudflare, db", Some("GH, CF, DB")));
        assert_eq!(v.max_command_grant_secs, None);
        a.deny(id, "approval").unwrap();
    });
    assert_eq!(taps, 1, "{lines:?}");
    assert!(lines.len() == 2 && lines[1] == "DENY denied" && no_value(&lines), "{lines:?}");
    assert_eq!(requested(&rig).len(), 1);

    // Approved: one tap, then the three values in the order asked.
    let (a, phone) = (rig.a.clone(), &mut rig.phone);
    let mut taps = 0;
    let lines = batch(&rig.s, peer(BATCH), THREE, &mut |id| {
        taps += 1;
        approve_with(&a, phone, id, Scope::Once);
    });
    assert_eq!(taps, 1, "{lines:?}");
    assert_eq!(lines[1..], [value_line(), hex_line(b"cf-OTHER-value"), hex_line(DB)], "{lines:?}");
    // Each secret's access log has the batch request, with its own variable.
    for (name, env) in THREE {
        let (log, _) = rig.a.secret_log(name, None, 10);
        use rootnod_approver::history::HistoryState;
        use rootnod_approver::secret_log::SecretLogKind;
        let got: Vec<_> =
            log.iter().filter(|i| i.kind == SecretLogKind::Requested).map(|i| (i.env.as_deref(), i.state)).collect();
        assert_eq!(got, [(Some(*env), Some(HistoryState::Ran)), (Some(*env), Some(HistoryState::Denied))], "{name}");
    }

    // Policy allow for one: the other two still make one request, and all three values come back.
    rig.policy("cloudflare", "allow");
    let (a, phone) = (rig.a.clone(), &mut rig.phone);
    let mut taps = 0;
    let lines = batch(&rig.s, peer(BATCH), THREE, &mut |id| {
        taps += 1;
        approve_with(&a, phone, id, Scope::Once);
    });
    assert_eq!((taps, lines.len()), (1, 4), "{lines:?}");
    assert_eq!(requested(&rig).last().unwrap().name, "cloudflare");
    assert!(requested(&rig).iter().any(|s| s.name == "github, db"));
    // With only one left to ask, that one is an ordinary request of its own (its grant binds as always).
    rig.policy("github", "allow");
    let a = rig.a.clone();
    let lines = batch(&rig.s, peer(BATCH), THREE, &mut |id| a.deny(id, "approval").unwrap());
    assert!(lines[0].starts_with("PENDING ") && lines[1] == "DENY denied" && no_value(&lines), "{lines:?}");
    assert!(requested(&rig).iter().rev().take(3).any(|s| s.name == "db"));
    rig.policy("github", "ask");
    rig.policy("cloudflare", "ask");
    rig.clock.0.fetch_add(60, Ordering::SeqCst);

    // Refused before anything is asked: a secret set to deny, an unknown secret, a command line that does not ask
    // for one of them (or is not `run`), a setuid requester.
    let never = &mut |_: &str| panic!("must not be pending");
    rig.policy("db", "deny");
    let l = batch(&rig.s, peer(BATCH), THREE, never);
    assert!(l.len() == 1 && l[0].starts_with("DENY secret db is never released"), "{l:?}");
    rig.policy("db", "ask");
    let l = batch(&rig.s, peer(BATCH), &[("github", "GH"), ("nosuch", "DB")], never);
    assert!(l.len() == 1 && l[0].starts_with("DENY"), "{l:?}");
    let l = batch(&rig.s, peer("/usr/bin/rootnod run --secret GH=github --secret DB=db -- deploy"), THREE, never);
    assert_eq!(l, ["DENY the requester's command line does not ask for these secrets"]);
    let l = batch(&rig.s, peer("/usr/bin/rootnod secret get github"), &[("github", "GH"), ("db", "DB")], never);
    assert!(l.len() == 1 && l[0].starts_with("DENY the requester's command line is not"), "{l:?}");
    let mut setuid = peer(BATCH);
    setuid.euid = 0;
    assert!(batch(&rig.s, setuid, THREE, never)[0].starts_with("DENY a setuid"));
    // A batch counts once against the rate limit; it was journaled without a value.
    let journal = std::fs::read(rig.dir.join("journal")).unwrap();
    for v in [VALUE, DB] {
        assert!(!journal.windows(v.len()).any(|w| w == v));
    }
}

#[test]
fn a_batch_grant_is_one_grant_per_secret_and_session() {
    let mut rig = Rig::new("batch-grant");
    rig.a.secret_put("db", DB, "terminal").unwrap();
    rig.policy("github", "ask+grant:10");
    rig.policy("cloudflare", "ask+grant:5");
    rig.policy("db", "ask");
    // One secret with plain ask: no grant for the batch.
    let a = rig.a.clone();
    let mut offered = Vec::new();
    batch(&rig.s, peer(BATCH), THREE, &mut |id| {
        offered.push(a.pending().into_iter().find(|p| p.id == id).unwrap().max_command_grant_secs);
        a.deny(id, "approval").unwrap();
    });
    assert_eq!(offered, [None]);
    // All with ask+grant: offered for the shortest length, and approving it makes one grant per secret.
    rig.policy("db", "ask+grant:10");
    let (a, phone) = (rig.a.clone(), &mut rig.phone);
    let mut offered = Vec::new();
    let lines = batch(&rig.s, peer(BATCH), THREE, &mut |id| {
        offered.push(a.pending().into_iter().find(|p| p.id == id).unwrap().max_command_grant_secs);
        approve_with(&a, phone, id, Scope::GrantCommand { secs: 300 });
    });
    assert_eq!(offered, [Some(300)]);
    assert_eq!(lines.len(), 4, "{lines:?}");
    let grants =
        rig.events().into_iter().filter(|e| matches!(e, Event::GrantAdded { kind, .. } if kind == "secret")).count();
    assert_eq!(grants, 3);
    // Each grant covers its own secret from this session, through a new shell and another command.
    let never = |_: &str| panic!("must not be pending");
    let mut again = peer("/usr/bin/rootnod run --secret DB=db -- psql");
    again.ancestry[0] = anc(4300, "/usr/bin/bash");
    again.ancestry_starts[0] = 120;
    again.pid = 4301;
    assert_eq!(rig.ask(again, "db", Some("DB"), never), [hex_line(DB)]);
    // The batch again from the session: no tap at all.
    let l = batch(&rig.s, peer(BATCH), THREE, &mut |_| panic!("must not be pending"));
    assert_eq!(l.len(), 3, "{l:?}");
    // Another agent session is not covered.
    let mut other = peer("/usr/bin/rootnod run --secret DB=db -- psql");
    other.ancestry[1] = anc(501, "/usr/bin/claude");
    let a = rig.a.clone();
    let l = rig.ask(other, "db", Some("DB"), |id| a.deny(id, "approval").unwrap());
    assert!(l[0].starts_with("PENDING "), "{l:?}");
}

#[test]
fn the_batch_line_and_older_approvers() {
    use rootnod_approver::server::{parse_batch_line, parse_secret_line};
    let line = "rootnod-secret/1 BATCH github GH infra/cf CF\n";
    assert_eq!(parse_batch_line(line), Some(vec![("github".into(), "GH".into()), ("infra/cf".into(), "CF".into())]));
    // An approver without batches reads the line as one request and refuses it as a bad request: the CLI then asks
    // for each secret on its own.
    assert_eq!(parse_secret_line(line), None);
    for bad in [
        "rootnod-secret/1 BATCH github GH\n",
        "rootnod-secret/1 BATCH github GH cf\n",
        "rootnod-secret/1 BATCH github GH cf GH\n",
        "rootnod-secret/1 BATCH github - cf CF\n",
        "rootnod-secret/1 BATCH Bad GH cf CF\n",
        "rootnod-secret/1 BATCH github GH  cf CF\n",
        "rootnod-secret/1 BATCH github GH cf CF",
    ] {
        assert_eq!(parse_batch_line(bad), None, "{bad}");
    }
    let nine: String = (0..9).map(|i| format!(" s{i} E{i}")).collect();
    assert_eq!(parse_batch_line(&format!("rootnod-secret/1 BATCH{nine}\n")), None);
}

#[test]
fn leaked_denies_a_waiting_batch_that_names_it_and_lists_its_release() {
    let mut rig = Rig::new("batch-leaked");
    rig.a.secret_put("db", DB, "terminal").unwrap();
    // One batch released first: `leaked` lists it for each member, under that member's own variable.
    let (a, phone) = (rig.a.clone(), &mut rig.phone);
    let lines = batch(&rig.s, peer(BATCH), THREE, &mut |id| approve_with(&a, phone, id, Scope::Once));
    assert_eq!(lines.len(), 4, "{lines:?}");
    rig.clock.0.fetch_add(60, Ordering::SeqCst);
    // A second batch waits for the owner when `leaked db` comes: denied whole, no value of any member.
    let a = rig.a.clone();
    let mut report = None;
    let lines = batch(&rig.s, peer(BATCH), THREE, &mut |_| report = Some(a.secret_leaked("db").unwrap()));
    assert!(lines.len() == 2 && lines[1].starts_with("DENY") && no_value(&lines), "{lines:?}");
    let report = report.unwrap();
    assert_eq!(report.len(), 1, "{report:?}");
    assert_eq!((report[0].name.as_str(), report[0].env.as_deref()), ("db", Some("DB")));
    assert!(rig.a.secrets().unwrap().iter().any(|s| s.name == "db" && s.policy.to_string() == "deny"));
}

#[test]
fn leaked_lists_no_release_for_allowed_members_of_a_batch_that_was_refused() {
    let rig = Rig::new("batch-unreleased");
    rig.a.secret_put("db", DB, "terminal").unwrap();
    rig.policy("github", "allow");
    rig.policy("cloudflare", "allow");
    // github and cloudflare are allowed (and consumed) at once; db waits, and the owner denies it: no value goes out.
    let a = rig.a.clone();
    let lines = batch(&rig.s, peer(BATCH), THREE, &mut |id| a.deny(id, "approval").unwrap());
    assert!(lines.len() == 2 && lines[1] == "DENY denied" && no_value(&lines), "{lines:?}");
    // The journal says so apart from the consumption, and the leak report lists no release for them.
    let unreleased = rig
        .events()
        .into_iter()
        .filter(|e| matches!(e, Event::VaultFailed { op, .. } if op.starts_with("release ")))
        .count();
    assert_eq!(unreleased, 2);
    for name in ["github", "cloudflare", "db"] {
        assert_eq!(rig.a.secret_leaked(name).unwrap(), [], "{name}");
    }
    // A run that did get its value is still listed (leaked set github to deny: allowed again first).
    rig.policy("github", "allow");
    let one = peer("/usr/bin/rootnod run --secret GH=github -- deploy");
    let l = rig.ask(one, "github", Some("GH"), |_| panic!("must not be pending"));
    assert_eq!(l, [value_line()]);
    assert_eq!(rig.a.secret_leaked("github").unwrap().len(), 1);
}

/// P7-06: while a request waits, the approver watches the process that asked, not only the connection. When the
/// requester ends and a child it left behind keeps the socket open, the request is abandoned and nothing is released.
#[test]
fn a_request_whose_requester_ended_is_abandoned_though_the_socket_stays_open() {
    let rig = Rig::new("gone");
    let path = rig.dir.join("gone.sock");
    let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
    // Connects and forks: the child holds the socket for 8 s; the parent exits once the request is pending.
    let script = "import os, socket, sys, time\n\
                  s = socket.socket(socket.AF_UNIX)\n\
                  s.connect(sys.argv[1])\n\
                  if os.fork() == 0:\n    time.sleep(8)\n    os._exit(0)\n\
                  s.recv(1)\n\
                  os._exit(0)\n";
    let mut parent =
        std::process::Command::new("python3").args(["-I", "-c", script]).arg(&path).spawn().expect("python3");
    let (mut conn, _) = listener.accept().unwrap();
    let s = rig.s.clone();
    let t = std::time::Instant::now();
    let h = std::thread::spawn(move || s.decide_secret(&mut conn, &peer(RUN), "github", Some("GH")));
    parent.wait().unwrap();
    h.join().unwrap();
    assert!(t.elapsed() < std::time::Duration::from_secs(4), "ended with the requester, {:?}", t.elapsed());
    let ev = rig.events();
    assert!(ev.iter().any(|e| matches!(e, Event::Denied { via, .. } if via == "abandoned")), "{ev:?}");
    assert!(!ev.iter().any(|e| matches!(e, Event::Consumed { .. })));
}

/// Review of P8-02: a grant covers the value it was made for, under that name. A grant on X does not cover another
/// value that later carries the name X (rm X, rename Y→X; or set X again), and a grant on Y does not follow Y to its new
/// name.
#[test]
fn a_grant_never_covers_another_value_under_the_same_name_nor_follows_a_rename() {
    let mut rig = Rig::new("grant-identity");
    let run = |name: &str| format!("/usr/bin/rootnod run --secret GH={name} -- git push");
    let grant = |rig: &mut Rig, name: &str| {
        let peer = peer(&run(name));
        let (mut server_end, client) = UnixStream::pair().unwrap();
        let (s, p, n) = (rig.s.clone(), peer, name.to_string());
        let h = std::thread::spawn(move || s.decide_secret(&mut server_end, &p, &n, Some("GH")));
        let mut r = BufReader::new(&client);
        let mut l = String::new();
        r.read_line(&mut l).unwrap();
        let id = l.split(' ').nth(1).unwrap().to_string();
        rig.approve(&id, Scope::GrantCommand { secs: 600 });
        let mut v = String::new();
        r.read_line(&mut v).unwrap();
        h.join().unwrap();
        assert!(v.starts_with("VALUE "), "{v}");
    };
    // Whether a request for `name` asks (it is denied then) or is covered by a grant (released at once).
    let asks = |rig: &Rig, name: &str| {
        let l = rig.ask(peer(&run(name)), name, Some("GH"), |id| rig.a.deny(id, "approval").unwrap());
        l[0].starts_with("PENDING ")
    };
    rig.policy("github", "ask+grant:10");
    rig.policy("cloudflare", "ask+grant:10");
    grant(&mut rig, "github");
    assert!(!asks(&rig, "github"), "the grant covers its own secret");

    // rm github, rename cloudflare → github: the old grant on the name covers nothing.
    rig.a.secret_delete("github", "terminal").unwrap();
    rig.a.secret_rename("cloudflare", "github", "terminal").unwrap();
    assert!(asks(&rig, "github"), "another value under the granted name asks again");

    // A grant does not follow its secret to a new name, and a new value under the name ends it.
    grant(&mut rig, "github");
    assert!(!asks(&rig, "github"));
    rig.a.secret_rename("github", "infra/github", "terminal").unwrap();
    assert!(asks(&rig, "infra/github"), "a rename asks again");
    grant(&mut rig, "infra/github");
    rig.a.secret_put("infra/github", b"ghp_a-NEW-value-0042", "terminal").unwrap();
    assert!(asks(&rig, "infra/github"), "a new value asks again");
}

// ---- P8-04: project binding ----

fn peer_in(cmdline: &str, cwd: &str) -> PeerInfo {
    PeerInfo { cwd: cwd.as_bytes().to_vec(), ..peer(cmdline) }
}

/// An `allow` (or granted) secret bound to its projects is released as before inside them and asks from anywhere
/// else (the card's signed rule says "outside its project"); a helper outside is refused, never asked; unbound
/// secrets, `bind off`, a delete and a rename behave as they should; the binding survives a restart and rides in a
/// `secret_policy` record.
#[test]
fn a_bound_secret_asks_outside_its_project_and_a_helper_there_is_refused() {
    let mut rig = Rig::new("bind");
    let a = rig.a.clone();
    rig.policy("github", "allow");
    rig.policy("cloudflare", "allow");
    let repo = "/home/agent/repo";
    rig.a.secret_bind("github", &[repo.into(), "/srv/deploy".into()], "terminal").unwrap();
    assert_eq!(rig.a.secret_binding("github"), [repo, "/srv/deploy"]);
    let admit = |cwd: &str| a.admit_secret(&peer_in(RUN, cwd), "github", Some("GH"), Vec::new());
    for inside in [repo, "/home/agent/repo/sub/dir", "/srv/deploy"] {
        assert!(matches!(admit(inside), Admission::Allow { .. }), "{inside}");
    }
    for outside in ["/home/agent/other", "/home/agent/repo-x", "/home/agent", "/", "/home/agent/repo (deleted)"] {
        let Admission::Ask { id, .. } = admit(outside) else { panic!("{outside}") };
        let p = a.pending().into_iter().find(|p| p.id == id).unwrap();
        assert_eq!(p.rule_id, "secret:ask (outside its project)", "{outside}");
        a.deny(&id, "terminal").unwrap();
    }
    // Unbound: as before, from anywhere.
    let cf = "/usr/bin/rootnod run --secret GH=cloudflare -- git push";
    assert!(matches!(
        a.admit_secret(&peer_in(cf, "/elsewhere"), "cloudflare", Some("GH"), Vec::new()),
        Admission::Allow { .. }
    ));

    // (Each block starts a new minute: a uid has at most 10 secret requests a minute.)
    rig.clock.0.fetch_add(60, Ordering::SeqCst);
    // A grant made inside is not used outside, and outside no grant is offered.
    rig.policy("github", "ask+grant:10");
    let (mut server_end, client) = UnixStream::pair().unwrap();
    let (s, p) = (rig.s.clone(), peer_in(RUN, repo));
    let h = std::thread::spawn(move || s.decide_secret(&mut server_end, &p, "github", Some("GH")));
    let mut r = BufReader::new(&client);
    let mut l = String::new();
    r.read_line(&mut l).unwrap();
    rig.approve(l.split(' ').nth(1).unwrap(), Scope::GrantCommand { secs: 600 });
    h.join().unwrap();
    let a = rig.a.clone();
    let admit = |cwd: &str| a.admit_secret(&peer_in(RUN, cwd), "github", Some("GH"), Vec::new());
    assert!(matches!(admit(repo), Admission::Allow { .. }), "the grant covers it inside");
    let Admission::Ask { id, .. } = admit("/home/agent/other") else { panic!("outside, the grant is not used") };
    let p = a.pending().into_iter().find(|p| p.id == id).unwrap();
    assert_eq!((p.max_command_grant_secs, p.rule_id.as_str()), (None, "secret:ask (outside its project)"));
    a.deny(&id, "terminal").unwrap();

    // (Each block starts a new minute: a uid has at most 10 secret requests a minute.)
    rig.clock.0.fetch_add(60, Ordering::SeqCst);
    // Helpers outside are refused, never asked.
    rig.policy("github", "allow");
    rig.a.secret_helper("github", true, "terminal").unwrap();
    let git = "/usr/bin/rootnod helper git-credential github get";
    let helper = |cwd: &str| a.admit_secret_as(&peer_in(git, cwd), "github", None, Vec::new(), true);
    assert!(matches!(helper(repo), Admission::Allow { .. }));
    let Admission::Deny { reason, .. } = helper("/home/agent/other") else { panic!() };
    assert!(reason.contains("outside it") && reason.contains("never asks"), "{reason}");
    assert!(a.pending().is_empty(), "a helper never asks");

    // Restart: the binding comes back from the journal.
    let store = Store::open(&rig.dir.join("vault"), ring()).unwrap();
    let cfg = Config {
        host_id: "h".into(),
        rp_id: RP_ID.into(),
        origin: ORIGIN.into(),
        secret_users: vec![1000],
        ..Config::default()
    };
    let a = Arc::new(
        Approver::open(cfg, &rig.dir.join("journal"), rig.pinned.clone(), Box::new(rig.clock.clone()), [7; 16])
            .unwrap()
            .with_vault(Ok(store)),
    );
    assert_eq!(a.secret_binding("github"), [repo, "/srv/deploy"]);
    assert!(matches!(a.admit_secret(&peer_in(RUN, "/tmp"), "github", Some("GH"), Vec::new()), Admission::Ask { .. }));

    // (Each block starts a new minute: a uid has at most 10 secret requests a minute.)
    rig.clock.0.fetch_add(60, Ordering::SeqCst);
    // A rename moves it; after a delete it stays until a new secret is stored under the name (review L3: fail
    // closed); `bind off` ends it.
    a.secret_rename("github", "dev/github", "terminal").unwrap();
    assert!(a.secret_binding("github").is_empty());
    assert_eq!(a.secret_binding("dev/github"), [repo, "/srv/deploy"]);
    a.secret_bind("cloudflare", &[repo.into()], "terminal").unwrap();
    a.secret_delete("cloudflare", "terminal").unwrap();
    assert_eq!(a.secret_binding("cloudflare"), [repo]);
    a.secret_put("cloudflare", b"cf-NEW-value", "terminal").unwrap();
    assert!(a.secret_binding("cloudflare").is_empty(), "a new secret under the name is unbound");
    a.secret_bind("dev/github", &[], "terminal").unwrap();
    assert!(a.secret_binding("dev/github").is_empty());

    // Refused: relative, unnormalized, with spaces, `/`, too many, an unknown secret.
    for bad in [vec!["repo"], vec!["/a/../b"], vec!["/a/"], vec!["/a b"], vec!["/"], vec!["/a//b"]] {
        let dirs: Vec<String> = bad.iter().map(|s| s.to_string()).collect();
        assert!(a.secret_bind("dev/github", &dirs, "terminal").is_err(), "{bad:?}");
    }
    let many: Vec<String> = (0..9).map(|i| format!("/d{i}")).collect();
    assert!(a.secret_bind("dev/github", &many, "terminal").is_err());
    assert!(a.secret_bind("nope", &[repo.into()], "terminal").is_err());

    // Only secret_policy records carry it; no value in the journal.
    let ev = rig.events();
    assert!(
        ev.iter()
            .any(|e| matches!(e, Event::SecretPolicy { policy, .. } if policy == "bind /home/agent/repo /srv/deploy"))
    );
    assert!(ev.iter().any(|e| matches!(e, Event::SecretPolicy { policy, .. } if policy == "bind off")));
    let text = std::fs::read(rig.dir.join("journal")).unwrap();
    assert!(!text.windows(VALUE.len()).any(|w| w == VALUE));
}

// ---- P8-05: group grant ----

/// A group grant (its own signed scope) covers the `ask+grant` secrets of the asked-for secret's group, for the same
/// uid and session, each at most its own grant length and only while its policy stays `ask+grant`; never plain `ask`,
/// `deny`, a secret of another group or bound away from the working directory, another session or uid. The hub cannot
/// turn a single grant into one: the signature covers the scope. Journaled as single-secret grants only.
#[test]
fn a_group_grant_covers_the_ask_grant_secrets_of_its_group_and_nothing_else() {
    let mut rig = Rig::new("group");
    for (n, p) in [
        ("cloud/a", "ask+grant:10"),
        ("cloud/b", "ask+grant:5"),
        ("cloud/c", "ask"),
        ("cloud/d", "deny"),
        ("cloud/e", "ask+grant:10"),
        ("dev/x", "ask+grant:10"),
        ("solo", "ask+grant:10"),
    ] {
        rig.a.secret_put(n, format!("value-of-{n}").as_bytes(), "terminal").unwrap();
        rig.policy(n, p);
    }
    rig.a.secret_bind("cloud/e", &["/srv/other".into()], "terminal").unwrap();
    let run = |name: &str| format!("/usr/bin/rootnod run --secret GH={name} -- git push");
    let tick = |rig: &Rig| rig.clock.0.fetch_add(60, Ordering::SeqCst);
    // Whether a request is released at once (true) or asks (then denied).
    let released = |rig: &Rig, p: PeerInfo, name: &str| match rig.a.admit_secret(&p, name, Some("GH"), Vec::new()) {
        Admission::Allow { .. } => true,
        Admission::Ask { id, .. } => {
            rig.a.deny(&id, "terminal").unwrap();
            false
        }
        Admission::Deny { .. } => false,
        Admission::Judge { .. } => panic!("a secret request is never judged"),
    };

    // Not offered until root opts the group in (review M1: a page the hub serves could otherwise sign a group grant
    // for "approve once"). The hub has no verb for it.
    let off = match rig.a.admit_secret(&peer(&run("cloud/a")), "cloud/a", Some("GH"), Vec::new()) {
        Admission::Ask { id, .. } => id,
        _ => panic!(),
    };
    assert_eq!(rig.a.pending().into_iter().find(|p| p.id == off).unwrap().max_group_grant_secs, None, "no opt-in");
    rig.a.deny(&off, "terminal").unwrap();
    assert!(rig.a.secret_group_grant("cloud/a", true, "terminal").is_err(), "a group, not a secret");
    rig.a.secret_group_grant("cloud", true, "terminal").unwrap();
    assert!(rig.a.secret_group_grant_on("cloud") && !rig.a.secret_group_grant_on("dev"));

    // A command with several secrets never offers it, also not for its one secret that needs a tap (review L5).
    rig.policy("github", "allow");
    let seen = std::cell::RefCell::new(Vec::new());
    let mut pending = |id: &str, _: &str, _: u64| {
        let p = rig.a.pending().into_iter().find(|p| p.id == id).unwrap();
        seen.borrow_mut().push((p.max_group_grant_secs, p.labels.and_then(|l| l.group)));
        rig.a.deny(id, "terminal").unwrap();
    };
    let argv = [b"deploy".to_vec()];
    for (cmd, other) in [
        ("/usr/bin/rootnod run --secret A=cloud/a --secret B=cloud/b -- deploy", "cloud/b"),
        ("/usr/bin/rootnod run --secret A=cloud/a --secret B=github -- deploy", "github"),
    ] {
        let uses = [("cloud/a".to_string(), "A".to_string()), (other.to_string(), "B".to_string())];
        assert!(rig.a.admit_secret_batch(&peer(cmd), &uses, &argv, &mut pending, &|| true).is_err(), "{cmd}");
    }
    assert_eq!(seen.borrow().as_slice(), [(None, None), (None, None)], "neither the batch nor its single tap");
    tick(&rig);

    // Offered only for an ask+grant secret of a group, with the group's ask+grant secrets on the card.
    let Admission::Ask { id, .. } = rig.a.admit_secret(&peer(&run("cloud/a")), "cloud/a", Some("GH"), Vec::new())
    else {
        panic!()
    };
    let p = rig.a.pending().into_iter().find(|p| p.id == id).unwrap();
    assert_eq!(p.max_group_grant_secs, Some(600));
    let g = p.labels.as_ref().and_then(|l| l.group.clone()).unwrap();
    assert_eq!((g.name.as_str(), g.secrets), ("cloud", vec!["cloud/a".to_string(), "cloud/b".to_string()]));
    for name in ["solo", "cloud/c"] {
        let Admission::Ask { id: other, .. } = rig.a.admit_secret(&peer(&run(name)), name, Some("GH"), Vec::new())
        else {
            panic!("{name}")
        };
        let q = rig.a.pending().into_iter().find(|q| q.id == other).unwrap();
        assert_eq!(q.max_group_grant_secs, None, "{name}");
        assert!(q.labels.as_ref().unwrap().group.is_none(), "{name}");
        rig.a.deny(&other, "terminal").unwrap();
    }

    // The hub cannot upgrade: an assertion for a single grant does not approve a group grant; nor beyond the own N.
    let d = rig.a.digest(&id).unwrap();
    let single = rig.phone.assert(&approval_challenge(&d, Scope::GrantCommand { secs: 600 }));
    fn resp(a: &rootnod_passkey::soft_authenticator::Assertion) -> AssertionResponse<'_> {
        AssertionResponse {
            credential_id: &a.credential_id,
            client_data_json: &a.client_data_json,
            authenticator_data: &a.authenticator_data,
            signature: &a.signature,
        }
    }
    assert!(rig.a.approve(&id, Scope::GrantGroup { secs: 600 }, resp(&single)).is_err());
    // Switched off while the request is pending: no longer offered, and a signed group grant is refused (no grants);
    // switched on again, it is offered again (review: the opt-in is checked at approval, not only at admission).
    rig.a.secret_group_grant("cloud", false, "terminal").unwrap();
    assert_eq!(rig.a.pending().into_iter().find(|p| p.id == id).unwrap().max_group_grant_secs, None, "switched off");
    let signed = rig.phone.assert(&approval_challenge(&d, Scope::GrantGroup { secs: 600 }));
    assert!(matches!(
        rig.a.approve(&id, Scope::GrantGroup { secs: 600 }, resp(&signed)),
        Err(ApproveError::ScopeNotAllowed)
    ));
    assert!(!rig.events().iter().any(|e| matches!(e, Event::GrantAdded { .. })), "no grant while off");
    rig.a.secret_group_grant("cloud", true, "terminal").unwrap();
    assert_eq!(rig.a.pending().into_iter().find(|p| p.id == id).unwrap().max_group_grant_secs, Some(600));
    let long = rig.phone.assert(&approval_challenge(&d, Scope::GrantGroup { secs: 601 }));
    assert!(rig.a.approve(&id, Scope::GrantGroup { secs: 601 }, resp(&long)).is_err());
    assert!(rig.a.pending().iter().any(|p| p.id == id), "still pending");
    rig.approve(&id, Scope::GrantGroup { secs: 600 });

    // Covered: the group's ask+grant secrets, here. Not: plain ask, deny, bound away, another group, no group.
    tick(&rig);
    assert!(released(&rig, peer(&run("cloud/a")), "cloud/a"));
    assert!(released(&rig, peer(&run("cloud/b")), "cloud/b"), "another ask+grant secret of the group");
    for name in ["cloud/c", "cloud/d", "cloud/e", "dev/x", "solo"] {
        assert!(!released(&rig, peer(&run(name)), name), "{name}");
    }
    // Not another session (another agent process) or another uid.
    tick(&rig);
    let mut other = peer(&run("cloud/b"));
    other.ancestry[1] = anc(501, "/usr/bin/claude");
    assert!(!released(&rig, other, "cloud/b"), "another session");
    let someone = PeerInfo { uid: 1001, euid: 1001, ..peer(&run("cloud/b")) };
    assert!(!released(&rig, someone, "cloud/b"), "another uid");

    // Each secret at most its own N: cloud/b (5 min) ends before cloud/a (10 min).
    rig.clock.0.fetch_add(5 * 60, Ordering::SeqCst);
    assert!(!released(&rig, peer(&run("cloud/b")), "cloud/b"), "past cloud/b's own 5 minutes");
    assert!(released(&rig, peer(&run("cloud/a")), "cloud/a"));
    // A policy changed away from ask+grant stops it; a new value too.
    rig.policy("cloud/a", "ask");
    assert!(!released(&rig, peer(&run("cloud/a")), "cloud/a"));

    // Journaled as single-secret grants (no new event kind); the approval's scope says group.
    let ev = rig.events();
    assert_eq!(ev.iter().filter(|e| matches!(e, Event::GrantAdded { kind, .. } if kind == "secret")).count(), 2);
    assert!(ev.iter().all(|e| !matches!(e, Event::GrantAdded { kind, .. } if kind != "secret")));
    assert!(ev.iter().any(|e| matches!(e, Event::Allowed { scope: Some(s), .. } if s == "group:600")));
}

/// Review L3: rename and delete are journaled before the vault step, so the binding and the leak mark must never get
/// lost on the way. A delete keeps both until a new secret is stored under the name; a rename keeps both on both names
/// until it is done (`renamed-to`); a rename interrupted between the journal and the vault is settled at the next
/// start: moved back if the vault still has the old name, completed if it has the new one.
#[test]
fn a_rename_or_delete_never_loses_a_binding_or_a_leak_mark() {
    let rig = Rig::new("failclosed");
    let a = rig.a.clone();
    a.secret_bind("cloudflare", &["/srv/a".into()], "terminal").unwrap();
    a.secret_leaked("cloudflare").unwrap();
    a.secret_delete("cloudflare", "terminal").unwrap();
    assert_eq!(a.secret_binding("cloudflare"), ["/srv/a"]);
    assert!(a.reported_leaked("cloudflare"), "a delete keeps the leak mark");
    a.secret_put("cloudflare", b"cf-NEW-value", "terminal").unwrap();
    assert!(a.secret_binding("cloudflare").is_empty() && !a.reported_leaked("cloudflare"));

    // A rename that is done: the old name loses both only then, the new one has them.
    a.secret_bind("github", &["/srv/g".into()], "terminal").unwrap();
    a.secret_leaked("github").unwrap();
    a.secret_rename("github", "dev/github", "terminal").unwrap();
    assert!(a.secret_binding("github").is_empty() && !a.reported_leaked("github"));
    assert_eq!(a.secret_binding("dev/github"), ["/srv/g"]);
    assert!(a.reported_leaked("dev/github"));

    let reopen = |vault: bool| {
        let cfg = Config {
            host_id: "h".into(),
            rp_id: RP_ID.into(),
            origin: ORIGIN.into(),
            secret_users: vec![1000],
            ..Config::default()
        };
        let o = Approver::open(cfg, &rig.dir.join("journal"), rig.pinned.clone(), Box::new(rig.clock.clone()), [7; 16])
            .unwrap();
        if vault { o.with_vault(Ok(Store::open(&rig.dir.join("vault"), ring()).unwrap())) } else { o }
    };
    let begun = |old: &str, new: &str| {
        let ts = rig.clock.0.load(Ordering::SeqCst);
        let (mut j, _) = Journal::open(&rig.dir.join("journal")).unwrap();
        let policy = format!("renamed-from {old}");
        j.append(ts, Event::SecretPolicy { name: new.into(), policy, via: "terminal".into() }).unwrap();
    };
    // Interrupted after the journal, before the vault step: until the start settles it, both names are bound and
    // marked; the start moves it back (the vault still has the old name).
    begun("dev/github", "x/github");
    let without = reopen(false);
    for n in ["dev/github", "x/github"] {
        assert_eq!(without.secret_binding(n), ["/srv/g"], "{n}");
        assert!(without.reported_leaked(n), "{n}");
    }
    drop(without);
    let with = reopen(true);
    assert_eq!(with.secret_binding("dev/github"), ["/srv/g"]);
    assert!(with.reported_leaked("dev/github"));
    assert!(with.secret_binding("x/github").is_empty() && !with.reported_leaked("x/github"));
    assert!(rig.events().iter().any(
        |e| matches!(e, Event::VaultFailed { name, op, .. } if name == "x/github" && op == "renamed-from dev/github")
    ));
    drop(with);
    // Interrupted after the vault step, before `renamed-to`: the start completes it.
    begun("dev/github", "x/github");
    Store::open(&rig.dir.join("vault"), ring()).unwrap().rename("dev/github", "x/github", 0).unwrap();
    let with = reopen(true);
    assert!(with.secret_binding("dev/github").is_empty() && !with.reported_leaked("dev/github"));
    assert_eq!(with.secret_binding("x/github"), ["/srv/g"]);
    assert!(with.reported_leaked("x/github"));
}

/// `rootnod-secret/1 auto-status` (for `rootnod doctor`, which runs unprivileged): `AUTO <mode> <paused|active>` and
/// nothing else, to a `secret_users` member. A stranger gets what any request from a stranger gets, and an unknown
/// line still gets what it got before. No request, journal entry or card, and no counts.
#[test]
fn a_stranger_gets_no_auto_status_and_a_secret_user_gets_mode_and_pause_only() {
    use rootnod_approver::auto::{AutoConfig, AutoMode};
    use std::io::{Read, Write};
    let me = nix::unistd::getuid().as_raw();
    let serve = |name: &str, users: Vec<u32>, mode: AutoMode| {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("secret-auto-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("state")).unwrap();
        let auto = AutoConfig { mode, state_dir: dir.join("state"), ..AutoConfig::default() };
        let cfg = Config { secret_users: users, auto, ..Config::default() };
        let journal = dir.join("journal");
        let a = Arc::new(Approver::open(cfg, &journal, Vec::new(), Box::new(SystemClock), [7; 16]).unwrap());
        let policy = rootnod_policy::Policy::parse("version = 1\ndefault = \"ask\"\n").unwrap();
        let s = Arc::new(Server::new(a.clone(), PolicySource::Fixed(Arc::new(policy)), 0));
        let path = dir.join("secret.sock");
        let l = std::os::unix::net::UnixListener::bind(&path).unwrap();
        std::thread::spawn(move || s.serve_secret(l));
        (a, path, journal)
    };
    let ask = |path: &PathBuf, line: &str| {
        let mut c = UnixStream::connect(path).unwrap();
        let _ = c.write_all(line.as_bytes());
        let mut out = String::new();
        // A refused peer is answered and closed without its line being read: the close may reset the connection.
        let _ = c.read_to_string(&mut out);
        out
    };
    let stranger_gets = format!("DENY uid {me} may not ask for secrets (secret_users)\n");

    // A stranger: the same answer as for `list`, in every mode, and nothing that names the mode.
    let (a, path, _) = serve("stranger", Vec::new(), AutoMode::Medium);
    for line in ["rootnod-secret/1 auto-status\n", "rootnod-secret/1 list\n"] {
        let out = ask(&path, line);
        assert!(out == stranger_gets || out.is_empty(), "{out}");
    }
    let mut c = UnixStream::connect(&path).unwrap();
    let mut out = String::new();
    c.read_to_string(&mut out).unwrap();
    assert_eq!(out, stranger_gets);
    assert!(a.pending().is_empty());

    // A secret user: one line, the mode and whether it is paused.
    let (a, path, journal) = serve("user", vec![me], AutoMode::Medium);
    let before = std::fs::read(&journal).unwrap();
    assert_eq!(ask(&path, "rootnod-secret/1 auto-status\n"), "AUTO medium active\n");
    a.auto_pause("terminal").unwrap();
    assert_eq!(ask(&path, "rootnod-secret/1 auto-status\n"), "AUTO medium paused\n");
    assert!(a.pending().is_empty());
    assert_eq!(std::fs::read(&journal).unwrap(), before, "no journal entry");
    for (name, mode, want) in
        [("off", AutoMode::Off, "AUTO off active\n"), ("obs", AutoMode::Observe, "AUTO observe active\n")]
    {
        let (_, path, _) = serve(name, vec![me], mode);
        assert_eq!(ask(&path, "rootnod-secret/1 auto-status\n"), want);
    }
    // Only the exact line: with anything after it, it is an ordinary secret request as before (and denied).
    let out = ask(&path, "rootnod-secret/1 auto-status now\n");
    assert!(out.starts_with("DENY") && !out.contains("AUTO"), "{out}");
}

/// `auto-status` is also a valid secret name. Asked for with a variable, it is an ordinary secret request: the socket
/// routes it past the status verb to the secret path, and a secret of that name is asked for and released like any.
#[test]
fn a_secret_named_auto_status_is_still_a_secret_request() {
    use std::io::{Read, Write};
    assert_eq!(
        rootnod_approver::server::parse_secret_line("rootnod-secret/1 auto-status AS\n"),
        Some(("auto-status".to_string(), Some("AS".to_string())))
    );

    // The secret path: a stored secret named `auto-status` asks the owner and is released once, after approval.
    let mut rig = Rig::new("auto-status-name");
    let ask = "ask".parse::<rootnod_vault::SecretPolicy>().unwrap();
    rig.a.secret_import("auto-status", VALUE, ask, "", "terminal").unwrap();
    let (srv, p) = (rig.s.clone(), peer("/usr/bin/rootnod run --secret AS=auto-status -- git push"));
    let (mut server_end, client) = UnixStream::pair().unwrap();
    let h = std::thread::spawn(move || srv.decide_secret(&mut server_end, &p, "auto-status", Some("AS")));
    let mut r = BufReader::new(&client);
    let mut l = String::new();
    r.read_line(&mut l).unwrap();
    assert!(l.starts_with("PENDING "), "{l}");
    let id = l.split(' ').nth(1).unwrap().trim_end().to_string();
    assert!(rig.a.pending().iter().any(|p| p.id == id), "a card for the owner");
    rig.approve(&id, Scope::Once);
    let mut v = String::new();
    r.read_line(&mut v).unwrap();
    h.join().unwrap();
    assert_eq!(v.trim_end(), value_line());

    // On the socket, from a `secret_users` member: the line goes past the status verb to the secret path, which reads
    // the requester's process (here a /proc it cannot see) and refuses for that. Not the status answer, not a bad
    // request.
    let me = nix::unistd::getuid().as_raw();
    let dir = rig.dir.join("sock");
    std::fs::create_dir_all(&dir).unwrap();
    let cfg = Config { secret_users: vec![me], ..Config::default() };
    let a = Arc::new(Approver::open(cfg, &dir.join("journal"), Vec::new(), Box::new(SystemClock), [7; 16]).unwrap());
    let policy = rootnod_policy::Policy::parse("version = 1\ndefault = \"ask\"\n").unwrap();
    let mut s = Server::new(a.clone(), PolicySource::Fixed(Arc::new(policy)), 0);
    s.proc_root = dir.join("no-proc");
    let s = Arc::new(s);
    let path = dir.join("secret.sock");
    let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
    std::thread::spawn(move || s.serve_secret(listener));
    let mut c = UnixStream::connect(&path).unwrap();
    c.write_all(b"rootnod-secret/1 auto-status AS\n").unwrap();
    let mut out = String::new();
    let _ = c.read_to_string(&mut out);
    assert_eq!(out, "DENY cannot identify the requester\n");
    // The bare verb on the same socket is still the status answer.
    let mut c = UnixStream::connect(&path).unwrap();
    c.write_all(b"rootnod-secret/1 auto-status\n").unwrap();
    let mut out = String::new();
    let _ = c.read_to_string(&mut out);
    assert_eq!(out, "AUTO off active\n");
}
