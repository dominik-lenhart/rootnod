//! P1-05 acceptance: a crash at any state transition never yields an allow for an unapproved request; a replayed or
//! parallel assertion allows exactly one sudo; expiry is enforced at verification time. Plus scope binding and grants.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use rootnod_approver::journal::{Event, Journal};
use rootnod_approver::peer::PeerInfo;
use rootnod_approver::state::*;
use rootnod_approver::trust::Trust;
use rootnod_core::{Scope, approval_challenge, device_approval_message, unlock_challenge};
use rootnod_passkey::soft_authenticator::{Assertion, SoftAuthenticator, SoftDeviceKey};
use rootnod_passkey::{AssertionResponse, PinnedCredential, PinnedError, RelyingParty, webauthn};
use rootnod_policy::Policy;

const ORIGIN: &str = "https://rootnod.tail1234.ts.net";
const RP_ID: &str = "rootnod.tail1234.ts.net";

#[derive(Clone)]
struct Manual(Arc<AtomicU64>);
impl Clock for Manual {
    fn now(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}
impl Manual {
    fn advance(&self, s: u64) {
        self.0.fetch_add(s, Ordering::SeqCst);
    }
}

fn cfg() -> Config {
    Config {
        host_id: "test-host".into(),
        rp_id: RP_ID.into(),
        origin: ORIGIN.into(),
        command_grants: true,
        trust: fixture().0.clone(),
        ..Config::default()
    }
}

/// A fake `secure_path` with `systemctl`, `apt` and `cat`, and a working directory, all under the target dir. The
/// owners of its ancestors (the developer and root) stand in for root, so command grants are possible there.
fn fixture() -> &'static (Trust, Vec<u8>) {
    static F: OnceLock<(Trust, Vec<u8>)> = OnceLock::new();
    F.get_or_init(|| {
        let base = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("state-fixture-{}", std::process::id()));
        std::fs::create_dir_all(base.join("bin")).unwrap();
        std::fs::create_dir_all(base.join("work")).unwrap();
        for exe in ["systemctl", "apt", "cat"] {
            std::fs::write(base.join("bin").join(exe), b"").unwrap();
            std::fs::set_permissions(base.join("bin").join(exe), std::os::unix::fs::PermissionsExt::from_mode(0o755))
                .unwrap();
        }
        let base = base.canonicalize().unwrap();
        let (mut uids, mut gids) = (vec![0], vec![0]);
        let mut p = base.clone();
        loop {
            let m = std::fs::metadata(&p).unwrap();
            uids.push(m.uid());
            gids.push(m.gid());
            if !p.pop() {
                break;
            }
        }
        let trust = Trust { uids, gids, secure_path: vec![base.join("bin")] };
        assert!(trust.path_ok(&base.join("work")), "an ancestor of the target dir is group- or world-writable");
        (trust, base.join("work").as_os_str().as_bytes().to_vec())
    })
}

struct Env {
    path: PathBuf,
    clock: Manual,
    phone: SoftAuthenticator,
    pinned: Vec<PinnedCredential>,
}

impl Env {
    fn new(name: &str) -> Self {
        let path =
            PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("state-{name}-{}.journal", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let mut phone = SoftAuthenticator::es256(ORIGIN);
        let reg = phone.register(&[1; 32], &[9; 16]);
        let rp = RelyingParty { id: RP_ID, origin: ORIGIN };
        let cred = webauthn::verify_registration(rp, &[1; 32], &reg.client_data_json, &reg.attestation_object).unwrap();
        Env {
            path,
            clock: Manual(Arc::new(AtomicU64::new(1_800_000_000))),
            phone,
            pinned: vec![PinnedCredential::from_registration(cred)],
        }
    }
    fn open(&self) -> Approver {
        Approver::open(cfg(), &self.path, self.pinned.clone(), Box::new(self.clock.clone()), [7; 16]).unwrap()
    }
    fn assertion(&mut self, a: &Approver, id: &str, scope: Scope) -> Assertion {
        let d = a.digest(id).unwrap();
        self.phone.assert(&approval_challenge(&d, scope))
    }
    fn events(&self) -> Vec<Event> {
        Journal::open(&self.path).unwrap().1.into_iter().map(|r| r.event).collect()
    }
}

fn resp(a: &Assertion) -> AssertionResponse<'_> {
    AssertionResponse {
        credential_id: &a.credential_id,
        client_data_json: &a.client_data_json,
        authenticator_data: &a.authenticator_data,
        signature: &a.signature,
    }
}

fn peer(uid: u32, cmd: &str) -> PeerInfo {
    PeerInfo {
        euid: 0,
        pid: 4242,
        uid,
        start_time: 99,
        cmdline: cmd.split(' ').map(|s| s.as_bytes().to_vec()).collect(),
        cwd: fixture().1.clone(),
        ancestry: vec![],
        ancestry_starts: Vec::new(),
        labels: Default::default(),
        started_at: None,
    }
}

fn policy() -> Policy {
    Policy::parse(
        r#"
version = 1
default = "ask"
[[rule]]
id = "status"
verdict = "allow"
command = ["systemctl", "status", "*"]
[[rule]]
id = "restart"
verdict = "ask"
command = ["systemctl", "restart", "*"]
[[rule]]
id = "no-shadow"
verdict = "deny"
command = ["cat", "/etc/shadow"]
"#,
    )
    .unwrap()
}

fn ask(a: &Approver, uid: u32, cmd: &str) -> String {
    match a.admit_sudo(&peer(uid, cmd), "sudo", &policy()) {
        Admission::Ask { id, .. } => id,
        other => panic!("expected ask for {cmd}, got {other:?}"),
    }
}

const ALWAYS: &dyn Fn() -> bool = &|| true;

#[test]
fn policy_allow_and_deny_need_no_owner() {
    let env = Env::new("policy");
    let a = env.open();
    assert!(matches!(
        a.admit_sudo(&peer(1000, "sudo systemctl status nginx"), "sudo", &policy()),
        Admission::Allow { via: "policy", .. }
    ));
    assert!(matches!(a.admit_sudo(&peer(1000, "sudo cat /etc/shadow"), "sudo", &policy()), Admission::Deny { .. }));
    // An option disqualifies allow.
    assert!(matches!(
        a.admit_sudo(&peer(1000, "sudo -E systemctl status nginx"), "sudo", &policy()),
        Admission::Ask { .. }
    ));
    let ev = env.events();
    assert!(ev.iter().any(|e| matches!(e, Event::Allowed { via, .. } if via == "policy")));
    assert!(ev.iter().any(|e| matches!(e, Event::Denied { via, .. } if via == "policy")));
}

#[test]
fn approve_once_then_consumed_exactly_once() {
    let mut env = Env::new("once");
    let a = env.open();
    let id = ask(&a, 1000, "sudo systemctl restart nginx");
    let s = env.assertion(&a, &id, Scope::Once);
    a.approve(&id, Scope::Once, resp(&s)).unwrap();
    assert_eq!(a.wait(&id, ALWAYS), Final::Allow);
    // The same request cannot be allowed again.
    assert_eq!(a.wait(&id, ALWAYS), Final::Deny("unknown request"));
    assert_eq!(a.approve(&id, Scope::Once, resp(&s)), Err(ApproveError::NotFound));
    // The consumed record precedes nothing else for this id.
    let ev = env.events();
    let consumed = ev.iter().filter(|e| matches!(e, Event::Consumed { id: x } if *x == id)).count();
    assert_eq!(consumed, 1);
}

#[test]
fn parallel_and_replayed_assertions_allow_exactly_one() {
    let mut env = Env::new("parallel");
    let a = Arc::new(env.open());
    let id = ask(&a, 1000, "sudo systemctl restart nginx");
    let s = env.assertion(&a, &id, Scope::Once);
    let oks: usize = std::thread::scope(|sc| {
        let hs: Vec<_> = (0..8)
            .map(|_| {
                let (a, id, s) = (a.clone(), id.clone(), s.clone());
                sc.spawn(move || a.approve(&id, Scope::Once, resp(&s)).is_ok())
            })
            .collect();
        hs.into_iter().map(|h| usize::from(h.join().unwrap())).sum()
    });
    assert_eq!(oks, 1);
    assert_eq!(a.wait(&id, ALWAYS), Final::Allow);
    // The assertion replayed against a new, identical request fails: D carries a fresh nonce.
    let id2 = ask(&a, 1000, "sudo systemctl restart nginx");
    assert_ne!(id, id2);
    assert!(matches!(a.approve(&id2, Scope::Once, resp(&s)), Err(ApproveError::Assertion(_))));
    a.deny(&id2, "terminal").unwrap();
    assert_eq!(a.wait(&id2, ALWAYS), Final::Deny("denied"));
}

#[test]
fn expiry_is_enforced_at_verification() {
    let mut env = Env::new("expiry");
    let a = env.open();
    let id = ask(&a, 1000, "sudo systemctl restart nginx");
    let s = env.assertion(&a, &id, Scope::Once);
    env.clock.advance(cfg().ttl_secs);
    assert_eq!(a.approve(&id, Scope::Once, resp(&s)), Err(ApproveError::Expired));
    assert_eq!(a.wait(&id, ALWAYS), Final::Deny("expired"));
    // The waiter alone also expires a request.
    let id = ask(&a, 1000, "sudo systemctl restart nginx");
    env.clock.advance(cfg().ttl_secs + 1);
    assert_eq!(a.wait(&id, ALWAYS), Final::Deny("expired"));
}

#[test]
fn abandoned_requests_cannot_be_approved() {
    let mut env = Env::new("abandoned");
    let a = env.open();
    let id = ask(&a, 1000, "sudo systemctl restart nginx");
    let s = env.assertion(&a, &id, Scope::Once);
    assert_eq!(a.wait(&id, &|| false), Final::Deny("abandoned"));
    assert_eq!(a.approve(&id, Scope::Once, resp(&s)), Err(ApproveError::NotFound));
}

#[test]
fn scope_is_bound_into_the_challenge() {
    let mut env = Env::new("scope");
    let a = env.open();
    let id = ask(&a, 1000, "sudo systemctl restart nginx");
    // Signed for "once", submitted as a one-hour grant: refused, request still pending.
    let once = env.assertion(&a, &id, Scope::Once);
    assert!(matches!(
        a.approve(&id, Scope::GrantCommand { secs: 3600 }, resp(&once)),
        Err(ApproveError::Assertion(PinnedError::Check(_)))
    ));
    // Grants beyond the configured maximum, and rule grants on the default rule, are refused before verification.
    assert_eq!(a.approve(&id, Scope::GrantCommand { secs: 3601 }, resp(&once)), Err(ApproveError::ScopeNotAllowed));
    let id_default = ask(&a, 1000, "sudo apt install x");
    let g = env.assertion(&a, &id_default, Scope::GrantRule { secs: 60 });
    assert_eq!(a.approve(&id_default, Scope::GrantRule { secs: 60 }, resp(&g)), Err(ApproveError::ScopeNotAllowed));
    // The proper assertion still works.
    a.approve(&id, Scope::Once, resp(&once)).unwrap();
    assert_eq!(a.wait(&id, ALWAYS), Final::Allow);
    assert!(env.events().iter().any(|e| matches!(e, Event::AssertionRejected { .. })));
}

#[test]
fn command_grants_are_exact_per_uid_and_expire() {
    let mut env = Env::new("grant-cmd");
    let a = env.open();
    let id = ask(&a, 1000, "sudo systemctl restart nginx");
    let s = env.assertion(&a, &id, Scope::GrantCommand { secs: 3600 });
    a.approve(&id, Scope::GrantCommand { secs: 3600 }, resp(&s)).unwrap();
    assert_eq!(a.wait(&id, ALWAYS), Final::Allow);
    let p = policy();
    assert!(matches!(
        a.admit_sudo(&peer(1000, "sudo systemctl restart nginx"), "sudo", &p),
        Admission::Allow { via: "grant", .. }
    ));
    // Another command, another uid, another service: still ask.
    assert!(matches!(a.admit_sudo(&peer(1000, "sudo systemctl restart ssh"), "sudo", &p), Admission::Ask { .. }));
    assert!(matches!(a.admit_sudo(&peer(1001, "sudo systemctl restart nginx"), "sudo", &p), Admission::Ask { .. }));
    assert!(matches!(a.admit_sudo(&peer(1000, "sudo systemctl restart nginx"), "sudo-i", &p), Admission::Ask { .. }));
    // Survives a restart, then expires.
    drop(a);
    let a = env.open();
    assert!(matches!(
        a.admit_sudo(&peer(1000, "sudo systemctl restart nginx"), "sudo", &p),
        Admission::Allow { via: "grant", .. }
    ));
    env.clock.advance(3600);
    assert!(matches!(a.admit_sudo(&peer(1000, "sudo systemctl restart nginx"), "sudo", &p), Admission::Ask { .. }));
}

#[test]
fn rule_grants_cover_the_rule_and_end_with_a_policy_change() {
    let mut env = Env::new("grant-rule");
    let a = env.open();
    let id = ask(&a, 1000, "sudo systemctl restart nginx");
    let s = env.assertion(&a, &id, Scope::GrantRule { secs: 900 });
    a.approve(&id, Scope::GrantRule { secs: 900 }, resp(&s)).unwrap();
    assert_eq!(a.wait(&id, ALWAYS), Final::Allow);
    let p = policy();
    assert!(matches!(
        a.admit_sudo(&peer(1000, "sudo systemctl restart ssh"), "sudo", &p),
        Admission::Allow { via: "grant", .. }
    ));
    // Not the default rule.
    assert!(matches!(a.admit_sudo(&peer(1000, "sudo apt install x"), "sudo", &p), Admission::Ask { .. }));
    // Deny still wins over any grant.
    assert!(matches!(a.admit_sudo(&peer(1000, "sudo cat /etc/shadow"), "sudo", &p), Admission::Deny { .. }));
    // A changed policy file (different hash) voids rule grants.
    let changed = Policy::parse(
        "version = 1\ndefault = \"ask\"\n[[rule]]\nid = \"restart\"\nverdict = \"ask\"\ncommand = [\"systemctl\", \"restart\", \"*\"]\n",
    )
    .unwrap();
    assert!(matches!(a.admit_sudo(&peer(1000, "sudo systemctl restart ssh"), "sudo", &changed), Admission::Ask { .. }));
}

/// Security review: a rule grant is a temporary allow rule, so a loose ask-match (sudo options, an option under a
/// wildcard, a basename match, another target user) is never covered, and such a request cannot create one.
#[test]
fn rule_grants_need_an_allow_strength_match() {
    let mut env = Env::new("grant-rule-strict");
    let a = env.open();
    let id = ask(&a, 1000, "sudo systemctl restart nginx");
    let s = env.assertion(&a, &id, Scope::GrantRule { secs: 900 });
    a.approve(&id, Scope::GrantRule { secs: 900 }, resp(&s)).unwrap();
    assert_eq!(a.wait(&id, ALWAYS), Final::Allow);
    let p = policy();
    for cmd in [
        "sudo -E systemctl restart ssh",
        "sudo -u bob systemctl restart ssh",
        "sudo systemctl restart --root=/home/agent/fake",
        "sudo /home/agent/bin/systemctl restart ssh",
    ] {
        assert!(matches!(a.admit_sudo(&peer(1000, cmd), "sudo", &p), Admission::Ask { .. }), "{cmd}");
    }
    assert!(matches!(
        a.admit_sudo(&peer(1000, "sudo systemctl restart ssh"), "sudo", &p),
        Admission::Allow { via: "grant", .. }
    ));
    // Approving a loose match with a rule grant is refused before verification.
    let loose = ask(&a, 1000, "sudo -E systemctl restart cron");
    let g = env.assertion(&a, &loose, Scope::GrantRule { secs: 60 });
    assert_eq!(a.approve(&loose, Scope::GrantRule { secs: 60 }, resp(&g)), Err(ApproveError::ScopeNotAllowed));
}

/// Security review: a command grant is keyed on argv text, so it is only made and only honoured while the cwd, the
/// executable and the paths in the arguments cannot be changed by the requester.
#[test]
fn command_grants_need_root_only_files() {
    use std::os::unix::fs::PermissionsExt;
    let mut env = Env::new("grant-cmd-files");
    let a = env.open();
    let p = policy();
    let dir = PathBuf::from(std::ffi::OsStr::from_bytes(&fixture().1)).parent().unwrap().join("grant-files");
    std::fs::create_dir_all(&dir).unwrap();
    let chmod = |m: u32| std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(m)).unwrap();
    let at = |cmd: &str| PeerInfo { cwd: dir.as_os_str().as_bytes().to_vec(), ..peer(1000, cmd) };
    let admit = |cmd: &str| a.admit_sudo(&at(cmd), "sudo", &p);
    let cmd = "sudo systemctl restart nginx";

    // A writable working directory: no command grant can be made.
    chmod(0o777);
    let Admission::Ask { id, .. } = admit(cmd) else { panic!("expected ask") };
    let s = env.assertion(&a, &id, Scope::GrantCommand { secs: 600 });
    assert_eq!(a.approve(&id, Scope::GrantCommand { secs: 600 }, resp(&s)), Err(ApproveError::ScopeNotAllowed));
    a.deny(&id, "terminal").unwrap();

    // Safe at approval time: the grant works, until the directory becomes writable again.
    chmod(0o755);
    let Admission::Ask { id, .. } = admit(cmd) else { panic!("expected ask") };
    let s = env.assertion(&a, &id, Scope::GrantCommand { secs: 600 });
    a.approve(&id, Scope::GrantCommand { secs: 600 }, resp(&s)).unwrap();
    assert_eq!(a.wait(&id, ALWAYS), Final::Allow);
    assert!(matches!(admit(cmd), Admission::Allow { via: "grant", .. }));
    chmod(0o777);
    assert!(matches!(admit(cmd), Admission::Ask { .. }), "re-checked on use");
    chmod(0o755);
    assert!(matches!(admit(cmd), Admission::Allow { via: "grant", .. }));
    // A path argument into a writable directory, or an executable in one: never grantable.
    for c in ["sudo systemctl restart /tmp/unit", "sudo /tmp/systemctl restart nginx"] {
        let Admission::Ask { id, .. } = admit(c) else { panic!("expected ask for {c}") };
        let s = env.assertion(&a, &id, Scope::GrantCommand { secs: 600 });
        assert_eq!(
            a.approve(&id, Scope::GrantCommand { secs: 600 }, resp(&s)),
            Err(ApproveError::ScopeNotAllowed),
            "{c}"
        );
    }
}

/// Command grants are off unless configured: a grant scope is refused, and grants already in the journal (from a
/// time they were on) are not honoured.
#[test]
fn command_grants_are_off_by_default() {
    let mut env = Env::new("grant-cmd-off");
    let p = policy();
    {
        let a = env.open();
        let id = ask(&a, 1000, "sudo systemctl restart nginx");
        let s = env.assertion(&a, &id, Scope::GrantCommand { secs: 600 });
        a.approve(&id, Scope::GrantCommand { secs: 600 }, resp(&s)).unwrap();
        assert_eq!(a.wait(&id, ALWAYS), Final::Allow);
    }
    let off = Config { command_grants: false, ..cfg() };
    let a = Approver::open(off, &env.path, env.pinned.clone(), Box::new(env.clock.clone()), [7; 16]).unwrap();
    assert!(matches!(a.admit_sudo(&peer(1000, "sudo systemctl restart nginx"), "sudo", &p), Admission::Ask { .. }));
    let id = ask(&a, 1000, "sudo systemctl restart ssh");
    let s = env.assertion(&a, &id, Scope::GrantCommand { secs: 600 });
    assert_eq!(a.approve(&id, Scope::GrantCommand { secs: 600 }, resp(&s)), Err(ApproveError::ScopeNotAllowed));
    assert!(!Config::default().command_grants);
}

/// Hub sign-in nonces: single use, expire, bounded; a sign-in assertion never approves a request.
#[test]
fn login_nonces() {
    let mut env = Env::new("login");
    let a = env.open();
    let n = a.login_begin().unwrap();
    let s = env.phone.assert(&rootnod_core::login_challenge(&n));
    let cred = a.login_finish(&n, resp(&s)).unwrap();
    assert_eq!(cred, env.pinned[0].credential_id);
    assert_eq!(a.login_finish(&n, resp(&s)), Err(ApproveError::NotFound), "single use");
    let n = a.login_begin().unwrap();
    env.clock.advance(LOGIN_TTL_SECS);
    let s = env.phone.assert(&rootnod_core::login_challenge(&n));
    assert_eq!(a.login_finish(&n, resp(&s)), Err(ApproveError::Expired));
    // Bounded: the oldest open nonce is dropped.
    let first = a.login_begin().unwrap();
    for _ in 0..MAX_LOGINS {
        a.login_begin().unwrap();
    }
    let s = env.phone.assert(&rootnod_core::login_challenge(&first));
    assert_eq!(a.login_finish(&first, resp(&s)), Err(ApproveError::NotFound));
    // A pending request is untouched by sign-ins.
    let id = ask(&a, 1000, "sudo systemctl restart nginx");
    let n = a.login_begin().unwrap();
    let s = env.phone.assert(&rootnod_core::login_challenge(&n));
    assert!(matches!(a.approve(&id, Scope::Once, resp(&s)), Err(ApproveError::Assertion(_))));
}

/// Crash at every point: run a full flow (ask, approve with a grant, consume, plus a request left pending), then
/// replay every prefix of the journal file, as if the process had died after writing that many bytes. After restart,
/// no request from before is allowable, and a grant exists only if its approval is fully on disk.
#[test]
fn crash_at_any_point_never_allows_unapproved() {
    let mut env = Env::new("crash");
    let ids = {
        let a = env.open();
        let id1 = ask(&a, 1000, "sudo systemctl restart nginx");
        let s = env.assertion(&a, &id1, Scope::GrantCommand { secs: 600 });
        a.approve(&id1, Scope::GrantCommand { secs: 600 }, resp(&s)).unwrap();
        assert_eq!(a.wait(&id1, ALWAYS), Final::Allow);
        let id2 = ask(&a, 1000, "sudo systemctl restart ssh");
        let id3 = ask(&a, 1000, "sudo systemctl restart cron");
        a.approve_terminal(&id3).unwrap(); // approved but never consumed
        vec![id1, id2, id3]
    };
    let full = std::fs::read(&env.path).unwrap();
    let p = policy();
    // Cut at every record boundary, one byte either side of it, and the middle of each record.
    let mut cuts = vec![0, full.len()];
    let mut start = 0;
    for (i, &b) in full.iter().enumerate() {
        if b == b'\n' {
            cuts.extend([i, i + 1, (i + 2).min(full.len()), start + (i - start) / 2]);
            start = i + 1;
        }
    }
    cuts.sort_unstable();
    cuts.dedup();
    let mut checked = 0;
    for cut in cuts {
        std::fs::write(&env.path, &full[..cut]).unwrap();
        let prefix = String::from_utf8_lossy(&full[..cut]).into_owned();
        let a = env.open();
        for id in &ids {
            assert_eq!(a.approve_terminal(id), Err(ApproveError::NotFound), "cut {cut}");
            assert_ne!(a.wait(id, ALWAYS), Final::Allow, "cut {cut}");
        }
        // Every request the prefix shows as open is closed as recovered.
        let ev = env.events();
        for id in &ids {
            let requested = ev.iter().any(|e| matches!(e, Event::Requested { id: x, .. } if x == id));
            let closed = ev.iter().any(|e| matches!(e, Event::Consumed { id: x } | Event::Denied { id: x, .. } | Event::Recovered { id: x } if x == id));
            assert_eq!(requested, closed, "cut {cut} id {id}");
        }
        // A grant is effective only if the complete GrantAdded line (which follows the approval) made it to disk.
        let grant_on_disk = prefix.lines().filter(|l| l.contains("\"grant_added\"")).count() > 0
            && prefix[..prefix.rfind("\"grant_added\"").unwrap()].contains("\"allowed\"");
        let allowed =
            matches!(a.admit_sudo(&peer(1000, "sudo systemctl restart nginx"), "sudo", &p), Admission::Allow { .. });
        let grant_line_complete = full[..cut]
            .split(|&b| b == b'\n')
            .rev()
            .skip(1)
            .any(|l| String::from_utf8_lossy(l).contains("\"grant_added\""));
        assert_eq!(allowed, grant_on_disk && grant_line_complete, "cut {cut}");
        drop(a);
        // Restore the full file for the next prefix (the reopen appended records).
        std::fs::write(&env.path, &full).unwrap();
        checked += 1;
    }
    assert!(checked > 30);
}

// ---------- unlock (ADR-0014)

fn unlock_cfg(secs: u32) -> Config {
    Config { unlock_secs: secs, ..cfg() }
}

fn unlock(env: &mut Env, a: &Approver, key: &SoftDeviceKey, secs: u32) -> Result<(Vec<u8>, u64), ApproveError> {
    let n = a.login_begin().unwrap();
    let s = env.phone.assert(&unlock_challenge(&n, &key.public(), secs));
    a.unlock(&n, &key.public(), resp(&s))
}

fn device_sign(a: &Approver, key: &SoftDeviceKey, id: &str) -> Vec<u8> {
    key.sign(&device_approval_message(&a.digest(id).unwrap()))
}

/// Off by default: no unlock, no device approval, and the request stays pending.
#[test]
fn unlock_is_off_by_default() {
    let mut env = Env::new("unlock-off");
    let a = env.open();
    assert_eq!(a.unlock_secs(), 0);
    let key = SoftDeviceKey::new();
    assert_eq!(unlock(&mut env, &a, &key, 0), Err(ApproveError::Device("unlocking is off")));
    let id = ask(&a, 1000, "sudo systemctl restart nginx");
    let sig = device_sign(&a, &key, &id);
    assert_eq!(a.approve_device(&id, &key.public(), &sig), Err(ApproveError::Device("unlocking is off")));
    assert!(a.pending().iter().any(|p| p.id == id));
}

/// One passkey assertion unlocks a device key; it then approves requests once each, only with a signature over
/// that request's own D, only until the unlock runs out, and never after a lock or a revocation.
#[test]
fn an_unlocked_device_key_approves_once_each() {
    let mut env = Env::new("unlock");
    let a =
        Approver::open(unlock_cfg(1800), &env.path, env.pinned.clone(), Box::new(env.clock.clone()), [7; 16]).unwrap();
    let key = SoftDeviceKey::new();
    let (cred, exp) = unlock(&mut env, &a, &key, 1800).unwrap();
    assert_eq!(cred, env.pinned[0].credential_id);
    assert_eq!(exp, env.clock.now() + 1800);

    let id = ask(&a, 1000, "sudo systemctl restart nginx");
    let other = ask(&a, 1000, "sudo systemctl restart ssh");
    // A signature over another request's D, or by another key, approves nothing.
    let wrong = device_sign(&a, &key, &other);
    assert_eq!(a.approve_device(&id, &key.public(), &wrong), Err(ApproveError::Device("bad device signature")));
    let stranger = SoftDeviceKey::new();
    assert_eq!(
        a.approve_device(&id, &stranger.public(), &device_sign(&a, &stranger, &id)),
        Err(ApproveError::Device("locked"))
    );
    // The right one approves once, scope once, journaled as "unlock" with the passkey that unlocked it.
    let sig = device_sign(&a, &key, &id);
    a.approve_device(&id, &key.public(), &sig).unwrap();
    assert_eq!(a.approve_device(&id, &key.public(), &sig), Err(ApproveError::NotPending));
    assert_eq!(a.wait(&id, ALWAYS), Final::Allow);
    assert!(env.events().iter().any(|e| matches!(e,
        Event::Allowed { id: i, via, scope: Some(sc), credential: Some(0) } if *i == id && via == "unlock" && sc == "once")));

    // Runs out.
    env.clock.advance(1800);
    let late = ask(&a, 1000, "sudo systemctl restart cron");
    assert_eq!(
        a.approve_device(&late, &key.public(), &device_sign(&a, &key, &late)),
        Err(ApproveError::Device("locked"))
    );

    // Unlocked again, then locked.
    unlock(&mut env, &a, &key, 1800).unwrap();
    a.lock_device(&key.public()).unwrap();
    assert_eq!(
        a.approve_device(&late, &key.public(), &device_sign(&a, &key, &late)),
        Err(ApproveError::Device("locked"))
    );

    // Unlocked again, then the passkey is revoked.
    unlock(&mut env, &a, &key, 1800).unwrap();
    a.revoke(&env.pinned[0].fingerprint()).unwrap();
    assert_eq!(
        a.approve_device(&late, &key.public(), &device_sign(&a, &key, &late)),
        Err(ApproveError::Device("locked"))
    );
}

/// The unlock challenge binds the nonce, the key and the duration, and is never a sign-in, an approval or a vault
/// change (nor they an unlock).
#[test]
fn unlock_challenges_are_bound() {
    let mut env = Env::new("unlock-bound");
    let a =
        Approver::open(unlock_cfg(600), &env.path, env.pinned.clone(), Box::new(env.clock.clone()), [7; 16]).unwrap();
    let key = SoftDeviceKey::new();
    // Another duration than the approver's.
    assert!(matches!(unlock(&mut env, &a, &key, 1800), Err(ApproveError::Assertion(_))));
    // An assertion for another key.
    let n = a.login_begin().unwrap();
    let s = env.phone.assert(&unlock_challenge(&n, &SoftDeviceKey::new().public(), 600));
    assert!(matches!(a.unlock(&n, &key.public(), resp(&s)), Err(ApproveError::Assertion(_))));
    // A plain sign-in assertion does not unlock, and an unlock assertion does not sign in.
    let n = a.login_begin().unwrap();
    let s = env.phone.assert(&rootnod_core::login_challenge(&n));
    assert!(matches!(a.unlock(&n, &key.public(), resp(&s)), Err(ApproveError::Assertion(_))));
    let n = a.login_begin().unwrap();
    let s = env.phone.assert(&unlock_challenge(&n, &key.public(), 600));
    assert!(matches!(a.login_finish(&n, resp(&s)), Err(ApproveError::Assertion(_))));
    // Nor approves a request.
    let id = ask(&a, 1000, "sudo systemctl restart nginx");
    let n = a.login_begin().unwrap();
    let s = env.phone.assert(&unlock_challenge(&n, &key.public(), 600));
    assert!(matches!(a.approve(&id, Scope::Once, resp(&s)), Err(ApproveError::Assertion(_))));
    // Not a P-256 point: refused before the passkey is checked.
    let n = a.login_begin().unwrap();
    let bad = [4u8; 65];
    let s = env.phone.assert(&unlock_challenge(&n, &bad, 600));
    assert_eq!(a.unlock(&n, &bad, resp(&s)), Err(ApproveError::Device("bad device key")));
}

/// Unlocks survive a restart while unlocking stays on; turning it off ends them all.
#[test]
fn unlocks_survive_a_restart_and_follow_the_config() {
    let mut env = Env::new("unlock-restart");
    let key = SoftDeviceKey::new();
    {
        let a = Approver::open(unlock_cfg(900), &env.path, env.pinned.clone(), Box::new(env.clock.clone()), [7; 16])
            .unwrap();
        unlock(&mut env, &a, &key, 900).unwrap();
    }
    let a =
        Approver::open(unlock_cfg(900), &env.path, env.pinned.clone(), Box::new(env.clock.clone()), [7; 16]).unwrap();
    let id = ask(&a, 1000, "sudo systemctl restart nginx");
    a.approve_device(&id, &key.public(), &device_sign(&a, &key, &id)).unwrap();
    drop(a);
    // A shorter unlock_secs shortens the old unlock too.
    env.clock.advance(400);
    let a =
        Approver::open(unlock_cfg(300), &env.path, env.pinned.clone(), Box::new(env.clock.clone()), [7; 16]).unwrap();
    let id = ask(&a, 1000, "sudo systemctl restart nginx");
    assert_eq!(a.approve_device(&id, &key.public(), &device_sign(&a, &key, &id)), Err(ApproveError::Device("locked")));
    drop(a);
    // Turning unlocking off ends unlocks for good: on again, the old key stays locked.
    env.clock.advance(1);
    let key2 = SoftDeviceKey::new();
    {
        let a = Approver::open(unlock_cfg(900), &env.path, env.pinned.clone(), Box::new(env.clock.clone()), [7; 16])
            .unwrap();
        unlock(&mut env, &a, &key2, 900).unwrap();
    }
    let a = env.open();
    let id = ask(&a, 1000, "sudo systemctl restart nginx");
    assert_eq!(
        a.approve_device(&id, &key2.public(), &device_sign(&a, &key2, &id)),
        Err(ApproveError::Device("unlocking is off"))
    );
    drop(a);
    let a =
        Approver::open(unlock_cfg(900), &env.path, env.pinned.clone(), Box::new(env.clock.clone()), [7; 16]).unwrap();
    let id = ask(&a, 1000, "sudo systemctl restart nginx");
    assert_eq!(
        a.approve_device(&id, &key2.public(), &device_sign(&a, &key2, &id)),
        Err(ApproveError::Device("locked"))
    );
}

/// At most MAX_UNLOCKS keys: the one that runs out first makes room, and stays locked after a restart.
#[test]
fn an_evicted_unlock_stays_locked() {
    let mut env = Env::new("unlock-evict");
    let keys: Vec<SoftDeviceKey> = (0..=MAX_UNLOCKS).map(|_| SoftDeviceKey::new()).collect();
    {
        let a = Approver::open(unlock_cfg(900), &env.path, env.pinned.clone(), Box::new(env.clock.clone()), [7; 16])
            .unwrap();
        for k in &keys {
            unlock(&mut env, &a, k, 900).unwrap();
            env.clock.advance(1);
        }
        let id = ask(&a, 1000, "sudo systemctl restart nginx");
        assert_eq!(
            a.approve_device(&id, &keys[0].public(), &device_sign(&a, &keys[0], &id)),
            Err(ApproveError::Device("locked"))
        );
    }
    let a =
        Approver::open(unlock_cfg(900), &env.path, env.pinned.clone(), Box::new(env.clock.clone()), [7; 16]).unwrap();
    let id = ask(&a, 1000, "sudo systemctl restart nginx");
    assert_eq!(
        a.approve_device(&id, &keys[0].public(), &device_sign(&a, &keys[0], &id)),
        Err(ApproveError::Device("locked"))
    );
    a.approve_device(&id, &keys[MAX_UNLOCKS].public(), &device_sign(&a, &keys[MAX_UNLOCKS], &id)).unwrap();
}
