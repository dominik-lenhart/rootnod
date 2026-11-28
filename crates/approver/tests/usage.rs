//! P7-05 and P7-06 acceptance: usage per secret survives a restart, the journal stays readable for an older approver
//! (no new event type, no new record field), no value in any of it; `rootnod run --wait` keeps a request pending past
//! the default and is refused past the configured maximum; a restart never turns a pending request into a release;
//! the card's labels name every secret of a batch with its delivery and description.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use rootnod_approver::peer::{PeerInfo, PeerLabels};
use rootnod_approver::secret_log::SecretLogItem;
use rootnod_approver::state::*;
use rootnod_core::{Ancestor, Scope, approval_challenge};
use rootnod_passkey::soft_authenticator::SoftAuthenticator;
use rootnod_passkey::{AssertionResponse, PinnedCredential, RelyingParty, webauthn};
use rootnod_vault::{KeyRing, SecretPolicy, Store};

const ORIGIN: &str = "https://rootnod.tail1234.ts.net";
const RP_ID: &str = "rootnod.tail1234.ts.net";
const T0: u64 = 1_800_000_000;
const VALUES: [(&str, &[u8]); 3] =
    [("github", b"ghp_USAGE-value-1"), ("npm/token", b"npm_USAGE-value-2"), ("cloudflare", b"cf-USAGE-value-3")];

#[derive(Clone)]
struct Manual(Arc<AtomicU64>);

impl Clock for Manual {
    fn now(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

impl Manual {
    fn add(&self, secs: u64) {
        self.0.fetch_add(secs, Ordering::SeqCst);
    }
}

fn ring() -> KeyRing {
    KeyRing::parse(&format!("1 {}\n", "42".repeat(32))).unwrap()
}

struct Rig {
    dir: PathBuf,
    clock: Manual,
    phone: SoftAuthenticator,
    pinned: Vec<PinnedCredential>,
    cfg: Config,
    a: Arc<Approver>,
}

impl Rig {
    fn new(name: &str, max_wait_secs: u64) -> Self {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("usage-{name}-{}", std::process::id()));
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
            secret_users: vec![1000],
            max_wait_secs,
            ..Config::default()
        };
        let clock = Manual(Arc::new(AtomicU64::new(T0)));
        let pinned = vec![PinnedCredential::from_registration(cred)];
        let mut rig = Rig { a: Arc::new(open(&dir, &cfg, &pinned, &clock)), dir, clock, phone, pinned, cfg };
        for (n, v) in VALUES {
            rig.a.secret_put(n, v, "terminal").unwrap();
        }
        rig.a.secret_describe("npm/token", "npm publish token").unwrap();
        rig.restart();
        rig
    }

    /// A new approver on the same journal and vault: what a restart does.
    fn restart(&mut self) {
        self.a = Arc::new(open(&self.dir, &self.cfg, &self.pinned, &self.clock));
    }

    fn approve(&mut self, id: &str) {
        let d = self.a.digest(id).unwrap();
        let asr = self.phone.assert(&approval_challenge(&d, Scope::Once));
        let resp = AssertionResponse {
            credential_id: &asr.credential_id,
            client_data_json: &asr.client_data_json,
            authenticator_data: &asr.authenticator_data,
            signature: &asr.signature,
        };
        self.a.approve(id, Scope::Once, resp).unwrap();
    }

    /// Asks from a process that has just started.
    fn ask(&self, cmdline: &str, name: &str, env: Option<&str>) -> Admission {
        self.ask_from(cmdline, name, env, Some(self.a.now()))
    }

    /// Asks from a process that started at `started` (Unix seconds; `None`: not known).
    fn ask_from(&self, cmdline: &str, name: &str, env: Option<&str>, started: Option<u64>) -> Admission {
        let mut p = peer(cmdline);
        p.started_at = started;
        self.a.admit_secret(&p, name, env, Vec::new())
    }

    fn journal_text(&self) -> String {
        std::fs::read_to_string(self.dir.join("journal")).unwrap()
    }
}

fn open(dir: &Path, cfg: &Config, pinned: &[PinnedCredential], clock: &Manual) -> Approver {
    let store = Store::open(&dir.join("vault"), ring()).unwrap();
    Approver::open(cfg.clone(), &dir.join("journal"), pinned.to_vec(), Box::new(clock.clone()), [7; 16])
        .unwrap()
        .with_vault(Ok(store))
}

fn anc(pid: u32, exe: &str) -> Ancestor {
    Ancestor { pid, uid: 1000, comm: exe.rsplit('/').next().unwrap().as_bytes().to_vec(), exe: exe.as_bytes().to_vec() }
}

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
        labels: PeerLabels { session: Some("T3 thread 1a2b3c4d".into()), repo: Some("repo".into()) },
        started_at: Some(T0),
    }
}

fn usage(a: &Approver, name: &str) -> SecretInfo {
    a.secrets().unwrap().into_iter().find(|s| s.name == name).unwrap()
}

/// The event types an approver before P7-05 knows (`crates/approver/src/journal.rs` at 59514f3). An older approver
/// refuses to start on a journal with any other.
const OLD_EVENT_TYPES: &[&str] = &[
    "started",
    "requested",
    "allowed",
    "denied",
    "consumed",
    "assertion_rejected",
    "grant_added",
    "recovered",
    "enrolment_issued",
    "enrolment_begun",
    "enrolment_failed",
    "enrolment_registered",
    "enrolment_rejected",
    "credential_enrolled",
    "credential_revoked",
    "unlocked",
    "locked",
    "credential_counter",
    "secret_stored",
    "secret_deleted",
    "secret_policy",
    "secret_refused",
    "vault_failed",
    "vault_rotated",
];

/// The fields a vault record had before P7-05 (`rootnod_vault::Sealed` at 59514f3, `deny_unknown_fields`).
const OLD_RECORD_FIELDS: &[&str] = &[
    "v",
    "name",
    "kek",
    "dek",
    "value",
    "created_at",
    "updated_at",
    "policy",
    "description",
    "helper",
    "proxy",
    "github_app",
    "expires_at",
];

#[test]
fn usage_counts_survive_a_restart_and_the_journal_stays_readable_for_an_older_approver() {
    let mut rig = Rig::new("counts", 300);
    rig.a.secret_policy("cloudflare", SecretPolicy::Allow, "terminal").unwrap();
    // Twelve phone approvals of github (ask) over two days, three releases of cloudflare (allow), one denial.
    for i in 0..12 {
        let Admission::Ask { id, .. } = rig.ask("rootnod secret get github", "github", None) else { panic!() };
        rig.approve(&id);
        assert_eq!(rig.a.wait(&id, &|| true), Final::Allow);
        rig.a.release("github").unwrap();
        rig.clock.add(if i == 5 { 86_400 } else { 60 });
    }
    for _ in 0..3 {
        let run = "rootnod run --secret CF=cloudflare -- wrangler deploy";
        assert!(matches!(rig.ask(run, "cloudflare", Some("CF")), Admission::Allow { .. }));
    }
    let Admission::Ask { id, .. } = rig.ask("rootnod secret get github", "github", None) else { panic!() };
    rig.a.deny(&id, "hub").unwrap();
    rig.a.secret_rotate_by("github", Some("2027-01-31"), "terminal").unwrap();
    assert!(rig.a.secret_rotate_by("github", Some("2027-02-30"), "terminal").is_err());
    assert!(rig.a.secret_rotate_by("nope", Some("2027-01-31"), "terminal").is_err());

    let before = (usage(&rig.a, "github"), usage(&rig.a, "cloudflare"), usage(&rig.a, "npm/token"));
    assert_eq!((before.0.usage.releases_7d, before.0.usage.asked_7d), (12, 12));
    assert_eq!((before.1.usage.releases_7d, before.1.usage.asked_7d), (3, 0));
    assert_eq!(before.0.usage.rotate_by.as_deref(), Some("2027-01-31"));
    assert_eq!(before.0.usage.first_seen, Some(T0));
    assert_eq!(before.2.usage.last_release, None);
    let now = rig.a.now();
    assert_eq!(before.0.hints(now), ["asked-often"]);
    assert!(before.1.hints(now).is_empty(), "never 'asked often' for allow");

    rig.restart();
    let after = (usage(&rig.a, "github"), usage(&rig.a, "cloudflare"), usage(&rig.a, "npm/token"));
    assert_eq!(before, after, "the counts come back from the journal");

    // A week on, the counts are gone; a month on, every secret is unused and the rotation is due by then.
    rig.clock.add(8 * 86_400);
    assert_eq!(usage(&rig.a, "github").usage.releases_7d, 0);
    rig.clock.add(80 * 86_400);
    let late = usage(&rig.a, "github");
    assert_eq!(late.hints(rig.a.now()), ["unused", "rotate-due"]);

    // Rollback: the journal holds only event types and fields an older approver knows (the rotate date rides in a
    // `secret_policy` record), and the vault records only fields it knows.
    let text = rig.journal_text();
    for line in text.lines() {
        let json: serde_json::Value = serde_json::from_str(line.rsplit_once('\t').unwrap().0).unwrap();
        let event = json["event"].as_object().unwrap();
        let ty = event["type"].as_str().unwrap();
        assert!(OLD_EVENT_TYPES.contains(&ty), "new event type {ty}");
    }
    assert!(text.contains("\"policy\":\"rotate-by 2027-01-31\""));
    for f in std::fs::read_dir(rig.dir.join("vault")).unwrap() {
        let f = f.unwrap().path();
        if f.extension().is_some_and(|e| e == "sealed") {
            let rec: serde_json::Map<String, serde_json::Value> =
                serde_json::from_slice(&std::fs::read(&f).unwrap()).unwrap();
            for k in rec.keys() {
                assert!(OLD_RECORD_FIELDS.contains(&k.as_str()), "new record field {k} in {}", f.display());
            }
        }
    }
    // No value anywhere: not in the journal, not in what the lists show.
    let listed = format!("{:?}", rig.a.secrets().unwrap());
    for (_, v) in VALUES {
        let v = std::str::from_utf8(v).unwrap();
        assert!(!text.contains(v) && !listed.contains(v), "a value leaked");
    }
}

#[test]
fn a_request_waits_as_asked_and_is_refused_past_the_maximum() {
    let mut rig = Rig::new("wait", 900);
    // Asked to wait 10 minutes: still pending after 5, approvable after 9.
    let run = "rootnod run --wait 10m --secret GH=github -- git push";
    let Admission::Ask { id, expires_at, .. } = rig.ask(run, "github", Some("GH")) else { panic!() };
    assert_eq!(expires_at, rig.a.now() + 600);
    rig.clock.add(301);
    assert!(rig.a.pending().iter().any(|p| p.id == id), "still in the phone's queue past 5 minutes");
    let labels = rig.a.pending().into_iter().find(|p| p.id == id).unwrap().labels.unwrap();
    assert_eq!(labels.wait_secs, Some(600));
    rig.clock.add(240);
    rig.approve(&id);
    assert_eq!(rig.a.wait(&id, &|| true), Final::Allow);
    // Without --wait the default lifetime holds (120 s).
    let Admission::Ask { id, expires_at, .. } =
        rig.ask("rootnod run --secret GH=github -- git push", "github", Some("GH"))
    else {
        panic!()
    };
    assert_eq!(expires_at, rig.a.now() + 120);
    rig.a.deny(&id, "hub").unwrap();
    // Past the configured maximum (15 minutes here): refused before any prompt, with the reason.
    let long = "rootnod run --wait 20m --secret GH=github -- git push";
    match rig.ask(long, "github", Some("GH")) {
        Admission::Deny { reason, .. } => assert!(reason.contains("at most 900 s"), "{reason}"),
        other => panic!("{other:?}"),
    }
    assert!(rig.a.pending().is_empty());
    // The default maximum is 5 minutes: 10 minutes is refused there.
    let rig5 = Rig::new("wait5", Config::default().max_wait_secs);
    assert_eq!(Config::default().max_wait_secs, 300);
    assert!(matches!(rig5.ask(run, "github", Some("GH")), Admission::Deny { .. }));
    assert!(matches!(
        rig5.ask("rootnod run --wait 5m --secret GH=github -- git push", "github", Some("GH")),
        Admission::Ask { .. }
    ));
}

#[test]
fn a_restart_never_turns_a_pending_request_into_a_release() {
    let mut rig = Rig::new("restart", 7200);
    let run = "rootnod run --wait 2h --secret GH=github -- git push";
    let Admission::Ask { id, .. } = rig.ask(run, "github", Some("GH")) else { panic!() };
    let d = rig.a.digest(&id).unwrap();
    let asr = rig.phone.assert(&approval_challenge(&d, Scope::Once));
    rig.restart();
    // The new approver knows no pending request; the journal says it was recovered (never allowable).
    assert!(rig.a.pending().is_empty());
    let resp = AssertionResponse {
        credential_id: &asr.credential_id,
        client_data_json: &asr.client_data_json,
        authenticator_data: &asr.authenticator_data,
        signature: &asr.signature,
    };
    assert_eq!(rig.a.approve(&id, Scope::Once, resp), Err(ApproveError::NotFound));
    assert_eq!(rig.a.wait(&id, &|| true), Final::Deny("unknown request"));
    let text = rig.journal_text();
    assert!(text.contains(&format!("{{\"type\":\"recovered\",\"id\":\"{id}\"}}")));
    assert!(!text.contains(&format!("{{\"type\":\"consumed\",\"id\":\"{id}\"}}")));
    assert!(!text.contains(&format!("{{\"type\":\"allowed\",\"id\":\"{id}\"")));
    assert_eq!(usage(&rig.a, "github").usage.last_release, None);
    // Asking again is a new request with a new id (the CLI does this with --wait time left): a fresh push. The same
    // process asks, 100 minutes after it started: the wait counts from its start, so only 20 minutes are left.
    let started = rig.a.now();
    rig.clock.add(6000);
    let Admission::Ask { id: again, expires_at, .. } = rig.ask_from(run, "github", Some("GH"), Some(started)) else {
        panic!()
    };
    assert_ne!(again, id);
    assert_eq!(expires_at, started + 7200, "the time left, not a new 2 h");
    rig.a.deny(&again, "hub").unwrap();
    // Once the wait is over, asking again is refused before any prompt.
    rig.clock.add(1200);
    match rig.ask_from(run, "github", Some("GH"), Some(started)) {
        Admission::Deny { reason, .. } => assert!(reason.contains("is over"), "{reason}"),
        other => panic!("{other:?}"),
    }
    // Without the requester's start, a wait is refused (never a full new wait).
    match rig.ask_from(run, "github", Some("GH"), None) {
        Admission::Deny { reason, .. } => assert!(reason.contains("cannot tell"), "{reason}"),
        other => panic!("{other:?}"),
    }
    assert!(rig.a.pending().is_empty());
}

#[test]
fn the_card_names_every_secret_of_a_batch_with_delivery_description_and_use() {
    let rig = Rig::new("labels", 300);
    let run = "rootnod run --wait 4m --secret GH=github --secret-file NPMRC=npm/token:.npmrc -- npm publish";
    let uses = [("github".to_string(), "GH".to_string()), ("npm/token".to_string(), "NPMRC".to_string())];
    let a = rig.a.clone();
    let seen = std::sync::Mutex::new(None);
    let mut pending = |id: &str, _: &str, _: u64| {
        let p = a.pending().into_iter().find(|p| p.id == id).unwrap();
        *seen.lock().unwrap() = p.labels.clone();
        a.deny(id, "hub").unwrap();
    };
    let argv: Vec<Vec<u8>> = vec![b"npm".to_vec(), b"publish".to_vec()];
    assert!(rig.a.admit_secret_batch(&peer(run), &uses, &argv, &mut pending, &|| true).is_err());
    let l = seen.lock().unwrap().clone().expect("labels on the card");
    assert_eq!(
        (l.session.as_deref(), l.repo.as_deref(), l.wait_secs),
        (Some("T3 thread 1a2b3c4d"), Some("repo"), Some(240))
    );
    type Shown<'a> = (&'a str, Option<&'a str>, &'a str, Option<&'a str>, &'a str);
    let shown: Vec<Shown> = l
        .uses
        .iter()
        .map(|u| (u.name.as_str(), u.env.as_deref(), u.delivery, u.file.as_deref(), u.description.as_str()))
        .collect();
    assert_eq!(
        shown,
        [
            ("github", Some("GH"), "env", None, ""),
            ("npm/token", Some("NPMRC"), "file", Some(".npmrc"), "npm publish token"),
        ]
    );
    // `secret get` is shown as printed to the agent.
    let Admission::Ask { id, .. } = rig.ask("rootnod secret get github", "github", None) else { panic!() };
    let p = rig.a.pending().into_iter().find(|p| p.id == id).unwrap();
    assert_eq!(p.labels.unwrap().uses[0].delivery, "print");
}

/// P8-02: a rename keeps the value, the policy, the helper mark, the description, the rotate-by date, the usage and the
/// access log, also across a restart; the old name is gone; an existing target is refused and changes nothing; the
/// journal holds only event types an older approver knows, and no value.
#[test]
fn a_rename_keeps_everything_but_the_name() {
    let mut rig = Rig::new("rename", 300);
    rig.a.secret_policy("cloudflare", SecretPolicy::Allow, "terminal").unwrap();
    rig.a.secret_helper("cloudflare", true, "terminal").unwrap();
    rig.a.secret_describe("cloudflare", "the deploy token").unwrap();
    rig.a.secret_rotate_by("cloudflare", Some("2027-03-01"), "terminal").unwrap();
    for _ in 0..3 {
        let run = "rootnod run --secret CF=cloudflare -- wrangler deploy";
        assert!(matches!(rig.ask(run, "cloudflare", Some("CF")), Admission::Allow { .. }));
        rig.clock.add(60);
    }
    let before = usage(&rig.a, "cloudflare");
    let log_before = rig.a.secret_log("cloudflare", None, 500).0;
    assert!(log_before.len() >= 7, "{log_before:?}");

    rig.a.secret_rename("cloudflare", "infra/cloudflare", "terminal").unwrap();
    let check = |a: &Approver| {
        let after = usage(a, "infra/cloudflare");
        assert_eq!(
            (after.policy, after.helper, after.description.as_str(), after.created_at),
            (before.policy, true, "the deploy token", before.created_at)
        );
        assert_eq!(after.usage, before.usage, "usage and rotate-by follow the name");
        assert_eq!(&a.release("infra/cloudflare").unwrap()[..], VALUES[2].1);
        assert!(!a.secrets().unwrap().iter().any(|s| s.name == "cloudflare"));
        let log = a.secret_log("infra/cloudflare", None, 500).0;
        assert_eq!(log.len(), log_before.len() + 1, "the old log and the rename");
        assert_eq!(log[0].detail.as_deref(), Some("renamed-from cloudflare"));
        let renamed: Vec<SecretLogItem> =
            log_before.iter().map(|i| SecretLogItem { name: "infra/cloudflare".into(), ..i.clone() }).collect();
        assert_eq!(&log[1..], &renamed[..]);
        assert!(a.secret_log("cloudflare", None, 500).0.is_empty());
    };
    check(&rig.a);
    rig.restart();
    check(&rig.a);

    // The old name is refused; the new one is released as before.
    let old = "rootnod run --secret CF=cloudflare -- wrangler deploy";
    assert!(matches!(rig.ask(old, "cloudflare", Some("CF")), Admission::Deny { .. }));
    let new = "rootnod run --secret CF=infra/cloudflare -- wrangler deploy";
    assert!(matches!(rig.ask(new, "infra/cloudflare", Some("CF")), Admission::Allow { .. }));

    // Refused without a change: an existing target, an unknown source, the same name, a bad name.
    let lines = rig.journal_text().lines().count();
    let records: Vec<_> = ["github", "infra/cloudflare"].map(|n| usage(&rig.a, n)).into();
    for (old, new) in [("infra/cloudflare", "github"), ("nope", "fresh"), ("github", "github"), ("github", "Bad Name")]
    {
        assert!(rig.a.secret_rename(old, new, "terminal").is_err(), "{old} -> {new}");
    }
    assert_eq!(rig.journal_text().lines().count(), lines, "a refused rename journals nothing");
    let again: Vec<_> = ["github", "infra/cloudflare"].map(|n| usage(&rig.a, n)).into();
    assert_eq!(records, again);
    assert_eq!(&rig.a.release("github").unwrap()[..], VALUES[0].1);

    // Rollback: only known event types (the rename rides in a `secret_policy` record), only known record fields, and
    // no value in the journal.
    let text = rig.journal_text();
    for line in text.lines() {
        let json: serde_json::Value = serde_json::from_str(line.rsplit_once('\t').unwrap().0).unwrap();
        let ty = json["event"]["type"].as_str().unwrap().to_string();
        assert!(OLD_EVENT_TYPES.contains(&ty.as_str()), "new event type {ty}");
    }
    assert!(text.contains("\"name\":\"infra/cloudflare\",\"policy\":\"renamed-from cloudflare\""));
    for f in std::fs::read_dir(rig.dir.join("vault")).unwrap() {
        let f = f.unwrap().path();
        if f.extension().is_some_and(|e| e == "sealed") {
            let rec: serde_json::Map<String, serde_json::Value> =
                serde_json::from_slice(&std::fs::read(&f).unwrap()).unwrap();
            for k in rec.keys() {
                assert!(OLD_RECORD_FIELDS.contains(&k.as_str()), "new record field {k}");
            }
        }
    }
    for (_, v) in VALUES {
        assert!(!text.contains(std::str::from_utf8(v).unwrap()), "a value leaked");
    }
}
