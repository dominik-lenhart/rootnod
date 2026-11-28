//! RT-07 (P2-05): enrolment needs a fresh root-issued token, a token starts exactly one attempt, an expired token
//! does nothing, a further credential needs an existing credential's assertion over the exact registration, and
//! nothing is pinned until root confirms the fingerprint. Pinned credentials, revocations and counters survive a
//! restart (they live in the journal).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use rootnod_approver::hub::HubServer;
use rootnod_approver::journal::{Event, Journal};
use rootnod_approver::state::*;
use rootnod_core::{enroll_confirm_challenge, login_challenge};
use rootnod_passkey::soft_authenticator::{Assertion, Registration, SoftAuthenticator};
use rootnod_passkey::{AssertionResponse, PinnedError, RelyingParty, b64url, fingerprint, webauthn};
use serde_json::json;

const ORIGIN: &str = "https://rootnod.tail1234.ts.net";
const RP_ID: &str = "rootnod.tail1234.ts.net";
/// Root's enrolment page (served by `rootnod admin enroll`, never by the hub).
const EORIGIN: &str = "https://rootnod.tail1234.ts.net:8443";

fn cfg() -> Config {
    Config {
        host_id: "h".into(),
        rp_id: RP_ID.into(),
        origin: ORIGIN.into(),
        enroll_origin: EORIGIN.into(),
        ..Config::default()
    }
}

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

struct Env {
    path: PathBuf,
    clock: Manual,
}

impl Env {
    fn new(name: &str) -> Self {
        let path =
            PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("enrol-{name}-{}.journal", std::process::id()));
        let _ = std::fs::remove_file(&path);
        Env { path, clock: Manual(Arc::new(AtomicU64::new(1_800_000_000))) }
    }
    /// Opens with no credentials passed in: everything pinned comes from the journal.
    fn open(&self) -> Approver {
        let cfg = cfg();
        Approver::open(cfg, &self.path, Vec::new(), Box::new(self.clock.clone()), [7; 16]).unwrap()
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

fn fp_of(phone: &mut SoftAuthenticator) -> String {
    // Register over a throwaway challenge just to read the public key the verifier extracts.
    let reg = phone.register(&[0; 32], &[0; 16]);
    let rp = RelyingParty { id: RP_ID, origin: ORIGIN };
    let c = webauthn::verify_registration(rp, &[0; 32], &reg.client_data_json, &reg.attestation_object).unwrap();
    fingerprint(c.alg, &c.public_key)
}

fn register(a: &Approver, phone: &mut SoftAuthenticator) -> ([u8; 16], EnrolBegin, Registration) {
    let (token, _) = a.enrol_issue().unwrap();
    let b = a.enrol_begin(&token).unwrap();
    let reg = on_enroll_page(phone, |p| p.register(&b.challenge, &b.user_id));
    (token, b, reg)
}

/// Runs `f` with the authenticator's client on root's enrolment page (its origin), then back on the hub's.
fn on_enroll_page<T>(phone: &mut SoftAuthenticator, f: impl FnOnce(&mut SoftAuthenticator) -> T) -> T {
    phone.origin = EORIGIN.into();
    let out = f(phone);
    phone.origin = ORIGIN.into();
    out
}

/// An enrolled passkey vouching for a registration, on the enrolment page.
fn vouch(by: &mut SoftAuthenticator, nonce: &[u8; 32], attestation: &[u8]) -> Assertion {
    on_enroll_page(by, |p| p.assert(&enroll_confirm_challenge(nonce, attestation)))
}

/// The first credential: register, then root confirms.
fn enrol_first(a: &Approver, phone: &mut SoftAuthenticator) -> String {
    let (token, b, reg) = register(a, phone);
    assert!(b.existing.is_empty());
    let fp = a.enrol_finish(&b.nonce, &reg.client_data_json, &reg.attestation_object, None).unwrap();
    a.enrol_confirm(&token, Some(&fp)).unwrap();
    fp
}

/// A further credential, vouched for by `by`.
fn enrol_more(a: &Approver, phone: &mut SoftAuthenticator, by: &mut SoftAuthenticator) -> String {
    let (token, b, reg) = register(a, phone);
    let v = vouch(by, &b.nonce, &reg.attestation_object);
    let fp = a.enrol_finish(&b.nonce, &reg.client_data_json, &reg.attestation_object, Some(resp(&v))).unwrap();
    a.enrol_confirm(&token, Some(&fp)).unwrap();
    fp
}

/// Root confirms with the fingerprint it sees (whatever is registered under the token).
fn yes(a: &Approver, token: &[u8; 16]) -> Result<(), EnrolError> {
    let fp = match a.enrol_status(token) {
        Ok(EnrolStatus::Registered { fingerprint, .. }) => fingerprint,
        _ => String::new(),
    };
    a.enrol_confirm(token, Some(&fp))
}

fn login(a: &Approver, phone: &mut SoftAuthenticator) -> Result<Vec<u8>, ApproveError> {
    let nonce = a.login_begin().unwrap();
    let s = phone.assert(&login_challenge(&nonce));
    a.login_finish(&nonce, resp(&s))
}

#[test]
fn first_enrolment_is_pinned_only_after_root_confirms_and_survives_restart() {
    let env = Env::new("first");
    let a = env.open();
    let mut phone = SoftAuthenticator::es256(ORIGIN);
    let want = fp_of(&mut phone);
    let (token, b, reg) = register(&a, &mut phone);
    assert_eq!(a.enrol_status(&token), Ok(EnrolStatus::Waiting));
    assert_eq!(b.rp_id, RP_ID);
    let fp = a.enrol_finish(&b.nonce, &reg.client_data_json, &reg.attestation_object, None).unwrap();
    assert_eq!(fp, want, "the device and root see the same fingerprint");
    assert!(matches!(a.enrol_status(&token), Ok(EnrolStatus::Registered { fingerprint, .. }) if fingerprint == want));
    // Registered is not trusted: no sign-in, nothing listed.
    assert!(login(&a, &mut phone).is_err());
    assert!(a.credential_list().is_empty());
    yes(&a, &token).unwrap();
    assert_eq!(a.credential_list().len(), 1);
    assert_eq!(login(&a, &mut phone).unwrap(), reg.credential_id);
    // The token is gone.
    assert_eq!(a.enrol_status(&token), Err(EnrolError::UnknownToken));
    drop(a);
    let a = env.open();
    assert_eq!(a.credential_list()[0].fingerprint, want);
    assert!(login(&a, &mut phone).is_ok());
    let ev = env.events();
    assert!(ev.iter().any(|e| matches!(e, Event::EnrolmentIssued { .. })));
    assert!(ev.iter().any(|e| matches!(e, Event::CredentialEnrolled { fingerprint, .. } if *fingerprint == want)));
    // The journal never holds the token.
    let raw = std::fs::read_to_string(&env.path).unwrap();
    let hex: String = token.iter().map(|b| format!("{b:02x}")).collect();
    assert!(!raw.contains(&hex));
}

#[test]
fn enrolment_without_a_valid_token_fails() {
    let env = Env::new("notoken");
    let a = env.open();
    assert_eq!(a.enrol_begin(&[0x42; 16]), Err(EnrolError::UnknownToken));
    assert_eq!(a.enrol_finish(&[0x42; 32], b"{}", b"\xa0", None), Err(EnrolError::UnknownToken));
    assert_eq!(a.enrol_status(&[0x42; 16]), Err(EnrolError::UnknownToken));
    assert_eq!(a.enrol_confirm(&[0x42; 16], Some("x")), Err(EnrolError::UnknownToken));
    // A token from another approver instance means nothing here.
    let other = Env::new("notoken-other").open();
    let (t, _) = other.enrol_issue().unwrap();
    assert_eq!(a.enrol_begin(&t), Err(EnrolError::UnknownToken));
    assert!(a.credential_list().is_empty());
}

#[test]
fn a_token_starts_exactly_one_attempt() {
    let env = Env::new("reuse");
    let a = env.open();
    let mut phone = SoftAuthenticator::es256(ORIGIN);
    let (token, b, reg) = register(&a, &mut phone);
    assert_eq!(a.enrol_begin(&token), Err(EnrolError::TokenUsed));
    a.enrol_finish(&b.nonce, &reg.client_data_json, &reg.attestation_object, None).unwrap();
    assert_eq!(
        a.enrol_finish(&b.nonce, &reg.client_data_json, &reg.attestation_object, None),
        Err(EnrolError::UnknownToken)
    );
    assert_eq!(a.enrol_begin(&token), Err(EnrolError::TokenUsed));
    yes(&a, &token).unwrap();
    assert_eq!(a.enrol_begin(&token), Err(EnrolError::UnknownToken));
    assert_eq!(yes(&a, &token), Err(EnrolError::UnknownToken));

    // A failed attempt spends the token as well: a registration over the wrong challenge.
    let mut other = SoftAuthenticator::es256(ORIGIN);
    let (token, b, _) = register(&a, &mut other);
    let bad = on_enroll_page(&mut other, |p| p.register(&login_challenge(&b.nonce), &b.user_id));
    let v = vouch(&mut phone, &b.nonce, &bad.attestation_object);
    assert_eq!(
        a.enrol_finish(&b.nonce, &bad.client_data_json, &bad.attestation_object, Some(resp(&v))),
        Err(EnrolError::Registration("challenge"))
    );
    assert!(matches!(a.enrol_status(&token), Ok(EnrolStatus::Failed(_))));
    assert_eq!(a.enrol_begin(&token), Err(EnrolError::TokenUsed));
    assert_eq!(yes(&a, &token), Err(EnrolError::NotRegistered));
    assert_eq!(a.credential_list().len(), 1);
}

#[test]
fn an_expired_token_does_nothing() {
    let env = Env::new("expired");
    let a = env.open();
    let mut phone = SoftAuthenticator::es256(ORIGIN);
    // Expired before use.
    let (t1, _) = a.enrol_issue().unwrap();
    env.clock.advance(ENROL_TTL_SECS);
    assert_eq!(a.enrol_begin(&t1), Err(EnrolError::Expired));
    // Expired between begin and finish.
    let (t2, _) = a.enrol_issue().unwrap();
    let b = a.enrol_begin(&t2).unwrap();
    let reg = on_enroll_page(&mut phone, |p| p.register(&b.challenge, &b.user_id));
    env.clock.advance(ENROL_TTL_SECS);
    assert_eq!(
        a.enrol_finish(&b.nonce, &reg.client_data_json, &reg.attestation_object, None),
        Err(EnrolError::Expired)
    );
    // Registered, but root confirms too late.
    let (t3, b, reg) = register(&a, &mut phone);
    a.enrol_finish(&b.nonce, &reg.client_data_json, &reg.attestation_object, None).unwrap();
    env.clock.advance(ENROL_CONFIRM_SECS);
    assert_eq!(a.enrol_status(&t3), Err(EnrolError::Expired));
    assert_eq!(yes(&a, &t3), Err(EnrolError::Expired));
    assert!(a.credential_list().is_empty());
    assert!(login(&a, &mut phone).is_err());
}

#[test]
fn a_further_credential_needs_an_existing_credentials_assertion_over_its_registration() {
    let env = Env::new("second");
    let a = env.open();
    let mut first = SoftAuthenticator::es256(ORIGIN);
    enrol_first(&a, &mut first);

    // No assertion at all.
    let mut second = SoftAuthenticator::es256(ORIGIN);
    let (t, b, reg) = register(&a, &mut second);
    assert_eq!(b.existing.len(), 1);
    assert_eq!(b.exclude, vec![b.existing[0].0.clone()]);
    assert_eq!(
        a.enrol_finish(&b.nonce, &reg.client_data_json, &reg.attestation_object, None),
        Err(EnrolError::ConfirmationRequired)
    );
    assert_eq!(a.enrol_begin(&t), Err(EnrolError::TokenUsed));

    // An assertion from a key that is not pinned (the new key vouching for itself).
    let (_, b, reg) = register(&a, &mut second);
    let v = vouch(&mut second, &b.nonce, &reg.attestation_object);
    assert_eq!(
        a.enrol_finish(&b.nonce, &reg.client_data_json, &reg.attestation_object, Some(resp(&v))),
        Err(EnrolError::Confirmation(PinnedError::UnknownCredential))
    );

    // The owner's real assertion, but over a sign-in challenge.
    let (_, b, reg) = register(&a, &mut second);
    let v = first.assert(&login_challenge(&b.nonce));
    assert!(matches!(
        a.enrol_finish(&b.nonce, &reg.client_data_json, &reg.attestation_object, Some(resp(&v))),
        Err(EnrolError::Confirmation(_))
    ));

    // Failed attempts stay visible to root until they lapse, and count against the open-enrolment bound.
    env.clock.advance(ENROL_TTL_SECS + ENROL_CONFIRM_SECS);

    // A relaying hub swaps in its own key after the owner vouched for the genuine registration.
    let (_, b, reg) = register(&a, &mut second);
    let v = vouch(&mut first, &b.nonce, &reg.attestation_object);
    let mut attacker = SoftAuthenticator::es256(ORIGIN);
    let swapped = on_enroll_page(&mut attacker, |p| p.register(&b.challenge, &b.user_id));
    assert!(matches!(
        a.enrol_finish(&b.nonce, &swapped.client_data_json, &swapped.attestation_object, Some(resp(&v))),
        Err(EnrolError::Confirmation(_))
    ));
    assert_eq!(a.credential_list().len(), 1);
    assert!(login(&a, &mut attacker).is_err());

    // The genuine flow works.
    let fp = enrol_more(&a, &mut second, &mut first);
    assert_eq!(a.credential_list().len(), 2);
    assert_eq!(a.credential_list()[1].fingerprint, fp);
    assert!(login(&a, &mut second).is_ok());

    // An assertion where none can exist yet is refused too.
    let fresh = Env::new("second-fresh").open();
    let mut p = SoftAuthenticator::es256(ORIGIN);
    let (_, b, reg) = register(&fresh, &mut p);
    let v = vouch(&mut first, &b.nonce, &reg.attestation_object);
    assert_eq!(
        fresh.enrol_finish(&b.nonce, &reg.client_data_json, &reg.attestation_object, Some(resp(&v))),
        Err(EnrolError::ConfirmationUnexpected)
    );
}

#[test]
fn root_refusing_the_fingerprint_pins_nothing() {
    let env = Env::new("refuse");
    let a = env.open();
    let mut phone = SoftAuthenticator::es256(ORIGIN);
    let (token, b, reg) = register(&a, &mut phone);
    a.enrol_finish(&b.nonce, &reg.client_data_json, &reg.attestation_object, None).unwrap();
    a.enrol_confirm(&token, None).unwrap();
    assert!(a.credential_list().is_empty());
    assert!(login(&a, &mut phone).is_err());
    assert_eq!(yes(&a, &token), Err(EnrolError::UnknownToken));
    assert!(env.events().iter().any(|e| matches!(e, Event::EnrolmentRejected { .. })));
    drop(a);
    assert!(env.open().credential_list().is_empty());
}

#[test]
fn an_enrolled_credential_cannot_be_enrolled_again() {
    let env = Env::new("dup");
    let a = env.open();
    let mut phone = SoftAuthenticator::es256(ORIGIN);
    enrol_first(&a, &mut phone);
    // Same authenticator, same credential id, vouched for by itself.
    let (_, b, reg) = register(&a, &mut phone);
    let v = vouch(&mut phone, &b.nonce, &reg.attestation_object);
    assert_eq!(
        a.enrol_finish(&b.nonce, &reg.client_data_json, &reg.attestation_object, Some(resp(&v))),
        Err(EnrolError::Duplicate)
    );
    assert_eq!(a.credential_list().len(), 1);
}

#[test]
fn revocation_and_counters_survive_a_restart() {
    let env = Env::new("revoke");
    let a = env.open();
    let mut first = SoftAuthenticator::es256(ORIGIN);
    let mut key = SoftAuthenticator::es256(ORIGIN);
    key.counter_step = 1;
    let fp1 = enrol_first(&a, &mut first);
    enrol_more(&a, &mut key, &mut first);
    login(&a, &mut key).unwrap();
    login(&a, &mut key).unwrap();
    a.revoke(&fp1).unwrap();
    assert!(login(&a, &mut first).is_err());
    assert_eq!(a.revoke(&fp1), Err(EnrolError::UnknownCredential));
    drop(a);

    let a = env.open();
    let list = a.credential_list();
    assert!(list[0].revoked && !list[1].revoked);
    assert!(login(&a, &mut first).is_err());
    // A clone of the key with an older counter is refused after the restart.
    let saved = key.sign_count;
    key.sign_count = 0;
    assert!(matches!(login(&a, &mut key), Err(ApproveError::Assertion(_))));
    key.sign_count = saved;
    assert!(login(&a, &mut key).is_ok());
    // A revoked credential is still excluded from re-registration, but no longer vouches.
    let mut third = SoftAuthenticator::es256(ORIGIN);
    let (_, b, reg) = register(&a, &mut third);
    assert_eq!(b.exclude.len(), 2);
    assert_eq!(b.existing.len(), 1);
    let v = vouch(&mut first, &b.nonce, &reg.attestation_object);
    assert_eq!(
        a.enrol_finish(&b.nonce, &reg.client_data_json, &reg.attestation_object, Some(resp(&v))),
        Err(EnrolError::Confirmation(PinnedError::Revoked))
    );
}

#[test]
fn open_enrolments_are_bounded() {
    let env = Env::new("bound");
    let a = env.open();
    for _ in 0..MAX_ENROLMENTS {
        a.enrol_issue().unwrap();
    }
    assert_eq!(a.enrol_issue(), Err(EnrolError::TooMany));
    env.clock.advance(ENROL_TTL_SECS + ENROL_CONFIRM_SECS);
    assert!(a.enrol_issue().is_ok());
}

#[test]
fn the_hub_has_no_part_in_enrolment() {
    let env = Env::new("hub");
    let a = Arc::new(env.open());
    let hub = HubServer::new(a.clone(), 1);
    let call = |v: serde_json::Value| hub.dispatch(&serde_json::to_vec(&v).unwrap());
    let (token, _) = a.enrol_issue().unwrap();
    let t: String = token.iter().map(|b| format!("{b:02x}")).collect();
    for op in ["enroll_begin", "enroll_finish", "enroll_confirm", "enroll", "revoke", "credentials_add"] {
        assert_eq!(call(json!({"v":1,"op":op,"token":t}))["ok"], false, "{op}");
    }
    // A registration made on the hub's origin (the PWA) is refused: only root's enrolment page counts.
    let b = a.enrol_begin(&token).unwrap();
    let mut phone = SoftAuthenticator::es256(ORIGIN);
    let reg = phone.register(&b.challenge, &b.user_id);
    assert_eq!(
        a.enrol_finish(&b.nonce, &reg.client_data_json, &reg.attestation_object, None),
        Err(EnrolError::Registration("origin"))
    );
    assert!(a.credential_list().is_empty());
}

/// The admin protocol root's enrolment page relays through (`rootnod admin enroll`), over the real socket.
#[test]
fn enrolment_over_the_admin_socket() {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::{UnixListener, UnixStream};
    let env = Env::new("admin");
    let a = Arc::new(env.open());
    let sock = env.path.with_extension("admin.sock");
    let _ = std::fs::remove_file(&sock);
    let policy = rootnod_policy::Policy::parse("version = 1\ndefault = \"ask\"\n").unwrap();
    let s = Arc::new(rootnod_approver::server::Server::new(
        a.clone(),
        rootnod_approver::server::PolicySource::Fixed(Arc::new(policy)),
        nix::unistd::getuid().as_raw(),
    ));
    let l = UnixListener::bind(&sock).unwrap();
    std::thread::spawn(move || s.serve_admin(l));
    let admin = |line: &str| -> Vec<String> {
        let mut c = UnixStream::connect(&sock).unwrap();
        c.write_all(format!("{line}\n").as_bytes()).unwrap();
        let mut out = Vec::new();
        for l in BufReader::new(c).lines() {
            let l = l.unwrap();
            let last = l == "OK" || l == "END" || l.starts_with("ERR");
            out.push(l);
            if last {
                break;
            }
        }
        out
    };
    let tok = admin("enroll");
    let f: Vec<&str> = tok[0].split(' ').collect();
    assert_eq!((f[0], f[3]), ("TOKEN", EORIGIN));
    let t = f[1].to_string();
    let begin = admin(&format!("enroll-begin {t}"));
    let j: serde_json::Value = serde_json::from_str(begin[0].strip_prefix("BEGIN ").unwrap()).unwrap();
    assert_eq!(j["existing"], json!([]));
    let d = |k: &str| rootnod_passkey::b64url_decode(j[k].as_str().unwrap()).unwrap();
    let mut phone = SoftAuthenticator::es256(ORIGIN);
    let reg = on_enroll_page(&mut phone, |p| p.register(&d("challenge"), &d("user_id")));
    let body = json!({"nonce": j["nonce"], "client_data_json": b64url(&reg.client_data_json),
        "attestation_object": b64url(&reg.attestation_object)});
    assert_eq!(admin(&format!("enroll-finish {body}x"))[0], "ERR bad request");
    let fin = admin(&format!("enroll-finish {body}"));
    let fp = fin[0].strip_prefix("FINGERPRINT ").unwrap().to_string();
    assert_eq!(admin(&format!("enroll-status {t}"))[0], format!("REGISTERED {fp} -7 false first"));
    assert_eq!(
        admin(&format!("enroll-confirm {t} yes 0000-0000-0000-0000"))[0],
        format!("ERR {}", EnrolError::FingerprintMismatch)
    );
    assert!(a.credential_list().is_empty());

    // Root cancels: an issued, a begun and a registered token are all gone, so a link cannot outlive its page.
    let issued = admin("enroll")[0].split(' ').nth(1).unwrap().to_string();
    let begun = admin("enroll")[0].split(' ').nth(1).unwrap().to_string();
    assert!(admin(&format!("enroll-begin {begun}"))[0].starts_with("BEGIN "));
    let registered = admin("enroll")[0].split(' ').nth(1).unwrap().to_string();
    let j: serde_json::Value =
        serde_json::from_str(admin(&format!("enroll-begin {registered}"))[0].strip_prefix("BEGIN ").unwrap()).unwrap();
    let d = |k: &str| rootnod_passkey::b64url_decode(j[k].as_str().unwrap()).unwrap();
    let reg = on_enroll_page(&mut phone, |p| p.register(&d("challenge"), &d("user_id")));
    let body = json!({"nonce": j["nonce"], "client_data_json": b64url(&reg.client_data_json),
        "attestation_object": b64url(&reg.attestation_object)});
    let fp = admin(&format!("enroll-finish {body}"))[0].strip_prefix("FINGERPRINT ").unwrap().to_string();
    for t in [&issued, &begun, &registered] {
        assert_eq!(admin(&format!("enroll-cancel {t}")), vec!["OK"]);
        assert_eq!(admin(&format!("enroll-status {t}"))[0], format!("ERR {}", EnrolError::UnknownToken));
    }
    assert_eq!(admin(&format!("enroll-begin {issued}"))[0], format!("ERR {}", EnrolError::UnknownToken));
    assert_eq!(admin(&format!("enroll-confirm {registered} yes {fp}"))[0], format!("ERR {}", EnrolError::UnknownToken));
    assert!(a.credential_list().is_empty());

    // Again, confirmed with the right fingerprint; then listed and revoked.
    let t = admin("enroll")[0].split(' ').nth(1).unwrap().to_string();
    let j: serde_json::Value =
        serde_json::from_str(admin(&format!("enroll-begin {t}"))[0].strip_prefix("BEGIN ").unwrap()).unwrap();
    let d = |k: &str| rootnod_passkey::b64url_decode(j[k].as_str().unwrap()).unwrap();
    let reg = on_enroll_page(&mut phone, |p| p.register(&d("challenge"), &d("user_id")));
    let body = json!({"nonce": j["nonce"], "client_data_json": b64url(&reg.client_data_json),
        "attestation_object": b64url(&reg.attestation_object)});
    let fp = admin(&format!("enroll-finish {body}"))[0].strip_prefix("FINGERPRINT ").unwrap().to_string();
    assert_eq!(admin(&format!("enroll-confirm {t} yes {fp}")), vec!["OK"]);
    assert_eq!(admin("credentials"), vec![format!("{fp}\t-7\tfalse\tactive"), "END".into()]);
    assert_eq!(admin(&format!("revoke {fp}")), vec!["OK"]);
    assert_eq!(admin("credentials")[0], format!("{fp}\t-7\tfalse\trevoked"));
    assert!(admin(&format!("enroll-begin {t}"))[0].starts_with("ERR "));
}

#[test]
fn a_revoked_key_cannot_come_back_under_a_new_credential_id() {
    let env = Env::new("rekey");
    let a = env.open();
    let mut first = SoftAuthenticator::es256(ORIGIN);
    let mut lost = SoftAuthenticator::es256(ORIGIN);
    enrol_first(&a, &mut first);
    let fp = enrol_more(&a, &mut lost, &mut first);
    a.revoke(&fp).unwrap();
    // The stolen key, re-registered with a fresh credential id and vouched for by the owner (who was fooled).
    lost.credential_id = vec![0xee; 16];
    let (_, b, reg) = register(&a, &mut lost);
    let v = vouch(&mut first, &b.nonce, &reg.attestation_object);
    assert_eq!(
        a.enrol_finish(&b.nonce, &reg.client_data_json, &reg.attestation_object, Some(resp(&v))),
        Err(EnrolError::Duplicate)
    );
}

#[test]
fn root_must_confirm_the_exact_fingerprint_and_the_voucher_must_still_count() {
    let env = Env::new("confirm");
    let a = env.open();
    // A wrong fingerprint pins nothing and spends the token.
    let mut first = SoftAuthenticator::es256(ORIGIN);
    let (token, b, reg) = register(&a, &mut first);
    let fp = a.enrol_finish(&b.nonce, &reg.client_data_json, &reg.attestation_object, None).unwrap();
    assert!(matches!(a.enrol_status(&token), Ok(EnrolStatus::Registered { vouched_by: None, .. })));
    assert_eq!(a.enrol_confirm(&token, Some("0000-0000-0000-0000")), Err(EnrolError::FingerprintMismatch));
    assert_eq!(a.enrol_confirm(&token, Some(&fp)), Err(EnrolError::UnknownToken));
    assert!(a.credential_list().is_empty());

    // Two "first" passkeys registered in parallel: only the first confirmation counts.
    let mut other = SoftAuthenticator::es256(ORIGIN);
    let (t1, b1, r1) = register(&a, &mut first);
    let (t2, b2, r2) = register(&a, &mut other);
    a.enrol_finish(&b1.nonce, &r1.client_data_json, &r1.attestation_object, None).unwrap();
    a.enrol_finish(&b2.nonce, &r2.client_data_json, &r2.attestation_object, None).unwrap();
    yes(&a, &t1).unwrap();
    assert_eq!(yes(&a, &t2), Err(EnrolError::VoucherGone));
    assert_eq!(a.credential_list().len(), 1);

    // The voucher is revoked before root confirms: refused.
    let mut key = SoftAuthenticator::es256(ORIGIN);
    let (t, b, reg) = register(&a, &mut key);
    let v = vouch(&mut first, &b.nonce, &reg.attestation_object);
    a.enrol_finish(&b.nonce, &reg.client_data_json, &reg.attestation_object, Some(resp(&v))).unwrap();
    let first_fp = a.credential_list()[0].fingerprint.clone();
    assert!(matches!(a.enrol_status(&t), Ok(EnrolStatus::Registered { vouched_by: Some(v), .. }) if v == first_fp));
    a.revoke(&first_fp).unwrap();
    assert_eq!(yes(&a, &t), Err(EnrolError::VoucherGone));
    assert!(login(&a, &mut key).is_err());
    assert!(env.events().iter().filter(|e| matches!(e, Event::EnrolmentRejected { .. })).count() >= 3);
    assert!(env.events().iter().any(|e| matches!(e, Event::EnrolmentBegun { .. })));
}

#[test]
fn a_journal_with_inconsistent_credential_records_is_refused() {
    for (name, bad) in [
        ("revoke-unknown", Event::CredentialRevoked { credential_id: "aa".into() }),
        ("counter-unknown", Event::CredentialCounter { credential_id: "aa".into(), sign_count: 3 }),
        ("bad-hex", Event::CredentialRevoked { credential_id: "zz".into() }),
    ] {
        let env = Env::new(name);
        drop(env.open());
        let (mut j, _) = Journal::open(&env.path).unwrap();
        j.append(1, bad).unwrap();
        drop(j);
        let cfg = cfg();
        assert!(Approver::open(cfg, &env.path, Vec::new(), Box::new(env.clock.clone()), [7; 16]).is_err(), "{name}");
    }
    // The same credential enrolled twice.
    let env = Env::new("double");
    let a = env.open();
    let mut phone = SoftAuthenticator::es256(ORIGIN);
    enrol_first(&a, &mut phone);
    drop(a);
    let enrolled = env.events().into_iter().find(|e| matches!(e, Event::CredentialEnrolled { .. })).unwrap();
    let (mut j, _) = Journal::open(&env.path).unwrap();
    j.append(1, enrolled).unwrap();
    drop(j);
    let cfg = cfg();
    assert!(Approver::open(cfg, &env.path, Vec::new(), Box::new(env.clock.clone()), [7; 16]).is_err());
}
