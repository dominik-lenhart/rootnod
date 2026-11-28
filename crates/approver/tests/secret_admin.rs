//! P3-03 acceptance on the approver side: a vault change from the phone counts only with a fresh owner assertion over
//! exactly that change (kind, name, policy and the value's digest), each step-up nonce works once and only briefly,
//! and nothing the hub can ask for ever carries a stored value.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use rootnod_approver::hub::HubServer;
use rootnod_approver::journal::{Event, Journal};
use rootnod_approver::state::*;
use rootnod_core::{SecretAdminOp, login_challenge, secret_admin_challenge};
use rootnod_passkey::soft_authenticator::{Assertion, SoftAuthenticator};
use rootnod_passkey::{AssertionResponse, PinnedCredential, RelyingParty, b64url, webauthn};
use rootnod_vault::{KeyRing, Store, VaultError};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const ORIGIN: &str = "https://rootnod.tail1234.ts.net";
const RP_ID: &str = "rootnod.tail1234.ts.net";
const OLD: &[u8] = b"ghp_OLD-stored-value";
const NEW: &[u8] = b"ghp_NEW-rotated-value";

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
    hub: HubServer,
}

fn resp(a: &Assertion) -> AssertionResponse<'_> {
    AssertionResponse {
        credential_id: &a.credential_id,
        client_data_json: &a.client_data_json,
        authenticator_data: &a.authenticator_data,
        signature: &a.signature,
    }
}

fn digest(v: &[u8]) -> [u8; 32] {
    Sha256::digest(v).into()
}

fn add(name: &str, policy: &str, value: &[u8]) -> PhoneChange {
    PhoneChange::Add { name: name.into(), policy: policy.parse().unwrap(), value: Zeroizing::new(value.to_vec()) }
}

fn rotate(name: &str, value: &[u8]) -> PhoneChange {
    PhoneChange::Rotate { name: name.into(), value: Zeroizing::new(value.to_vec()) }
}

impl Rig {
    fn new(name: &str) -> Self {
        let dir =
            PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("secret-admin-{name}-{}", std::process::id()));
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
            ..Config::default()
        };
        let clock = Manual(Arc::new(AtomicU64::new(1_800_000_000)));
        let ring = KeyRing::parse(&format!("1 {}\n", "42".repeat(32))).unwrap();
        let store = Store::open(&dir.join("vault"), ring).unwrap();
        store.put("github", OLD, 0).unwrap();
        let pinned = vec![PinnedCredential::from_registration(cred)];
        let a = Approver::open(cfg, &dir.join("journal"), pinned, Box::new(clock.clone()), [7; 16])
            .unwrap()
            .with_vault(Ok(store));
        let a = Arc::new(a);
        let hub = HubServer::new(a.clone(), 0);
        Rig { dir, clock, phone, a, hub }
    }

    /// A step-up signed over `signed`, submitted as `sent`.
    fn change_as(&mut self, signed: &SecretAdminOp<'_>, sent: &PhoneChange) -> Result<(), VaultOpError> {
        let nonce = self.a.step_up_begin().unwrap();
        let asr = self.phone.assert(&secret_admin_challenge(&nonce, signed));
        self.a.secret_change(&nonce, sent, resp(&asr))
    }

    fn value(&self, name: &str) -> Vec<u8> {
        self.a.release(name).unwrap().to_vec()
    }

    fn call(&self, req: Value) -> Value {
        let reply = self.hub.dispatch(&serde_json::to_vec(&req).unwrap());
        let text = reply.to_string();
        for v in [OLD, NEW] {
            let v = std::str::from_utf8(v).unwrap();
            assert!(!text.contains(v) && !text.contains(&b64url(v.as_bytes())), "a hub reply carries a value: {text}");
        }
        reply
    }

    fn events(&self) -> Vec<Event> {
        Journal::open(&self.dir.join("journal")).unwrap().1.into_iter().map(|r| r.event).collect()
    }
}

#[test]
fn each_change_needs_a_fresh_assertion_over_exactly_that_change() {
    let mut r = Rig::new("bound");
    let d_new = digest(NEW);

    // Add: the signed policy and value digest are what is stored; the name must be new.
    let token = b"tok-ADDED-value";
    let d_tok = digest(token);
    let op = SecretAdminOp::Add { name: "npm", policy: "ask", value_digest: &d_tok };
    r.change_as(&op, &add("npm", "ask", token)).unwrap();
    assert_eq!(r.value("npm"), token);
    assert_eq!(r.a.secrets().unwrap().iter().find(|s| s.name == "npm").unwrap().policy.to_string(), "ask");
    let op = SecretAdminOp::Add { name: "github", policy: "ask", value_digest: &d_new };
    assert!(matches!(r.change_as(&op, &add("github", "ask", NEW)), Err(VaultOpError::Vault(VaultError::Exists(_)))));
    assert_eq!(r.value("github"), OLD, "add never overwrites");

    // A relaying hub that swaps anything breaks the signature: the value, the name, the policy or the kind.
    let signed = SecretAdminOp::Rotate { name: "github", value_digest: &d_new };
    for sent in [
        rotate("github", b"ghp_SWAPPED"),
        rotate("npm", NEW),
        add("github2", "ask", NEW),
        PhoneChange::Delete { name: "github".into() },
    ] {
        assert!(matches!(r.change_as(&signed, &sent), Err(VaultOpError::StepUp(_))), "{sent:?}");
    }
    let signed = SecretAdminOp::Policy { name: "github", policy: "deny" };
    let sent = PhoneChange::Policy { name: "github".into(), policy: "allow".parse().unwrap() };
    assert!(matches!(r.change_as(&signed, &sent), Err(VaultOpError::StepUp(_))));
    assert_eq!(r.value("github"), OLD);

    // The real thing works: rotate, policy, delete.
    r.change_as(&SecretAdminOp::Rotate { name: "github", value_digest: &d_new }, &rotate("github", NEW)).unwrap();
    assert_eq!(r.value("github"), NEW);
    let sent = PhoneChange::Policy { name: "github".into(), policy: "deny".parse().unwrap() };
    r.change_as(&SecretAdminOp::Policy { name: "github", policy: "deny" }, &sent).unwrap();
    assert!(r.a.release("github").is_err(), "deny releases nothing");
    r.change_as(&SecretAdminOp::Delete { name: "npm" }, &PhoneChange::Delete { name: "npm".into() }).unwrap();
    assert!(r.a.secrets().unwrap().iter().all(|s| s.name != "npm"));
    // Rotating or deleting a name that is not there changes nothing.
    let d = digest(b"x");
    let gone = r.change_as(&SecretAdminOp::Rotate { name: "npm", value_digest: &d }, &rotate("npm", b"x"));
    assert!(gone.is_err());

    // From the phone a policy only gets stricter: a page the hub serves could make any tap sign a loosening.
    for p in ["allow", "ask+grant:60"] {
        let op = SecretAdminOp::Add { name: "loose", policy: p, value_digest: &d_tok };
        assert!(matches!(r.change_as(&op, &add("loose", p, token)), Err(VaultOpError::Refused(_))), "{p}");
    }
    assert!(r.a.secrets().unwrap().iter().all(|s| s.name != "loose"));
    r.a.secret_policy("github", "ask+grant:60".parse().unwrap(), "terminal").unwrap();
    for (p, ok) in [
        ("ask+grant:120", false),
        ("allow", false),
        ("ask+grant:30", true),
        ("ask", true),
        ("ask+grant:5", false),
        ("deny", true),
        ("ask", false),
    ] {
        let sent = PhoneChange::Policy { name: "github".into(), policy: p.parse().unwrap() };
        let got = r.change_as(&SecretAdminOp::Policy { name: "github", policy: p }, &sent);
        assert_eq!(got.is_ok(), ok, "{p}: {got:?}");
    }
    // A value with surrounding whitespace is refused by the approver too, not only by the page.
    let d_ws = digest(b"tok \n");
    assert!(matches!(
        r.change_as(&SecretAdminOp::Rotate { name: "github", value_digest: &d_ws }, &rotate("github", b"tok \n")),
        Err(VaultOpError::Refused(_))
    ));
    // Nothing prints a value.
    assert!(!format!("{:?}", rotate("github", NEW)).contains("NEW"));

    // Journaled by name and `via: phone`, never by value.
    let ev = r.events();
    assert!(ev.iter().any(|e| matches!(e, Event::SecretStored { name, via } if name == "npm" && via == "phone")));
    assert!(ev.iter().any(|e| matches!(e, Event::SecretDeleted { name, via } if name == "npm" && via == "phone")));
    let journal = std::fs::read(r.dir.join("journal")).unwrap();
    for v in [OLD, NEW, token.as_slice()] {
        assert!(!journal.windows(v.len()).any(|w| w == v), "a value reached the journal");
    }
}

#[test]
fn a_step_up_nonce_works_once_briefly_and_is_no_sign_in() {
    let mut r = Rig::new("nonce");
    let op = SecretAdminOp::Delete { name: "github" };
    let del = PhoneChange::Delete { name: "github".into() };

    // Spent by a failed attempt too: a wrong signature cannot be retried with the same nonce.
    let nonce = r.a.step_up_begin().unwrap();
    let wrong = r.phone.assert(&secret_admin_challenge(&nonce, &SecretAdminOp::Delete { name: "other" }));
    assert!(r.a.secret_change(&nonce, &del, resp(&wrong)).is_err());
    let right = r.phone.assert(&secret_admin_challenge(&nonce, &op));
    assert!(matches!(r.a.secret_change(&nonce, &del, resp(&right)), Err(VaultOpError::StepUp(ApproveError::NotFound))));

    // Expired.
    let nonce = r.a.step_up_begin().unwrap();
    let asr = r.phone.assert(&secret_admin_challenge(&nonce, &op));
    r.clock.0.fetch_add(STEP_UP_TTL_SECS + 1, Ordering::SeqCst);
    assert!(matches!(r.a.secret_change(&nonce, &del, resp(&asr)), Err(VaultOpError::StepUp(ApproveError::Expired))));

    // A sign-in nonce is not a step-up nonce, and a sign-in assertion is not a step-up.
    let login = r.a.login_begin().unwrap();
    let asr = r.phone.assert(&secret_admin_challenge(&login, &op));
    assert!(matches!(r.a.secret_change(&login, &del, resp(&asr)), Err(VaultOpError::StepUp(ApproveError::NotFound))));
    let nonce = r.a.step_up_begin().unwrap();
    let asr = r.phone.assert(&login_challenge(&nonce));
    assert!(matches!(r.a.secret_change(&nonce, &del, resp(&asr)), Err(VaultOpError::StepUp(_))));

    // A bad name or value is refused before a nonce is spent.
    let nonce = r.a.step_up_begin().unwrap();
    assert!(r.a.secret_change(&nonce, &rotate("Bad Name", b"x"), resp(&asr)).is_err());
    assert!(r.a.secret_change(&nonce, &rotate("github", &[b'x'; MAX_PHONE_VALUE + 1]), resp(&asr)).is_err());
    assert!(r.a.secret_change(&nonce, &rotate("github", b""), resp(&asr)).is_err());
    let asr = r.phone.assert(&secret_admin_challenge(&nonce, &op));
    r.a.secret_change(&nonce, &del, resp(&asr)).unwrap();
    assert!(r.a.secrets().unwrap().is_empty());
}

#[test]
fn the_hub_lists_names_and_the_access_log_never_a_value() {
    let mut r = Rig::new("hub");
    let list = r.call(json!({"v":1,"op":"secrets"}));
    assert_eq!(list["vault"], true);
    assert_eq!(list["secrets"][0]["name"], "github");
    assert_eq!(list["secrets"][0]["policy"], "ask");

    // A change through the hub socket, as the PWA sends it.
    let nonce = r.call(json!({"v":1,"op":"step_up_begin"}))["nonce"].as_str().unwrap().to_string();
    let n: [u8; 32] = rootnod_passkey::b64url_decode(&nonce).unwrap().try_into().unwrap();
    let d = digest(NEW);
    let asr = r.phone.assert(&secret_admin_challenge(&n, &SecretAdminOp::Rotate { name: "github", value_digest: &d }));
    let assertion = json!({
        "credential_id": b64url(&asr.credential_id), "client_data_json": b64url(&asr.client_data_json),
        "authenticator_data": b64url(&asr.authenticator_data), "signature": b64url(&asr.signature),
    });
    // (The value is in the request, never in a reply; `call` checks replies only.)
    let reply = r.hub.dispatch(
        json!({"v":1,"op":"secret_change","nonce":nonce,"change":{"kind":"rotate","name":"github","value":b64url(NEW)},"assertion":assertion})
            .to_string()
            .as_bytes(),
    );
    assert_eq!(reply["ok"], true, "{reply}");
    assert_eq!(r.value("github"), NEW);

    // A policy only in its canonical form (that is what the phone signed).
    let reply = r.call(json!({"v":1,"op":"secret_change","nonce":nonce,"change":{"kind":"policy","name":"github","policy":"ask+grant"},"assertion":assertion}));
    assert_eq!(reply["error"], "policy not in canonical form");

    r.a.secret_policy("github", "allow".parse().unwrap(), "terminal").unwrap();
    let log = r.call(json!({"v":1,"op":"secret_log","name":"github","before":null}));
    let kinds: Vec<&str> = log["items"].as_array().unwrap().iter().map(|i| i["kind"].as_str().unwrap()).collect();
    assert_eq!(kinds, ["policy", "stored"]);
    assert_eq!((log["items"][0]["detail"].as_str(), log["items"][1]["via"].as_str()), (Some("allow"), Some("phone")));
    assert!(r.call(json!({"v":1,"op":"secret_log","name":"../x","before":null}))["ok"] == false);

    // A vault that is off lists nothing and says so.
    let off = Approver::open(Config::default(), &r.dir.join("journal2"), vec![], Box::new(r.clock.clone()), [7; 16]);
    let off = HubServer::new(Arc::new(off.unwrap()), 0);
    let reply = off.dispatch(br#"{"v":1,"op":"secrets"}"#);
    assert_eq!((reply["vault"].as_bool(), reply["secrets"].as_array().map(Vec::len)), (Some(false), Some(0)));
}
