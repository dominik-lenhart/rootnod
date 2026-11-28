//! RT-06 (BYPASS_CHECKLIST.md): an assertion with the wrong origin, the wrong rpId, UV=0, a credential that is not
//! pinned, a revoked credential, or a challenge for another request never verifies. Each case is signed correctly by
//! the software authenticator, so the refusal is the check under test and not a broken signature.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use rootnod_passkey::soft_authenticator::{Assertion, SoftAuthenticator};
use rootnod_passkey::*;

const ORIGIN: &str = "https://rootnod.tail1234.ts.net";
const RP: RelyingParty<'static> = RelyingParty { id: "rootnod.tail1234.ts.net", origin: ORIGIN };
const D: [u8; 32] = [0xd0; 32];

fn enrol(a: &mut SoftAuthenticator) -> PinnedCredential {
    let reg = a.register(&[1; 32], &[9; 16]);
    let cred = webauthn::verify_registration(RP, &[1; 32], &reg.client_data_json, &reg.attestation_object).unwrap();
    PinnedCredential::from_registration(cred)
}

fn resp(a: &Assertion) -> AssertionResponse<'_> {
    AssertionResponse {
        credential_id: &a.credential_id,
        client_data_json: &a.client_data_json,
        authenticator_data: &a.authenticator_data,
        signature: &a.signature,
    }
}

/// Two enrolled passkeys (the plan requires a second one), the owner's phone being `phone`.
fn setup() -> (SoftAuthenticator, Vec<PinnedCredential>) {
    let mut phone = SoftAuthenticator::es256(ORIGIN);
    let mut mac = SoftAuthenticator::ed25519(ORIGIN);
    let pinned = vec![enrol(&mut mac), enrol(&mut phone)];
    (phone, pinned)
}

#[test]
fn baseline_valid_assertion_verifies() {
    let (mut phone, pinned) = setup();
    let a = phone.assert(&D);
    let (idx, asserted) = verify_pinned(RP, &D, &pinned, resp(&a)).unwrap();
    assert_eq!(idx, 1);
    assert!(asserted.sign_count > pinned[1].sign_count);
}

#[test]
fn wrong_origin() {
    let (mut phone, pinned) = setup();
    phone.origin = "https://evil.tail1234.ts.net".into();
    let a = phone.assert(&D);
    assert_eq!(verify_pinned(RP, &D, &pinned, resp(&a)), Err(PinnedError::Check(Error::Origin)));
    // Same host, other port, or plain http.
    for origin in ["https://rootnod.tail1234.ts.net:8443", "http://rootnod.tail1234.ts.net"] {
        phone.origin = origin.into();
        let a = phone.assert(&D);
        assert_eq!(verify_pinned(RP, &D, &pinned, resp(&a)), Err(PinnedError::Check(Error::Origin)), "{origin}");
    }
}

#[test]
fn wrong_rp_id() {
    let (mut phone, pinned) = setup();
    // The registrable domain alone: ts.net is on the Public Suffix List, and rootnod pins the full host.
    for rp_id in ["tail1234.ts.net", "ts.net", "other.tail1234.ts.net"] {
        phone.rp_id = rp_id.into();
        let a = phone.assert(&D);
        assert_eq!(verify_pinned(RP, &D, &pinned, resp(&a)), Err(PinnedError::Check(Error::RpIdHash)), "{rp_id}");
    }
}

#[test]
fn user_verification_missing() {
    let (mut phone, pinned) = setup();
    phone.user_verified = false;
    let a = phone.assert(&D);
    assert_eq!(verify_pinned(RP, &D, &pinned, resp(&a)), Err(PinnedError::Check(Error::UserVerified)));
    phone.user_verified = true;
    phone.user_present = false;
    let a = phone.assert(&D);
    assert_eq!(verify_pinned(RP, &D, &pinned, resp(&a)), Err(PinnedError::Check(Error::UserPresent)));
}

#[test]
fn credential_not_pinned() {
    let (_phone, pinned) = setup();
    let mut stranger = SoftAuthenticator::es256(ORIGIN);
    let a = stranger.assert(&D);
    assert_eq!(verify_pinned(RP, &D, &pinned, resp(&a)), Err(PinnedError::UnknownCredential));
    // A stranger's signature presented under a pinned credential id: the pinned key does not verify it.
    let mut forged = a.clone();
    forged.credential_id = pinned[1].credential_id.clone();
    assert_eq!(verify_pinned(RP, &D, &pinned, resp(&forged)), Err(PinnedError::Check(Error::Signature)));
}

#[test]
fn revoked_credential() {
    let (mut phone, mut pinned) = setup();
    pinned[1].revoked = true;
    let a = phone.assert(&D);
    assert_eq!(verify_pinned(RP, &D, &pinned, resp(&a)), Err(PinnedError::Revoked));
}

#[test]
fn challenge_for_another_request() {
    let (mut phone, pinned) = setup();
    let other = [0xd1; 32];
    let a = phone.assert(&other);
    assert_eq!(verify_pinned(RP, &D, &pinned, resp(&a)), Err(PinnedError::Check(Error::Challenge)));
}

#[test]
fn duplicate_pinned_ids_are_refused() {
    let (mut phone, mut pinned) = setup();
    pinned.push(pinned[1].clone());
    let a = phone.assert(&D);
    assert_eq!(verify_pinned(RP, &D, &pinned, resp(&a)), Err(PinnedError::Ambiguous));
}

#[test]
fn counter_replay_is_refused_when_the_authenticator_counts() {
    let (mut phone, mut pinned) = setup();
    let a = phone.assert(&D);
    let (idx, asserted) = verify_pinned(RP, &D, &pinned, resp(&a)).unwrap();
    pinned[idx].sign_count = asserted.sign_count;
    assert_eq!(verify_pinned(RP, &D, &pinned, resp(&a)), Err(PinnedError::Check(Error::Counter)));
}

/// Synced passkeys always report 0, so the same assertion verifies twice here. Replay protection for those is the
/// approver's job (D carries a nonce and each request is consumed once); this test pins that assumption down.
#[test]
fn zero_counter_passkeys_rely_on_single_use_challenges() {
    let (mut phone, pinned) = setup();
    phone.counter_step = 0;
    let a = phone.assert(&D);
    assert!(verify_pinned(RP, &D, &pinned, resp(&a)).is_ok());
    assert!(verify_pinned(RP, &D, &pinned, resp(&a)).is_ok());
}

#[test]
fn wrong_ceremony_type() {
    let (mut phone, pinned) = setup();
    phone.type_override = Some("webauthn.create".into());
    let a = phone.assert(&D);
    assert_eq!(verify_pinned(RP, &D, &pinned, resp(&a)), Err(PinnedError::Check(Error::Type)));
}
