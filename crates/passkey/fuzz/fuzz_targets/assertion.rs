#![no_main]
//! A real pinned credential and arbitrary clientDataJSON, authenticator data and signature. Nothing verifies.
use libfuzzer_sys::fuzz_target;
use rootnod_passkey::soft_authenticator::SoftAuthenticator;
use rootnod_passkey::{AssertionResponse, PinnedCredential, RelyingParty, verify_pinned, webauthn};
use std::sync::OnceLock;

const ORIGIN: &str = "https://rootnod.tail1234.ts.net";
const RP: RelyingParty<'static> = RelyingParty { id: "rootnod.tail1234.ts.net", origin: ORIGIN };

fn pinned() -> &'static [PinnedCredential] {
    static P: OnceLock<Vec<PinnedCredential>> = OnceLock::new();
    P.get_or_init(|| {
        let mut a = SoftAuthenticator::es256(ORIGIN);
        let reg = a.register(&[1; 32], &[9; 16]);
        let cred = webauthn::verify_registration(RP, &[1; 32], &reg.client_data_json, &reg.attestation_object)
            .expect("registration");
        vec![PinnedCredential::from_registration(cred)]
    })
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 2 {
        return;
    }
    let (a, b) = (usize::from(data[0]), usize::from(data[1]));
    let rest = &data[2..];
    let a = a.min(rest.len());
    let (cd, rest) = rest.split_at(a);
    let b = b.min(rest.len());
    let (ad, sig) = rest.split_at(b);
    let p = pinned();
    let resp = AssertionResponse {
        credential_id: &p[0].credential_id,
        client_data_json: cd,
        authenticator_data: ad,
        signature: sig,
    };
    assert!(verify_pinned(RP, &[2; 32], p, resp).is_err());
});
