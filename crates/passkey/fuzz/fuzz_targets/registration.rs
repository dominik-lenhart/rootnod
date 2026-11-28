#![no_main]
//! clientDataJSON and the attestation object (authenticator data, COSE key) from arbitrary bytes. Nothing verifies.
use libfuzzer_sys::fuzz_target;
use rootnod_passkey::{RelyingParty, webauthn};

const RP: RelyingParty<'static> =
    RelyingParty { id: "rootnod.tail1234.ts.net", origin: "https://rootnod.tail1234.ts.net" };

fuzz_target!(|data: &[u8]| {
    let Some((&n, rest)) = data.split_first() else { return };
    let (cd, ao) = rest.split_at(usize::from(n).min(rest.len()));
    assert!(webauthn::verify_registration(RP, &[1; 32], cd, ao).is_err());
});
