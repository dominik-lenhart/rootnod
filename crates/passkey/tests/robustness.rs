//! The parsers never panic on arbitrary input, and arbitrary input never verifies. These run on stable in every test
//! run; the coverage-guided fuzz targets in `fuzz/` go deeper.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use proptest::prelude::*;
use rootnod_passkey::soft_authenticator::SoftAuthenticator;
use rootnod_passkey::*;

const ORIGIN: &str = "https://rootnod.tail1234.ts.net";
const RP: RelyingParty<'static> = RelyingParty { id: "rootnod.tail1234.ts.net", origin: ORIGIN };

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2000))]

    #[test]
    fn cbor_decode_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
        let _ = cbor::decode(&bytes);
        let _ = cbor::decode_prefix(&bytes);
    }

    #[test]
    fn registration_never_panics_or_verifies(
        cd in proptest::collection::vec(any::<u8>(), 0..256),
        ao in proptest::collection::vec(any::<u8>(), 0..512),
    ) {
        prop_assert!(webauthn::verify_registration(RP, &[1; 32], &cd, &ao).is_err());
    }

    /// Random authenticator data and signatures with a valid clientDataJSON and a real pinned key never verify.
    #[test]
    fn random_assertions_never_verify(
        ad in proptest::collection::vec(any::<u8>(), 0..256),
        sig in proptest::collection::vec(any::<u8>(), 0..128),
    ) {
        let mut a = SoftAuthenticator::es256(ORIGIN);
        let reg = a.register(&[1; 32], &[9; 16]);
        let cred = webauthn::verify_registration(RP, &[1; 32], &reg.client_data_json, &reg.attestation_object).unwrap();
        let pinned = [PinnedCredential::from_registration(cred)];
        let ok = a.assert(&[2; 32]);
        let resp = AssertionResponse {
            credential_id: &ok.credential_id,
            client_data_json: &ok.client_data_json,
            authenticator_data: &ad,
            signature: &sig,
        };
        prop_assert!(verify_pinned(RP, &[2; 32], &pinned, resp).is_err());
    }

    /// Flipping any single bit of a valid assertion makes it fail.
    #[test]
    fn any_bit_flip_fails(field in 0usize..3, bit in 0usize..4096) {
        let mut a = SoftAuthenticator::es256(ORIGIN);
        let reg = a.register(&[1; 32], &[9; 16]);
        let cred = webauthn::verify_registration(RP, &[1; 32], &reg.client_data_json, &reg.attestation_object).unwrap();
        let pinned = [PinnedCredential::from_registration(cred)];
        let ok = a.assert(&[2; 32]);
        let (mut cd, mut ad, mut sig) = (ok.client_data_json.clone(), ok.authenticator_data.clone(), ok.signature.clone());
        let target = match field { 0 => &mut cd, 1 => &mut ad, _ => &mut sig };
        let bit = bit % (target.len() * 8);
        target[bit / 8] ^= 1 << (bit % 8);
        let resp = AssertionResponse { credential_id: &ok.credential_id, client_data_json: &cd, authenticator_data: &ad, signature: &sig };
        prop_assert!(verify_pinned(RP, &[2; 32], &pinned, resp).is_err());
    }
}
