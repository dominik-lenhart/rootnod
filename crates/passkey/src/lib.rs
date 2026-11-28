//! WebAuthn assertion verification against pinned credentials (P1-02).
//!
//! The parsers and checks in [`cbor`] and [`webauthn`] are ported from Dove. This module adds what the approver needs
//! on top: a set of pinned credentials, looked up by credential id, where a revoked or unknown credential never
//! verifies (RT-06).
//!
//! Replay: synced passkeys report a signature counter of 0, so the counter cannot stop a replay. The approver does:
//! the challenge is the request digest D, which includes a fresh nonce, and a request is consumed exactly once.
#![forbid(unsafe_code)]

pub mod cbor;
pub mod webauthn;

#[cfg(any(test, feature = "testing"))]
pub mod soft_authenticator;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

pub use webauthn::{ALG_EDDSA, ALG_ES256, Asserted, Error, NewCredential, RelyingParty, StoredCredential};

/// base64url without padding, as browsers write the challenge into clientDataJSON.
pub fn b64url(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

/// Decodes base64url; trailing padding is tolerated.
pub fn b64url_decode(s: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(s.trim_end_matches('=')).ok()
}

/// Whether `key` is a usable device key (ADR-0014): an uncompressed SEC1 P-256 point on the curve, as WebCrypto
/// exports with `exportKey("raw")`.
pub fn valid_device_key(key: &[u8]) -> bool {
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, ParsedPublicKey};
    key.len() == 65 && key.first() == Some(&4) && ParsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, key).is_ok()
}

/// Verifies a device key's signature over `msg`: ECDSA P-256 with SHA-256, `r || s` (64 bytes), as WebCrypto's
/// `sign({name: "ECDSA", hash: "SHA-256"})` returns it.
pub fn verify_device_signature(key: &[u8], msg: &[u8], signature: &[u8]) -> bool {
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
    valid_device_key(key)
        && signature.len() == 64
        && UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, key).verify(msg, signature).is_ok()
}

/// A credential the owner enrolled, as the approver stores it (root-owned, outside the hub's reach).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedCredential {
    pub credential_id: Vec<u8>,
    pub alg: i64,
    pub public_key: Vec<u8>,
    pub sign_count: u32,
    pub backup_eligible: bool,
    pub revoked: bool,
}

impl PinnedCredential {
    pub fn from_registration(c: NewCredential) -> Self {
        Self {
            credential_id: c.credential_id,
            alg: c.alg,
            public_key: c.public_key,
            sign_count: c.sign_count,
            backup_eligible: c.backup_eligible,
            revoked: false,
        }
    }

    /// See [`fingerprint`].
    pub fn fingerprint(&self) -> String {
        fingerprint(self.alg, &self.public_key)
    }
}

/// 64 bits of `SHA-256("rootnod/v1/credential" || alg (i64 BE) || public key)` as `XXXX-XXXX-XXXX-XXXX`. The approver
/// returns it to the enrolling device and prints it on the root terminal, so the owner can check both show the same
/// key before root confirms the enrolment (THREAT_MODEL H-6).
pub fn fingerprint(alg: i64, public_key: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"rootnod/v1/credential");
    h.update(alg.to_be_bytes());
    h.update(public_key);
    let h: String = h.finalize()[..8].iter().map(|b| format!("{b:02X}")).collect();
    format!("{}-{}-{}-{}", &h[..4], &h[4..8], &h[8..12], &h[12..16])
}

/// The raw assertion the hub relays, untouched (`navigator.credentials.get` output).
#[derive(Debug, Clone, Copy)]
pub struct AssertionResponse<'a> {
    pub credential_id: &'a [u8],
    pub client_data_json: &'a [u8],
    pub authenticator_data: &'a [u8],
    pub signature: &'a [u8],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinnedError {
    /// No pinned credential has this id.
    UnknownCredential,
    /// The credential was revoked.
    Revoked,
    /// The pinned set holds the same credential id twice; refuse rather than guess.
    Ambiguous,
    /// The WebAuthn checks failed.
    Check(Error),
}

impl std::fmt::Display for PinnedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PinnedError::UnknownCredential => f.write_str("passkey check failed (unknown_credential)"),
            PinnedError::Revoked => f.write_str("passkey check failed (revoked)"),
            PinnedError::Ambiguous => f.write_str("passkey check failed (ambiguous_credential)"),
            PinnedError::Check(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for PinnedError {}

/// Verifies `resp` as an assertion over `challenge` (the request digest D) by one of the `pinned` credentials, with user
/// verification required. Returns the index of the credential that signed and the values to store back (the new
/// signature counter). The caller persists the counter before acting on the result.
pub fn verify_pinned(
    rp: RelyingParty<'_>,
    challenge: &[u8; 32],
    pinned: &[PinnedCredential],
    resp: AssertionResponse<'_>,
) -> Result<(usize, Asserted), PinnedError> {
    let mut matches = pinned.iter().enumerate().filter(|(_, c)| c.credential_id == resp.credential_id);
    let (index, cred) = matches.next().ok_or(PinnedError::UnknownCredential)?;
    if matches.next().is_some() {
        return Err(PinnedError::Ambiguous);
    }
    if cred.revoked {
        return Err(PinnedError::Revoked);
    }
    let stored = StoredCredential {
        alg: cred.alg,
        public_key: &cred.public_key,
        sign_count: cred.sign_count,
        backup_eligible: cred.backup_eligible,
    };
    let asserted = webauthn::verify_assertion(
        rp,
        challenge,
        stored,
        resp.client_data_json,
        resp.authenticator_data,
        resp.signature,
    )
    .map_err(PinnedError::Check)?;
    Ok((index, asserted))
}
