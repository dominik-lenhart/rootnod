//! The paper form of the KEK (P7-01): each key version as [`GROUPS`] groups of 4 bytes, written as 8 hex digits, a
//! `-` and 2 check digits (`3f9a12bc-4e`). The check digits are the first byte of SHA-256 over a domain tag, the
//! version, the group's position and its 4 bytes, so a typo, a swapped pair of groups or a group typed under the wrong
//! version is named by its position as it is typed (one in 256 slips through a group; restore then still checks the
//! whole key against the vault, and verify against the loaded key).
//!
//! [`fingerprint`] names a key in the journal (`recovery verified 1:<fingerprint>`) without a byte of it: 64 bits of
//! a domain-separated SHA-256 of a random 256-bit key.

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// Groups per 32-byte key.
pub const GROUPS: usize = 8;

fn check(version: u32, pos: usize, bytes: &[u8]) -> u8 {
    let mut h = Sha256::new();
    h.update(b"rootnod/v1/recovery-group\0");
    h.update(version.to_be_bytes());
    h.update([pos as u8]);
    h.update(bytes);
    h.finalize()[0]
}

/// The groups of one key, in order, each `xxxxxxxx-cc`. Position 1 is the first group.
pub fn encode(version: u32, key: &[u8; 32]) -> Zeroizing<Vec<String>> {
    let mut out = Zeroizing::new(Vec::with_capacity(GROUPS));
    for (i, g) in key.as_chunks::<4>().0.iter().enumerate() {
        let mut s = crate::hex::encode(g);
        s.push('-');
        s.push_str(&crate::hex::encode(&[check(version, i + 1, g)]));
        out.push(std::mem::take(&mut *s));
    }
    out
}

/// Why a typed group was refused. Neither variant carries what was typed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupError {
    /// Not 8 hex digits, an optional `-`, and 2 hex digits.
    Malformed,
    /// Well-formed, but the check digits do not match (a typo, or the group of another position or version).
    Check,
}

impl std::fmt::Display for GroupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            GroupError::Malformed => "is not 8 hex digits, a dash and 2 check digits",
            GroupError::Check => "does not match its check digits",
        })
    }
}

/// Parses group `pos` (1-based) of `version`. Case does not matter; the dash may be left out.
pub fn parse_group(version: u32, pos: usize, typed: &str) -> Result<Zeroizing<[u8; 4]>, GroupError> {
    let mut digits = Zeroizing::new(String::with_capacity(10));
    for (i, c) in typed.chars().enumerate() {
        match c {
            '-' if i == 8 => {}
            c if c.is_ascii_hexdigit() => digits.push(c),
            _ => return Err(GroupError::Malformed),
        }
    }
    if digits.len() != 10 {
        return Err(GroupError::Malformed);
    }
    let raw = crate::hex::decode(&digits).ok_or(GroupError::Malformed)?;
    let mut g = Zeroizing::new([0u8; 4]);
    g.copy_from_slice(&raw[..4]);
    if pos == 0 || pos > GROUPS || check(version, pos, &g[..]) != raw[4] {
        return Err(GroupError::Check);
    }
    Ok(g)
}

/// A name for a key that reveals none of it (16 hex digits).
pub fn fingerprint(version: u32, key: &[u8; 32]) -> String {
    let mut h = Sha256::new();
    h.update(b"rootnod/v1/kek-fingerprint\0");
    h.update(version.to_be_bytes());
    h.update(key);
    crate::hex::encode(&h.finalize()[..8]).to_string()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    const KEY: [u8; 32] = [
        0x3f, 0x9a, 0x12, 0xbc, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
        25, 26, 27, 28,
    ];

    #[test]
    fn groups_round_trip() {
        let groups = encode(1, &KEY);
        assert_eq!(groups.len(), GROUPS);
        assert!(groups[0].starts_with("3f9a12bc-"));
        let mut back = Vec::new();
        for (i, g) in groups.iter().enumerate() {
            back.extend_from_slice(&parse_group(1, i + 1, g).unwrap()[..]);
            // Case and the dash do not matter.
            parse_group(1, i + 1, &g.to_uppercase().replace('-', "")).unwrap();
        }
        assert_eq!(back, KEY);
    }

    #[test]
    fn a_wrong_group_is_refused_for_its_position() {
        let groups = encode(2, &KEY);
        // A typo in the data, a typo in the check digits, the right group at the wrong position or under another
        // version: each is refused.
        let mut typo = groups[2].clone();
        typo.replace_range(0..1, if typo.starts_with('0') { "1" } else { "0" });
        assert_eq!(parse_group(2, 3, &typo), Err(GroupError::Check));
        assert_eq!(parse_group(2, 4, &groups[2]), Err(GroupError::Check));
        assert_eq!(parse_group(1, 3, &groups[2]), Err(GroupError::Check));
        for bad in ["", "3f9a12bc", "3f9a12bc-4", "3f9a12bc-4e0", "3f9a-12bc4e", "zz9a12bc-4e", "3f9a12bc 4e"] {
            assert_eq!(parse_group(2, 1, bad), Err(GroupError::Malformed), "{bad:?}");
        }
        // The error says what is wrong, never what was typed.
        assert!(!GroupError::Check.to_string().contains(&groups[2][..8]));
    }

    #[test]
    fn fingerprints_hide_the_key() {
        let f = fingerprint(1, &KEY);
        assert_eq!(f.len(), 16);
        assert_ne!(f, fingerprint(2, &KEY));
        let hex = crate::hex::encode(&KEY);
        assert!(!hex.contains(&f) && !f.contains(&hex[..8]));
    }
}
