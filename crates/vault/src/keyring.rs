//! The versioned key-encryption keys (KEKs), ported from Dove's `secrets.rs` `KeyRing`.
//!
//! One key per line: `<version> <64 hex digits>`. Blank lines and lines starting with `#` are ignored; a bare key on
//! the first line is version 1. The highest version is current: new and re-wrapped DEKs use it, older versions
//! only open what they wrapped. In production the file is a systemd credential (`LoadCredentialEncrypted=`), so it
//! is decrypted by systemd at service start and lives only in `$CREDENTIALS_DIRECTORY`, never in plain text on disk.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use crate::{VaultError, hex};

pub type Key32 = Zeroizing<[u8; 32]>;

/// The credential name the approver unit gets the KEK under (`ImportCredential=vault-kek`, see ADR-0012).
pub const CREDENTIAL: &str = "vault-kek";
const MAX_FILE: u64 = 64 * 1024;

pub struct KeyRing {
    keys: BTreeMap<u32, Key32>,
}

impl std::fmt::Debug for KeyRing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyRing").field("versions", &self.versions()).finish_non_exhaustive()
    }
}

/// Whether a key file's mode is acceptable: nothing for group or others, or, for a file owned by root:root, group
/// read only (systemd hands credentials out as 0400 or 0440 root:root).
pub fn key_mode_ok(mode: u32, uid: u32, gid: u32) -> bool {
    let mode = mode & 0o777;
    mode & 0o077 == 0 || (uid == 0 && gid == 0 && mode & 0o037 == 0)
}

impl KeyRing {
    /// One key as version 1 (tests and first setup).
    pub fn single(version: u32, key: [u8; 32]) -> Result<Self, VaultError> {
        if version == 0 {
            return Err(VaultError::BadKeyFile("version 0 is not allowed".into()));
        }
        Ok(Self { keys: BTreeMap::from([(version, Zeroizing::new(key))]) })
    }

    pub fn parse(text: &str) -> Result<Self, VaultError> {
        let bad = |why: &str| VaultError::BadKeyFile(why.into());
        let lines: Vec<&str> = text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).collect();
        let mut keys = BTreeMap::new();
        for (i, line) in lines.iter().enumerate() {
            let (version, key) = match line.split_once(char::is_whitespace) {
                Some((v, k)) => (v.parse::<u32>().map_err(|_| bad("bad key version"))?, k.trim()),
                // A first-setup file of one bare key stays valid once `keygen` appends version 2.
                None if i == 0 => (1, *line),
                None => return Err(bad("key line without a version")),
            };
            if version == 0 {
                return Err(bad("version 0 is not allowed"));
            }
            let key = hex::decode32(key).ok_or_else(|| bad("a key is not 64 hex digits"))?;
            if keys.insert(version, key).is_some() {
                return Err(bad("a version appears twice"));
            }
        }
        if keys.is_empty() {
            return Err(bad("no key"));
        }
        Ok(Self { keys })
    }

    /// Reads a key file after checking that it is a regular file (not a symlink) private to root.
    pub fn load(path: &Path) -> Result<Self, VaultError> {
        let io = |e: std::io::Error| VaultError::Io(format!("{}: {e}", path.display()));
        let flags = nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK;
        let mut f = File::options().read(true).custom_flags(flags).open(path).map_err(io)?;
        let meta = f.metadata().map_err(io)?;
        if !meta.is_file() {
            return Err(VaultError::BadKeyFile(format!("{} is not a regular file", path.display())));
        }
        if !key_mode_ok(meta.mode(), meta.uid(), meta.gid()) {
            return Err(VaultError::BadKeyFile(format!(
                "{} has mode {:o}; group and others may not read or write it",
                path.display(),
                meta.mode() & 0o777
            )));
        }
        if meta.len() > MAX_FILE {
            return Err(VaultError::BadKeyFile(format!("{} is too large", path.display())));
        }
        let mut raw = Zeroizing::new(Vec::new());
        f.read_to_end(&mut raw).map_err(io)?;
        let text = std::str::from_utf8(&raw).map_err(|_| VaultError::BadKeyFile("not UTF-8".into()))?;
        Self::parse(text)
    }

    /// The KEK systemd passes the service: `$CREDENTIALS_DIRECTORY/vault-kek`.
    pub fn from_credentials() -> Result<Self, VaultError> {
        let dir = std::env::var_os("CREDENTIALS_DIRECTORY")
            .ok_or_else(|| VaultError::BadKeyFile(format!("no systemd credentials (ImportCredential={CREDENTIAL})")))?;
        Self::load(&PathBuf::from(dir).join(CREDENTIAL))
    }

    pub fn versions(&self) -> Vec<u32> {
        self.keys.keys().copied().collect()
    }

    /// The highest version and its key. Every constructor refuses an empty ring, so this fails only if that changes.
    pub fn current(&self) -> Result<(u32, &[u8; 32]), VaultError> {
        self.keys.last_key_value().map(|(v, k)| (*v, &**k)).ok_or_else(|| VaultError::BadKeyFile("no key".into()))
    }

    pub fn get(&self, version: u32) -> Option<&[u8; 32]> {
        self.keys.get(&version).map(|k| &**k)
    }
}

/// A fresh key line for `version`, to append to the key file before it is re-encrypted with `systemd-creds`.
pub fn new_key_line(version: u32) -> Result<Zeroizing<String>, VaultError> {
    let key = crate::random_key()?;
    Ok(Zeroizing::new(format!("{version} {}\n", hex::encode(&key[..]).as_str())))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn parses_versions_and_refuses_bad_files() {
        let a = "11".repeat(32);
        let b = "22".repeat(32);
        let ring = KeyRing::parse(&format!("# kek\n1 {a}\n\n2 {b}\n")).unwrap();
        assert_eq!(ring.versions(), [1, 2]);
        assert_eq!(ring.current().unwrap().0, 2);
        assert_eq!(ring.get(1).unwrap(), &[0x11; 32]);
        assert_eq!(KeyRing::parse(&a).unwrap().versions(), [1]);
        for bad in
            ["", "# only a comment", &format!("1 {a}\n{b}"), &format!("0 {a}"), &format!("1 {a}\n1 {b}"), "1 abcd"]
        {
            assert!(KeyRing::parse(bad).is_err(), "{bad:?}");
        }
        // Debug shows the versions only.
        assert!(!format!("{ring:?}").contains("1111"));
    }

    #[test]
    fn new_key_lines_parse() {
        let mut text = new_key_line(1).unwrap().to_string();
        text.push_str(&new_key_line(2).unwrap());
        assert_eq!(KeyRing::parse(&text).unwrap().versions(), [1, 2]);
    }

    #[test]
    fn modes() {
        assert!(key_mode_ok(0o600, 1000, 1000) && key_mode_ok(0o400, 0, 0) && key_mode_ok(0o440, 0, 0));
        assert!(!key_mode_ok(0o440, 1000, 1000) && !key_mode_ok(0o644, 0, 0) && !key_mode_ok(0o460, 0, 0));
    }

    #[test]
    fn load_checks_the_file() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("k");
        std::fs::write(&p, "77".repeat(32)).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(KeyRing::load(&p), Err(VaultError::BadKeyFile(_))));
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(KeyRing::load(&p).unwrap().versions(), [1]);
        let link = dir.path().join("l");
        std::os::unix::fs::symlink(&p, &link).unwrap();
        assert!(KeyRing::load(&link).is_err(), "a symlink is not followed");
    }
}
