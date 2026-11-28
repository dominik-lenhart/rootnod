//! Envelope-encrypted secret store (P3-01, ADR-0012), ported from Dove's `vault.rs`.
//!
//! Each secret has its own random 256-bit DEK; its value is encrypted with the DEK, and the DEK is wrapped by the
//! current version of the KEK ([`KeyRing`]). Both use XChaCha20-Poly1305 with a fresh random 192-bit nonce. The
//! associated data binds each ciphertext to its secret's name and record type, and the wrapped DEK also to the KEK
//! version, so a ciphertext moved to another record, a value opened as a DEK, or a DEK claimed for another key version
//! never decrypts.
//!
//! The store is one directory (`/var/lib/rootnod/vault`, root, 0700) with one file per secret, `<name>.sealed`,
//! written atomically (temporary file, fsync, rename, fsync of the directory). Rotating the KEK re-wraps every DEK
//! under the current version and leaves the value ciphertexts alone; the old version can be dropped from the key file
//! once [`Store::versions_in_use`] no longer lists it.
//!
//! Values are returned in [`Zeroizing`] buffers and never appear in errors or `Debug` output. At-rest encryption
//! protects backups, disk images and stray copies; it does not protect against root on the running host.
//!
//! Limits, by design: rotation keeps each DEK, so it retires a key that is merely old, not one that leaked (anyone
//! with the old KEK and an old copy of a record still has its DEK): after a suspected leak, set every value again. A
//! restored older record of the same name still opens (there is no freshness), and the timestamps are not
//! authenticated.
#![forbid(unsafe_code)]

mod keyring;
pub mod recovery;
pub mod routes;

use std::fs::File;
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use chacha20poly1305::XChaCha20Poly1305;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
pub use keyring::{CREDENTIAL, Key32, KeyRing, key_mode_ok, new_key_line};
pub use routes::{GithubApp, ProxyRoute};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub const DEFAULT_DIR: &str = "/var/lib/rootnod/vault";
/// The largest value the vault holds (tokens and keys, not files).
pub const MAX_VALUE: usize = 64 * 1024;
const NONCE_LEN: usize = 24;
const SUFFIX: &str = ".sealed";
const FORMAT: u32 = 1;
const MAX_RECORD: u64 = 4 * MAX_VALUE as u64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaultError {
    /// A name outside [`valid_name`].
    BadName,
    /// A description longer than [`MAX_DESCRIPTION`] or with control characters.
    BadDescription,
    /// Empty or larger than [`MAX_VALUE`].
    BadValue,
    NotFound(String),
    /// `put_new` of a name that is taken.
    Exists(String),
    /// The record was written under a KEK version the key file no longer holds.
    KekMissing {
        name: String,
        version: u32,
    },
    /// Authentication failed: the record was tampered with, moved, or sealed under another key.
    Decrypt(String),
    /// The record file is not a well-formed sealed record.
    Corrupt(String),
    BadKeyFile(String),
    /// The store directory is not a private directory of this user.
    Unsafe(String),
    Io(String),
    Random,
}

impl std::fmt::Display for VaultError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadName => {
                write!(
                    f,
                    "a secret name is [group/]name, at most 64 bytes; each part is a-z, 0-9, '.', '_' and '-', \
                     starting with a-z or 0-9"
                )
            }
            Self::BadDescription => {
                write!(f, "a description is at most {MAX_DESCRIPTION} characters on one line, without tabs")
            }
            Self::BadValue => write!(f, "a secret value is 1 byte to {} KiB", MAX_VALUE / 1024),
            Self::NotFound(n) => write!(f, "no secret named {n}"),
            Self::Exists(n) => write!(f, "{n} already exists; rotate it instead"),
            Self::KekMissing { name, version } => {
                write!(f, "secret {name} is wrapped by key version {version}, which the key file does not hold")
            }
            Self::Decrypt(n) => write!(f, "secret {n} does not decrypt (tampered with, moved, or another key)"),
            Self::Corrupt(n) => write!(f, "secret {n}: the record is damaged"),
            Self::BadKeyFile(why) => write!(f, "vault key: {why}"),
            Self::Unsafe(why) => write!(f, "vault directory: {why}"),
            Self::Io(why) => write!(f, "vault: {why}"),
            Self::Random => write!(f, "the OS random number generator is unavailable"),
        }
    }
}

impl std::error::Error for VaultError {}

fn random<const N: usize>() -> Result<[u8; N], VaultError> {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).map_err(|_| VaultError::Random)?;
    Ok(b)
}

/// A random 256-bit key, generated in place in a buffer that is wiped when dropped (never copied out by value).
fn random_key() -> Result<Key32, VaultError> {
    let mut k = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut k[..]).map_err(|_| VaultError::Random)?;
    Ok(k)
}

/// A secret name: `[group/]name`, at most 64 bytes, at most one `/`. Each part starts with `a-z` or `0-9` and holds
/// only `a-z 0-9 . _ -`. The group (the part before the `/`) is the project a secret belongs to (`shop/crm-admin`);
/// it groups the list and the phone's panel and means nothing else. Mirrored by `rootnod_core::secret_args`.
pub fn valid_name(name: &str) -> bool {
    let part = |p: &[u8]| {
        !p.is_empty()
            && (p[0].is_ascii_lowercase() || p[0].is_ascii_digit())
            && p.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"._-".contains(c))
    };
    let b = name.as_bytes();
    (1..=64).contains(&b.len()) && {
        let mut parts = b.split(|c| *c == b'/');
        let first = parts.next().unwrap_or_default();
        match (parts.next(), parts.next()) {
            (None, _) => part(first),
            (Some(second), None) => part(first) && part(second),
            _ => false,
        }
    }
}

/// The group of a secret name (`shop` for `shop/crm-admin`), or `""` for a name without one.
pub fn group(name: &str) -> &str {
    name.split_once('/').map_or("", |(g, _)| g)
}

/// The longest description of a secret, in characters.
pub const MAX_DESCRIPTION: usize = 200;

/// A description: one line of at most [`MAX_DESCRIPTION`] characters, no control characters (tabs included: lists
/// are tab-separated), not starting or ending with whitespace. Empty is allowed (no description).
pub fn valid_description(d: &str) -> bool {
    d.chars().count() <= MAX_DESCRIPTION && !d.chars().any(char::is_control) && d.trim() == d
}

fn aad(kind: &str, name: &str, version: Option<u32>) -> Vec<u8> {
    match version {
        Some(v) => format!("rootnod/vault/v{FORMAT}|{kind}|{name}|kek:{v}"),
        None => format!("rootnod/vault/v{FORMAT}|{kind}|{name}"),
    }
    .into_bytes()
}

/// `nonce || ciphertext`.
fn seal(key: &[u8; 32], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, VaultError> {
    let nonce = random::<NONCE_LEN>()?;
    let ct = XChaCha20Poly1305::new(key.into())
        .encrypt((&nonce).into(), Payload { msg: plaintext, aad })
        .map_err(|_| VaultError::Io("encryption failed".into()))?;
    let mut out = nonce.to_vec();
    out.extend_from_slice(&ct);
    Ok(out)
}

fn open(key: &[u8; 32], aad: &[u8], sealed: &[u8], name: &str) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let (nonce, ct) = sealed.split_at_checked(NONCE_LEN).ok_or_else(|| VaultError::Corrupt(name.into()))?;
    let nonce: [u8; NONCE_LEN] = nonce.try_into().map_err(|_| VaultError::Corrupt(name.into()))?;
    XChaCha20Poly1305::new(key.into())
        .decrypt((&nonce).into(), Payload { msg: ct, aad })
        .map(Zeroizing::new)
        .map_err(|_| VaultError::Decrypt(name.into()))
}

/// One sealed secret as stored. Holds ciphertext only; safe to log, but there is no reason to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sealed {
    pub v: u32,
    pub name: String,
    /// The KEK version that wraps `dek`.
    pub kek: u32,
    /// The wrapped DEK, hex `nonce || ciphertext`.
    pub dek: String,
    /// The value under the DEK, hex `nonce || ciphertext`.
    pub value: String,
    pub created_at: u64,
    pub updated_at: u64,
    /// Who may have the value (P3-02). Not authenticated: the directory is root's, like the policy file.
    #[serde(default)]
    pub policy: SecretPolicy,
    /// What the secret is for, shown to agents in `rootnod secret list` and on the phone. Not authenticated, like
    /// the policy. Left out of the record when empty, so a record without one reads as before.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    /// Marked by the owner as a helper secret: with policy `allow`, `rootnod helper` may print it to a program that
    /// reads it through a pipe (a git credential helper, an MCP header helper) without a tap. Not authenticated, like
    /// the policy. Left out when false, so a record without it reads as before (an older approver refuses a record
    /// that has it: fail closed).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub helper: bool,
    /// The upstream `rootnod-proxy` sends the value to (P7-07, ADR-0015). Set only at root's terminal; left out when
    /// unset (an older approver refuses a record that has it: fail closed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<ProxyRoute>,
    /// The value is a GitHub App's private key that mints tokens into another record (P7-08). Such a record is never
    /// released, whatever its policy. Left out when unset, like `proxy`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub github_app: Option<GithubApp>,
    /// When the value stops being valid (a minted installation token), seconds since the epoch: it is not released
    /// from then on. Left out when unset, like `proxy`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
}

/// The longest grant a secret's policy can allow, in minutes (12 hours).
pub const MAX_GRANT_MINUTES: u32 = 720;

/// Who may have a secret's value (ADR-0012).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SecretPolicy {
    /// Every release needs the owner's approval.
    #[default]
    Ask,
    /// As `Ask`, and an approval may cover the same secret for the same agent session for up to `minutes`.
    AskGrant {
        minutes: u32,
    },
    /// No prompt; still journaled. For low-value tokens only.
    Allow,
    Deny,
}

impl std::fmt::Display for SecretPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ask => f.write_str("ask"),
            Self::AskGrant { minutes } => write!(f, "ask+grant:{minutes}"),
            Self::Allow => f.write_str("allow"),
            Self::Deny => f.write_str("deny"),
        }
    }
}

impl std::str::FromStr for SecretPolicy {
    type Err = String;

    /// `ask`, `ask+grant` (60 minutes), `ask+grant:<minutes>` (1 to [`MAX_GRANT_MINUTES`]), `allow` or `deny`.
    fn from_str(s: &str) -> Result<Self, String> {
        let bad = || format!("a policy is ask, ask+grant[:<1-{MAX_GRANT_MINUTES} minutes>], allow or deny");
        match s {
            "ask" => Ok(Self::Ask),
            "ask+grant" => Ok(Self::AskGrant { minutes: 60 }),
            "allow" => Ok(Self::Allow),
            "deny" => Ok(Self::Deny),
            _ => {
                let m = s.strip_prefix("ask+grant:").ok_or_else(bad)?;
                if m.starts_with('0') || !m.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(bad());
                }
                match m.parse::<u32>() {
                    Ok(minutes) if (1..=MAX_GRANT_MINUTES).contains(&minutes) => Ok(Self::AskGrant { minutes }),
                    _ => Err(bad()),
                }
            }
        }
    }
}

impl Serialize for SecretPolicy {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for SecretPolicy {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        String::deserialize(d)?.parse().map_err(serde::de::Error::custom)
    }
}

/// The crypto, without storage.
pub struct Vault {
    keys: KeyRing,
}

impl std::fmt::Debug for Vault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Vault").field("keys", &self.keys).finish()
    }
}

impl Vault {
    pub fn new(keys: KeyRing) -> Self {
        Self { keys }
    }

    pub fn keys(&self) -> &KeyRing {
        &self.keys
    }

    /// Seals `value` for `name` under a fresh DEK and the current KEK.
    pub fn seal(&self, name: &str, value: &[u8], now: u64) -> Result<Sealed, VaultError> {
        if !valid_name(name) {
            return Err(VaultError::BadName);
        }
        if value.is_empty() || value.len() > MAX_VALUE {
            return Err(VaultError::BadValue);
        }
        let dek = random_key()?;
        let sealed_value = seal(&dek, &aad("value", name, None), value)?;
        let (kek, dek_wrapped) = self.wrap(name, &dek)?;
        Ok(Sealed {
            v: FORMAT,
            name: name.into(),
            kek,
            dek: hex::encode(&dek_wrapped).to_string(),
            value: hex::encode(&sealed_value).to_string(),
            created_at: now,
            updated_at: now,
            policy: SecretPolicy::Ask,
            description: String::new(),
            helper: false,
            proxy: None,
            github_app: None,
            expires_at: None,
        })
    }

    fn wrap(&self, name: &str, dek: &[u8; 32]) -> Result<(u32, Vec<u8>), VaultError> {
        let (v, kek) = self.keys.current()?;
        Ok((v, seal(kek, &aad("dek", name, Some(v)), dek)?))
    }

    fn unwrap_dek(&self, name: &str, s: &Sealed) -> Result<Key32, VaultError> {
        if s.v != FORMAT || s.name != name {
            return Err(VaultError::Decrypt(name.into()));
        }
        let kek = self.keys.get(s.kek).ok_or_else(|| VaultError::KekMissing { name: name.into(), version: s.kek })?;
        let wrapped = hex::decode(&s.dek).ok_or_else(|| VaultError::Corrupt(name.into()))?;
        let dek = open(kek, &aad("dek", name, Some(s.kek)), &wrapped, name)?;
        if dek.len() != 32 {
            return Err(VaultError::Corrupt(name.into()));
        }
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(&dek);
        Ok(out)
    }

    /// The value of `s`, which must be the record of `name`.
    pub fn open(&self, name: &str, s: &Sealed) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        let dek = self.unwrap_dek(name, s)?;
        let value = hex::decode(&s.value).ok_or_else(|| VaultError::Corrupt(name.into()))?;
        open(&dek, &aad("value", name, None), &value, name)
    }

    /// `s` with its DEK re-wrapped under the current KEK; the value ciphertext is unchanged.
    pub fn rewrap(&self, name: &str, s: &Sealed) -> Result<Sealed, VaultError> {
        let dek = self.unwrap_dek(name, s)?;
        let (kek, wrapped) = self.wrap(name, &dek)?;
        Ok(Sealed { kek, dek: hex::encode(&wrapped).to_string(), ..s.clone() })
    }
}

/// The on-disk store: one sealed record per file in a directory private to its owner.
pub struct Store {
    dir: PathBuf,
    vault: Vault,
}

impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Store").field("dir", &self.dir).field("vault", &self.vault).finish()
    }
}

/// What [`Store::rotate`] did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Rotation {
    pub rewrapped: usize,
    pub current: usize,
}

impl Store {
    /// Opens (creating it 0700 if missing) the store at `dir`. The directory must not be a symlink, must belong to
    /// this process's user, and may not be accessible to group or others.
    pub fn open(dir: &Path, keys: KeyRing) -> Result<Self, VaultError> {
        match std::fs::symlink_metadata(dir) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir).map_err(io(dir))?;
            }
            Err(e) => return Err(io(dir)(e)),
            Ok(_) => {}
        }
        let meta = std::fs::symlink_metadata(dir).map_err(io(dir))?;
        let euid = nix::unistd::geteuid().as_raw();
        if !meta.is_dir() {
            return Err(VaultError::Unsafe(format!("{} is not a directory", dir.display())));
        }
        if meta.uid() != euid {
            return Err(VaultError::Unsafe(format!("{} belongs to uid {}, not {euid}", dir.display(), meta.uid())));
        }
        if meta.mode() & 0o077 != 0 {
            return Err(VaultError::Unsafe(format!(
                "{} has mode {:o}; it must be 0700",
                dir.display(),
                meta.mode() & 0o777
            )));
        }
        Ok(Self { dir: dir.into(), vault: Vault::new(keys) })
    }

    pub fn vault(&self) -> &Vault {
        &self.vault
    }

    fn path(&self, name: &str) -> Result<PathBuf, VaultError> {
        if !valid_name(name) {
            return Err(VaultError::BadName);
        }
        // `/` cannot be in a file name; `+` cannot be in a secret name, so the mapping is one to one.
        Ok(self.dir.join(format!("{}{SUFFIX}", name.replace('/', "+"))))
    }

    /// The names of the stored secrets, sorted. Never their values.
    pub fn list(&self) -> Result<Vec<String>, VaultError> {
        let mut names = Vec::new();
        for e in std::fs::read_dir(&self.dir).map_err(io(&self.dir))? {
            let e = e.map_err(io(&self.dir))?;
            let file = e.file_name();
            let Some(name) = file.to_str().and_then(|f| f.strip_suffix(SUFFIX)) else { continue };
            let name = name.replace('+', "/");
            if valid_name(&name) {
                names.push(name);
            }
        }
        names.sort();
        Ok(names)
    }

    pub fn exists(&self, name: &str) -> Result<bool, VaultError> {
        Ok(std::fs::symlink_metadata(self.path(name)?).is_ok())
    }

    /// Reads the record of `name` without decrypting it.
    pub fn record(&self, name: &str) -> Result<Sealed, VaultError> {
        let path = self.path(name)?;
        // O_NONBLOCK: a FIFO in place of a record must not hang the open (the regular-file check below refuses it).
        let flags = nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK;
        let mut f = match File::options().read(true).custom_flags(flags).open(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(VaultError::NotFound(name.into())),
            Err(e) => return Err(io(&path)(e)),
        };
        let meta = f.metadata().map_err(io(&path))?;
        if !meta.is_file() || meta.len() > MAX_RECORD {
            return Err(VaultError::Corrupt(name.into()));
        }
        let mut text = String::new();
        f.read_to_string(&mut text).map_err(|_| VaultError::Corrupt(name.into()))?;
        let s: Sealed = serde_json::from_str(&text).map_err(|_| VaultError::Corrupt(name.into()))?;
        if s.name != name {
            return Err(VaultError::Decrypt(name.into()));
        }
        Ok(s)
    }

    /// The value of `name`.
    pub fn get(&self, name: &str) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        let s = self.record(name)?;
        self.vault.open(name, &s)
    }

    /// Stores `value` as `name` under a fresh DEK. A replaced secret keeps its creation time and its policy; a new one
    /// gets `ask`.
    pub fn put(&self, name: &str, value: &[u8], now: u64) -> Result<(), VaultError> {
        let mut s = self.vault.seal(name, value, now)?;
        match self.record(name) {
            Ok(old) => {
                s.created_at = old.created_at;
                s.policy = old.policy;
                s.description = old.description;
                s.helper = old.helper;
                s.proxy = old.proxy;
                s.github_app = old.github_app;
            }
            Err(VaultError::NotFound(_)) => {}
            // A damaged or foreign record is replaced; the new value is what the owner asked for.
            Err(VaultError::Corrupt(_) | VaultError::Decrypt(_)) => {}
            Err(e) => return Err(e),
        }
        self.write(&s)
    }

    /// Stores a new secret with its policy in one record (one write), so it never exists under another policy.
    /// Refuses a name that exists.
    pub fn put_new(&self, name: &str, value: &[u8], policy: SecretPolicy, now: u64) -> Result<(), VaultError> {
        if self.exists(name)? {
            return Err(VaultError::Exists(name.into()));
        }
        let s = self.vault.seal(name, value, now)?;
        self.write(&Sealed { policy, ..s })
    }

    /// As [`Self::put_new`], with a description.
    pub fn put_new_described(
        &self,
        name: &str,
        value: &[u8],
        policy: SecretPolicy,
        description: &str,
        now: u64,
    ) -> Result<(), VaultError> {
        if !valid_description(description) {
            return Err(VaultError::BadDescription);
        }
        if self.exists(name)? {
            return Err(VaultError::Exists(name.into()));
        }
        let s = self.vault.seal(name, value, now)?;
        self.write(&Sealed { policy, description: description.into(), ..s })
    }

    /// Sets the description of an existing secret; the value and the policy are untouched.
    pub fn set_description(&self, name: &str, description: &str, now: u64) -> Result<(), VaultError> {
        if !valid_description(description) {
            return Err(VaultError::BadDescription);
        }
        let s = self.record(name)?;
        self.write(&Sealed { description: description.into(), updated_at: now, ..s })
    }

    /// Marks or unmarks an existing secret as a helper secret; the value is untouched.
    pub fn set_helper(&self, name: &str, helper: bool, now: u64) -> Result<(), VaultError> {
        let s = self.record(name)?;
        self.write(&Sealed { helper, updated_at: now, ..s })
    }

    /// Binds an existing secret to a proxy route, or unbinds it (`None`); the value is untouched.
    pub fn set_proxy(&self, name: &str, proxy: Option<ProxyRoute>, now: u64) -> Result<(), VaultError> {
        let s = self.record(name)?;
        self.write(&Sealed { proxy, updated_at: now, ..s })
    }

    /// Marks an existing secret as a GitHub App key, or not (`None`); the value is untouched.
    pub fn set_github_app(&self, name: &str, app: Option<GithubApp>, now: u64) -> Result<(), VaultError> {
        let s = self.record(name)?;
        self.write(&Sealed { github_app: app, updated_at: now, ..s })
    }

    /// Stores a value that stops being valid at `expires_at` (a minted token) under a fresh DEK. A replaced secret
    /// keeps everything but the value and the expiry; a new one gets `policy_if_new`.
    pub fn put_expiring(
        &self,
        name: &str,
        value: &[u8],
        expires_at: u64,
        policy_if_new: SecretPolicy,
        now: u64,
    ) -> Result<(), VaultError> {
        let s = self.vault.seal(name, value, now)?;
        let s = match self.record(name) {
            Ok(old) => Sealed { dek: s.dek, value: s.value, kek: s.kek, updated_at: now, ..old },
            Err(VaultError::NotFound(_)) => Sealed { policy: policy_if_new, ..s },
            Err(e) => return Err(e),
        };
        self.write(&Sealed { expires_at: Some(expires_at), ..s })
    }

    /// Sets the policy of an existing secret; the value is untouched.
    pub fn set_policy(&self, name: &str, policy: SecretPolicy, now: u64) -> Result<(), VaultError> {
        let s = self.record(name)?;
        self.write(&Sealed { policy, updated_at: now, ..s })
    }

    /// Renames `old` to `new` (P8-02): the value is sealed again under `new` (its ciphertext is bound to the name),
    /// everything else of the record is kept (creation time, policy, description, helper mark, proxy route, App
    /// binding, expiry). Refuses an existing `new`. The new record is written before the old one is removed, so a
    /// crash in between leaves both (the same value twice), never neither.
    pub fn rename(&self, old: &str, new: &str, now: u64) -> Result<(), VaultError> {
        if !valid_name(old) || !valid_name(new) || old == new {
            return Err(VaultError::BadName);
        }
        let r = self.record(old)?;
        if self.exists(new)? {
            return Err(VaultError::Exists(new.into()));
        }
        let value = self.vault.open(old, &r)?;
        let s = self.vault.seal(new, &value, now)?;
        self.write(&Sealed { kek: s.kek, dek: s.dek, value: s.value, name: s.name, updated_at: now, ..r })?;
        self.delete(old)
    }

    pub fn delete(&self, name: &str) -> Result<(), VaultError> {
        let path = self.path(name)?;
        match std::fs::remove_file(&path) {
            Ok(()) => self.sync_dir(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(VaultError::NotFound(name.into())),
            Err(e) => Err(io(&path)(e)),
        }
    }

    /// Re-wraps every DEK not yet under the current KEK version. Stops at the first record that does not open, so
    /// nothing is silently skipped; already re-wrapped records stay re-wrapped and a rerun continues. The progress is
    /// returned either way, with the error that stopped it.
    pub fn rotate(&self, now: u64) -> (Rotation, Result<(), VaultError>) {
        let mut r = Rotation::default();
        let res = (|| {
            let current = self.vault.keys().current()?.0;
            for name in self.list()? {
                let s = self.record(&name)?;
                if s.kek == current {
                    r.current += 1;
                    continue;
                }
                let mut re = self.vault.rewrap(&name, &s)?;
                re.updated_at = now;
                self.write(&re)?;
                r.rewrapped += 1;
            }
            Ok(())
        })();
        (r, res)
    }

    /// Opens every record and drops the values at once: how many there are, or the first that does not open.
    pub fn check(&self) -> Result<usize, VaultError> {
        let names = self.list()?;
        for name in &names {
            self.get(name)?;
        }
        Ok(names.len())
    }

    /// The KEK versions the stored records are wrapped by, sorted.
    pub fn versions_in_use(&self) -> Result<Vec<u32>, VaultError> {
        let mut v: Vec<u32> = self.list()?.iter().map(|n| self.record(n).map(|s| s.kek)).collect::<Result<_, _>>()?;
        v.sort_unstable();
        v.dedup();
        Ok(v)
    }

    fn write(&self, s: &Sealed) -> Result<(), VaultError> {
        let path = self.path(&s.name)?;
        let tmp = self.dir.join(format!(".{}.tmp", s.name.replace('/', "+")));
        let json = serde_json::to_vec(s).map_err(|e| VaultError::Io(e.to_string()))?;
        let _ = std::fs::remove_file(&tmp);
        let mut f = File::options()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(nix::libc::O_NOFOLLOW)
            .open(&tmp)
            .map_err(io(&tmp))?;
        f.set_permissions(std::fs::Permissions::from_mode(0o600)).map_err(io(&tmp))?;
        f.write_all(&json).and_then(|()| f.sync_all()).map_err(io(&tmp))?;
        drop(f);
        std::fs::rename(&tmp, &path).map_err(io(&path))?;
        self.sync_dir()
    }

    fn sync_dir(&self) -> Result<(), VaultError> {
        File::open(&self.dir).and_then(|d| d.sync_all()).map_err(io(&self.dir))
    }
}

fn io(path: &Path) -> impl Fn(std::io::Error) -> VaultError + '_ {
    move |e| VaultError::Io(format!("{}: {e}", path.display()))
}

/// Hex for records and for values on the admin socket; decoded bytes are wiped when dropped.
pub mod hex {
    use zeroize::Zeroizing;

    pub fn encode(b: &[u8]) -> Zeroizing<String> {
        const D: &[u8; 16] = b"0123456789abcdef";
        let mut s = String::with_capacity(b.len() * 2);
        for x in b {
            s.push(D[(x >> 4) as usize] as char);
            s.push(D[(x & 15) as usize] as char);
        }
        Zeroizing::new(s)
    }

    fn nibble(c: u8) -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    }

    pub fn decode(s: &str) -> Option<Zeroizing<Vec<u8>>> {
        let b = s.as_bytes();
        if !b.len().is_multiple_of(2) {
            return None;
        }
        let mut out = Zeroizing::new(Vec::with_capacity(b.len() / 2));
        for [h, l] in b.as_chunks::<2>().0 {
            out.push(nibble(*h)? << 4 | nibble(*l)?);
        }
        Some(out)
    }

    pub fn decode32(s: &str) -> Option<Zeroizing<[u8; 32]>> {
        let v = decode(s)?;
        let mut out = Zeroizing::new([0u8; 32]);
        if v.len() != 32 {
            return None;
        }
        out.copy_from_slice(&v);
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn ring(versions: &[(u32, u8)]) -> KeyRing {
        let text: String = versions.iter().map(|(v, b)| format!("{v} {}\n", format!("{b:02x}").repeat(32))).collect();
        KeyRing::parse(&text).unwrap()
    }

    #[test]
    fn names() {
        for ok in ["github", "cloudflare-api", "a", "x.y_z-1", &"a".repeat(64), "shop/crm-admin", "a/b", "0/x.y"] {
            assert!(valid_name(ok), "{ok}");
        }
        for bad in [
            "",
            ".hidden",
            "-x",
            "_x",
            "Upper",
            "a b",
            "..",
            &"a".repeat(65),
            "ü",
            "/a",
            "a/",
            "a//b",
            "a/b/c",
            "a/.b",
            "a/../b",
            "a+b",
            &format!("{}/{}", "a".repeat(32), "b".repeat(32)),
        ] {
            assert!(!valid_name(bad), "{bad}");
        }
        assert_eq!((group("shop/crm-admin"), group("github")), ("shop", ""));
        for ok in ["", "Coolify Cloud API, deploys every app", &"x".repeat(200), "ünïcode"] {
            assert!(valid_description(ok), "{ok}");
        }
        for bad in ["a\tb", "a\nb", " a", "a ", &"x".repeat(201), "\u{7f}"] {
            assert!(!valid_description(bad), "{bad}");
        }
    }

    #[test]
    fn policies() {
        for (text, p) in [
            ("ask", SecretPolicy::Ask),
            ("ask+grant:60", SecretPolicy::AskGrant { minutes: 60 }),
            ("ask+grant:720", SecretPolicy::AskGrant { minutes: 720 }),
            ("allow", SecretPolicy::Allow),
            ("deny", SecretPolicy::Deny),
        ] {
            assert_eq!(text.parse::<SecretPolicy>().unwrap(), p);
            assert_eq!(p.to_string(), text);
        }
        assert_eq!("ask+grant".parse::<SecretPolicy>().unwrap(), SecretPolicy::AskGrant { minutes: 60 });
        for bad in ["", "Ask", "ask+grant:0", "ask+grant:721", "ask+grant:+5", "ask+grant:05", "ask+grant:", "grant"] {
            assert!(bad.parse::<SecretPolicy>().is_err(), "{bad}");
        }
    }

    #[test]
    fn roundtrip_binding_and_tampering() {
        let v = Vault::new(ring(&[(1, 7)]));
        let s = v.seal("github", b"ghp_secretvalue", 5).unwrap();
        assert_eq!(&v.open("github", &s).unwrap()[..], b"ghp_secretvalue");
        // Another name, or the record renamed, never opens.
        assert!(matches!(v.open("gitlab", &s), Err(VaultError::Decrypt(_))));
        let renamed = Sealed { name: "gitlab".into(), ..s.clone() };
        assert!(v.open("gitlab", &renamed).is_err());
        // A flipped bit anywhere fails.
        for field in [0, 1] {
            let mut t = s.clone();
            let h = if field == 0 { &mut t.value } else { &mut t.dek };
            let flipped = if h.as_bytes()[60] == b'0' { "1" } else { "0" };
            h.replace_range(60..61, flipped);
            assert!(v.open("github", &t).is_err());
        }
        // The wrapped DEK claimed for another version fails even when that version exists.
        let both = Vault::new(ring(&[(1, 7), (2, 8)]));
        assert!(both.open("github", &Sealed { kek: 2, ..s.clone() }).is_err());
        assert!(matches!(v.open("github", &Sealed { kek: 3, ..s.clone() }), Err(VaultError::KekMissing { .. })));
        assert!(matches!(v.seal("x", b"", 0), Err(VaultError::BadValue)));
        assert!(matches!(v.seal("x", &vec![1; MAX_VALUE + 1], 0), Err(VaultError::BadValue)));
    }

    #[test]
    fn a_ciphertext_moved_between_records_fails() {
        let v = Vault::new(ring(&[(1, 7)]));
        let a = v.seal("alpha", b"value-of-alpha", 0).unwrap();
        let b = v.seal("beta", b"value-of-beta", 0).unwrap();
        // Alpha's value under beta's DEK, alpha's DEK under beta's name, and a whole record under another name.
        assert!(v.open("beta", &Sealed { value: a.value.clone(), ..b.clone() }).is_err());
        assert!(v.open("beta", &Sealed { dek: a.dek.clone(), ..b.clone() }).is_err());
        assert!(v.open("beta", &Sealed { name: "beta".into(), ..a.clone() }).is_err());
        // A value is not a DEK: the record types do not cross.
        assert!(v.open("alpha", &Sealed { dek: a.value.clone(), value: a.dek.clone(), ..a.clone() }).is_err());
    }
}
