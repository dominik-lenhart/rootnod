//! Request model, canonical TLV encoding `C`, the request digest `D = SHA-256(C)` and the approval challenge (P1-03,
//! ADR-0003).
//!
//! # Encoding
//! `C` is a fixed sequence of TLV fields: a 2-byte big-endian tag, a 4-byte big-endian length, then the value. Every
//! field is present exactly once and in a fixed order; lists are a count followed by nested TLVs; integers are
//! fixed-width big-endian. [`Request::decode`] accepts only that exact form and rejects trailing bytes, so
//! `decode(encode(r)) == r` for every valid `r`, which makes the encoding injective: two different requests never share
//! a `C`, and therefore (up to SHA-256 collisions) never share a `D`.
//!
//! Byte fields (argv, cwd, process names) stay raw bytes, because Unix argv need not be UTF-8. Nothing is truncated:
//! a request over the limits cannot be encoded, and the approver denies it.
//!
//! # Approval challenge
//! The phone does not sign `D` directly. It signs [`approval_challenge`]`(D, scope)`, which binds the scope the owner
//! chose (once, or a grant and its duration). A relaying hub therefore cannot turn a one-time approval into a grant.
#![forbid(unsafe_code)]

pub mod secret_args;
use sha2::{Digest, Sha256};

pub const DOMAIN_REQUEST: &[u8] = b"rootnod/v1/request";
pub const DOMAIN_APPROVE: &[u8] = b"rootnod/v1/approve";
pub const DOMAIN_LOGIN: &[u8] = b"rootnod/v1/login";
pub const DOMAIN_ENROLL: &[u8] = b"rootnod/v1/enroll";
pub const DOMAIN_ENROLL_CONFIRM: &[u8] = b"rootnod/v1/enroll-confirm";
pub const DOMAIN_SECRET_ADMIN: &[u8] = b"rootnod/v1/secret-admin";
pub const DOMAIN_UNLOCK: &[u8] = b"rootnod/v1/unlock";
pub const DOMAIN_DEVICE_APPROVE: &[u8] = b"rootnod/v1/device-approve";

/// A device key (ADR-0014): an uncompressed SEC1 P-256 public key, `04 || x || y`.
pub const DEVICE_KEY_LEN: usize = 65;

/// Limits. A request beyond them is not encodable, and the approver denies it rather than truncate.
pub const MAX_ARGS: usize = 1024;
pub const MAX_ARGV_BYTES: usize = 128 * 1024;
pub const MAX_FIELD: usize = 4096;
pub const MAX_ANCESTRY: usize = 32;

/// The 32-byte request digest D.
pub type Digest32 = [u8; 32];

/// The process that asked, identified in a PID-reuse-safe way: pid plus its start time (clock ticks after boot, from
/// `/proc/<pid>/stat`) plus the boot id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Requester {
    /// The real uid of the sudo caller (or of the `rootnod run` client), from the kernel.
    pub uid: u32,
    pub pid: u32,
    pub start_time: u64,
    pub boot_id: [u8; 16],
}

/// One ancestor, nearest first. Display hint only (who is asking: `t3 → claude → bash`); it is still bound into `C`
/// so the hub cannot alter it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ancestor {
    pub pid: u32,
    pub uid: u32,
    /// `/proc/<pid>/comm`.
    pub comm: Vec<u8>,
    /// The target of `/proc/<pid>/exe`.
    pub exe: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SudoAction {
    /// PAM service: `sudo` or `sudo-i`.
    pub service: String,
    /// The user the command runs as.
    pub target_user: String,
    /// The full sudo command line as the kernel shows it (`/proc/<pid>/cmdline`), including `sudo` and its options.
    pub argv: Vec<Vec<u8>>,
    pub cwd: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretAction {
    /// The secret's name in the vault.
    pub name: String,
    /// The environment variable it is injected as (`rootnod run --secret ENV=name`), or `None` for `secret get`.
    pub env: Option<String>,
    /// The command that receives it (empty for `secret get`).
    pub argv: Vec<Vec<u8>>,
    pub cwd: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    Sudo(SudoAction),
    Secret(SecretAction),
}

/// The policy rule that sent this request to `ask`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleRef {
    pub id: String,
    /// SHA-256 of the policy file the rule came from.
    pub policy_hash: Digest32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub host_id: String,
    pub requester: Requester,
    pub ancestry: Vec<Ancestor>,
    pub action: Action,
    pub rule: RuleRef,
    pub nonce: [u8; 32],
    /// Unix seconds.
    pub created_at: u64,
    pub expires_at: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncodeError {
    TooManyArgs,
    ArgvTooLong,
    FieldTooLong,
    AncestryTooLong,
    /// `expires_at` is not after `created_at`.
    Expiry,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeError {
    /// Truncated input, a wrong tag, a bad length, trailing bytes or an invalid value.
    Malformed,
    /// Structurally fine but over a limit or inconsistent.
    Invalid(EncodeError),
}

impl std::fmt::Display for EncodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            EncodeError::TooManyArgs => "too many arguments",
            EncodeError::ArgvTooLong => "command line too long",
            EncodeError::FieldTooLong => "field too long",
            EncodeError::AncestryTooLong => "process ancestry too deep",
            EncodeError::Expiry => "expiry not after creation",
        })
    }
}

impl std::error::Error for EncodeError {}

impl std::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DecodeError::Malformed => f.write_str("malformed request encoding"),
            DecodeError::Invalid(e) => write!(f, "invalid request: {e}"),
        }
    }
}

impl std::error::Error for DecodeError {}

mod tag {
    pub const DOMAIN: u16 = 0x01;
    pub const HOST: u16 = 0x02;
    pub const REQUESTER: u16 = 0x03;
    pub const ANCESTRY: u16 = 0x04;
    pub const ACTION: u16 = 0x05;
    pub const RULE: u16 = 0x06;
    pub const NONCE: u16 = 0x07;
    pub const CREATED: u16 = 0x08;
    pub const EXPIRES: u16 = 0x09;

    pub const UID: u16 = 0x10;
    pub const PID: u16 = 0x11;
    pub const START: u16 = 0x12;
    pub const BOOT: u16 = 0x13;
    pub const COMM: u16 = 0x14;
    pub const EXE: u16 = 0x15;
    pub const COUNT: u16 = 0x16;
    pub const ITEM: u16 = 0x17;

    pub const KIND: u16 = 0x20;
    pub const SERVICE: u16 = 0x21;
    pub const TARGET: u16 = 0x22;
    pub const ARGV: u16 = 0x23;
    pub const CWD: u16 = 0x24;
    pub const NAME: u16 = 0x25;
    pub const ENV: u16 = 0x26;

    pub const RULE_ID: u16 = 0x30;
    pub const POLICY_HASH: u16 = 0x31;

    pub const DIGEST: u16 = 0x40;
    pub const SCOPE: u16 = 0x41;
    pub const SECS: u16 = 0x42;

    pub const TOKEN: u16 = 0x50;
    pub const REGISTRATION: u16 = 0x51;
    pub const DEVICE_KEY: u16 = 0x52;

    pub const SECRET_OP: u16 = 0x60;
    pub const VALUE_DIGEST: u16 = 0x61;
    pub const POLICY: u16 = 0x62;
}

const KIND_SUDO: u8 = 1;
const KIND_SECRET: u8 = 2;

// ---------- writer ----------

struct W(Vec<u8>);

impl W {
    fn tlv(&mut self, tag: u16, value: &[u8]) {
        self.0.extend_from_slice(&tag.to_be_bytes());
        // Every value is bounded by the limits above, far below u32::MAX.
        self.0.extend_from_slice(&(value.len() as u32).to_be_bytes());
        self.0.extend_from_slice(value);
    }
    fn nested(&mut self, tag: u16, f: impl FnOnce(&mut W)) {
        let mut inner = W(Vec::new());
        f(&mut inner);
        self.tlv(tag, &inner.0);
    }
    fn u32(&mut self, tag: u16, v: u32) {
        self.tlv(tag, &v.to_be_bytes());
    }
    fn u64(&mut self, tag: u16, v: u64) {
        self.tlv(tag, &v.to_be_bytes());
    }
    fn list<T>(&mut self, tag: u16, items: &[T], f: impl Fn(&mut W, &T)) {
        self.nested(tag, |w| {
            w.u32(tag::COUNT, items.len() as u32);
            for it in items {
                w.nested(tag::ITEM, |w| f(w, it));
            }
        });
    }
    fn opt_str(&mut self, tag: u16, v: Option<&str>) {
        match v {
            None => self.tlv(tag, &[0]),
            Some(s) => {
                let mut b = Vec::with_capacity(s.len() + 1);
                b.push(1);
                b.extend_from_slice(s.as_bytes());
                self.tlv(tag, &b);
            }
        }
    }
}

// ---------- reader ----------

struct R<'a>(&'a [u8]);

type DResult<T> = Result<T, DecodeError>;
use DecodeError::Malformed;

impl<'a> R<'a> {
    fn tlv(&mut self, want: u16) -> DResult<&'a [u8]> {
        if self.0.len() < 6 {
            return Err(Malformed);
        }
        let tag = u16::from_be_bytes([self.0[0], self.0[1]]);
        let len = u32::from_be_bytes([self.0[2], self.0[3], self.0[4], self.0[5]]) as usize;
        if tag != want {
            return Err(Malformed);
        }
        let rest = &self.0[6..];
        if rest.len() < len {
            return Err(Malformed);
        }
        let (v, rest) = rest.split_at(len);
        self.0 = rest;
        Ok(v)
    }
    fn nested<T>(&mut self, want: u16, f: impl FnOnce(&mut R<'a>) -> DResult<T>) -> DResult<T> {
        let mut inner = R(self.tlv(want)?);
        let v = f(&mut inner)?;
        inner.end()?;
        Ok(v)
    }
    fn end(&self) -> DResult<()> {
        if self.0.is_empty() { Ok(()) } else { Err(Malformed) }
    }
    fn fixed<const N: usize>(&mut self, want: u16) -> DResult<[u8; N]> {
        self.tlv(want)?.try_into().map_err(|_| Malformed)
    }
    fn u32(&mut self, want: u16) -> DResult<u32> {
        Ok(u32::from_be_bytes(self.fixed(want)?))
    }
    fn u64(&mut self, want: u16) -> DResult<u64> {
        Ok(u64::from_be_bytes(self.fixed(want)?))
    }
    fn bytes(&mut self, want: u16) -> DResult<Vec<u8>> {
        Ok(self.tlv(want)?.to_vec())
    }
    fn string(&mut self, want: u16) -> DResult<String> {
        String::from_utf8(self.bytes(want)?).map_err(|_| Malformed)
    }
    fn list<T>(&mut self, want: u16, max: usize, f: impl Fn(&mut R<'a>) -> DResult<T>) -> DResult<Vec<T>> {
        self.nested(want, |r| {
            let n = r.u32(tag::COUNT)? as usize;
            if n > max {
                return Err(Malformed);
            }
            (0..n).map(|_| r.nested(tag::ITEM, &f)).collect()
        })
    }
    fn opt_str(&mut self, want: u16) -> DResult<Option<String>> {
        match self.tlv(want)? {
            [0] => Ok(None),
            [1, rest @ ..] => Ok(Some(String::from_utf8(rest.to_vec()).map_err(|_| Malformed)?)),
            _ => Err(Malformed),
        }
    }
}

// ---------- validation ----------

fn check_field(b: &[u8]) -> Result<(), EncodeError> {
    if b.len() > MAX_FIELD { Err(EncodeError::FieldTooLong) } else { Ok(()) }
}

fn check_argv(argv: &[Vec<u8>]) -> Result<(), EncodeError> {
    if argv.len() > MAX_ARGS {
        return Err(EncodeError::TooManyArgs);
    }
    if argv.iter().map(Vec::len).sum::<usize>() > MAX_ARGV_BYTES {
        return Err(EncodeError::ArgvTooLong);
    }
    Ok(())
}

impl Request {
    /// Checks the limits and the expiry. `encode` and `decode` both call it.
    pub fn validate(&self) -> Result<(), EncodeError> {
        check_field(self.host_id.as_bytes())?;
        if self.ancestry.len() > MAX_ANCESTRY {
            return Err(EncodeError::AncestryTooLong);
        }
        for a in &self.ancestry {
            check_field(&a.comm)?;
            check_field(&a.exe)?;
        }
        match &self.action {
            Action::Sudo(s) => {
                check_field(s.service.as_bytes())?;
                check_field(s.target_user.as_bytes())?;
                check_field(&s.cwd)?;
                check_argv(&s.argv)?;
            }
            Action::Secret(s) => {
                check_field(s.name.as_bytes())?;
                check_field(s.env.as_deref().unwrap_or_default().as_bytes())?;
                check_field(&s.cwd)?;
                check_argv(&s.argv)?;
            }
        }
        check_field(self.rule.id.as_bytes())?;
        if self.expires_at <= self.created_at {
            return Err(EncodeError::Expiry);
        }
        Ok(())
    }

    /// The canonical encoding `C`.
    pub fn encode(&self) -> Result<Vec<u8>, EncodeError> {
        self.validate()?;
        let mut w = W(Vec::new());
        w.tlv(tag::DOMAIN, DOMAIN_REQUEST);
        w.tlv(tag::HOST, self.host_id.as_bytes());
        w.nested(tag::REQUESTER, |w| {
            let r = &self.requester;
            w.u32(tag::UID, r.uid);
            w.u32(tag::PID, r.pid);
            w.u64(tag::START, r.start_time);
            w.tlv(tag::BOOT, &r.boot_id);
        });
        w.list(tag::ANCESTRY, &self.ancestry, |w, a| {
            w.u32(tag::PID, a.pid);
            w.u32(tag::UID, a.uid);
            w.tlv(tag::COMM, &a.comm);
            w.tlv(tag::EXE, &a.exe);
        });
        w.nested(tag::ACTION, |w| match &self.action {
            Action::Sudo(s) => {
                w.tlv(tag::KIND, &[KIND_SUDO]);
                w.tlv(tag::SERVICE, s.service.as_bytes());
                w.tlv(tag::TARGET, s.target_user.as_bytes());
                w.list(tag::ARGV, &s.argv, |w, a| w.tlv(tag::ITEM, a));
                w.tlv(tag::CWD, &s.cwd);
            }
            Action::Secret(s) => {
                w.tlv(tag::KIND, &[KIND_SECRET]);
                w.tlv(tag::NAME, s.name.as_bytes());
                w.opt_str(tag::ENV, s.env.as_deref());
                w.list(tag::ARGV, &s.argv, |w, a| w.tlv(tag::ITEM, a));
                w.tlv(tag::CWD, &s.cwd);
            }
        });
        w.nested(tag::RULE, |w| {
            w.tlv(tag::RULE_ID, self.rule.id.as_bytes());
            w.tlv(tag::POLICY_HASH, &self.rule.policy_hash);
        });
        w.tlv(tag::NONCE, &self.nonce);
        w.u64(tag::CREATED, self.created_at);
        w.u64(tag::EXPIRES, self.expires_at);
        Ok(w.0)
    }

    /// Parses `C` back. Only the exact canonical form is accepted.
    pub fn decode(c: &[u8]) -> Result<Self, DecodeError> {
        let mut r = R(c);
        if r.tlv(tag::DOMAIN)? != DOMAIN_REQUEST {
            return Err(Malformed);
        }
        let host_id = r.string(tag::HOST)?;
        let requester = r.nested(tag::REQUESTER, |r| {
            Ok(Requester {
                uid: r.u32(tag::UID)?,
                pid: r.u32(tag::PID)?,
                start_time: r.u64(tag::START)?,
                boot_id: r.fixed(tag::BOOT)?,
            })
        })?;
        let ancestry = r.list(tag::ANCESTRY, MAX_ANCESTRY, |r| {
            Ok(Ancestor {
                pid: r.u32(tag::PID)?,
                uid: r.u32(tag::UID)?,
                comm: r.bytes(tag::COMM)?,
                exe: r.bytes(tag::EXE)?,
            })
        })?;
        let argv = |r: &mut R<'_>| r.list(tag::ARGV, MAX_ARGS, |r| r.bytes(tag::ITEM));
        let action = r.nested(tag::ACTION, |r| match r.tlv(tag::KIND)? {
            [KIND_SUDO] => Ok(Action::Sudo(SudoAction {
                service: r.string(tag::SERVICE)?,
                target_user: r.string(tag::TARGET)?,
                argv: argv(r)?,
                cwd: r.bytes(tag::CWD)?,
            })),
            [KIND_SECRET] => Ok(Action::Secret(SecretAction {
                name: r.string(tag::NAME)?,
                env: r.opt_str(tag::ENV)?,
                argv: argv(r)?,
                cwd: r.bytes(tag::CWD)?,
            })),
            _ => Err(Malformed),
        })?;
        let rule = r.nested(tag::RULE, |r| {
            Ok(RuleRef { id: r.string(tag::RULE_ID)?, policy_hash: r.fixed(tag::POLICY_HASH)? })
        })?;
        let nonce = r.fixed(tag::NONCE)?;
        let created_at = r.u64(tag::CREATED)?;
        let expires_at = r.u64(tag::EXPIRES)?;
        r.end()?;
        let req = Request { host_id, requester, ancestry, action, rule, nonce, created_at, expires_at };
        req.validate().map_err(DecodeError::Invalid)?;
        Ok(req)
    }

    /// D = SHA-256(C).
    pub fn digest(&self) -> Result<Digest32, EncodeError> {
        Ok(digest_of(&self.encode()?))
    }
}

/// D for an encoding the caller already holds.
pub fn digest_of(c: &[u8]) -> Digest32 {
    Sha256::digest(c).into()
}

/// What the owner approved. Grant durations are bounded by policy in the approver; here they are just bound into the
/// challenge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Scope {
    /// This request only.
    Once,
    /// This exact command line, for the same requesting uid, for `secs` seconds.
    GrantCommand { secs: u32 },
    /// Anything matching this request's rule, for the same requesting uid, for `secs` seconds.
    GrantRule { secs: u32 },
    /// Every `ask+grant` secret of this request's secret's group (`<group>/...`), for the same uid and agent session,
    /// for `secs` seconds, each at most its own grant length (P8-05). Its own kind, so no other scope can become it.
    GrantGroup { secs: u32 },
}

const SCOPE_ONCE: u8 = 1;
const SCOPE_COMMAND: u8 = 2;
const SCOPE_RULE: u8 = 3;
const SCOPE_GROUP: u8 = 4;

/// The WebAuthn challenge the phone signs: SHA-256 of the TLV sequence (domain, D, scope).
pub fn approval_challenge(d: &Digest32, scope: Scope) -> Digest32 {
    let mut w = W(Vec::new());
    w.tlv(tag::DOMAIN, DOMAIN_APPROVE);
    w.tlv(tag::DIGEST, d);
    w.nested(tag::SCOPE, |w| match scope {
        Scope::Once => w.tlv(tag::KIND, &[SCOPE_ONCE]),
        Scope::GrantCommand { secs } => {
            w.tlv(tag::KIND, &[SCOPE_COMMAND]);
            w.u32(tag::SECS, secs);
        }
        Scope::GrantRule { secs } => {
            w.tlv(tag::KIND, &[SCOPE_RULE]);
            w.u32(tag::SECS, secs);
        }
        Scope::GrantGroup { secs } => {
            w.tlv(tag::KIND, &[SCOPE_GROUP]);
            w.u32(tag::SECS, secs);
        }
    });
    Sha256::digest(&w.0).into()
}

/// The WebAuthn challenge of a hub sign-in: `SHA-256(TLV(DOMAIN, "rootnod/v1/login") || TLV(NONCE, nonce))`. Its own
/// domain, so a sign-in assertion can never count as an approval and an approval never as a sign-in.
pub fn login_challenge(nonce: &[u8; 32]) -> Digest32 {
    let mut w = W(Vec::new());
    w.tlv(tag::DOMAIN, DOMAIN_LOGIN);
    w.tlv(tag::NONCE, nonce);
    Sha256::digest(&w.0).into()
}

/// The WebAuthn challenge of an unlock (ADR-0014): the passkey vouches that `device_key`, a key the phone's app just
/// made, may approve requests one at a time for `secs` seconds.
/// `SHA-256(TLV(DOMAIN, "rootnod/v1/unlock") || TLV(NONCE, nonce) || TLV(DEVICE_KEY, key) || TLV(SECS, secs))`. The
/// nonce is a sign-in nonce, so a verified unlock also signs the hub in; its own domain keeps it from ever counting
/// as an approval, a sign-in alone or a vault change.
pub fn unlock_challenge(nonce: &[u8; 32], device_key: &[u8], secs: u32) -> Digest32 {
    let mut w = W(Vec::new());
    w.tlv(tag::DOMAIN, DOMAIN_UNLOCK);
    w.tlv(tag::NONCE, nonce);
    w.tlv(tag::DEVICE_KEY, device_key);
    w.u32(tag::SECS, secs);
    Sha256::digest(&w.0).into()
}

/// What an unlocked device key signs (ECDSA P-256 with SHA-256) to approve the request with digest `D` once:
/// `TLV(DOMAIN, "rootnod/v1/device-approve") || TLV(DIGEST, D)`. Only "once": grants still need the passkey.
pub fn device_approval_message(d: &Digest32) -> Vec<u8> {
    let mut w = W(Vec::new());
    w.tlv(tag::DOMAIN, DOMAIN_DEVICE_APPROVE);
    w.tlv(tag::DIGEST, d);
    w.0
}

/// The WebAuthn challenge of an enrolment (`navigator.credentials.create`, ADR-0003 §6):
/// `SHA-256(TLV(DOMAIN, "rootnod/v1/enroll") || TLV(TOKEN, token) || TLV(NONCE, nonce))`. `token` is the single-use
/// enrolment token root issued; `nonce` is fresh per attempt.
pub fn enroll_challenge(token: &[u8; 16], nonce: &[u8; 32]) -> Digest32 {
    let mut w = W(Vec::new());
    w.tlv(tag::DOMAIN, DOMAIN_ENROLL);
    w.tlv(tag::TOKEN, token);
    w.tlv(tag::NONCE, nonce);
    Sha256::digest(&w.0).into()
}

/// The challenge an existing credential signs to vouch for a further one:
/// `SHA-256(TLV(DOMAIN, "rootnod/v1/enroll-confirm") || TLV(NONCE, nonce) || TLV(REGISTRATION, SHA-256(attestation)))`.
/// It binds the exact attestation object (credential id and public key), so a relaying hub cannot swap in its own key.
pub fn enroll_confirm_challenge(nonce: &[u8; 32], attestation_object: &[u8]) -> Digest32 {
    let att: Digest32 = Sha256::digest(attestation_object).into();
    let mut w = W(Vec::new());
    w.tlv(tag::DOMAIN, DOMAIN_ENROLL_CONFIRM);
    w.tlv(tag::NONCE, nonce);
    w.tlv(tag::REGISTRATION, &att);
    Sha256::digest(&w.0).into()
}

/// A change to the vault made from the phone (P3-03). Each one is signed on its own, so an assertion for one change can
/// never be replayed as another: the kind, the name, the policy (in its canonical form, as `SecretPolicy` displays it)
/// and the SHA-256 of a new value are all bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretAdminOp<'a> {
    /// Store a secret that does not exist yet.
    Add {
        name: &'a str,
        policy: &'a str,
        value_digest: &'a Digest32,
    },
    /// Replace the value of an existing secret.
    Rotate {
        name: &'a str,
        value_digest: &'a Digest32,
    },
    Delete {
        name: &'a str,
    },
    Policy {
        name: &'a str,
        policy: &'a str,
    },
}

const SECRET_OP_ADD: u8 = 1;
const SECRET_OP_ROTATE: u8 = 2;
const SECRET_OP_DELETE: u8 = 3;
const SECRET_OP_POLICY: u8 = 4;

/// The WebAuthn challenge of a vault change from the phone: `SHA-256(TLV(DOMAIN, "rootnod/v1/secret-admin") ||
/// TLV(NONCE, nonce) || TLV(SECRET_OP, TLV(KIND, k) || TLV(NAME, name) [|| TLV(POLICY, p)] [|| TLV(VALUE_DIGEST, h)]))`.
/// `nonce` is the approver's, single-use and short-lived, so the assertion is a fresh step-up.
pub fn secret_admin_challenge(nonce: &[u8; 32], op: &SecretAdminOp<'_>) -> Digest32 {
    let mut w = W(Vec::new());
    w.tlv(tag::DOMAIN, DOMAIN_SECRET_ADMIN);
    w.tlv(tag::NONCE, nonce);
    w.nested(tag::SECRET_OP, |w| match op {
        SecretAdminOp::Add { name, policy, value_digest } => {
            w.tlv(tag::KIND, &[SECRET_OP_ADD]);
            w.tlv(tag::NAME, name.as_bytes());
            w.tlv(tag::POLICY, policy.as_bytes());
            w.tlv(tag::VALUE_DIGEST, *value_digest);
        }
        SecretAdminOp::Rotate { name, value_digest } => {
            w.tlv(tag::KIND, &[SECRET_OP_ROTATE]);
            w.tlv(tag::NAME, name.as_bytes());
            w.tlv(tag::VALUE_DIGEST, *value_digest);
        }
        SecretAdminOp::Delete { name } => {
            w.tlv(tag::KIND, &[SECRET_OP_DELETE]);
            w.tlv(tag::NAME, name.as_bytes());
        }
        SecretAdminOp::Policy { name, policy } => {
            w.tlv(tag::KIND, &[SECRET_OP_POLICY]);
            w.tlv(tag::NAME, name.as_bytes());
            w.tlv(tag::POLICY, policy.as_bytes());
        }
    });
    Sha256::digest(&w.0).into()
}

/// A short code for D, shown on the phone and printed by `rootnod pending` on a trusted terminal, so the owner can
/// check that both show the same request (Q-3, THREAT_MODEL H-3). 40 bits, as `XXXX-XXXX-XX` uppercase hex.
pub fn short_code(d: &Digest32) -> String {
    let h: String = d[..5].iter().map(|b| format!("{b:02X}")).collect();
    format!("{}-{}-{}", &h[..4], &h[4..8], &h[8..10])
}

/// Escapes one argument for display (the root terminal and the PWA use the same form): printable ASCII as is, everything
/// else (including `\` and `'`) as `\xNN`, and quoted when empty or containing a space. Distinct arguments always
/// display differently.
pub fn display_arg(a: &[u8]) -> String {
    let mut s = String::new();
    for &b in a {
        if b.is_ascii_graphic() && b != b'\\' && b != b'\'' {
            s.push(b as char);
        } else if b == b' ' {
            s.push(' ');
        } else {
            s.push_str(&format!("\\x{b:02x}"));
        }
    }
    if s.is_empty() || s.contains(' ') { format!("'{s}'") } else { s }
}
