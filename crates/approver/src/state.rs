//! The approval state machine (ADR-0005, consent mode).
//!
//! ```text
//! admit ──policy deny──────────────▶ Denied
//!   │ ───policy allow / grant──────▶ Consumed            (Allowed + Consumed journaled before the reply)
//!   │ ─ask, auto (ADR-0016)─▶ Judging ─judge: low/medium, every rule──▶ Consumed (Allowed via auto + Consumed)
//!   │                            └────judge: anything else──▶ Pending
//!   └─ask─▶ Pending ─approve──▶ Approved ─wait──▶ Consumed (Consumed journaled before the reply)
//!              │ ─deny───────▶ Denied
//!              │ ─expiry─────▶ Expired
//!              └─disconnect──▶ Abandoned
//! ```
//!
//! Every transition happens under one mutex and is journaled (fsynced) before anyone acts on it. Pending requests live
//! only in memory, tied to the PAM connection that waits for them: after a crash or restart they are journaled as
//! `recovered` and can never be allowed. Expiry is checked when an assertion is verified, not only by the waiter.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::Path;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use rootnod_core::{
    Action, Digest32, Request, Requester, RuleRef, Scope, SecretAction, SecretAdminOp, SudoAction, approval_challenge,
    device_approval_message, enroll_challenge, enroll_confirm_challenge, login_challenge, secret_admin_challenge,
    short_code, unlock_challenge,
};
use rootnod_passkey::{
    AssertionResponse, PinnedCredential, PinnedError, RelyingParty, valid_device_key, verify_device_signature,
    verify_pinned, webauthn,
};
use rootnod_policy::{DEFAULT_RULE_ID, Invocation, Outcome, Policy, Verdict, parse_sudo};
use sha2::{Digest, Sha256};

use crate::auto::{
    AutoConfig, AutoLog, AutoMode, AutoRecord, AutoStatus, BUDGET_WINDOW_SECS, CardReason, Judge, JudgementView,
    MAX_JUDGE_SECS, REHASH_SECS, RehashFn, Rehasher, Slots, USER_HIGHS,
};
use crate::history::{History, HistoryItem};
use crate::journal::{Event, Journal, JournalError, Record};
use crate::peer::PeerInfo;
use crate::recovery::{RecoveryLog, RecoveryStatus};
use crate::secret_log::{SecretLog, SecretLogItem, SecretLogKind, SecretUsage};
use crate::trust::Trust;
use rootnod_judge::{Judgement, Risk};
use rootnod_vault::{Rotation, SecretPolicy, Store, VaultError};

/// The approver's side of `rootnod-proxy` (P7-07, P7-08), apart so it merges cleanly.
mod proxy;
pub use proxy::{JWT_SECS, JWT_WINDOW, JWTS_PER_WINDOW, MAX_TOKEN_SECS, ProxyCatalog};

/// Hard ceiling for request lifetimes (ADR-0005). A secret request with `rootnod run --wait` may wait up to
/// [`MAX_WAIT_SECS`] instead (P7-06, ADR-0005 amendment).
pub const MAX_TTL_SECS: u64 = 600;
/// The ceiling for `max_wait_secs` (2 hours) and its default (5 minutes).
pub use rootnod_core::secret_args::MAX_WAIT_SECS;
pub const DEFAULT_MAX_WAIT_SECS: u64 = 300;
pub const MAX_PENDING: usize = 256;
/// Pending secret requests per uid.
pub const MAX_PENDING_SECRETS_PER_UID: usize = 4;
/// The most secrets one group grant covers (P8-05).
pub const MAX_GROUP_SECRETS: usize = 64;
/// At most this many secret requests per uid and minute; more are refused without a journal record, so a looping
/// requester cannot grow the journal or hold the approver's lock for long.
pub const SECRET_REQUESTS_PER_MINUTE: u32 = 10;
pub const LOGIN_TTL_SECS: u64 = 120;
pub const MAX_LOGINS: usize = 64;
/// A step-up for a vault change from the phone (P3-03) must be signed within this long of its nonce.
pub const STEP_UP_TTL_SECS: u64 = 120;
pub const MAX_STEP_UPS: usize = 16;
/// The largest value the phone may store (the vault takes more from root's terminal).
pub const MAX_PHONE_VALUE: usize = 16 * 1024;
/// Why the phone may not loosen a policy (P3-03).
pub const LOOSEN_AT_TERMINAL: &str = "from the phone a policy can only get stricter; release with fewer prompts is set at \
     the root terminal (rootnod admin secret policy <name> <policy>)";
/// An enrolment token is valid this long (ADR-0003 §6).
/// The longest unlock (ADR-0014).
pub const MAX_UNLOCK_SECS: u32 = 3600;
/// Live unlocks at most; the oldest goes for a new one.
pub const MAX_UNLOCKS: usize = 8;
pub const ENROL_TTL_SECS: u64 = 300;
/// After a device registered, root has this long to confirm the fingerprint.
pub const ENROL_CONFIRM_SECS: u64 = 300;
pub const MAX_ENROLMENTS: usize = 4;
const POLL: Duration = Duration::from_millis(200);

pub trait Clock: Send + Sync {
    /// Unix seconds.
    fn now(&self) -> u64;
}

#[derive(Debug, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> u64 {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub host_id: String,
    pub rp_id: String,
    pub origin: String,
    /// The origin of root's enrolment page (`rootnod admin enroll` serves it, not the hub): registrations and the
    /// vouching assertion are only accepted from here (ADR-0003, P2-05 amendment).
    pub enroll_origin: String,
    pub ttl_secs: u64,
    pub max_command_grant_secs: u32,
    pub max_rule_grant_secs: u32,
    /// Whether "this exact command for a while" grants exist at all. Off by default: the file check behind them is a
    /// heuristic that cannot see everything a program reads (ADR-0011).
    pub command_grants: bool,
    /// Who may own the files a command grant relies on.
    pub trust: Trust,
    /// The uids that may ask for secrets (P3-02): the owner's agent accounts. Everyone else is refused before the
    /// vault is looked at and without a journal record, so other local accounts can neither read a secret with policy
    /// `allow`, nor put prompts on the owner's phone, nor learn which secrets exist. Empty: secret release is off.
    pub secret_users: Vec<u32>,
    /// How long one unlock lets a device key approve requests without the passkey (ADR-0014), at most
    /// [`MAX_UNLOCK_SECS`]. 0, the default, turns unlocking off: every approval needs the passkey.
    pub unlock_secs: u32,
    /// The longest `rootnod run --wait` a secret request may ask for (P7-06), at most [`MAX_WAIT_SECS`]; default
    /// 300. A longer wait is refused, never shortened.
    pub max_wait_secs: u64,
    /// Auto-approval (ADR-0016): off by default.
    pub auto: AutoConfig,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            host_id: "localhost".into(),
            rp_id: "localhost".into(),
            origin: "https://localhost".into(),
            enroll_origin: "https://localhost:8443".into(),
            ttl_secs: 120,
            max_command_grant_secs: 3600,
            max_rule_grant_secs: 900,
            command_grants: false,
            trust: Trust::default(),
            secret_users: Vec::new(),
            unlock_secs: 0,
            max_wait_secs: DEFAULT_MAX_WAIT_SECS,
            auto: AutoConfig::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
    /// Held back while the judge decides (ADR-0016): not in the pending feed, cannot be approved or denied.
    Judging,
    Pending,
    Approved(Scope),
    Denied,
    Expired,
    Abandoned,
    Consumed,
}

/// The result of admitting a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Admission {
    /// Allowed and already consumed: reply ALLOW.
    Allow {
        id: String,
        via: &'static str,
    },
    Deny {
        id: String,
        reason: String,
    },
    /// Waiting for the owner. `code` is the short code of D.
    Ask {
        id: String,
        code: String,
        expires_at: u64,
    },
    /// Held back for the judge (ADR-0016): the caller runs [`Approver::judge`] and tells the requester nothing yet.
    Judge {
        id: String,
    },
}

/// The outcome of [`Approver::judge`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Judged {
    /// Journaled `allowed via auto` and `consumed`: reply ALLOW.
    Allow,
    /// Pending now, for the owner: reply PENDING (and the note, to a module that takes one), then [`Approver::wait`].
    Ask { code: String, expires_at: u64, note: Option<String> },
    /// Expired, abandoned, unknown or no longer judging (journaled where it applies): reply DENY.
    Gone,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Final {
    Allow,
    Deny(&'static str),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApproveError {
    NotFound,
    NotPending,
    Expired,
    ScopeNotAllowed,
    Assertion(PinnedError),
    Journal,
    /// Unlocking is off, the device key is not unlocked (or no longer), or its signature does not verify.
    Device(&'static str),
}

impl std::fmt::Display for ApproveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ApproveError::NotFound => f.write_str("no such request"),
            ApproveError::NotPending => f.write_str("request already decided"),
            ApproveError::Expired => f.write_str("request expired"),
            ApproveError::ScopeNotAllowed => f.write_str("scope not allowed for this request"),
            ApproveError::Assertion(e) => e.fmt(f),
            ApproveError::Journal => f.write_str("journal write failed"),
            ApproveError::Device(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for ApproveError {}

/// A pending request, for listing (admin socket, later the hub).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingView {
    pub id: String,
    pub code: String,
    pub c: Vec<u8>,
    pub d: Digest32,
    pub request: Request,
    pub rule_id: String,
    /// The longest "this exact command" grant the request may be approved with, if any.
    pub max_command_grant_secs: Option<u32>,
    /// The longest "this rule" grant the request may be approved with, if any.
    pub max_rule_grant_secs: Option<u32>,
    /// The longest group grant (P8-05) the request may be approved with, if any; the group and its secrets are in the
    /// labels.
    pub max_group_grant_secs: Option<u32>,
    /// What the card shows besides the request (P7-06), for secret requests: not part of C or D.
    pub labels: Option<RequestLabels>,
    /// The judge's verdict and why the request was not automatic (ADR-0016), for a request that took that path.
    pub judgement: Option<JudgementView>,
}

/// One secret of a request as the card shows it (P7-06): the variable, how it is delivered, the description and
/// recent use. From the approver's own view of the vault and the requester's command line, not signed.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct UseLabel {
    pub name: String,
    pub env: Option<String>,
    /// `env` (`--secret`), `file` (`--secret-file`, the path in the variable), `dir` (`--secret-dir`), `print`
    /// (`secret get`: the agent receives the value) or `helper`.
    pub delivery: &'static str,
    /// The file name for `file` and `dir`.
    pub file: Option<String>,
    pub description: String,
    /// Filled in when listed (it changes while the request waits).
    pub usage: SecretUsage,
}

/// The card's labels of a secret request (P7-06). `session` comes from the requester's environment or terminal, which
/// the agent controls: a label, never a reason to approve.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct RequestLabels {
    pub session: Option<String>,
    pub repo: Option<String>,
    /// `rootnod run --wait`: how long the request was asked to wait.
    pub wait_secs: Option<u64>,
    pub uses: Vec<UseLabel>,
    /// What a group grant would cover (P8-05), when offered: the group and its `ask+grant` secrets.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group: Option<GroupLabel>,
}

/// The secrets a group grant covers (P8-05), as the approver fixed them at admission.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct GroupLabel {
    pub name: String,
    pub secrets: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum GrantKind {
    Command([u8; 32]),
    /// The same secret for the same uid and agent session ([`secret_key`]).
    Secret([u8; 32]),
    Rule {
        rule_id: String,
        policy_hash: Digest32,
    },
}

/// How a request is to be admitted, worked out before the approver's lock is taken.
#[derive(Debug, Clone)]
struct Admit {
    verdict: Verdict,
    rule_id: String,
    /// Replaces "denied by rule <id>" for a deny.
    deny_reason: Option<String>,
    rule_grantable: bool,
    command_grantable: bool,
    /// What a "this exact subject" grant would cover: one sudo command, or one secret per key (several for a batch).
    grant_keys: Vec<[u8; 32]>,
    max_grant_secs: u32,
    /// What a group grant would cover (P8-05): per `ask+grant` secret of the group, its single-grant key and its own
    /// grant length. Empty: no group grant.
    group_keys: Vec<([u8; 32], u32)>,
}

/// One secret request, built from its policy before the approver's lock is taken.
#[derive(Debug)]
struct PreparedSecret {
    request: Request,
    admit: Admit,
    uid: u32,
    /// The policy's grant length (`ask+grant`), and the key of a grant for this secret in this session.
    grant_secs: Option<u32>,
    grant_key: Option<[u8; 32]>,
    /// This secret on the card (P7-06), and the labels of the whole request.
    label: UseLabel,
    labels: RequestLabels,
}

impl PreparedSecret {
    /// Only a grant for this secret, this uid and this session, and only while the policy still allows grants and
    /// within its current length (shortening the policy shortens grants made before).
    fn covered(&self, grants: &[Grant], now: u64) -> bool {
        self.grant_secs.is_some_and(|secs| {
            self.grant_key.is_some_and(|k| {
                grants.iter().any(|g| {
                    g.uid == self.uid
                        && g.expires_at > now
                        && g.expires_at <= now + u64::from(secs)
                        && g.kind == GrantKind::Secret(k)
                })
            })
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Grant {
    uid: u32,
    kind: GrantKind,
    expires_at: u64,
}

#[derive(Debug)]
struct Entry {
    request: Request,
    c: Vec<u8>,
    d: Digest32,
    status: Status,
    /// The scopes this request may be approved with besides "once" (decided at admission).
    rule_grantable: bool,
    /// May be approved with "this exact subject for a while": the identical sudo command, or the same secret for the
    /// same agent session (each secret of a batch). `grant_keys` identify the subjects, `max_grant_secs` bounds the
    /// grant.
    command_grantable: bool,
    grant_keys: Vec<[u8; 32]>,
    max_grant_secs: u32,
    /// [`Admit::group_keys`].
    group_keys: Vec<([u8; 32], u32)>,
    labels: Option<RequestLabels>,
    /// Set for a sudo request that took the automatic path (ADR-0016).
    auto: Option<AutoEntry>,
}

/// What the approver knows about a request on the automatic path.
#[derive(Debug, Clone)]
struct AutoEntry {
    /// The mode at admission.
    mode: AutoMode,
    /// [`auto_session_key`].
    key: [u8; 32],
    /// The requester's uid (from `SO_PEERCRED`): the per-user layer.
    uid: u32,
    /// The request's arguments that are valid UTF-8, exactly as sent: the only paths the critical note may name.
    args: Vec<String>,
    /// The text for the judge; `None` when it could not be built (too large).
    input: Option<String>,
    /// Why it is not automatic; in `observe`, why it would not have been.
    reason: Option<CardReason>,
    judgement: Option<Judgement>,
    /// `observe` ran (or started) for it.
    observed: bool,
}

/// The decision state of auto-approval, under the approver's lock: the counts that decide a budget or a suspension are
/// read and written under the same lock as the journal write of the auto-allow.
///
/// Two layers (ADR-0016 §3): the session, which the requester shapes (a wrapper that is a new process each time is a
/// new session), bounds an honest runaway session; the uid, which it cannot shape, is the bound that holds.
#[derive(Debug, Default)]
struct AutoState {
    paused: bool,
    /// Sessions that had a critical request; in memory only (a restart or `auto_resume` clears them).
    suspended: HashSet<[u8; 32]>,
    /// Per session: when its auto-approvals ran, within the rolling hour.
    used: HashMap<[u8; 32], VecDeque<u64>>,
    /// Per uid: when its auto-approvals ran, within the rolling hour.
    used_user: HashMap<u32, VecDeque<u64>>,
    /// Per uid: when its critical verdicts came, within the rolling hour ([`USER_HIGHS`] of them stop the uid).
    highs_user: HashMap<u32, VecDeque<u64>>,
    /// The two counts of the last 24 hours, one bucket per hour (`now / 3600`, at index `hour % 24`): (hour, ran
    /// automatically, came to the owner). A bucket is reused when its hour moves on.
    hours: [(u64, u32, u32); 24],
}

/// The entries of `q` still within the rolling hour.
fn in_window(q: &mut VecDeque<u64>, now: u64) -> usize {
    while q.front().is_some_and(|t| t + BUDGET_WINDOW_SECS <= now) {
        q.pop_front();
    }
    q.len()
}

/// Appends `now` under `key`, first pruning keys with nothing left in the window once the map is large.
fn push_window<K: std::hash::Hash + Eq>(m: &mut HashMap<K, VecDeque<u64>>, key: K, now: u64) {
    if m.len() > 1024 {
        // By the newest entry, not the last: after the wall clock stepped back the last one may be the older.
        m.retain(|_, q| q.iter().max().is_some_and(|t| t + BUDGET_WINDOW_SECS > now));
    }
    m.entry(key).or_default().push_back(now);
}

impl AutoState {
    fn user_suspended(&mut self, uid: u32, now: u64) -> bool {
        self.highs_user.get_mut(&uid).is_some_and(|q| in_window(q, now) >= USER_HIGHS)
    }

    /// The first limit that keeps `key`/`uid` from an automatic approval now: the session's suspension, the uid's,
    /// the session's budget, the uid's. Reads only; nothing is spent.
    fn limit(&mut self, key: &[u8; 32], uid: u32, now: u64, cfg: &AutoConfig) -> Option<CardReason> {
        if self.suspended.contains(key) {
            return Some(CardReason::Suspended);
        }
        if self.user_suspended(uid, now) {
            return Some(CardReason::SuspendedUser);
        }
        if self.used.get_mut(key).is_some_and(|q| in_window(q, now) >= cfg.per_hour as usize) || cfg.per_hour == 0 {
            return Some(CardReason::Budget);
        }
        if self.used_user.get_mut(&uid).is_some_and(|q| in_window(q, now) >= cfg.per_hour_user as usize)
            || cfg.per_hour_user == 0
        {
            return Some(CardReason::BudgetUser);
        }
        None
    }

    /// Counts an automatic approval for the session and the uid.
    fn spend(&mut self, key: [u8; 32], uid: u32, now: u64) {
        push_window(&mut self.used, key, now);
        push_window(&mut self.used_user, uid, now);
    }

    /// A critical verdict: the session is suspended, and the uid gets one more in its rolling hour.
    fn critical(&mut self, key: [u8; 32], uid: u32, now: u64) {
        self.suspended.insert(key);
        push_window(&mut self.highs_user, uid, now);
    }

    fn suspended_users(&mut self, now: u64) -> usize {
        self.highs_user.values_mut().map(|q| in_window(q, now)).filter(|n| *n >= USER_HIGHS).count()
    }

    /// Adds one request to the bucket of the hour `ts` lies in. A bucket of another hour is dropped first, so a clock
    /// that steps back loses counts of its "future" hour instead of mixing them in; nothing here can underflow.
    fn add(&mut self, ts: u64, auto: bool) {
        let hour = ts / 3600;
        let b = &mut self.hours[(hour % 24) as usize];
        if b.0 != hour {
            *b = (hour, 0, 0);
        }
        if auto {
            b.1 = b.1.saturating_add(1);
        } else {
            b.2 = b.2.saturating_add(1);
        }
    }

    /// Counts one request: `auto` is true when it ran without the owner, false when it came to the owner. In observe
    /// mode nothing runs, so `auto` is true when it would have run (no reason stopped it), false when it would have asked.
    fn count(&mut self, now: u64, auto: bool) {
        self.add(now, auto);
    }

    /// (ran automatically, came to the owner) over the buckets of the last 24 hours (hour granularity: a request
    /// leaves the count when its hour is 24 hours old). In observe mode: (would have run, would have asked).
    fn last_day(&self, now: u64) -> (u32, u32) {
        let cur = now / 3600;
        self.hours
            .iter()
            .filter(|b| b.0 <= cur && b.0 > cur.saturating_sub(24))
            .fold((0u32, 0u32), |(a, q), b| (a.saturating_add(b.1), q.saturating_add(b.2)))
    }
}

/// A device key a passkey unlocked (ADR-0014).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Unlock {
    key: Vec<u8>,
    /// Index into `pinned` of the passkey that unlocked it; a revoked one unlocks nothing.
    credential: usize,
    expires_at: u64,
}

#[derive(Debug)]
struct Inner {
    journal: Journal,
    requests: HashMap<String, Entry>,
    grants: Vec<Grant>,
    pinned: Vec<PinnedCredential>,
    unlocks: Vec<Unlock>,
    /// Open hub sign-in nonces → (expiry, issue order); single use, bounded.
    logins: HashMap<[u8; 32], (u64, u64)>,
    login_seq: u64,
    /// Open step-up nonces for vault changes from the phone, like `logins` but never interchangeable with them.
    step_ups: HashMap<[u8; 32], (u64, u64)>,
    /// Open enrolments by token.
    enrolments: HashMap<[u8; 16], Enrolment>,
    history: History,
    secret_log: SecretLog,
    recovery: RecoveryLog,
    sudo_log: crate::sudo_log::SudoLog,
    auto: AutoState,
}

impl Inner {
    /// Every journal write goes through here, so the history sees what the journal sees.
    fn log(&mut self, ts: u64, event: Event) -> Result<Record, JournalError> {
        let rec = self.journal.append(ts, event)?;
        self.history.observe(&rec);
        self.secret_log.observe(&rec);
        self.recovery.observe(&rec);
        self.sudo_log.observe(&rec);
        Ok(rec)
    }
}

#[derive(Debug, Clone)]
enum EnrolState {
    /// Root issued the token; no device used it yet.
    Issued,
    /// A device fetched the challenge; the token cannot start another attempt.
    Begun { nonce: [u8; 32] },
    /// A credential passed every check and waits for root's fingerprint confirmation until `until`.
    /// `vouched_by` is the credential whose assertion vouched for it (none for the first passkey).
    Registered { cred: PinnedCredential, fingerprint: String, until: u64, vouched_by: Option<Vec<u8>> },
    /// The attempt failed; the token is spent.
    Failed(String),
}

#[derive(Debug, Clone)]
struct Enrolment {
    /// Hash prefix of the token, for the journal.
    id: String,
    expires_at: u64,
    state: EnrolState,
}

impl Enrolment {
    fn dead(&self, now: u64) -> bool {
        match &self.state {
            EnrolState::Registered { until, .. } => now >= *until,
            _ => now >= self.expires_at + ENROL_CONFIRM_SECS,
        }
    }
}

/// What a device needs to create a credential (`navigator.credentials.create`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrolBegin {
    pub nonce: [u8; 32],
    pub challenge: Digest32,
    pub rp_id: String,
    pub user_id: Vec<u8>,
    /// Every pinned credential id, revoked ones included: the device must not re-register any of them.
    pub exclude: Vec<Vec<u8>>,
    /// The unrevoked credentials, one of which must vouch for the new one (empty for the first enrolment).
    pub existing: Vec<(Vec<u8>, i64)>,
}

/// The state of an enrolment as root sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnrolStatus {
    Waiting,
    /// `vouched_by`: the fingerprint of the passkey that vouched; `None` for the first passkey, which nothing vouches for.
    Registered {
        fingerprint: String,
        alg: i64,
        backup_eligible: bool,
        vouched_by: Option<String>,
    },
    Failed(String),
}

/// A pinned credential as the admin socket lists it (public data only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialInfo {
    pub fingerprint: String,
    pub alg: i64,
    pub backup_eligible: bool,
    pub revoked: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnrolError {
    UnknownToken,
    TokenUsed,
    Expired,
    NotRegistered,
    TooMany,
    /// The registration failed verification (the code from the verifier).
    Registration(&'static str),
    /// Another credential exists, so an assertion from one of them must vouch for the new one.
    ConfirmationRequired,
    ConfirmationUnexpected,
    Confirmation(PinnedError),
    Duplicate,
    FingerprintMismatch,
    VoucherGone,
    UnknownCredential,
    Journal,
    NoRandomness,
}

impl std::fmt::Display for EnrolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EnrolError::UnknownToken => f.write_str("unknown enrolment token"),
            EnrolError::TokenUsed => f.write_str("enrolment token already used"),
            EnrolError::Expired => f.write_str("enrolment expired"),
            EnrolError::NotRegistered => f.write_str("no device has registered with this token yet"),
            EnrolError::TooMany => f.write_str("too many open enrolments"),
            EnrolError::Registration(code) => write!(f, "registration check failed ({code})"),
            EnrolError::ConfirmationRequired => f.write_str("an enrolled passkey must confirm a new one"),
            EnrolError::ConfirmationUnexpected => f.write_str("no passkey is enrolled yet, nothing can confirm"),
            EnrolError::Confirmation(e) => write!(f, "confirming passkey: {e}"),
            EnrolError::Duplicate => f.write_str("this passkey (or its key) is already enrolled or was revoked"),
            EnrolError::FingerprintMismatch => f.write_str("the fingerprint does not match; nothing was enrolled"),
            EnrolError::VoucherGone => f.write_str(
                "the passkey set changed since this one registered (a voucher was revoked or another was enrolled)",
            ),
            EnrolError::UnknownCredential => f.write_str("no such credential"),
            EnrolError::Journal => f.write_str("journal write failed"),
            EnrolError::NoRandomness => f.write_str("no randomness"),
        }
    }
}

impl std::error::Error for EnrolError {}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
}

pub struct Approver {
    cfg: Config,
    clock: Box<dyn Clock>,
    boot_id: [u8; 16],
    inner: Mutex<Inner>,
    changed: Condvar,
    /// The secret vault (P3-01, ADR-0012), or why it is off.
    vault: Result<Store, String>,
    /// Orders vault commands. Vault I/O never runs under `inner`, so slow disk or a stuck file cannot hold up sudo.
    vault_lock: Mutex<()>,
    /// Per uid: the minute and how many secret requests it has made in it.
    secret_rate: Mutex<HashMap<u32, (u64, u32)>>,
    /// The minute and how many values `rootnod-proxy` fetched in it (P7-07).
    proxy_rate: Mutex<(u64, u32)>,
    /// Bumped after every vault change (value, policy, route, App binding): `rootnod-proxy` compares it before it
    /// serves a cached value, so a `leaked`, a policy or a route change reaches the cache at once. Starts at a random
    /// value, so a restarted approver never repeats the generation an older proxy cached under.
    proxy_gen: std::sync::atomic::AtomicU64,
    /// Per GitHub App key: when its recent JWTs were issued (P7-08), for the rate limit.
    jwt_issued: Mutex<HashMap<String, Vec<u64>>>,
    /// `auto.log` (ADR-0016). Locked after `inner` when both are held, never the other way round.
    auto_log: Mutex<AutoLog>,
    /// The judge's run slots and queue.
    slots: Slots,
    /// The re-hash before an automatic allow, on bounded workers with a deadline.
    rehasher: Rehasher,
    /// Orders pause and resume (their file I/O runs outside `inner`).
    pause_lock: Mutex<()>,
    /// Why auto-approval's state could not be read at start (it is then paused), for the daemon to print.
    auto_state_error: Option<String>,
}

impl std::fmt::Debug for Approver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Approver").field("cfg", &self.cfg).finish_non_exhaustive()
    }
}

/// A fresh single-use nonce in `map` (→ expiry, issue order). At most `max` are open; the oldest is dropped for a new
/// one, so a flood only invalidates others in progress. `None` without randomness.
fn issue_nonce(
    map: &mut HashMap<[u8; 32], (u64, u64)>,
    seq: &mut u64,
    max: usize,
    exp: u64,
    now: u64,
) -> Option<[u8; 32]> {
    let mut nonce = [0u8; 32];
    getrandom::fill(&mut nonce).ok()?;
    map.retain(|_, (e, _)| *e > now);
    if map.len() >= max
        && let Some(oldest) = map.iter().min_by_key(|(_, (_, n))| *n).map(|(k, _)| *k)
    {
        map.remove(&oldest);
    }
    *seq += 1;
    map.insert(nonce, (exp, *seq));
    Some(nonce)
}

/// Spends `nonce` from `map`, whatever happens next.
fn spend_nonce(map: &mut HashMap<[u8; 32], (u64, u64)>, nonce: &[u8; 32], now: u64) -> Result<(), ApproveError> {
    match map.remove(nonce) {
        Some((exp, _)) if exp > now => Ok(()),
        Some(_) => Err(ApproveError::Expired),
        None => Err(ApproveError::NotFound),
    }
}

/// Drops expired unlocks, and the one that runs out first when [`MAX_UNLOCKS`] are live; returns that one.
fn evict_oldest(unlocks: &mut Vec<Unlock>, now: u64) -> Option<Unlock> {
    unlocks.retain(|u| u.expires_at > now);
    if unlocks.len() < MAX_UNLOCKS {
        return None;
    }
    let i = unlocks.iter().enumerate().min_by_key(|(_, u)| u.expires_at).map(|(i, _)| i)?;
    Some(unlocks.remove(i))
}

/// Stores a verified assertion's counter, journaled first so a restart cannot roll it back. False if the journal
/// write failed (the caller then refuses).
fn note_counter(inner: &mut Inner, idx: usize, sign_count: u32, now: u64) -> bool {
    let Some(c) = inner.pinned.get(idx) else { return false };
    if c.sign_count == sign_count {
        return true;
    }
    let credential_id = hex(&c.credential_id);
    if inner.log(now, Event::CredentialCounter { credential_id, sign_count }).is_err() {
        return false;
    }
    if let Some(c) = inner.pinned.get_mut(idx) {
        c.sign_count = sign_count;
    }
    true
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

/// The request id: the first 8 bytes of D in hex. D includes a fresh nonce, so ids do not repeat in practice; a
/// collision with a live request is refused anyway.
fn request_id(d: &Digest32) -> String {
    hex(&d[..8])
}

/// The agent session a secret grant binds to ([`rootnod_core::secret_args::session_anchor`]): the ancestors from the
/// nearest non-shell one upwards, each with its pid,
/// start time and executable (so a recycled pid is someone else). `None` without such an ancestor.
fn session(peer: &PeerInfo) -> Option<Vec<(u32, u64, &[u8])>> {
    let first = rootnod_core::secret_args::session_anchor(&peer.ancestry, peer.uid)?;
    if peer.ancestry_starts.len() != peer.ancestry.len() {
        return None;
    }
    Some(
        peer.ancestry[first..]
            .iter()
            .zip(&peer.ancestry_starts[first..])
            .map(|(a, st)| (a.pid, *st, a.exe.as_slice()))
            .collect(),
    )
}

/// Whose budget and suspension an auto-approval counts against (ADR-0016 §3): the agent session secret grants bind
/// to ([`session`]); without one, the uid alone.
fn auto_session_key(peer: &PeerInfo) -> [u8; 32] {
    let mut h = Sha256::new();
    let mut field = |b: &[u8]| {
        h.update((b.len() as u64).to_be_bytes());
        h.update(b);
    };
    field(b"rootnod/v1/auto-session");
    field(&peer.uid.to_be_bytes());
    match session(peer) {
        Some(s) => {
            field(b"session");
            field(&(s.len() as u64).to_be_bytes());
            for (pid, start, exe) in s {
                field(&pid.to_be_bytes());
                field(&start.to_be_bytes());
                field(exe);
            }
        }
        None => field(b"uid"),
    }
    h.finalize().into()
}

/// The card's words (in the signed rule) for a request from outside the secret's projects (P8-04).
pub const OUTSIDE_PROJECT: &str = "outside its project";

/// The key of a secret grant: uid, the secret's name, the record it was made for and the agent session.
///
/// `record` is the sealed value as stored (its ciphertext, fresh with every store): a grant covers that value under
/// that name only. A secret stored again (`set`, or `rm` and a new one under the same name) or renamed (P8-02: the
/// value is sealed again under the new name) gets new ciphertext, so a grant made before never covers it, and a grant
/// of a renamed secret's old name never follows it. A KEK rotation re-wraps only the DEK and keeps grants.
fn secret_key(uid: u32, name: &str, record: &[u8], session: &[(u32, u64, &[u8])]) -> [u8; 32] {
    let mut h = Sha256::new();
    let mut field = |b: &[u8]| {
        h.update((b.len() as u64).to_be_bytes());
        h.update(b);
    };
    field(b"rootnod/v2/grant-secret");
    field(&uid.to_be_bytes());
    field(name.as_bytes());
    field(&Sha256::digest(record));
    field(&(session.len() as u64).to_be_bytes());
    for (pid, start, exe) in session {
        field(&pid.to_be_bytes());
        field(&start.to_be_bytes());
        field(exe);
    }
    h.finalize().into()
}

/// The key of a "this exact command" grant: uid, PAM service, target user, argv and cwd.
fn command_key(uid: u32, s: &SudoAction) -> [u8; 32] {
    let mut h = Sha256::new();
    let mut field = |b: &[u8]| {
        h.update((b.len() as u64).to_be_bytes());
        h.update(b);
    };
    field(b"rootnod/v1/grant-command");
    field(&uid.to_be_bytes());
    field(s.service.as_bytes());
    field(s.target_user.as_bytes());
    field(&(s.argv.len() as u64).to_be_bytes());
    for a in &s.argv {
        field(a);
    }
    field(&s.cwd);
    h.finalize().into()
}

fn scope_name(s: Scope) -> String {
    match s {
        Scope::Once => "once".into(),
        Scope::GrantCommand { secs } => format!("command:{secs}"),
        Scope::GrantRule { secs } => format!("rule:{secs}"),
        Scope::GrantGroup { secs } => format!("group:{secs}"),
    }
}

fn verdict_name(v: Verdict) -> &'static str {
    match v {
        Verdict::Allow => "allow",
        Verdict::Ask => "ask",
        Verdict::Deny => "deny",
    }
}

impl Approver {
    /// Opens the journal, recovers (every request without a final record becomes `recovered`, never allowable), and
    /// restores unexpired grants.
    pub fn open(
        cfg: Config,
        journal_path: &Path,
        mut pinned: Vec<PinnedCredential>,
        clock: Box<dyn Clock>,
        boot_id: [u8; 16],
    ) -> Result<Self, JournalError> {
        let (mut journal, records) = Journal::open(journal_path)?;
        let now = clock.now();
        let mut open_ids = Vec::new();
        let mut done = HashSet::new();
        let mut grants = Vec::new();
        // Unlocks as journaled, with when they were made; the configuration in force bounds them below.
        let mut unlocks: Vec<(Unlock, u64)> = Vec::new();
        let mut history = History::default();
        let mut secret_log = SecretLog::default();
        let mut recovery = RecoveryLog::default();
        let mut sudo_log = crate::sudo_log::SudoLog::default();
        for (n, rec) in records.iter().enumerate() {
            history.observe(rec);
            secret_log.observe(rec);
            recovery.observe(rec);
            sudo_log.observe(rec);
            let event = &rec.event;
            let corrupt = || JournalError::Corrupt { line: n + 1, why: "bad credential record" };
            match event {
                Event::CredentialEnrolled { credential_id, alg, public_key, sign_count, backup_eligible, .. } => {
                    let (Some(credential_id), Some(public_key)) = (unhex(credential_id), unhex(public_key)) else {
                        return Err(corrupt());
                    };
                    if pinned.iter().any(|c| c.credential_id == credential_id || c.public_key == public_key) {
                        return Err(corrupt());
                    }
                    pinned.push(PinnedCredential {
                        credential_id,
                        alg: *alg,
                        public_key,
                        sign_count: *sign_count,
                        backup_eligible: *backup_eligible,
                        revoked: false,
                    });
                }
                Event::CredentialRevoked { credential_id } => {
                    let id = unhex(credential_id).ok_or_else(corrupt)?;
                    let c = pinned.iter_mut().find(|c| c.credential_id == id).ok_or_else(corrupt)?;
                    c.revoked = true;
                }
                Event::CredentialCounter { credential_id, sign_count } => {
                    let id = unhex(credential_id).ok_or_else(corrupt)?;
                    let c = pinned.iter_mut().find(|c| c.credential_id == id).ok_or_else(corrupt)?;
                    c.sign_count = c.sign_count.max(*sign_count);
                }
                Event::Unlocked { credential_id, key, expires_at } => {
                    let (Some(id), Some(key)) = (unhex(credential_id), unhex(key)) else { return Err(corrupt()) };
                    let credential = pinned.iter().position(|c| c.credential_id == id).ok_or_else(corrupt)?;
                    unlocks.retain(|(u, _)| u.key != key);
                    if *expires_at > now {
                        unlocks.push((Unlock { key, credential, expires_at: *expires_at }, rec.ts));
                    }
                }
                Event::Locked { key } => {
                    let key = unhex(key).ok_or_else(corrupt)?;
                    unlocks.retain(|(u, _)| u.key != key);
                }
                Event::Requested { id, .. } => open_ids.push(id.clone()),
                Event::Denied { id, .. } | Event::Consumed { id } | Event::Recovered { id } => {
                    done.insert(id.clone());
                }
                Event::GrantAdded { uid, kind, key, expires_at, .. } if *expires_at > now => {
                    let kind = match kind.as_str() {
                        "command" => unhex32(key).map(GrantKind::Command),
                        "secret" => unhex32(key).map(GrantKind::Secret),
                        "rule" => key.split_once(':').and_then(|(rule_id, h)| {
                            Some(GrantKind::Rule { rule_id: rule_id.to_string(), policy_hash: unhex32(h)? })
                        }),
                        _ => None,
                    };
                    if let Some(kind) = kind {
                        grants.push(Grant { uid: *uid, kind, expires_at: *expires_at });
                    }
                }
                _ => {}
            }
        }
        for id in open_ids {
            if done.insert(id.clone()) {
                let rec = journal.append(now, Event::Recovered { id })?;
                history.observe(&rec);
                secret_log.observe(&rec);
                sudo_log.observe(&rec);
            }
        }
        // A shorter `unlock_secs` shortens old unlocks; 0 ends them for good (turning it on again brings none back).
        // Unlocks beyond MAX_UNLOCKS go too, as `unlock` would have evicted them.
        let secs = u64::from(cfg.unlock_secs.min(MAX_UNLOCK_SECS));
        let mut live: Vec<Unlock> = Vec::new();
        let mut ended: Vec<Vec<u8>> = Vec::new();
        for (mut u, made) in unlocks {
            u.expires_at = u.expires_at.min(made + secs);
            if secs == 0 || u.expires_at <= now {
                ended.push(u.key);
                continue;
            }
            if let Some(old) = evict_oldest(&mut live, now) {
                ended.push(old.key);
            }
            live.push(u);
        }
        for key in ended {
            let rec = journal.append(now, Event::Locked { key: hex(&key) })?;
            history.observe(&rec);
            secret_log.observe(&rec);
        }
        let unlocks = live;
        journal.append(now, Event::Started { boot_id: hex(&boot_id) })?;
        // Auto-approval's state (ADR-0016): `auto.log` and the pause file. With auto-approval off, nothing in the state
        // directory is read. An unreadable directory pauses it (fail closed); an unreadable log starts empty.
        let mut auto = AutoState::default();
        let mut auto_errors = Vec::new();
        let auto_log = if cfg.auto.mode == AutoMode::Off {
            AutoLog::open_empty(&cfg.auto.state_dir)
        } else {
            let (log, records, why) = AutoLog::open(&cfg.auto.state_dir);
            auto_errors.extend(why);
            // The last 24 hours, rebuilt from the log (a record from the future of a stepped-back clock is skipped).
            let first = (now / 3600).saturating_sub(23);
            for r in records.iter().filter(|r| r.id.is_some() && (first..=now / 3600).contains(&(r.ts / 3600))) {
                match r.outcome.as_deref() {
                    Some("auto") => auto.add(r.ts, true),
                    Some("asked") => auto.add(r.ts, false),
                    _ => {}
                }
            }
            match crate::auto::pause_file_exists(&cfg.auto.state_dir) {
                Ok(p) => auto.paused = p,
                Err(why) => {
                    auto.paused = true;
                    auto_errors.push(format!("{why}; automatic approval is paused"));
                }
            }
            log
        };
        let auto_state_error = (!auto_errors.is_empty()).then(|| auto_errors.join("; "));
        Ok(Approver {
            cfg,
            clock,
            boot_id,
            inner: Mutex::new(Inner {
                journal,
                requests: HashMap::new(),
                grants,
                pinned,
                unlocks,
                logins: HashMap::new(),
                login_seq: 0,
                step_ups: HashMap::new(),
                enrolments: HashMap::new(),
                history,
                secret_log,
                recovery,
                sudo_log,
                auto,
            }),
            changed: Condvar::new(),
            vault: Err("no vault-kek credential".into()),
            vault_lock: Mutex::new(()),
            secret_rate: Mutex::new(HashMap::new()),
            proxy_rate: Mutex::new((0, 0)),
            proxy_gen: std::sync::atomic::AtomicU64::new({
                let mut b = [0u8; 8];
                // Without randomness the clock still differs between starts.
                if getrandom::fill(&mut b).is_err() {
                    b = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map_or(0, |d| d.as_nanos() as u64)
                        .to_le_bytes();
                }
                u64::from_le_bytes(b) >> 1
            }),
            jwt_issued: Mutex::new(HashMap::new()),
            auto_log: Mutex::new(auto_log),
            slots: Slots::default(),
            rehasher: Rehasher::default(),
            pause_lock: Mutex::new(()),
            auto_state_error,
        })
    }

    /// Re-hashes the files the judge read with `f` instead of [`crate::auto::rehash`]: for tests that need a re-hash
    /// that blocks or fails. The daemon never calls it.
    #[must_use]
    pub fn with_rehash(mut self, f: Arc<RehashFn>) -> Self {
        self.rehasher = Rehasher::new(f);
        self
    }

    /// Re-hash workers alive now: running, or past their deadline and not yet returned (at most
    /// [`crate::auto::MAX_STUCK_REHASH`]).
    pub fn rehash_workers(&self) -> usize {
        self.rehasher.workers()
    }

    /// Serves `store` as the vault, or records why there is none.
    #[must_use]
    pub fn with_vault(mut self, vault: Result<Store, String>) -> Self {
        self.vault = vault;
        self.reconcile_renames();
        self
    }

    pub fn config(&self) -> &Config {
        &self.cfg
    }

    /// The approver's clock (Unix seconds), so lists and hints agree with what it journals.
    pub fn now(&self) -> u64 {
        self.clock.now()
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        // A poisoned lock means a thread panicked mid-transition; the journal is the source of truth and every
        // transition is journaled before it takes effect, so continuing is safe. Pending requests stay pending.
        self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn ttl(&self) -> u64 {
        self.cfg.ttl_secs.clamp(1, MAX_TTL_SECS)
    }

    /// Admits a sudo request from `peer` (PAM service `service`) under `policy`.
    pub fn admit_sudo(&self, peer: &PeerInfo, service: &str, policy: &Policy) -> Admission {
        let outcome = policy.evaluate_sudo(&peer.cmdline);
        let target_user = match parse_sudo(&peer.cmdline) {
            Invocation::Run { target_user, .. } => String::from_utf8_lossy(&target_user).into_owned(),
            Invocation::Unparsed => "root".into(),
        };
        let mut nonce = [0u8; 32];
        if getrandom::fill(&mut nonce).is_err() {
            return Admission::Deny { id: String::new(), reason: "no randomness".into() };
        }
        let now = self.clock.now();
        let request = Request {
            host_id: self.cfg.host_id.clone(),
            requester: Requester { uid: peer.uid, pid: peer.pid, start_time: peer.start_time, boot_id: self.boot_id },
            ancestry: peer.ancestry.clone(),
            action: Action::Sudo(SudoAction {
                service: service.to_string(),
                target_user,
                argv: peer.cmdline.clone(),
                cwd: peer.cwd.clone(),
            }),
            rule: RuleRef { id: outcome.rule_id.clone(), policy_hash: policy.hash },
            nonce,
            created_at: now,
            expires_at: now + self.ttl(),
        };
        let auto = self.auto_admit(peer, service, &request, &outcome);
        self.admit_inner(request, &outcome, policy, auto)
    }

    /// The rules checked before the judge is asked (ADR-0016 §3) that need no lock: a plain `sudo [-u root] cmd`
    /// under the PAM service `sudo`, small enough to show and to send, no protected subject in the arguments, nothing
    /// in the arguments the judge would see redacted. `None`
    /// when the request does not take the automatic path at all (auto-approval off, or policy did not say ask).
    fn auto_admit(&self, peer: &PeerInfo, service: &str, request: &Request, outcome: &Outcome) -> Option<AutoEntry> {
        let mode = self.cfg.auto.mode;
        if mode == AutoMode::Off || outcome.verdict != Verdict::Ask {
            return None;
        }
        let Action::Sudo(s) = &request.action else { return None };
        let plain =
            service == "sudo" && matches!(parse_sudo(&s.argv), Invocation::Run { plain: true, target_root: true, .. });
        let mut input = None;
        let reason = if !plain {
            Some(CardReason::NotPlain)
        } else if parse_sudo(&s.argv).command().is_some_and(rootnod_policy::discloses_command) {
            // Other services' secrets are the owner's to hand out, never the judge's (review M2).
            Some(CardReason::Protected("other services' secrets"))
        } else if request.encode().map_or(true, |c| c.len() > crate::hub::SHOW_LIMIT) {
            Some(CardReason::TooLarge)
        } else {
            match rootnod_judge::sudo_input(s, &request.ancestry, &self.cfg.auto.language) {
                Err(_) => Some(CardReason::TooLarge),
                Ok(i) => match rootnod_judge::protected_in_args(&s.argv) {
                    Some(c) => {
                        input = Some(i);
                        Some(CardReason::Protected(c))
                    }
                    // The judge would read the command with a value hidden, or with bytes shown as U+FFFD: it never
                    // gets it (ADR-0016 §3).
                    None if rootnod_judge::sudo_redacted(s) || rootnod_judge::sudo_unshowable(s) => {
                        Some(CardReason::Redacted)
                    }
                    None => {
                        input = Some(i);
                        None
                    }
                },
            }
        };
        Some(AutoEntry {
            mode,
            key: auto_session_key(peer),
            uid: peer.uid,
            args: s.argv.iter().filter_map(|a| std::str::from_utf8(a).ok().map(str::to_owned)).collect(),
            input,
            reason,
            judgement: None,
            observed: false,
        })
    }

    /// Admits a fully built sudo request with its policy outcome.
    pub fn admit(&self, request: Request, outcome: &Outcome, policy: &Policy) -> Admission {
        self.admit_inner(request, outcome, policy, None)
    }

    fn admit_inner(&self, request: Request, outcome: &Outcome, policy: &Policy, auto: Option<AutoEntry>) -> Admission {
        // File checks happen before taking the lock: a path on a hanging mount must stall only this request.
        let command_grantable = self.cfg.command_grants
            && outcome.verdict == Verdict::Ask
            && matches!(&request.action, Action::Sudo(s) if self.cfg.trust.command_grantable(s));
        let grant_keys = match &request.action {
            Action::Sudo(s) => vec![command_key(request.requester.uid, s)],
            Action::Secret(_) => Vec::new(),
        };
        let a = Admit {
            verdict: outcome.verdict,
            rule_id: outcome.rule_id.clone(),
            deny_reason: None,
            rule_grantable: outcome.rule_grantable && outcome.rule_id != DEFAULT_RULE_ID,
            command_grantable,
            grant_keys,
            max_grant_secs: self.cfg.max_command_grant_secs,
            group_keys: Vec::new(),
        };
        let covered =
            |grants: &[Grant], now: u64| Self::grant_covers(grants, &request, outcome, command_grantable, policy, now);
        self.admit_labelled(request.clone(), a, None, &covered, auto)
    }

    fn admit_with(&self, request: Request, a: Admit, covered: &dyn Fn(&[Grant], u64) -> bool) -> Admission {
        self.admit_labelled(request, a, None, covered, None)
    }

    /// [`Self::admit_with`] with the card's labels for a request that waits (P7-06).
    fn admit_labelled(
        &self,
        request: Request,
        a: Admit,
        labels: Option<RequestLabels>,
        covered: &dyn Fn(&[Grant], u64) -> bool,
        mut auto: Option<AutoEntry>,
    ) -> Admission {
        let c = match request.encode() {
            Ok(c) => c,
            Err(e) => return Admission::Deny { id: String::new(), reason: format!("invalid request: {e}") },
        };
        let d = rootnod_core::digest_of(&c);
        let id = request_id(&d);
        let now = self.clock.now();
        let mut inner = self.lock();
        // A judging request whose judge never came back is journaled expired, as `wait` would, a minute after expiry,
        // so it no longer counts against `MAX_PENDING` for every user.
        let stale: Vec<String> = inner
            .requests
            .iter()
            .filter(|(_, e)| e.status == Status::Judging && e.request.expires_at + 60 <= now)
            .map(|(k, _)| k.clone())
            .collect();
        for k in stale {
            let _ = inner
                .log(now, Event::Denied { id: k.clone(), via: "expired".into(), reason: "no decision in time".into() });
            inner.requests.remove(&k);
        }
        // Decided entries whose waiter never came back (it went away) are dropped a minute after expiry.
        inner.requests.retain(|_, e| {
            matches!(e.status, Status::Judging | Status::Pending | Status::Approved(_))
                || e.request.expires_at + 60 > now
        });
        if inner.requests.contains_key(&id) {
            return Admission::Deny { id, reason: "duplicate request id".into() };
        }
        let journaled = inner.log(
            now,
            Event::Requested {
                id: id.clone(),
                c: hex(&c),
                rule: a.rule_id.clone(),
                verdict: verdict_name(a.verdict).into(),
            },
        );
        if journaled.is_err() {
            return Admission::Deny { id, reason: "journal write failed".into() };
        }
        let deny = |inner: &mut Inner, via: &str, reason: &str| {
            let _ = inner.log(now, Event::Denied { id: id.clone(), via: via.into(), reason: reason.into() });
            Admission::Deny { id: id.clone(), reason: reason.into() }
        };
        let allow = |inner: &mut Inner, via: &'static str| {
            let ok = inner
                .log(now, Event::Allowed { id: id.clone(), via: via.into(), scope: None, credential: None })
                .and_then(|_| inner.log(now, Event::Consumed { id: id.clone() }));
            match ok {
                Ok(_) => Admission::Allow { id: id.clone(), via },
                Err(_) => Admission::Deny { id: id.clone(), reason: "journal write failed".into() },
            }
        };
        match a.verdict {
            Verdict::Deny => {
                let reason = a.deny_reason.clone().unwrap_or_else(|| format!("denied by rule {}", a.rule_id));
                deny(&mut inner, "policy", &reason)
            }
            Verdict::Allow => allow(&mut inner, "policy"),
            Verdict::Ask => {
                if covered(&inner.grants, now) {
                    return allow(&mut inner, "grant");
                }
                let pending =
                    inner.requests.values().filter(|e| matches!(e.status, Status::Pending | Status::Judging)).count();
                if pending >= MAX_PENDING {
                    return deny(&mut inner, "invalid", "too many pending requests");
                }
                // Any local user may ask for a secret, so one user's secret requests have a small cap of their own.
                if matches!(request.action, Action::Secret(_)) {
                    let uid = request.requester.uid;
                    let mine = inner
                        .requests
                        .values()
                        .filter(|e| {
                            e.status == Status::Pending
                                && e.request.requester.uid == uid
                                && matches!(e.request.action, Action::Secret(_))
                        })
                        .count();
                    if mine >= MAX_PENDING_SECRETS_PER_UID {
                        return deny(&mut inner, "invalid", "too many pending secret requests");
                    }
                }
                let expires_at = request.expires_at;
                // ADR-0016: in low or medium, the rules that need the lock (pause, suspension, budget), then either
                // held back for the judge or, with the first reason that applies, an ordinary pending request.
                let mut status = Status::Pending;
                let mut asked = None;
                if let Some(ae) = auto.as_mut().filter(|ae| ae.mode.decides()) {
                    let reason = if inner.auto.paused {
                        Some(CardReason::Paused)
                    } else if ae.reason.is_some() {
                        ae.reason.take()
                    } else {
                        inner.auto.limit(&ae.key, ae.uid, now, &self.cfg.auto)
                    };
                    match reason {
                        Some(r) => {
                            inner.auto.count(now, false);
                            asked = Some(AutoRecord::judged(now, &id, ae.mode, None, None, false, Some(&r)));
                            ae.reason = Some(r);
                        }
                        None => status = Status::Judging,
                    }
                }
                let judging = status == Status::Judging;
                inner.requests.insert(
                    id.clone(),
                    Entry {
                        request,
                        c,
                        d,
                        status,
                        rule_grantable: a.rule_grantable,
                        command_grantable: a.command_grantable,
                        grant_keys: a.grant_keys,
                        max_grant_secs: a.max_grant_secs,
                        group_keys: a.group_keys,
                        labels,
                        auto,
                    },
                );
                drop(inner);
                if let Some(r) = asked {
                    // Not fatal: the request goes to the owner either way.
                    let _ = self.auto_log_lock().append(&r);
                }
                if judging { Admission::Judge { id } } else { Admission::Ask { id, code: short_code(&d), expires_at } }
            }
        }
    }

    /// A rule grant acts as a temporary allow rule, so it covers only requests the rule matches with allow semantics.
    /// A command grant covers the identical command only while the files it names are still root-only writable
    /// (checked again now, not just when the grant was made).
    fn grant_covers(
        grants: &[Grant],
        r: &Request,
        outcome: &Outcome,
        command_grantable: bool,
        policy: &Policy,
        now: u64,
    ) -> bool {
        let Action::Sudo(s) = &r.action else { return false };
        let key = command_key(r.requester.uid, s);
        grants.iter().any(|g| {
            g.uid == r.requester.uid
                && g.expires_at > now
                && match &g.kind {
                    GrantKind::Command(k) => *k == key && command_grantable,
                    GrantKind::Secret(_) => false,
                    GrantKind::Rule { rule_id, policy_hash } => {
                        *rule_id == r.rule.id
                            && *policy_hash == policy.hash
                            && rule_id != DEFAULT_RULE_ID
                            && outcome.rule_grantable
                    }
                }
        })
    }

    /// Waits for the decision on `id`, polling `still_connected` about every 200 ms. On approval it journals
    /// `consumed` (fsynced) and returns `Allow`; the caller then replies. Everything else denies.
    pub fn wait(&self, id: &str, still_connected: &dyn Fn() -> bool) -> Final {
        let mut inner = self.lock();
        loop {
            let now = self.clock.now();
            let Some(entry) = inner.requests.get(id) else { return Final::Deny("unknown request") };
            match entry.status {
                Status::Approved(_) => {
                    if inner.log(now, Event::Consumed { id: id.into() }).is_err() {
                        return Final::Deny("journal write failed");
                    }
                    self.set(&mut inner, id, Status::Consumed);
                    return Final::Allow;
                }
                Status::Denied => {
                    self.collect(&mut inner, id);
                    return Final::Deny("denied");
                }
                Status::Expired => {
                    self.collect(&mut inner, id);
                    return Final::Deny("expired");
                }
                Status::Abandoned | Status::Consumed => return Final::Deny("not pending"),
                // A judging request is waited for like a pending one: expiry and the requester leaving end it, and
                // only `judge` can allow it.
                Status::Pending | Status::Judging => {
                    if now >= entry.request.expires_at {
                        let _ = inner.log(
                            now,
                            Event::Denied {
                                id: id.into(),
                                via: "expired".into(),
                                reason: "no decision in time".into(),
                            },
                        );
                        self.set(&mut inner, id, Status::Expired);
                        self.collect(&mut inner, id);
                        return Final::Deny("expired");
                    }
                    if !still_connected() {
                        let _ = inner.log(
                            now,
                            Event::Denied {
                                id: id.into(),
                                via: "abandoned".into(),
                                reason: "requester went away".into(),
                            },
                        );
                        self.set(&mut inner, id, Status::Abandoned);
                        return Final::Deny("abandoned");
                    }
                }
            }
            inner = self.changed.wait_timeout(inner, POLL).unwrap_or_else(std::sync::PoisonError::into_inner).0;
        }
    }

    /// Sets a status. Entries the waiter has collected (consumed, abandoned) are dropped at once; denied and expired
    /// entries stay until their waiter reports them, and are pruned by `admit` once well past expiry.
    fn set(&self, inner: &mut Inner, id: &str, status: Status) {
        let drop_now = matches!(status, Status::Consumed | Status::Abandoned);
        if let Some(e) = inner.requests.get_mut(id) {
            e.status = status;
        }
        if drop_now {
            inner.requests.remove(id);
        }
        self.changed.notify_all();
    }

    fn collect(&self, inner: &mut Inner, id: &str) {
        inner.requests.remove(id);
        self.changed.notify_all();
    }

    /// Whether `e` may still be approved with a group grant: offered at admission and its group still opted in (the
    /// owner may switch it off while the request is pending; then the scope is refused, fail closed).
    fn group_offered(inner: &Inner, e: &Entry) -> bool {
        !e.group_keys.is_empty()
            && e.labels.as_ref().and_then(|l| l.group.as_ref()).is_some_and(|g| inner.secret_log.group_grant(&g.name))
    }

    fn check_scope(&self, e: &Entry, scope: Scope, group_on: bool) -> Result<(), ApproveError> {
        match scope {
            Scope::Once => Ok(()),
            Scope::GrantCommand { secs } if secs > 0 && secs <= e.max_grant_secs && e.command_grantable => Ok(()),
            Scope::GrantRule { secs } if secs > 0 && secs <= self.cfg.max_rule_grant_secs && e.rule_grantable => Ok(()),
            // At most the asked-for secret's own grant length; each covered secret gets at most its own.
            Scope::GrantGroup { secs } if secs > 0 && secs <= e.max_grant_secs && e.command_grantable && group_on => {
                Ok(())
            }
            _ => Err(ApproveError::ScopeNotAllowed),
        }
    }

    /// Approves `id` with a passkey assertion over `approval_challenge(D, scope)`. Verification happens under the lock,
    /// so of several concurrent or replayed assertions exactly one can approve.
    pub fn approve(&self, id: &str, scope: Scope, resp: AssertionResponse<'_>) -> Result<(), ApproveError> {
        let now = self.clock.now();
        let mut inner = self.lock();
        let e = inner.requests.get(id).ok_or(ApproveError::NotFound)?;
        if e.status != Status::Pending {
            return Err(ApproveError::NotPending);
        }
        if now >= e.request.expires_at {
            let _ = inner.log(
                now,
                Event::Denied { id: id.into(), via: "expired".into(), reason: "assertion after expiry".into() },
            );
            self.set(&mut inner, id, Status::Expired);
            return Err(ApproveError::Expired);
        }
        self.check_scope(e, scope, Self::group_offered(&inner, e))?;
        let challenge = approval_challenge(&e.d, scope);
        let rp = RelyingParty { id: &self.cfg.rp_id, origin: &self.cfg.origin };
        let (idx, asserted) = match verify_pinned(rp, &challenge, &inner.pinned, resp) {
            Ok(v) => v,
            Err(err) => {
                let code = match err {
                    PinnedError::Check(c) => c.code().to_string(),
                    other => other.to_string(),
                };
                let _ = inner.log(now, Event::AssertionRejected { id: id.into(), code });
                return Err(ApproveError::Assertion(err));
            }
        };
        if !note_counter(&mut inner, idx, asserted.sign_count, now) {
            return Err(ApproveError::Journal);
        }
        self.record_approval(&mut inner, id, scope, "approval", Some(idx), now)
    }

    /// Approves `id` from the root terminal (P1-07): scope once only.
    pub fn approve_terminal(&self, id: &str) -> Result<(), ApproveError> {
        let now = self.clock.now();
        let mut inner = self.lock();
        let e = inner.requests.get(id).ok_or(ApproveError::NotFound)?;
        if e.status != Status::Pending {
            return Err(ApproveError::NotPending);
        }
        if now >= e.request.expires_at {
            self.set(&mut inner, id, Status::Expired);
            return Err(ApproveError::Expired);
        }
        self.record_approval(&mut inner, id, Scope::Once, "terminal", None, now)
    }

    fn record_approval(
        &self,
        inner: &mut Inner,
        id: &str,
        scope: Scope,
        via: &str,
        credential: Option<usize>,
        now: u64,
    ) -> Result<(), ApproveError> {
        inner
            .log(now, Event::Allowed { id: id.into(), via: via.into(), scope: Some(scope_name(scope)), credential })
            .map_err(|_| ApproveError::Journal)?;
        let e = inner.requests.get(id).ok_or(ApproveError::NotFound)?;
        let uid = e.request.requester.uid;
        let grants: Vec<(GrantKind, u64)> = match (scope, &e.request.action) {
            (Scope::GrantCommand { secs }, Action::Sudo(_)) => {
                e.grant_keys.first().map(|k| (GrantKind::Command(*k), now + u64::from(secs))).into_iter().collect()
            }
            // One grant per secret (a batch has several), each bound to its own name and the session.
            (Scope::GrantCommand { secs }, Action::Secret(_)) => {
                e.grant_keys.iter().map(|k| (GrantKind::Secret(*k), now + u64::from(secs))).collect()
            }
            // P8-05: one single-secret grant per secret of the group fixed at admission, each for the approved length
            // but at most its own: the same grants a single approval of each would make, so a later request is covered
            // exactly as by those (its current policy, value, uid and session), and nothing new is journaled.
            (Scope::GrantGroup { secs }, Action::Secret(_)) => {
                e.group_keys.iter().map(|(k, own)| (GrantKind::Secret(*k), now + u64::from(secs.min(*own)))).collect()
            }
            (Scope::GrantRule { secs }, _) => vec![(
                GrantKind::Rule { rule_id: e.request.rule.id.clone(), policy_hash: e.request.rule.policy_hash },
                now + u64::from(secs),
            )],
            _ => Vec::new(),
        };
        for (kind, expires_at) in grants {
            let (k, key) = match &kind {
                GrantKind::Command(k) => ("command", hex(k)),
                GrantKind::Secret(k) => ("secret", hex(k)),
                GrantKind::Rule { rule_id, policy_hash } => ("rule", format!("{rule_id}:{}", hex(policy_hash))),
            };
            // A grant that cannot be journaled is not added: it would not survive a restart, and the approval itself
            // still stands for this request.
            if inner.log(now, Event::GrantAdded { id: id.into(), uid, kind: k.into(), key, expires_at }).is_ok() {
                inner.grants.push(Grant { uid, kind, expires_at });
            }
        }
        self.set(inner, id, Status::Approved(scope));
        Ok(())
    }

    /// Denies a pending request (owner on the phone, or the root terminal).
    pub fn deny(&self, id: &str, via: &str) -> Result<(), ApproveError> {
        let now = self.clock.now();
        let mut inner = self.lock();
        let e = inner.requests.get(id).ok_or(ApproveError::NotFound)?;
        if e.status != Status::Pending {
            return Err(ApproveError::NotPending);
        }
        inner
            .log(now, Event::Denied { id: id.into(), via: via.into(), reason: "denied by the owner".into() })
            .map_err(|_| ApproveError::Journal)?;
        self.set(&mut inner, id, Status::Denied);
        Ok(())
    }

    /// Pending, unexpired requests, oldest first.
    /// A new hub sign-in nonce (the passkey signs [`login_challenge`] of it). At most [`MAX_LOGINS`] are open; the
    /// oldest is dropped for a new one, so a flood only invalidates other sign-ins in progress.
    pub fn login_begin(&self) -> Option<[u8; 32]> {
        let now = self.clock.now();
        let mut inner = self.lock();
        let Inner { logins, login_seq, .. } = &mut *inner;
        issue_nonce(logins, login_seq, MAX_LOGINS, now + LOGIN_TTL_SECS, now)
    }

    /// Verifies a sign-in assertion over [`login_challenge`]`(nonce)` against the pinned keys. The nonce is spent
    /// first, whatever the outcome. Returns the credential id. A sign-in grants the hub session no approval power.
    pub fn login_finish(&self, nonce: &[u8; 32], resp: AssertionResponse<'_>) -> Result<Vec<u8>, ApproveError> {
        let now = self.clock.now();
        let mut inner = self.lock();
        spend_nonce(&mut inner.logins, nonce, now)?;
        let rp = RelyingParty { id: &self.cfg.rp_id, origin: &self.cfg.origin };
        let (idx, asserted) =
            verify_pinned(rp, &login_challenge(nonce), &inner.pinned, resp).map_err(ApproveError::Assertion)?;
        if !note_counter(&mut inner, idx, asserted.sign_count, now) {
            return Err(ApproveError::Journal);
        }
        inner.pinned.get(idx).map(|c| c.credential_id.clone()).ok_or(ApproveError::NotFound)
    }

    // ---------- unlock (ADR-0014)

    /// How long an unlock lasts; 0 means unlocking is off.
    pub fn unlock_secs(&self) -> u32 {
        self.cfg.unlock_secs.min(MAX_UNLOCK_SECS)
    }

    /// A sign-in that also unlocks `key`: the passkey signed [`unlock_challenge`]`(nonce, key, unlock_secs)` over a
    /// sign-in nonce from [`Approver::login_begin`]. The nonce is spent first, whatever the outcome. Returns the
    /// credential id (the hub's session) and when the unlock runs out. A key unlocked again gets the new expiry.
    pub fn unlock(
        &self,
        nonce: &[u8; 32],
        key: &[u8],
        resp: AssertionResponse<'_>,
    ) -> Result<(Vec<u8>, u64), ApproveError> {
        let now = self.clock.now();
        let secs = self.unlock_secs();
        let mut inner = self.lock();
        spend_nonce(&mut inner.logins, nonce, now)?;
        if secs == 0 {
            return Err(ApproveError::Device("unlocking is off"));
        }
        if !valid_device_key(key) {
            return Err(ApproveError::Device("bad device key"));
        }
        let rp = RelyingParty { id: &self.cfg.rp_id, origin: &self.cfg.origin };
        let (idx, asserted) = verify_pinned(rp, &unlock_challenge(nonce, key, secs), &inner.pinned, resp)
            .map_err(ApproveError::Assertion)?;
        if !note_counter(&mut inner, idx, asserted.sign_count, now) {
            return Err(ApproveError::Journal);
        }
        let credential_id = inner.pinned.get(idx).map(|c| c.credential_id.clone()).ok_or(ApproveError::NotFound)?;
        let expires_at = now + u64::from(secs);
        inner
            .log(now, Event::Unlocked { credential_id: hex(&credential_id), key: hex(key), expires_at })
            .map_err(|_| ApproveError::Journal)?;
        inner.unlocks.retain(|u| u.key != key);
        // The oldest unlock makes room, journaled, so a restart does not bring it back.
        let mut kept = std::mem::take(&mut inner.unlocks);
        let evicted = evict_oldest(&mut kept, now);
        inner.unlocks = kept;
        if let Some(old) = evicted
            && inner.log(now, Event::Locked { key: hex(&old.key) }).is_err()
        {
            return Err(ApproveError::Journal);
        }
        inner.unlocks.push(Unlock { key: key.to_vec(), credential: idx, expires_at });
        Ok((credential_id, expires_at))
    }

    /// Approves `id` once with an unlocked device key's signature over [`device_approval_message`]`(D)`. The key must
    /// be unlocked now, by a passkey that is still pinned, and unlocking must still be on. Verified under the lock,
    /// like [`Approver::approve`], so one signature approves at most once.
    pub fn approve_device(&self, id: &str, key: &[u8], signature: &[u8]) -> Result<(), ApproveError> {
        let now = self.clock.now();
        let mut inner = self.lock();
        let e = inner.requests.get(id).ok_or(ApproveError::NotFound)?;
        if e.status != Status::Pending {
            return Err(ApproveError::NotPending);
        }
        if now >= e.request.expires_at {
            let _ = inner.log(
                now,
                Event::Denied { id: id.into(), via: "expired".into(), reason: "approval after expiry".into() },
            );
            self.set(&mut inner, id, Status::Expired);
            return Err(ApproveError::Expired);
        }
        let d = e.d;
        if self.unlock_secs() == 0 {
            return Err(ApproveError::Device("unlocking is off"));
        }
        let unlock = inner
            .unlocks
            .iter()
            .find(|u| u.key == key && u.expires_at > now)
            .filter(|u| inner.pinned.get(u.credential).is_some_and(|c| !c.revoked))
            .cloned();
        let Some(unlock) = unlock else { return Err(ApproveError::Device("locked")) };
        if !verify_device_signature(key, &device_approval_message(&d), signature) {
            let _ = inner.log(now, Event::AssertionRejected { id: id.into(), code: "device_signature".into() });
            return Err(ApproveError::Device("bad device signature"));
        }
        self.record_approval(&mut inner, id, Scope::Once, "unlock", Some(unlock.credential), now)
    }

    /// Locks `key` again (sign-out on the phone). Locking a key that is not unlocked is not an error.
    /// The key is dropped from memory first, so it is locked for this run even if the journal write fails (the error
    /// says that a restart could bring it back until its expiry).
    pub fn lock_device(&self, key: &[u8]) -> Result<(), ApproveError> {
        let now = self.clock.now();
        let mut inner = self.lock();
        if !inner.unlocks.iter().any(|u| u.key == key && u.expires_at > now) {
            return Ok(());
        }
        inner.unlocks.retain(|u| u.key != key);
        inner.log(now, Event::Locked { key: hex(key) }).map_err(|_| ApproveError::Journal)?;
        Ok(())
    }

    // ---------- enrolment (P2-05, ADR-0003 §6, RT-07)

    /// Root issues a single-use enrolment token (admin socket only). Returns it with its expiry.
    pub fn enrol_issue(&self) -> Result<([u8; 16], u64), EnrolError> {
        let mut token = [0u8; 16];
        getrandom::fill(&mut token).map_err(|_| EnrolError::NoRandomness)?;
        let now = self.clock.now();
        let mut inner = self.lock();
        inner.enrolments.retain(|_, e| !e.dead(now));
        if inner.enrolments.len() >= MAX_ENROLMENTS {
            return Err(EnrolError::TooMany);
        }
        let id = hex(&Sha256::digest(token)[..8]);
        inner.log(now, Event::EnrolmentIssued { enrolment: id.clone() }).map_err(|_| EnrolError::Journal)?;
        let expires_at = now + ENROL_TTL_SECS;
        inner.enrolments.insert(token, Enrolment { id, expires_at, state: EnrolState::Issued });
        Ok((token, expires_at))
    }

    /// A device starts enrolling with `token` (via the hub). The token can start exactly one attempt.
    pub fn enrol_begin(&self, token: &[u8; 16]) -> Result<EnrolBegin, EnrolError> {
        let mut nonce = [0u8; 32];
        getrandom::fill(&mut nonce).map_err(|_| EnrolError::NoRandomness)?;
        let now = self.clock.now();
        let mut inner = self.lock();
        let e = inner.enrolments.get_mut(token).ok_or(EnrolError::UnknownToken)?;
        if !matches!(e.state, EnrolState::Issued) {
            return Err(EnrolError::TokenUsed);
        }
        if now >= e.expires_at {
            return Err(EnrolError::Expired);
        }
        e.state = EnrolState::Begun { nonce };
        let eid = e.id.clone();
        if inner.log(now, Event::EnrolmentBegun { enrolment: eid }).is_err() {
            if let Some(e) = inner.enrolments.get_mut(token) {
                e.state = EnrolState::Failed("journal write failed".into());
            }
            return Err(EnrolError::Journal);
        }
        let user_id =
            Sha256::digest([b"rootnod/v1/user\0".as_slice(), self.cfg.host_id.as_bytes()].concat())[..16].to_vec();
        Ok(EnrolBegin {
            nonce,
            challenge: enroll_challenge(token, &nonce),
            rp_id: self.cfg.rp_id.clone(),
            user_id,
            exclude: inner.pinned.iter().map(|c| c.credential_id.clone()).collect(),
            existing: inner.pinned.iter().filter(|c| !c.revoked).map(|c| (c.credential_id.clone(), c.alg)).collect(),
        })
    }

    /// The device sends its registration, plus (when a credential is already pinned) an assertion of a pinned
    /// credential over [`enroll_confirm_challenge`]. Any failure spends the token. On success the credential waits for
    /// root's confirmation; the returned fingerprint is what the device shows.
    pub fn enrol_finish(
        &self,
        nonce: &[u8; 32],
        client_data_json: &[u8],
        attestation_object: &[u8],
        confirm: Option<AssertionResponse<'_>>,
    ) -> Result<String, EnrolError> {
        let now = self.clock.now();
        let mut inner = self.lock();
        let Some((token, eid, expires_at)) = inner.enrolments.iter().find_map(|(t, e)| match e.state {
            EnrolState::Begun { nonce: n } if n == *nonce => Some((*t, e.id.clone(), e.expires_at)),
            _ => None,
        }) else {
            return Err(EnrolError::UnknownToken);
        };
        let result = self.check_registration(
            &mut inner,
            &token,
            nonce,
            expires_at,
            now,
            client_data_json,
            attestation_object,
            confirm,
        );
        let (state, event, out) = match result {
            Ok((cred, vouched_by)) => {
                let fingerprint = cred.fingerprint();
                (
                    EnrolState::Registered {
                        cred,
                        fingerprint: fingerprint.clone(),
                        until: now + ENROL_CONFIRM_SECS,
                        vouched_by,
                    },
                    Event::EnrolmentRegistered { enrolment: eid, fingerprint: fingerprint.clone() },
                    Ok(fingerprint),
                )
            }
            Err(err) => (
                EnrolState::Failed(err.to_string()),
                Event::EnrolmentFailed { enrolment: eid, reason: err.to_string() },
                Err(err),
            ),
        };
        if let Some(e) = inner.enrolments.get_mut(&token) {
            e.state = state;
        }
        if inner.log(now, event).is_err() {
            if let Some(e) = inner.enrolments.get_mut(&token) {
                e.state = EnrolState::Failed("journal write failed".into());
            }
            return Err(EnrolError::Journal);
        }
        out
    }

    #[allow(clippy::too_many_arguments)]
    fn check_registration(
        &self,
        inner: &mut Inner,
        token: &[u8; 16],
        nonce: &[u8; 32],
        expires_at: u64,
        now: u64,
        client_data_json: &[u8],
        attestation_object: &[u8],
        confirm: Option<AssertionResponse<'_>>,
    ) -> Result<(PinnedCredential, Option<Vec<u8>>), EnrolError> {
        if now >= expires_at {
            return Err(EnrolError::Expired);
        }
        let rp = RelyingParty { id: &self.cfg.rp_id, origin: &self.cfg.enroll_origin };
        let new =
            webauthn::verify_registration(rp, &enroll_challenge(token, nonce), client_data_json, attestation_object)
                .map_err(|e| EnrolError::Registration(e.code()))?;
        let cred = PinnedCredential::from_registration(new);
        // The same id or the same key, revoked ones included: a revoked key never comes back under a new id.
        let same = |c: &PinnedCredential| c.credential_id == cred.credential_id || c.public_key == cred.public_key;
        let taken = inner.pinned.iter().any(same)
            || inner.enrolments.values().any(|e| matches!(&e.state, EnrolState::Registered { cred: c, .. } if same(c)));
        if taken {
            return Err(EnrolError::Duplicate);
        }
        let vouching_needed = inner.pinned.iter().any(|c| !c.revoked);
        match (vouching_needed, confirm) {
            (true, None) => Err(EnrolError::ConfirmationRequired),
            (false, Some(_)) => Err(EnrolError::ConfirmationUnexpected),
            (false, None) => Ok((cred, None)),
            (true, Some(resp)) => {
                let challenge = enroll_confirm_challenge(nonce, attestation_object);
                let (idx, asserted) =
                    verify_pinned(rp, &challenge, &inner.pinned, resp).map_err(EnrolError::Confirmation)?;
                if !note_counter(inner, idx, asserted.sign_count, now) {
                    return Err(EnrolError::Journal);
                }
                let voucher = inner.pinned.get(idx).map(|c| c.credential_id.clone());
                Ok((cred, voucher))
            }
        }
    }

    /// The enrolment's state, for root's terminal.
    pub fn enrol_status(&self, token: &[u8; 16]) -> Result<EnrolStatus, EnrolError> {
        let now = self.clock.now();
        let inner = self.lock();
        let e = inner.enrolments.get(token).ok_or(EnrolError::UnknownToken)?;
        match &e.state {
            EnrolState::Failed(why) => Ok(EnrolStatus::Failed(why.clone())),
            _ if e.dead(now) => Err(EnrolError::Expired),
            EnrolState::Registered { cred, fingerprint, vouched_by, .. } => Ok(EnrolStatus::Registered {
                fingerprint: fingerprint.clone(),
                alg: cred.alg,
                backup_eligible: cred.backup_eligible,
                vouched_by: vouched_by
                    .as_ref()
                    .and_then(|v| inner.pinned.iter().find(|c| c.credential_id == *v))
                    .map(PinnedCredential::fingerprint),
            }),
            EnrolState::Issued | EnrolState::Begun { .. } if now >= e.expires_at => Err(EnrolError::Expired),
            EnrolState::Issued | EnrolState::Begun { .. } => Ok(EnrolStatus::Waiting),
        }
    }

    /// Root ends an enrolment early (interrupted, or an error on its side): the token is gone whatever its state, so a
    /// link that outlives its page cannot be used through a later one.
    pub fn enrol_cancel(&self, token: &[u8; 16]) -> Result<(), EnrolError> {
        let now = self.clock.now();
        let mut inner = self.lock();
        let e = inner.enrolments.remove(token).ok_or(EnrolError::UnknownToken)?;
        let event = match e.state {
            EnrolState::Registered { .. } => Event::EnrolmentRejected { enrolment: e.id },
            _ => Event::EnrolmentFailed { enrolment: e.id, reason: "cancelled by root".into() },
        };
        let _ = inner.log(now, event);
        Ok(())
    }

    /// Root's decision after comparing fingerprints: `Some(fingerprint)` pins the credential if it is exactly the one
    /// that registered (journaled and fsynced first); `None` refuses. Either way the token is gone afterwards. The
    /// vouching is re-checked here: the voucher must still be active, and a first passkey (vouched for by nothing) is
    /// refused if another passkey got pinned meanwhile.
    pub fn enrol_confirm(&self, token: &[u8; 16], accept: Option<&str>) -> Result<(), EnrolError> {
        let now = self.clock.now();
        let mut inner = self.lock();
        let e = inner.enrolments.get(token).ok_or(EnrolError::UnknownToken)?;
        let EnrolState::Registered { cred, fingerprint, until, vouched_by } = e.state.clone() else {
            return Err(EnrolError::NotRegistered);
        };
        let eid = e.id.clone();
        inner.enrolments.remove(token);
        let check = match accept {
            None => Ok(()),
            Some(_) if now >= until => Err(EnrolError::Expired),
            Some(fp) if fp != fingerprint => Err(EnrolError::FingerprintMismatch),
            Some(_) => {
                let voucher_ok = match &vouched_by {
                    Some(v) => inner.pinned.iter().any(|c| c.credential_id == *v && !c.revoked),
                    None => !inner.pinned.iter().any(|c| !c.revoked),
                };
                let same =
                    |c: &PinnedCredential| c.credential_id == cred.credential_id || c.public_key == cred.public_key;
                if !voucher_ok {
                    Err(EnrolError::VoucherGone)
                } else if inner.pinned.iter().any(same) {
                    Err(EnrolError::Duplicate)
                } else {
                    Ok(())
                }
            }
        };
        if accept.is_none() || check.is_err() {
            let _ = inner.log(now, Event::EnrolmentRejected { enrolment: eid });
            return check;
        }
        inner
            .log(
                now,
                Event::CredentialEnrolled {
                    enrolment: eid,
                    credential_id: hex(&cred.credential_id),
                    alg: cred.alg,
                    public_key: hex(&cred.public_key),
                    sign_count: cred.sign_count,
                    backup_eligible: cred.backup_eligible,
                    fingerprint,
                },
            )
            .map_err(|_| EnrolError::Journal)?;
        inner.pinned.push(cred);
        Ok(())
    }

    /// Every pinned credential, for the admin listing.
    pub fn credential_list(&self) -> Vec<CredentialInfo> {
        self.lock()
            .pinned
            .iter()
            .map(|c| CredentialInfo {
                fingerprint: c.fingerprint(),
                alg: c.alg,
                backup_eligible: c.backup_eligible,
                revoked: c.revoked,
            })
            .collect()
    }

    /// Revokes the unrevoked credential with this fingerprint (root terminal only, THREAT_MODEL O-1).
    pub fn revoke(&self, fingerprint: &str) -> Result<(), EnrolError> {
        let now = self.clock.now();
        let mut inner = self.lock();
        let hits: Vec<usize> = inner
            .pinned
            .iter()
            .enumerate()
            .filter(|(_, c)| !c.revoked && c.fingerprint() == fingerprint)
            .map(|(i, _)| i)
            .collect();
        if hits.is_empty() {
            return Err(EnrolError::UnknownCredential);
        }
        for idx in hits {
            let credential_id = hex(&inner.pinned[idx].credential_id);
            inner.log(now, Event::CredentialRevoked { credential_id }).map_err(|_| EnrolError::Journal)?;
            inner.pinned[idx].revoked = true;
        }
        Ok(())
    }

    /// The ids and algorithms of the pinned, unrevoked credentials (public; the PWA passes them as
    /// `allowCredentials`).
    pub fn credentials(&self) -> Vec<(Vec<u8>, i64)> {
        self.lock().pinned.iter().filter(|c| !c.revoked).map(|c| (c.credential_id.clone(), c.alg)).collect()
    }

    pub fn pending(&self) -> Vec<PendingView> {
        let now = self.clock.now();
        let inner = self.lock();
        let mut v: Vec<PendingView> = inner
            .requests
            .iter()
            .filter(|(_, e)| e.status == Status::Pending && e.request.expires_at > now)
            .map(|(id, e)| PendingView {
                id: id.clone(),
                code: short_code(&e.d),
                c: e.c.clone(),
                d: e.d,
                request: e.request.clone(),
                rule_id: e.request.rule.id.clone(),
                max_command_grant_secs: e.command_grantable.then_some(e.max_grant_secs),
                max_rule_grant_secs: e.rule_grantable.then_some(self.cfg.max_rule_grant_secs),
                max_group_grant_secs: (e.command_grantable && Self::group_offered(&inner, e))
                    .then_some(e.max_grant_secs),
                labels: e.labels.clone().map(|mut l| {
                    for u in &mut l.uses {
                        u.usage = inner.secret_log.usage(&u.name, now);
                    }
                    l
                }),
                judgement: e.auto.as_ref().map(|ae| JudgementView {
                    judgement: ae.judgement.clone(),
                    reason: ae.reason.as_ref().map(|r| r.code().to_string()),
                    note: ae.reason.as_ref().map(CardReason::note),
                    observe: ae.mode == AutoMode::Observe,
                }),
            })
            .collect();
        v.sort_by_key(|p| (p.request.created_at, p.id.clone()));
        v
    }

    /// Decided requests older than the `before` cursor, newest first (see [`History::page`]), and whether more remain.
    /// The owner's recent decisions on sudo requests that reached ask by the default (P8-03), oldest first.
    pub fn sudo_decisions(&self) -> Vec<rootnod_policy::suggest::Decision> {
        self.lock().sudo_log.decisions()
    }

    /// Each item carries its judgement from `auto.log` (the lines read at start and every one since, keyed by id):
    /// details only, the state and `via` are the journal's.
    pub fn history(&self, before: Option<u64>, limit: usize, show_limit: usize) -> (Vec<HistoryItem>, bool) {
        // The page first, then the details, so `inner` is never held while `auto_log` (which fsyncs) is waited for.
        let (mut items, more) = self.lock().history.page(before, limit, show_limit);
        let log = self.auto_log_lock();
        for i in &mut items {
            i.judgement = log.record(&i.id).as_ref().and_then(crate::hub::record_json);
        }
        (items, more)
    }

    /// D of a pending request (for the hub relay and tests).
    pub fn digest(&self, id: &str) -> Option<Digest32> {
        self.lock().requests.get(id).map(|e| e.d)
    }

    // ---------- auto-approval (ADR-0016)

    fn auto_log_lock(&self) -> MutexGuard<'_, AutoLog> {
        self.auto_log.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Asks the judge, then applies the fixed rules (outside the lock: the run slot, the judge, the re-hash), and
    /// decides under the lock with the same expiry, presence and single-use checks as an approval. Only a `Judging`
    /// request is judged. Every failure sends the request to the owner; nothing but a low or medium verdict (per the
    /// mode) that passed every rule, for a requester still there, before expiry and within the budget, allows.
    pub fn judge(&self, id: &str, judge: &dyn Judge, still_connected: &dyn Fn() -> bool) -> Judged {
        let (mode, key, uid, input, args, expires_at) = {
            let inner = self.lock();
            let Some(e) = inner.requests.get(id) else { return Judged::Gone };
            let Some(ae) = e.auto.as_ref().filter(|_| e.status == Status::Judging) else { return Judged::Gone };
            (ae.mode, ae.key, ae.uid, ae.input.clone(), ae.args.clone(), e.request.expires_at)
        };
        let left = expires_at.saturating_sub(self.clock.now());
        let deadline = Duration::from_secs(self.cfg.auto.judge_secs.clamp(1, MAX_JUDGE_SECS).min(left));
        let (judgement, mut reason, secs) = match input {
            Some(input) => self.assess(&input, &args, judge, deadline, expires_at, mode),
            None => (None, Some(CardReason::JudgeUnavailable), None),
        };
        let now = self.clock.now();
        let mut inner = self.lock();
        // One critical verdict suspends the session and counts for the uid, whatever happens to this request.
        if matches!(reason, Some(CardReason::Critical { .. })) {
            inner.auto.critical(key, uid, now);
        }
        let Some(e) = inner.requests.get(id) else { return Judged::Gone };
        if e.status != Status::Judging {
            return Judged::Gone;
        }
        if now >= e.request.expires_at {
            let _ = inner
                .log(now, Event::Denied { id: id.into(), via: "expired".into(), reason: "no decision in time".into() });
            self.collect(&mut inner, id);
            return Judged::Gone;
        }
        if !still_connected() {
            let _ = inner.log(
                now,
                Event::Denied { id: id.into(), via: "abandoned".into(), reason: "requester went away".into() },
            );
            self.set(&mut inner, id, Status::Abandoned);
            return Judged::Gone;
        }
        // Checked again here, under the lock that also journals the allow: a pause, a critical verdict or another
        // allow of the session or the uid may have come in while the judge ran.
        if reason.is_none() && inner.auto.paused {
            reason = Some(CardReason::Paused);
        }
        if reason.is_none() {
            reason = inner.auto.limit(&key, uid, now, &self.cfg.auto);
        }
        if reason.is_none() {
            // auto.log first: what runs without the owner must be visible to him afterwards. Without its line,
            // nothing runs; the request goes to the owner.
            let rec = AutoRecord::judged(now, id, mode, judgement.as_ref(), secs, true, None);
            if self.auto_log_lock().append(&rec).is_ok() {
                let ok = inner
                    .log(now, Event::Allowed { id: id.into(), via: "auto".into(), scope: None, credential: None })
                    .and_then(|_| inner.log(now, Event::Consumed { id: id.into() }));
                self.collect(&mut inner, id);
                if ok.is_err() {
                    return Judged::Gone;
                }
                inner.auto.spend(key, uid, now);
                inner.auto.count(now, true);
                return Judged::Allow;
            }
            reason = Some(CardReason::JudgeUnavailable);
        }
        let r = reason.unwrap_or(CardReason::JudgeUnavailable);
        let note = r.note();
        let rec = AutoRecord::judged(now, id, mode, judgement.as_ref(), secs, false, Some(&r));
        let Some(e) = inner.requests.get_mut(id) else { return Judged::Gone };
        e.status = Status::Pending;
        if let Some(ae) = e.auto.as_mut() {
            ae.reason = Some(r);
            ae.judgement = judgement;
        }
        let (code, expires_at) = (short_code(&e.d), e.request.expires_at);
        inner.auto.count(now, false);
        self.changed.notify_all();
        drop(inner);
        let _ = self.auto_log_lock().append(&rec);
        Judged::Ask { code, expires_at, note: Some(note) }
    }

    /// Runs the judge in a slot, then the rules on its answer (outside the lock): critical, above the mode, a file only
    /// partly read, a file changed since, a protected subject in a file. In `observe`, the rules of `medium`. The
    /// re-hash runs on a worker with a deadline of [`REHASH_SECS`] or the seconds the request has left when it starts,
    /// the smaller; on the bytes it read, every file must be one the judge saw as written.
    fn assess(
        &self,
        input: &str,
        args: &[String],
        judge: &dyn Judge,
        deadline: Duration,
        expires_at: u64,
        mode: AutoMode,
    ) -> (Option<Judgement>, Option<CardReason>, Option<f64>) {
        let end = Instant::now() + deadline;
        let Some(slot) = self.slots.acquire(end) else { return (None, Some(CardReason::JudgeUnavailable), None) };
        let Some(rest) = end.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()) else {
            return (None, Some(CardReason::JudgeUnavailable), None);
        };
        let started = Instant::now();
        let answer = judge.ask(input, rest);
        let secs = Some(started.elapsed().as_secs_f64());
        drop(slot);
        let Ok(j) = answer else { return (None, Some(CardReason::JudgeUnavailable), secs) };
        let mode = if mode == AutoMode::Observe { AutoMode::Medium } else { mode };
        let reason = if j.risk == Risk::High {
            // An unread path is the string the model asked the read tool for, whatever the reason: `limit` is given
            // before the path is even looked at, and `not-text` can come from a `stat` of a file never opened. Only a
            // path that is byte for byte one of the request's own arguments is the requester's string (the model
            // merely selected it), so only those are named.
            Some(CardReason::Critical {
                unread: j.unread.iter().filter(|u| args.contains(&u.path)).map(|u| u.path.clone()).collect(),
            })
        } else if !mode.allows(j.risk) {
            Some(CardReason::TakeALook)
        } else if j.files.iter().any(|f| f.partial) {
            Some(CardReason::Partial(j.files.iter().filter(|f| f.partial).map(|f| f.path.clone()).collect()))
        } else {
            // The time the request has left now, after the judge (N-3), not when it was asked.
            let left = expires_at.saturating_sub(self.clock.now());
            match self.rehasher.run(&j.files, Duration::from_secs(REHASH_SECS.min(left))) {
                Err(r) => Some(r),
                Ok(contents) => {
                    // On the approver's own bytes, whatever the read tool's header said: a file the judge could not
                    // have seen as written (not UTF-8, a character shown as U+FFFD, a value redacted or the mark) or
                    // in full (over the read tool's limit) was not read in full (ADR-0016 §3).
                    let unseen: Vec<String> = j
                        .files
                        .iter()
                        .enumerate()
                        .filter(|(i, _)| {
                            contents.get(*i).is_none_or(|c| {
                                c.len() > rootnod_explain_read::MAX_FILE || !rootnod_redact::shown_as_written(c)
                            })
                        })
                        .map(|(_, f)| f.path.clone())
                        .collect();
                    if unseen.is_empty() {
                        contents.iter().find_map(|c| rootnod_judge::protected_in_file(c)).map(CardReason::Protected)
                    } else {
                        Some(CardReason::Partial(unseen))
                    }
                }
            }
        };
        (Some(j), reason, secs)
    }

    /// `observe` (ADR-0016 §6): judges a pending request and attaches the verdict and the reason it would not have
    /// run, logs it, never allows. It counts the request as automatic when no reason is left (it would have run) and
    /// as asked otherwise. A request whose rules already said no is logged without asking the judge.
    pub fn observe(&self, id: &str, judge: &dyn Judge) {
        if self.cfg.auto.mode != AutoMode::Observe {
            return;
        }
        // Everything the log line needs is taken here: once judging starts, nothing returns before the append, so a
        // request the owner denies or that expires while the judge runs is still logged and counted.
        let (input, args, reason, expires_at, key, uid) = {
            let mut inner = self.lock();
            let Some(e) = inner.requests.get_mut(id) else { return };
            if e.status != Status::Pending {
                return;
            }
            let expires_at = e.request.expires_at;
            let Some(ae) = e.auto.as_mut().filter(|ae| !ae.observed) else { return };
            ae.observed = true;
            (ae.input.clone(), ae.args.clone(), ae.reason.clone(), expires_at, ae.key, ae.uid)
        };
        let left = expires_at.saturating_sub(self.clock.now());
        let deadline = Duration::from_secs(self.cfg.auto.judge_secs.clamp(1, MAX_JUDGE_SECS).min(left));
        let (judgement, reason, secs) = match (reason, input) {
            (Some(r), _) => (None, Some(r), None),
            (None, Some(input)) => self.assess(&input, &args, judge, deadline, expires_at, AutoMode::Observe),
            (None, None) => (None, Some(CardReason::JudgeUnavailable), None),
        };
        let now = self.clock.now();
        let mut inner = self.lock();
        // What the limits would have said, read only: observe never spends a budget or records a critical verdict.
        let reason = reason.or_else(|| {
            if inner.auto.paused { Some(CardReason::Paused) } else { inner.auto.limit(&key, uid, now, &self.cfg.auto) }
        });
        let rec = AutoRecord::judged(now, id, AutoMode::Observe, judgement.as_ref(), secs, false, reason.as_ref());
        // Nothing ran: the count says what would have happened. No reason left means it would have run by itself.
        inner.auto.count(now, reason.is_none());
        if let Some(e) = inner.requests.get_mut(id)
            && e.status == Status::Pending
            && let Some(ae) = e.auto.as_mut()
        {
            ae.judgement = judgement;
            ae.reason = reason;
            self.changed.notify_all();
        }
        drop(inner);
        let _ = self.auto_log_lock().append(&rec);
    }

    /// The fixed line the requester may be told (ADR-0016 §4) for a pending request that could have run by itself in
    /// `low` or `medium`. `None` otherwise (and always in `observe`, where nothing runs by itself).
    pub fn card_note(&self, id: &str) -> Option<String> {
        let inner = self.lock();
        let e = inner.requests.get(id).filter(|e| e.status == Status::Pending)?;
        let ae = e.auto.as_ref().filter(|ae| ae.mode.decides())?;
        ae.reason.as_ref().map(CardReason::note)
    }

    /// Pauses auto-approval for everyone (it only tightens: the hub may call it). Paused in memory at once, then the
    /// pause file is written so a restart keeps it; `Err` when that failed (still paused until the approver restarts).
    pub fn auto_pause(&self, via: &str) -> Result<(), String> {
        let _order = self.pause_lock.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        self.lock().auto.paused = true;
        let res = crate::auto::write_pause_file(&self.cfg.auto.state_dir);
        let _ = self.auto_log_lock().append(&AutoRecord::switch(self.clock.now(), "pause", via));
        res
    }

    /// Resumes auto-approval (root's terminal only) and lifts every session's suspension. The pause file goes first:
    /// if it cannot be removed, auto-approval stays paused.
    pub fn auto_resume(&self, via: &str) -> Result<(), String> {
        let _order = self.pause_lock.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        crate::auto::remove_pause_file(&self.cfg.auto.state_dir)?;
        {
            let mut inner = self.lock();
            inner.auto.paused = false;
            inner.auto.suspended.clear();
            inner.auto.highs_user.clear();
        }
        let _ = self.auto_log_lock().append(&AutoRecord::switch(self.clock.now(), "resume", via));
        Ok(())
    }

    pub fn auto_status(&self) -> AutoStatus {
        let now = self.clock.now();
        let mut inner = self.lock();
        let (today_auto, today_asked) = inner.auto.last_day(now);
        AutoStatus {
            mode: self.cfg.auto.mode,
            paused: inner.auto.paused,
            suspended: inner.auto.suspended.len(),
            suspended_users: inner.auto.suspended_users(now),
            today_auto,
            today_asked,
        }
    }

    /// The `auto.log` line of a request, for history (P9-04).
    pub fn auto_record(&self, id: &str) -> Option<AutoRecord> {
        self.auto_log_lock().record(id)
    }

    /// Why auto-approval's state could not be read at start (it is then paused).
    pub fn auto_state_error(&self) -> Option<&str> {
        self.auto_state_error.as_deref()
    }
}

/// A vault change made from the phone (P3-03). The value is wiped when dropped and never printed.
pub enum PhoneChange {
    Add { name: String, policy: SecretPolicy, value: zeroize::Zeroizing<Vec<u8>> },
    Rotate { name: String, value: zeroize::Zeroizing<Vec<u8>> },
    Delete { name: String },
    Policy { name: String, policy: SecretPolicy },
}

impl std::fmt::Debug for PhoneChange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Add { name, policy, .. } => {
                write!(f, "Add {{ name: {name:?}, policy: {policy}, value: <redacted> }}")
            }
            Self::Rotate { name, .. } => write!(f, "Rotate {{ name: {name:?}, value: <redacted> }}"),
            Self::Delete { name } => write!(f, "Delete {{ name: {name:?} }}"),
            Self::Policy { name, policy } => write!(f, "Policy {{ name: {name:?}, policy: {policy} }}"),
        }
    }
}

/// How much a policy releases without a fresh prompt: `deny` < `ask` < `ask+grant` (by length) < `allow`.
fn looseness(p: SecretPolicy) -> u64 {
    match p {
        SecretPolicy::Deny => 0,
        SecretPolicy::Ask => 1,
        SecretPolicy::AskGrant { minutes } => 1 + u64::from(minutes),
        SecretPolicy::Allow => u64::MAX,
    }
}

impl PhoneChange {
    pub fn name(&self) -> &str {
        match self {
            Self::Add { name, .. } | Self::Rotate { name, .. } | Self::Delete { name } | Self::Policy { name, .. } => {
                name
            }
        }
    }
}

/// Why a vault command failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaultOpError {
    /// There is no vault (no KEK, or it failed to load), and why.
    Off(String),
    Vault(VaultError),
    Journal,
    /// The request may no longer be served, and why.
    Refused(String),
    /// A change from the phone whose step-up did not verify.
    StepUp(ApproveError),
}

impl std::fmt::Display for VaultOpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Off(why) => write!(f, "the vault is off: {why}"),
            Self::Vault(e) => e.fmt(f),
            Self::Journal => f.write_str("the journal write failed"),
            Self::Refused(why) => f.write_str(why),
            Self::StepUp(e) => write!(f, "step-up failed: {e}"),
        }
    }
}

/// One stored secret as listed: metadata only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretInfo {
    pub name: String,
    pub policy: SecretPolicy,
    pub description: String,
    /// Marked as a helper secret (`rootnod helper` may have it, with policy `allow`).
    pub helper: bool,
    pub kek: u32,
    pub created_at: u64,
    pub updated_at: u64,
    /// Last release, releases in 7 days, first seen, `rotate_by` (P7-05), from the journal.
    pub usage: SecretUsage,
}

impl SecretInfo {
    /// The hints for this secret now (`unused`, `asked-often`, `rotate-due`): words to show, never a policy change.
    pub fn hints(&self, now: u64) -> Vec<&'static str> {
        self.usage.hints(&self.policy.to_string(), now)
    }
}

/// The vault's keys: the versions the key file holds and the versions the records use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultStatus {
    pub key_versions: Vec<u32>,
    pub in_use: Vec<u32>,
    pub secrets: usize,
}

/// Vault administration (P3-01), root only through the admin socket. Each change is journaled by name, never by
/// value, before it takes effect (no journal, no change); one that then fails is followed by `vault_failed`. Vault
/// commands are ordered by their own lock and take the approver's lock only to journal.
impl Approver {
    fn vault(&self) -> Result<(&Store, MutexGuard<'_, ()>), VaultOpError> {
        let v = self.vault.as_ref().map_err(|why| VaultOpError::Off(why.clone()))?;
        Ok((v, self.vault_lock.lock().unwrap_or_else(std::sync::PoisonError::into_inner)))
    }

    fn journal(&self, event: Event) -> Result<(), VaultOpError> {
        let now = self.clock.now();
        let vault_change =
            matches!(event, Event::SecretStored { .. } | Event::SecretDeleted { .. } | Event::SecretPolicy { .. });
        let res = self.lock().log(now, event).map(|_| ()).map_err(|_| VaultOpError::Journal);
        if vault_change {
            self.bump_proxy_generation();
        }
        res
    }

    /// Runs a journaled change; a failure is journaled too (best effort: the change failed either way). The proxy's
    /// generation moves once the change has taken effect (or failed), so a value fetched after it sees the new state.
    fn change(&self, name: &str, op: &str, f: impl FnOnce() -> Result<(), VaultError>) -> Result<(), VaultOpError> {
        let res = f().map_err(|e| {
            let _ = self.journal(Event::VaultFailed { name: name.into(), op: op.into(), reason: e.to_string() });
            VaultOpError::Vault(e)
        });
        self.bump_proxy_generation();
        res
    }

    fn bump_proxy_generation(&self) {
        self.proxy_gen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }

    /// The vault's generation for `rootnod-proxy` (P7-07): it changes after every change to a value, policy, route
    /// or App binding, so a cached value fetched under another generation is fetched again.
    pub fn proxy_generation(&self) -> u64 {
        self.proxy_gen.load(std::sync::atomic::Ordering::SeqCst)
    }

    pub fn vault_status(&self) -> Result<VaultStatus, VaultOpError> {
        let (v, _g) = self.vault()?;
        Ok(VaultStatus {
            key_versions: v.vault().keys().versions(),
            in_use: v.versions_in_use().map_err(VaultOpError::Vault)?,
            secrets: v.list().map_err(VaultOpError::Vault)?.len(),
        })
    }

    pub fn secrets(&self) -> Result<Vec<SecretInfo>, VaultOpError> {
        let (v, _g) = self.vault()?;
        let mut out = Vec::new();
        let now = self.clock.now();
        for name in v.list().map_err(VaultOpError::Vault)? {
            let r = v.record(&name).map_err(VaultOpError::Vault)?;
            let mut usage = self.lock().secret_log.usage(&name, now);
            // A record the journal has no store for (made before the journal began) was first seen when it was made.
            usage.first_seen = usage.first_seen.or(Some(r.created_at));
            out.push(SecretInfo {
                name,
                policy: r.policy,
                description: r.description,
                helper: r.helper,
                kek: r.kek,
                created_at: r.created_at,
                updated_at: r.updated_at,
                usage,
            });
        }
        Ok(out)
    }

    /// The owner's date to rotate `name` by (P7-05), `YYYY-MM-DD`, or none. Root's terminal only (the admin socket);
    /// the phone only shows it. Journaled as a policy change (`rotate-by <date>`, `rotate-by off`), which is where it
    /// is kept: not in the record (an older approver would refuse the vault) and not a new event type (an older
    /// approver would refuse the journal).
    pub fn secret_rotate_by(&self, name: &str, date: Option<&str>, via: &str) -> Result<(), VaultOpError> {
        if date.is_some_and(|d| crate::secret_log::date_days(d).is_none()) {
            return Err(VaultOpError::Refused("a date is YYYY-MM-DD (or off)".into()));
        }
        let (v, _g) = self.vault()?;
        if !v.exists(name).map_err(VaultOpError::Vault)? {
            return Err(VaultOpError::Vault(VaultError::NotFound(name.into())));
        }
        let policy = format!("{}{}", crate::secret_log::ROTATE_BY, date.unwrap_or("off"));
        self.journal(Event::SecretPolicy { name: name.into(), policy, via: via.into() })
    }

    /// Stores (or replaces) `name`. `via` says who: `terminal` for root's CLI.
    pub fn secret_put(&self, name: &str, value: &[u8], via: &str) -> Result<(), VaultOpError> {
        let (v, _g) = self.vault()?;
        // Checked first, so a request that cannot succeed leaves no record.
        if !rootnod_vault::valid_name(name) {
            return Err(VaultOpError::Vault(VaultError::BadName));
        }
        if value.is_empty() || value.len() > rootnod_vault::MAX_VALUE {
            return Err(VaultOpError::Vault(VaultError::BadValue));
        }
        self.journal(Event::SecretStored { name: name.into(), via: via.into() })?;
        self.change(name, "store", || v.put(name, value, self.clock.now()))
    }

    /// Imports a new secret with its policy and description in one record (P3-04): refuses a name that exists, so an
    /// import never replaces a value (rotate does). Root's terminal only: any policy may be set here.
    pub fn secret_import(
        &self,
        name: &str,
        value: &[u8],
        policy: SecretPolicy,
        description: &str,
        via: &str,
    ) -> Result<(), VaultOpError> {
        let (v, _g) = self.vault()?;
        if !rootnod_vault::valid_name(name) {
            return Err(VaultOpError::Vault(VaultError::BadName));
        }
        if value.is_empty() || value.len() > rootnod_vault::MAX_VALUE {
            return Err(VaultOpError::Vault(VaultError::BadValue));
        }
        if !rootnod_vault::valid_description(description) {
            return Err(VaultOpError::Vault(VaultError::BadDescription));
        }
        if v.exists(name).map_err(VaultOpError::Vault)? {
            return Err(VaultOpError::Vault(VaultError::Exists(name.into())));
        }
        self.journal(Event::SecretStored { name: name.into(), via: via.into() })?;
        self.journal(Event::SecretPolicy { name: name.into(), policy: policy.to_string(), via: via.into() })?;
        self.change(name, "store", || v.put_new_described(name, value, policy, description, self.clock.now()))
    }

    /// Marks `name` as a helper secret, or not (root's terminal). Journaled like a policy change, as a policy string
    /// (`helper on` / `helper off`), so an older approver still reads the journal.
    pub fn secret_helper(&self, name: &str, on: bool, via: &str) -> Result<(), VaultOpError> {
        let (v, _g) = self.vault()?;
        if !v.exists(name).map_err(VaultOpError::Vault)? {
            return Err(VaultOpError::Vault(VaultError::NotFound(name.into())));
        }
        let label = if on { "helper on" } else { "helper off" };
        self.journal(Event::SecretPolicy { name: name.into(), policy: label.into(), via: via.into() })?;
        self.change(name, "helper", || v.set_helper(name, on, self.clock.now()))
    }

    /// Sets the description of a secret (root's terminal). Not journaled: it is a label, unauthenticated like the
    /// policy field, it never changes who gets a value, and a new journal event would stop an older approver from
    /// starting (rollback).
    pub fn secret_describe(&self, name: &str, description: &str) -> Result<(), VaultOpError> {
        let (v, _g) = self.vault()?;
        v.set_description(name, description, self.clock.now()).map_err(VaultOpError::Vault)
    }

    /// Whether the stored value of `name` equals `value` (root's terminal, P3-04: checks an import against its source
    /// file without either value leaving root). Compared in constant time.
    pub fn secret_matches(&self, name: &str, value: &[u8]) -> Result<bool, VaultOpError> {
        let (v, _g) = self.vault()?;
        let stored = v.get(name).map_err(VaultOpError::Vault)?;
        Ok(stored.len() == value.len() && stored.iter().zip(value).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0)
    }

    /// The secrets an agent may ask for (`rootnod secret list`): names, policies and descriptions, never values.
    /// Only for `secret_users`, like every secret request.
    pub fn secret_catalog(&self, uid: u32) -> Result<Vec<SecretInfo>, VaultOpError> {
        if !self.may_ask_secrets(uid) {
            return Err(VaultOpError::Refused(format!("uid {uid} may not ask for secrets (secret_users)")));
        }
        self.secrets()
    }

    pub fn secret_delete(&self, name: &str, via: &str) -> Result<(), VaultOpError> {
        let (v, _g) = self.vault()?;
        if !v.exists(name).map_err(VaultOpError::Vault)? {
            return Err(VaultOpError::Vault(VaultError::NotFound(name.into())));
        }
        self.journal(Event::SecretDeleted { name: name.into(), via: via.into() })?;
        self.change(name, "delete", || v.delete(name))
    }

    /// Renames a secret (P8-02, root's terminal). Value, policy, helper mark, description, proxy route and App binding
    /// stay in the record; usage, `rotate_by` and the access log follow the name in [`crate::secret_log`]. Journaled
    /// first as a policy change of the new name, `renamed-from <old>`: no new event type and no new record field, so
    /// an older approver still reads the journal and the vault (it shows the record as a policy entry of the new name
    /// and keeps the old name's log apart). Refused: an existing target, an unknown source, a bad name, and a secret a
    /// GitHub App mints its tokens into (the binding names it; change the binding first). Grants of the old name do
    /// not follow (the next request asks), and a request waiting for the old name releases nothing.
    pub fn secret_rename(&self, old: &str, new: &str, via: &str) -> Result<(), VaultOpError> {
        let (v, _g) = self.vault()?;
        if !rootnod_vault::valid_name(old) || !rootnod_vault::valid_name(new) || old == new {
            return Err(VaultOpError::Vault(VaultError::BadName));
        }
        if !v.exists(old).map_err(VaultOpError::Vault)? {
            return Err(VaultOpError::Vault(VaultError::NotFound(old.into())));
        }
        if v.exists(new).map_err(VaultOpError::Vault)? {
            return Err(VaultOpError::Refused(format!("{new} already exists; a rename never replaces a secret")));
        }
        for name in v.list().map_err(VaultOpError::Vault)? {
            if v.record(&name).ok().and_then(|r| r.github_app).is_some_and(|a| a.token == old) {
                return Err(VaultOpError::Refused(format!(
                    "the GitHub App key {name} mints its tokens into {old}: change that binding first"
                )));
            }
        }
        let policy = format!("{}{old}", crate::secret_log::RENAMED_FROM);
        self.journal(Event::SecretPolicy { name: new.into(), policy, via: via.into() })?;
        let op = format!("{}{old}", crate::secret_log::RENAMED_FROM);
        self.change(new, &op, || v.rename(old, new, self.clock.now()))?;
        // Done: only now do the old name's binding and leak mark go (review L3). A crash before this record leaves both
        // names bound and marked until the start reconciles it ([`Self::reconcile_renames`]).
        let done = format!("{}{new}", crate::secret_log::RENAMED_TO);
        self.journal(Event::SecretPolicy { name: old.into(), policy: done, via: via.into() })
    }

    /// Settles renames the journal holds as begun but not done (review L3), at start: done in the vault (the new
    /// name exists, the old one not) → `renamed-to`; not done (the old name exists, the new one not) → `vault_failed`,
    /// which moves everything back. Anything else stays as it is: both names bound and marked.
    pub fn reconcile_renames(&self) {
        let pending = self.lock().secret_log.pending_renames();
        if pending.is_empty() {
            return;
        }
        let Ok((v, _g)) = self.vault() else { return };
        for (new, old) in pending {
            let (Ok(has_new), Ok(has_old)) = (v.exists(&new), v.exists(&old)) else { continue };
            let event = match (has_new, has_old) {
                (true, false) => Event::SecretPolicy {
                    name: old.clone(),
                    policy: format!("{}{new}", crate::secret_log::RENAMED_TO),
                    via: "start".into(),
                },
                (false, true) => Event::VaultFailed {
                    name: new.clone(),
                    op: format!("{}{old}", crate::secret_log::RENAMED_FROM),
                    reason: "interrupted; the secret is still under its old name".into(),
                },
                _ => continue,
            };
            let _ = self.journal(event);
        }
    }

    /// Binds `name` to project directories (P8-04, root's terminal), or unbinds it (`dirs` empty). Journaled as a
    /// policy change of `name` (`bind <dir> ...` / `bind off`) and kept only there, like `rotate-by`: no new event
    /// type and no new record field, so an older approver reads journal and vault (and ignores the binding: after a
    /// rollback a bound secret is released as its policy says, everywhere). Each directory must be absolute and
    /// normalized; the CLI resolves symlinks first, since the kernel shows a working directory resolved.
    pub fn secret_bind(&self, name: &str, dirs: &[String], via: &str) -> Result<(), VaultOpError> {
        use crate::secret_log::{BIND, MAX_BIND_DIRS, valid_bind_dir};
        if dirs.len() > MAX_BIND_DIRS {
            return Err(VaultOpError::Refused(format!("at most {MAX_BIND_DIRS} directories")));
        }
        if let Some(bad) = dirs.iter().find(|d| !valid_bind_dir(d)) {
            return Err(VaultOpError::Refused(format!(
                "{bad:?} is not an absolute, normalized directory without spaces"
            )));
        }
        let (v, _g) = self.vault()?;
        if !v.exists(name).map_err(VaultOpError::Vault)? {
            return Err(VaultOpError::Vault(VaultError::NotFound(name.into())));
        }
        let policy = if dirs.is_empty() { format!("{BIND}off") } else { format!("{BIND}{}", dirs.join(" ")) };
        self.journal(Event::SecretPolicy { name: name.into(), policy, via: via.into() })
    }

    /// Opts a group in to group grants, or out (P8-05, root's terminal only: the hub has no verb for it). Without
    /// the opt-in no request offers a group grant, so a page the hub serves cannot turn one tap into a grant for the
    /// group's secrets. Journaled as a policy change of `<group>/` (`group-grant on|off`): no new event type; an older
    /// approver lists it as a policy entry of a secret that does not exist and offers no group grants anyway.
    pub fn secret_group_grant(&self, group: &str, on: bool, via: &str) -> Result<(), VaultOpError> {
        if group.contains('/') || !rootnod_vault::valid_name(group) {
            return Err(VaultOpError::Vault(VaultError::BadName));
        }
        let policy = format!("{}{}", crate::secret_log::GROUP_GRANT, if on { "on" } else { "off" });
        self.journal(Event::SecretPolicy { name: format!("{group}/"), policy, via: via.into() })
    }

    /// Whether `group` is opted in to group grants (P8-05).
    pub fn secret_group_grant_on(&self, group: &str) -> bool {
        self.lock().secret_log.group_grant(group)
    }

    /// The directories `name` is bound to (P8-04); empty: unbound.
    pub fn secret_binding(&self, name: &str) -> Vec<String> {
        self.lock().secret_log.binding(name).to_vec()
    }

    /// Sets the policy of `name` (journaled first, like every vault change).
    pub fn secret_policy(&self, name: &str, policy: SecretPolicy, via: &str) -> Result<(), VaultOpError> {
        let (v, _g) = self.vault()?;
        if !v.exists(name).map_err(VaultOpError::Vault)? {
            return Err(VaultOpError::Vault(VaultError::NotFound(name.into())));
        }
        self.journal(Event::SecretPolicy { name: name.into(), policy: policy.to_string(), via: via.into() })?;
        self.change(name, "policy", || v.set_policy(name, policy, self.clock.now()))
    }

    /// The access log of `name` (P3-03): newest first, a page at a time.
    /// Whether `name` was reported leaked and not stored again since (a GitHub App key then signs no JWT).
    pub fn reported_leaked(&self, name: &str) -> bool {
        self.lock().secret_log.leaked(name)
    }

    pub fn secret_log(&self, name: &str, before: Option<u64>, limit: usize) -> (Vec<SecretLogItem>, bool) {
        self.lock().secret_log.page(name, before, limit)
    }

    /// A step-up nonce for one vault change from the phone; the passkey signs [`secret_admin_challenge`] over it.
    pub fn step_up_begin(&self) -> Option<[u8; 32]> {
        let now = self.clock.now();
        let mut inner = self.lock();
        let Inner { step_ups, login_seq, .. } = &mut *inner;
        issue_nonce(step_ups, login_seq, MAX_STEP_UPS, now + STEP_UP_TTL_SECS, now)
    }

    /// A vault change from the phone (P3-03): checked, then the owner's fresh assertion over exactly this change is
    /// verified against the pinned keys (the nonce is spent first, whatever the outcome), then it is made and
    /// journaled `via: phone`. The hub only relays: it cannot alter the change without breaking the signature, and
    /// it has no verb that changes the vault without one.
    pub fn secret_change(
        &self,
        nonce: &[u8; 32],
        change: &PhoneChange,
        resp: AssertionResponse<'_>,
    ) -> Result<(), VaultOpError> {
        let name = change.name();
        if !rootnod_vault::valid_name(name) {
            return Err(VaultOpError::Vault(VaultError::BadName));
        }
        if let PhoneChange::Add { value, .. } | PhoneChange::Rotate { value, .. } = change {
            if value.is_empty() || value.len() > MAX_PHONE_VALUE {
                return Err(VaultOpError::Vault(VaultError::BadValue));
            }
            if value.first().is_some_and(u8::is_ascii_whitespace) || value.last().is_some_and(u8::is_ascii_whitespace) {
                return Err(VaultOpError::Refused(
                    "the value starts or ends with whitespace; set it at the root terminal if that is meant".into(),
                ));
            }
        }
        // The page is the hub's, so the owner cannot see what a tap signs (THREAT_MODEL H-3, V-8): from the phone a
        // secret never becomes looser than it is, and a new one starts at `ask` or `deny`. Loosening is root's.
        if let PhoneChange::Add { policy, .. } = change
            && looseness(*policy) > looseness(SecretPolicy::Ask)
        {
            return Err(VaultOpError::Refused(LOOSEN_AT_TERMINAL.into()));
        }
        let digest: Digest32 = match change {
            PhoneChange::Add { value, .. } | PhoneChange::Rotate { value, .. } => Sha256::digest(value).into(),
            _ => [0; 32],
        };
        let policy = match change {
            PhoneChange::Add { policy, .. } | PhoneChange::Policy { policy, .. } => policy.to_string(),
            _ => String::new(),
        };
        let op = match change {
            PhoneChange::Add { .. } => SecretAdminOp::Add { name, policy: &policy, value_digest: &digest },
            PhoneChange::Rotate { .. } => SecretAdminOp::Rotate { name, value_digest: &digest },
            PhoneChange::Delete { .. } => SecretAdminOp::Delete { name },
            PhoneChange::Policy { .. } => SecretAdminOp::Policy { name, policy: &policy },
        };
        {
            let now = self.clock.now();
            let mut inner = self.lock();
            spend_nonce(&mut inner.step_ups, nonce, now).map_err(VaultOpError::StepUp)?;
            let rp = RelyingParty { id: &self.cfg.rp_id, origin: &self.cfg.origin };
            let (idx, asserted) = verify_pinned(rp, &secret_admin_challenge(nonce, &op), &inner.pinned, resp)
                .map_err(|e| VaultOpError::StepUp(ApproveError::Assertion(e)))?;
            if !note_counter(&mut inner, idx, asserted.sign_count, now) {
                return Err(VaultOpError::Journal);
            }
        }
        match change {
            PhoneChange::Add { value, policy, .. } => self.secret_add(name, value, *policy, "phone"),
            PhoneChange::Rotate { value, .. } => self.secret_rotate(name, value, "phone"),
            PhoneChange::Delete { .. } => self.secret_delete(name, "phone"),
            PhoneChange::Policy { policy, .. } => self.secret_tighten(name, *policy, "phone"),
        }
    }

    /// Stores a new secret with its policy in one record; refuses a name that exists (rotate replaces a value).
    fn secret_add(&self, name: &str, value: &[u8], policy: SecretPolicy, via: &str) -> Result<(), VaultOpError> {
        let (v, _g) = self.vault()?;
        if v.exists(name).map_err(VaultOpError::Vault)? {
            return Err(VaultOpError::Vault(VaultError::Exists(name.into())));
        }
        self.journal(Event::SecretStored { name: name.into(), via: via.into() })?;
        self.journal(Event::SecretPolicy { name: name.into(), policy: policy.to_string(), via: via.into() })?;
        self.change(name, "store", || v.put_new(name, value, policy, self.clock.now()))
    }

    /// Sets a policy that is no looser than the current one (checked under the vault lock, against what is stored).
    fn secret_tighten(&self, name: &str, policy: SecretPolicy, via: &str) -> Result<(), VaultOpError> {
        let (v, _g) = self.vault()?;
        let current = v.record(name).map_err(VaultOpError::Vault)?.policy;
        if looseness(policy) > looseness(current) {
            return Err(VaultOpError::Refused(LOOSEN_AT_TERMINAL.into()));
        }
        self.journal(Event::SecretPolicy { name: name.into(), policy: policy.to_string(), via: via.into() })?;
        self.change(name, "policy", || v.set_policy(name, policy, self.clock.now()))
    }

    /// Replaces the value of an existing secret; its policy stays.
    fn secret_rotate(&self, name: &str, value: &[u8], via: &str) -> Result<(), VaultOpError> {
        let (v, _g) = self.vault()?;
        if !v.exists(name).map_err(VaultOpError::Vault)? {
            return Err(VaultOpError::Vault(VaultError::NotFound(name.into())));
        }
        self.journal(Event::SecretStored { name: name.into(), via: via.into() })?;
        self.change(name, "store", || v.put(name, value, self.clock.now()))
    }

    /// Whether `uid` may ask for secrets at all (`secret_users`).
    pub fn may_ask_secrets(&self, uid: u32) -> bool {
        self.cfg.secret_users.contains(&uid)
    }

    /// Admits a request for secret `name` (P3-02) from `peer`, whose command line `argv` receives it (`env`), or
    /// that prints it (`env` is `None`, `secret get`). The secret's policy decides: unknown secrets and a vault that
    /// is off deny, and so does a uid outside `secret_users`. Journaled like a sudo request; the value is released only after [`Self::wait`] (or an allow here)
    /// has journaled `consumed`, by [`Self::release`].
    pub fn admit_secret(&self, peer: &PeerInfo, name: &str, env: Option<&str>, argv: Vec<Vec<u8>>) -> Admission {
        self.admit_secret_as(peer, name, env, argv, false)
    }

    /// [`Self::admit_secret`] for a request that is (`helper`) or is not `rootnod helper …`. A helper is released
    /// without a tap, and only for a secret with policy `allow` that the owner marked as a helper secret; every other
    /// secret is refused to a helper (never asked: a helper runs unattended and must not hang).
    pub fn admit_secret_as(
        &self,
        peer: &PeerInfo,
        name: &str,
        env: Option<&str>,
        argv: Vec<Vec<u8>>,
        helper: bool,
    ) -> Admission {
        if let Err(reason) = self.secret_gate(peer.uid) {
            return Admission::Deny { id: String::new(), reason };
        }
        match self.prepare_secret(peer, name, env, argv, helper) {
            Ok(p) => {
                let covered = |grants: &[Grant], now: u64| p.covered(grants, now);
                self.admit_labelled(p.request.clone(), p.admit.clone(), Some(p.labels.clone()), &covered, None)
            }
            Err(reason) => Admission::Deny { id: String::new(), reason },
        }
    }

    /// Whether `uid` may ask now: `secret_users`, and at most [`SECRET_REQUESTS_PER_MINUTE`] requests a minute (a
    /// batch counts once).
    fn secret_gate(&self, uid: u32) -> Result<(), String> {
        if !self.may_ask_secrets(uid) {
            return Err(format!("uid {uid} may not ask for secrets (secret_users)"));
        }
        let minute = self.clock.now() / 60;
        let mut rate = self.secret_rate.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        rate.retain(|_, (m, _)| *m == minute);
        let n = &mut rate.entry(uid).or_insert((minute, 0)).1;
        if *n >= SECRET_REQUESTS_PER_MINUTE {
            return Err("too many secret requests, try again in a minute".into());
        }
        *n += 1;
        Ok(())
    }

    /// The secrets a group grant for `group` would cover for `peer` in `session` (P8-05): every secret named
    /// `<group>/...` whose policy is `ask+grant` (not a GitHub App key) and that is not bound away from the peer's
    /// working directory, each with the key a single grant of it would have (bound to its sealed value, the uid and the
    /// session) and its own grant length. At most [`MAX_GROUP_SECRETS`], by name.
    fn group_members(
        &self,
        peer: &PeerInfo,
        group: &str,
        session: &[(u32, u64, &[u8])],
    ) -> Vec<(String, [u8; 32], u32)> {
        let prefix = format!("{group}/");
        let mut out = Vec::new();
        // Only for a group the owner opted in at root's terminal (`rootnod admin secret group-grant <group> on`).
        if !self.lock().secret_log.group_grant(group) {
            return out;
        }
        {
            let Ok((v, _g)) = self.vault() else { return out };
            let Ok(mut names) = v.list() else { return out };
            names.sort();
            for n in names.into_iter().filter(|n| n.starts_with(&prefix)) {
                let Ok(r) = v.record(&n) else { continue };
                if let (SecretPolicy::AskGrant { minutes }, None) = (r.policy, &r.github_app) {
                    let key = secret_key(peer.uid, &n, r.value.as_bytes(), session);
                    out.push((n, key, minutes.saturating_mul(60)));
                }
                if out.len() == MAX_GROUP_SECRETS {
                    break;
                }
            }
        }
        let inner = self.lock();
        out.retain(|(n, ..)| {
            let b = inner.secret_log.binding(n);
            b.is_empty() || b.iter().any(|d| crate::secret_log::inside(&peer.cwd, d))
        });
        out
    }

    /// Builds the request for one secret from its policy. A request that can only be refused (unknown, `deny`, vault
    /// off, not a helper secret) is journaled compactly here and comes back as `Err`.
    fn prepare_secret(
        &self,
        peer: &PeerInfo,
        name: &str,
        env: Option<&str>,
        argv: Vec<Vec<u8>>,
        helper: bool,
    ) -> Result<PreparedSecret, String> {
        let mut nonce = [0u8; 32];
        if getrandom::fill(&mut nonce).is_err() {
            return Err("no randomness".into());
        }
        // How the requester's command line (checked against this request by the caller) delivers this secret, and how
        // long it asked to wait (P7-06).
        let call = rootnod_core::secret_args::parse(&peer.cmdline);
        let wait_secs = call.as_ref().and_then(|c| c.wait_secs);
        let (delivery, file) = match call
            .as_ref()
            .map(|c| (&c.kind, c.uses.iter().find(|u| u.name == name && u.env.as_deref() == env).map(|u| &u.delivery)))
        {
            _ if helper => ("helper", None),
            _ if env.is_none() => ("print", None),
            Some((_, Some(rootnod_core::secret_args::Delivery::File { file }))) => ("file", Some(file.clone())),
            Some((_, Some(rootnod_core::secret_args::Delivery::Dir { file }))) => ("dir", Some(file.clone())),
            _ => ("env", None),
        };
        let mut description = String::new();
        // The stored ciphertext: what a grant is bound to besides the name ([`secret_key`]).
        let mut record = String::new();
        // The policy is read before the approver's lock is taken (vault I/O never runs under it).
        let policy = match self.vault() {
            Err(e) => Err(e.to_string()),
            Ok((v, _g)) => match v.record(name).inspect(|r| {
                description.clone_from(&r.description);
                record.clone_from(&r.value);
            }) {
                Ok(r) if r.github_app.is_some() => {
                    Err(format!("secret {name} is a GitHub App key; it is never released"))
                }
                Ok(r) if helper && !(r.policy == SecretPolicy::Allow && r.helper) => Err(format!(
                    "secret {name} is not a helper secret (it needs policy allow and the owner's mark: \
                     rootnod admin secret helper {name} on)"
                )),
                Ok(r) => Ok(r.policy),
                Err(VaultError::NotFound(_)) => Err(format!("no secret named {name}")),
                Err(e) => Err(e.to_string()),
            },
        };
        // `secret get` hands the agent the value itself, so it always needs the owner's approval, once, whatever the
        // policy: `allow` and `ask+grant` count as `ask` here (no grant is made or used). `deny` stays `deny`.
        let policy = match (env, policy) {
            (None, Ok(SecretPolicy::Allow)) if helper => Ok(SecretPolicy::Allow),
            (None, Ok(SecretPolicy::Allow | SecretPolicy::AskGrant { .. })) => Ok(SecretPolicy::Ask),
            (_, p) => p,
        };
        // P8-04: a secret bound to its projects asks when the working directory (the kernel's, from /proc of the
        // peer) is outside all of them: `allow` and `ask+grant` count as `ask` (no grant is used or made), and a
        // helper, which cannot ask, is refused. A label against mix-ups, not a boundary: the agent's uid can change
        // its working directory. Inside, and for unbound secrets, nothing changes.
        let outside = policy.is_ok() && {
            let binding = self.lock().secret_log.binding(name).to_vec();
            !binding.is_empty() && !binding.iter().any(|d| crate::secret_log::inside(&peer.cwd, d))
        };
        let policy = match policy {
            Ok(SecretPolicy::Deny) => Ok(SecretPolicy::Deny),
            Ok(_) if outside && helper => Err(format!(
                "secret {name} is bound to its project and this helper runs outside it ({}); a helper never asks",
                rootnod_core::display_arg(&peer.cwd)
            )),
            Ok(SecretPolicy::Allow | SecretPolicy::AskGrant { .. }) if outside => Ok(SecretPolicy::Ask),
            p => p,
        };
        let label = match &policy {
            Ok(p) if helper => format!("{p}+helper"),
            Ok(p) if outside => format!("{p} ({OUTSIDE_PROJECT})"),
            Ok(p) => p.to_string(),
            Err(_) => "unavailable".into(),
        };
        let mut ph = Sha256::new();
        ph.update(b"rootnod/v1/secret-policy\0");
        ph.update(name.as_bytes());
        ph.update(b"\0");
        ph.update(label.as_bytes());
        let now = self.clock.now();
        // A wait is measured from the start of the requesting process, a kernel fact, not from this request: asking
        // again after a restart (or after a denial) gets only what is left of it, never a new full wait.
        let wait_until = wait_secs.and_then(|w| Some(peer.started_at?.saturating_add(w).min(now.saturating_add(w))));
        let request = Request {
            host_id: self.cfg.host_id.clone(),
            requester: Requester { uid: peer.uid, pid: peer.pid, start_time: peer.start_time, boot_id: self.boot_id },
            ancestry: peer.ancestry.clone(),
            action: Action::Secret(SecretAction {
                name: name.into(),
                env: env.map(str::to_string),
                argv,
                cwd: peer.cwd.clone(),
            }),
            rule: RuleRef { id: format!("secret:{label}"), policy_hash: ph.finalize().into() },
            nonce,
            created_at: now,
            expires_at: wait_until.unwrap_or_else(|| now + self.ttl()),
        };
        let session = session(peer);
        let grant_key = session.as_deref().map(|s| secret_key(peer.uid, name, record.as_bytes(), s));
        // P8-05: what a group grant would cover, fixed now: the `ask+grant` secrets of this one's group.
        let group = match (&policy, session.as_deref(), name.split_once('/')) {
            (Ok(SecretPolicy::AskGrant { .. }), Some(s), Some((g, _))) if env.is_some() && !helper => {
                self.group_members(peer, g, s)
            }
            _ => Vec::new(),
        };
        let max_wait = self.cfg.max_wait_secs.min(MAX_WAIT_SECS);
        // A request that can only be refused is journaled compactly (name, uid, pid, why), not with its command line.
        let refused = match &policy {
            Err(why) => Some(why.clone()),
            Ok(SecretPolicy::Deny) => Some(format!("secret {name} is never released (policy deny)")),
            Ok(_) if wait_secs.is_some_and(|w| w > max_wait) => Some(format!(
                "rootnod run --wait asks for {} s; this host allows at most {max_wait} s (max_wait_secs)",
                wait_secs.unwrap_or_default()
            )),
            Ok(_) if wait_secs.is_some() && wait_until.is_none() => {
                Some("rootnod run --wait: cannot tell when the requesting process started".into())
            }
            Ok(_) if wait_until.is_some_and(|u| u <= now) => Some(format!(
                "the --wait of {} s of this rootnod run is over (it counts from the command's start)",
                wait_secs.unwrap_or_default()
            )),
            Ok(_) => None,
        };
        if let Some(reason) = refused {
            let e = Event::SecretRefused { name: name.into(), uid: peer.uid, pid: peer.pid, reason: reason.clone() };
            return Err(match self.lock().log(now, e) {
                Ok(_) => reason,
                Err(_) => "journal write failed".into(),
            });
        }
        let (verdict, deny_reason, grant_secs) = match policy {
            Err(_) | Ok(SecretPolicy::Deny) => (Verdict::Deny, None, None),
            Ok(SecretPolicy::Allow) => (Verdict::Allow, None, None),
            Ok(SecretPolicy::Ask) => (Verdict::Ask, None, None),
            Ok(SecretPolicy::AskGrant { minutes }) => (Verdict::Ask, None, Some(minutes * 60)),
        };
        let command_grantable = grant_secs.is_some() && grant_key.is_some();
        let admit = Admit {
            verdict,
            rule_id: request.rule.id.clone(),
            deny_reason,
            rule_grantable: false,
            command_grantable,
            grant_keys: grant_key.into_iter().collect(),
            max_grant_secs: grant_secs.unwrap_or(0),
            group_keys: if command_grantable && group.len() >= 2 {
                group.iter().map(|(_, k, secs)| (*k, *secs)).collect()
            } else {
                Vec::new()
            },
        };
        let label = UseLabel {
            name: name.into(),
            env: env.map(str::to_string),
            delivery,
            file,
            description,
            usage: SecretUsage::default(),
        };
        let labels = RequestLabels {
            session: peer.labels.session.clone(),
            repo: peer.labels.repo.clone(),
            wait_secs,
            uses: vec![label.clone()],
            group: (!admit.group_keys.is_empty()).then(|| GroupLabel {
                name: name.split_once('/').map(|(g, _)| g.to_string()).unwrap_or_default(),
                secrets: group.into_iter().map(|(n, ..)| n).collect(),
            }),
        };
        Ok(PreparedSecret { request, admit, uid: peer.uid, grant_secs, grant_key, label, labels })
    }

    /// Several secrets of one `rootnod run` (P7-02), `uses` as `(name, ENV)`: one phone request for all of them that
    /// need a tap now (policy `ask`, or `ask+grant` without a grant that covers it). Each is checked as on its own
    /// first, and one that can only be refused (unknown, `deny`, vault off) refuses the whole batch before anything is
    /// asked. The owner approves or denies the batch as one request, whose name and variable list every secret in it
    /// (`a, b`); a grant on it is one grant per secret for this session, offered only when every secret in it has
    /// `ask+grant` (for the shortest of their lengths). Secrets with `allow` or a grant, and a single one that needs a
    /// tap, are then admitted one by one as on their own. `pending` is told of each request the owner must decide (id,
    /// code, seconds left). `Ok` once every secret is allowed and consumed; nothing is released here: the caller
    /// releases the values ([`Self::release`]) only after `Ok`, so a denial anywhere releases none.
    pub fn admit_secret_batch(
        &self,
        peer: &PeerInfo,
        uses: &[(String, String)],
        argv: &[Vec<u8>],
        pending: &mut dyn FnMut(&str, &str, u64),
        still_connected: &dyn Fn() -> bool,
    ) -> Result<Vec<(String, Vec<String>)>, String> {
        self.secret_gate(peer.uid)?;
        let mut prepared = Vec::with_capacity(uses.len());
        for (name, env) in uses {
            prepared.push(self.prepare_secret(peer, name, Some(env), argv.to_vec(), false)?);
        }
        // A command with several secrets never offers a group grant (P8-05), also not on the single request of the one
        // secret of it that needs a tap: the card would offer secrets beyond the command's.
        if uses.len() > 1 {
            for p in &mut prepared {
                p.admit.group_keys.clear();
                p.labels.group = None;
            }
        }
        let tap: Vec<usize> = {
            let inner = self.lock();
            let now = self.clock.now();
            (0..prepared.len())
                .filter(|&i| prepared[i].admit.verdict == Verdict::Ask && !prepared[i].covered(&inner.grants, now))
                .collect()
        };
        // The id of the consumed request, or why it was refused.
        let mut settle = |admission: Admission| -> Result<String, String> {
            match admission {
                Admission::Allow { id, .. } => Ok(id),
                Admission::Deny { reason, .. } => Err(reason),
                // Secret requests never take the automatic path; refused should one ever arrive here.
                Admission::Judge { .. } => Err("not a sudo request".into()),
                Admission::Ask { id, code, expires_at } => {
                    pending(&id, &code, expires_at.saturating_sub(self.clock.now()));
                    match self.wait(&id, still_connected) {
                        Final::Allow => Ok(id),
                        Final::Deny(why) => Err(why.into()),
                    }
                }
            }
        };
        let name_of = |p: &PreparedSecret| match &p.request.action {
            Action::Secret(s) => s.name.clone(),
            Action::Sudo(_) => String::new(),
        };
        // Requests consumed so far: when a later one is refused, none of their values is handed over, and the journal
        // says so (the leak report must not list them as released).
        let mut consumed: Vec<(String, Vec<String>)> = Vec::new();
        let batched = tap.len() >= 2;
        if batched {
            let members: Vec<&PreparedSecret> = tap.iter().map(|&i| &prepared[i]).collect();
            let (request, admit) = self.batch_request(peer, &members, argv)?;
            let labels =
                RequestLabels { uses: members.iter().map(|p| p.label.clone()).collect(), ..members[0].labels.clone() };
            let id = settle(self.admit_labelled(request, admit, Some(labels), &|_, _| false, None))?;
            consumed.push((id, members.iter().map(|p| name_of(p)).collect()));
        }
        for (i, p) in prepared.iter().enumerate() {
            if batched && tap.contains(&i) {
                continue;
            }
            let covered = |grants: &[Grant], now: u64| p.covered(grants, now);
            match settle(self.admit_labelled(
                p.request.clone(),
                p.admit.clone(),
                Some(p.labels.clone()),
                &covered,
                None,
            )) {
                Ok(id) => consumed.push((id, vec![name_of(p)])),
                Err(why) => {
                    self.not_released(&consumed, &why);
                    return Err(why);
                }
            }
        }
        Ok(consumed)
    }

    /// The one request of a batch: the members' names and variables joined by `, ` (neither can hold a comma or a
    /// space), the command and cwd they share, the rule `secret:<each member's policy>`.
    fn batch_request(
        &self,
        peer: &PeerInfo,
        members: &[&PreparedSecret],
        argv: &[Vec<u8>],
    ) -> Result<(Request, Admit), String> {
        let (mut names, mut envs, mut rules) = (Vec::new(), Vec::new(), Vec::new());
        let mut ph = Sha256::new();
        ph.update(b"rootnod/v1/secret-batch\0");
        for p in members {
            if let Action::Secret(s) = &p.request.action {
                names.push(s.name.as_str());
                envs.push(s.env.as_deref().unwrap_or_default());
            }
            rules.push(p.request.rule.id.strip_prefix("secret:").unwrap_or(&p.request.rule.id));
            ph.update(p.request.rule.policy_hash);
        }
        let mut nonce = [0u8; 32];
        if getrandom::fill(&mut nonce).is_err() {
            return Err("no randomness".into());
        }
        let now = self.clock.now();
        let request = Request {
            host_id: self.cfg.host_id.clone(),
            requester: Requester { uid: peer.uid, pid: peer.pid, start_time: peer.start_time, boot_id: self.boot_id },
            ancestry: peer.ancestry.clone(),
            action: Action::Secret(SecretAction {
                name: names.join(", "),
                env: Some(envs.join(", ")),
                argv: argv.to_vec(),
                cwd: peer.cwd.clone(),
            }),
            rule: RuleRef { id: format!("secret:{}", rules.join(",")), policy_hash: ph.finalize().into() },
            nonce,
            created_at: now,
            // Every member was built with the same wait (one command line), already checked against the maximum.
            expires_at: members.iter().map(|p| p.request.expires_at).min().unwrap_or(now + self.ttl()),
        };
        // A grant only when it means the same for every secret in the batch.
        let grantable = members.iter().all(|p| p.admit.command_grantable);
        let admit = Admit {
            verdict: Verdict::Ask,
            rule_id: request.rule.id.clone(),
            deny_reason: None,
            rule_grantable: false,
            command_grantable: grantable,
            grant_keys: if grantable { members.iter().filter_map(|p| p.grant_key).collect() } else { Vec::new() },
            max_grant_secs: if grantable {
                members.iter().map(|p| p.admit.max_grant_secs).min().unwrap_or(0)
            } else {
                0
            },
            group_keys: Vec::new(),
        };
        Ok((request, admit))
    }

    /// The value of `name`, for a request that has been allowed and consumed. The policy is read again first: one set
    /// to `deny` while the request waited releases nothing. A failure is journaled.
    pub fn release(&self, name: &str) -> Result<zeroize::Zeroizing<Vec<u8>>, VaultOpError> {
        self.release_for(name, None)
    }

    /// [`Self::release`] for request `id`: a failure is journaled as `release <id>`, so the leak report knows that
    /// request's value never left.
    pub fn release_for(&self, name: &str, id: Option<&str>) -> Result<zeroize::Zeroizing<Vec<u8>>, VaultOpError> {
        let (v, _g) = self.vault()?;
        let op = match id {
            Some(id) => format!("{} {id}", crate::secret_log::RELEASE_OP),
            None => crate::secret_log::RELEASE_OP.to_string(),
        };
        let failed = |reason: String| {
            let _ = self.journal(Event::VaultFailed { name: name.into(), op: op.clone(), reason: reason.clone() });
            reason
        };
        match v.record(name) {
            Ok(r) if r.policy == SecretPolicy::Deny => {
                return Err(VaultOpError::Refused(failed(format!(
                    "secret {name} is now never released (policy deny)"
                ))));
            }
            // A GitHub App key never leaves the approver, whatever its policy (P7-08).
            Ok(r) if r.github_app.is_some() => {
                return Err(VaultOpError::Refused(failed(format!(
                    "secret {name} is a GitHub App key; never released"
                ))));
            }
            // A minted token that ran out is not handed out; rootnod-proxy mints the next one.
            Ok(r) if r.expires_at.is_some_and(|e| e <= self.clock.now()) => {
                return Err(VaultOpError::Refused(failed(format!(
                    "secret {name} has expired; rootnod-proxy mints a new one (is it running?)"
                ))));
            }
            Ok(_) => {}
            Err(e) => {
                failed(e.to_string());
                return Err(VaultOpError::Vault(e));
            }
        }
        v.get(name).map_err(|e| {
            failed(e.to_string());
            VaultOpError::Vault(e)
        })
    }

    /// Journals that the consumed requests `consumed` (id, the names it covers) handed over no value: a batch that was
    /// refused after some of its members were consumed, or a release that failed. Best effort: the values stayed here
    /// either way.
    pub fn not_released(&self, consumed: &[(String, Vec<String>)], reason: &str) {
        for (id, names) in consumed {
            for name in names {
                let op = format!("{} {id}", crate::secret_log::RELEASE_OP);
                let reason = format!("not released: {reason}");
                let _ = self.journal(Event::VaultFailed { name: name.clone(), op, reason });
            }
        }
    }

    /// Opens every secret (values dropped at once): how many, or the first that does not open.
    pub fn vault_check(&self) -> Result<usize, VaultOpError> {
        let (v, _g) = self.vault()?;
        v.check().map_err(VaultOpError::Vault)
    }

    /// Re-wraps every DEK under the current KEK version. The values do not change, so the journal records the outcome
    /// afterwards, including how far a failed run got.
    pub fn vault_rotate(&self) -> Result<Rotation, VaultOpError> {
        let (v, _g) = self.vault()?;
        let version = v.vault().keys().current().map_err(VaultOpError::Vault)?.0;
        let (r, res) = v.rotate(self.clock.now());
        if r.rewrapped > 0 || res.is_ok() {
            self.journal(Event::VaultRotated { version, rewrapped: r.rewrapped })?;
        }
        if let Err(e) = res {
            let _ =
                self.journal(Event::VaultFailed { name: String::new(), op: "rotate".into(), reason: e.to_string() });
            return Err(VaultOpError::Vault(e));
        }
        Ok(r)
    }

    /// The loaded key versions with their fingerprints (no key bytes).
    fn loaded_keys(v: &Store) -> Vec<(u32, String)> {
        let keys = v.vault().keys();
        keys.versions()
            .into_iter()
            .filter_map(|ver| keys.get(ver).map(|k| (ver, rootnod_vault::recovery::fingerprint(ver, k))))
            .collect()
    }

    /// Whether a typed copy of every loaded key version was verified (P7-01). `Missing` when the vault is off.
    pub fn recovery_status(&self) -> RecoveryStatus {
        let loaded = match self.vault() {
            Ok((v, _g)) => Self::loaded_keys(v),
            Err(_) => Vec::new(),
        };
        self.lock().recovery.status(&loaded)
    }

    /// [`Self::recovery_status`] for `rootnod doctor` on the secret socket: only for `secret_users`.
    pub fn recovery_status_for(&self, uid: u32) -> Result<RecoveryStatus, VaultOpError> {
        if !self.may_ask_secrets(uid) {
            return Err(VaultOpError::Refused(format!("uid {uid} may not ask for secrets (secret_users)")));
        }
        Ok(self.recovery_status())
    }

    /// Every loaded key, for `rootnod admin vault recovery export` (root's terminal; the caller has checked that the
    /// requester writes to a terminal). Journaled first, by fingerprint: no export without its record.
    pub fn recovery_export(&self) -> Result<Vec<(u32, rootnod_vault::Key32)>, VaultOpError> {
        let (v, _g) = self.vault()?;
        let loaded = Self::loaded_keys(v);
        if loaded.is_empty() {
            return Err(VaultOpError::Off("no key loaded".into()));
        }
        self.journal(crate::recovery::event(false, &loaded))?;
        let keys = v.vault().keys();
        Ok(loaded.iter().filter_map(|(ver, _)| keys.get(*ver).map(|k| (*ver, zeroize::Zeroizing::new(*k)))).collect())
    }

    /// Whether a typed copy of key `version` equals the loaded one (constant time). A match is journaled.
    pub fn recovery_verify(&self, version: u32, typed: &[u8]) -> Result<bool, VaultOpError> {
        let (v, _g) = self.vault()?;
        let Some(key) = v.vault().keys().get(version) else {
            return Err(VaultOpError::Refused(format!("no key version {version} is loaded")));
        };
        let same = typed.len() == key.len() && key.iter().zip(typed).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0;
        if same {
            let fp = rootnod_vault::recovery::fingerprint(version, key);
            self.journal(crate::recovery::event(true, &[(version, fp)]))?;
        }
        Ok(same)
    }

    /// A value of `name` leaked (P7-04): its policy becomes `deny` at once (journaled first, as `deny (leaked)`),
    /// requests for it still waiting are denied, and the recent releases from the journal are returned (who, where,
    /// which command; never a value) so the owner knows what to rotate and where it went. Fails closed: when `deny`
    /// cannot be set, the error is returned and nothing is reported.
    pub fn secret_leaked(&self, name: &str) -> Result<Vec<SecretLogItem>, VaultOpError> {
        {
            let (v, _g) = self.vault()?;
            if !v.exists(name).map_err(VaultOpError::Vault)? {
                return Err(VaultOpError::Vault(VaultError::NotFound(name.into())));
            }
            self.journal(Event::SecretPolicy {
                name: name.into(),
                policy: crate::secret_log::LEAKED_POLICY.into(),
                via: "terminal".into(),
            })?;
            self.change(name, "policy", || v.set_policy(name, SecretPolicy::Deny, self.clock.now()))?;
        }
        let waiting: Vec<String> = self
            .pending()
            .into_iter()
            // A batch (P7-02) names its members joined by `, `: a waiting batch with this secret is denied whole.
            .filter(|p| matches!(&p.request.action, Action::Secret(s) if s.name.split(", ").any(|n| n == name)))
            .map(|p| p.id)
            .collect();
        for id in waiting {
            // Decided in between is fine: `release` reads the policy again and gives nothing out.
            let _ = self.deny(&id, "leaked");
        }
        let all = crate::secret_log::SECRET_LOG_LEN + crate::secret_log::REFUSALS_KEPT;
        let (items, _) = self.secret_log(name, None, all);
        Ok(items
            .into_iter()
            .filter(|i| {
                i.kind == SecretLogKind::Requested
                    && i.state == Some(crate::history::HistoryState::Ran)
                    && !i.unreleased
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pruning_keeps_a_key_whose_newest_entry_is_not_its_last() {
        let now = 1_000_000;
        let mut m: HashMap<u32, VecDeque<u64>> = HashMap::new();
        for k in 0..1100 {
            m.insert(k, VecDeque::from([now - 2 * BUDGET_WINDOW_SECS]));
        }
        // The wall clock stepped back: the recent entry came first.
        m.insert(5000, VecDeque::from([now - 10, now - 2 * BUDGET_WINDOW_SECS]));
        push_window(&mut m, 6000, now);
        assert!(m.contains_key(&5000), "a key with an entry inside the window was dropped");
        assert!(!m.contains_key(&0));
        assert_eq!(m.len(), 2);
    }
}
