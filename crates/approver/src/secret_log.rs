//! The per-secret access log for the admin panel (P3-03). Built from the journal like [`crate::history`]: replayed at
//! start and fed every record appended since. It holds names, who asked, for which command, and what became of it;
//! never a value (the journal has none). In memory, per secret: the last [`SECRET_LOG_LEN`] requests and changes and,
//! apart from them, the last [`REFUSALS_KEPT`] refusals, so a requester that only gets refused cannot push the real
//! entries out. Only secrets that exist get a log (refusals for unknown names stay in the journal only), so the number
//! of logs is the owner's to grow.
//!
//! Usage per secret (P7-05) comes from the same records: when it was first stored, its last release (a `consumed`
//! request naming it, a batch counting for each member), releases and owner approvals per day for the last week, and
//! the owner's `rotate_by` date (a `secret_policy` record `rotate-by <date>` / `rotate-by off`, so no new event type:
//! an older approver still reads the journal). Replayed from the journal at start, so it survives a restart. Numbers
//! and dates only, never a value.

use std::collections::{HashMap, VecDeque};

use rootnod_core::{Action, Request, display_arg};
use serde::Serialize;

use crate::history::HistoryState;
use crate::journal::{Event, Record};

pub const SECRET_LOG_LEN: usize = 200;
pub const REFUSALS_KEPT: usize = 20;
/// The command shown for a request is cut to this many characters.
pub const COMMAND_SHOWN: usize = 300;
/// The `vault_failed` op that says a consumed request's value was never handed over: `release <request id>`.
pub const RELEASE_OP: &str = "release";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretLogKind {
    /// Someone asked for the value (`rootnod run --secret` or `secret get`).
    Requested,
    /// A value was stored: added or rotated.
    Stored,
    Deleted,
    Policy,
    /// A request refused before it became one (unknown secret, policy deny, vault off).
    Refused,
    /// A vault change that failed after it was journaled.
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SecretLogItem {
    /// Journal sequence: the order, and the paging cursor.
    pub seq: u64,
    pub at: u64,
    #[serde(skip)]
    pub name: String,
    pub kind: SecretLogKind,
    /// Requests: the request id, the asking uid, the variable and the command.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub env: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    /// Requests: the requester's working directory and its process ancestry (`bash<claude<t3`), for the leak report
    /// (`rootnod admin secret leaked`). Not sent to the phone.
    #[serde(skip)]
    pub cwd: Option<String>,
    #[serde(skip)]
    pub session: Option<String>,
    /// Requests: what became of it so far.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<HistoryState>,
    /// Requests: allowed and consumed, but the value was never handed over (a later member of its batch was refused,
    /// or the release failed). Journaled apart from the consumption ([`RELEASE_OP`]), so a consumed request still
    /// counts as released when the approver died before it could say otherwise: the leak report errs towards listing.
    #[serde(skip)]
    pub unreleased: bool,
    /// Who: terminal, phone, policy, grant, hub, expired, ...
    #[serde(skip_serializing_if = "Option::is_none")]
    pub via: Option<String>,
    /// The new policy, or why it was refused or failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Default)]
struct Log {
    items: VecDeque<SecretLogItem>,
    refusals: VecDeque<SecretLogItem>,
}

/// Days of per-day counts kept (the last 7 days are summed).
const DAYS_KEPT: u64 = 8;
pub const DAY: u64 = 86_400;
/// "Unused" after this many days without a release.
pub const UNUSED_DAYS: u64 = 30;
/// "Asked often": at least this many owner approvals of an `ask` secret in 7 days (a hint; the phone never loosens).
pub const ASKED_OFTEN: u32 = 10;
/// The policy string of a `rotate_by` record (P7-05): `rotate-by <YYYY-MM-DD>` or `rotate-by off`.
pub const ROTATE_BY: &str = "rotate-by ";
/// The policy string of a rename (P8-02), on the new name: `renamed-from <old name>`. A `vault_failed` record of the new
/// name with this op says the rename did not take effect.
pub const RENAMED_FROM: &str = "renamed-from ";
/// The policy string of a project binding (P8-04): `bind <dir> [<dir>...]` or `bind off`.
pub const BIND: &str = "bind ";
/// At most this many directories per binding, each at most [`MAX_BIND_PATH`] bytes.
/// The policy label journaled on the old name once a rename is done in the vault (review L3): only then do the
/// binding and the leak mark leave the old name.
pub const RENAMED_TO: &str = "renamed-to ";
/// The policy label of a group's opt-in to group grants (P8-05), journaled on the group's name with a trailing `/`
/// (`cloud/`): `group-grant on` / `group-grant off`.
pub const GROUP_GRANT: &str = "group-grant ";
pub const MAX_BIND_DIRS: usize = 8;
pub const MAX_BIND_PATH: usize = 1024;

/// Whether `d` may be a bound directory: absolute, normalized (no `.` or `..` part, no `//`, no trailing `/` except
/// for `/` itself, which binds nothing useful and is refused), no whitespace or control characters.
pub fn valid_bind_dir(d: &str) -> bool {
    d.len() > 1
        && d.len() <= MAX_BIND_PATH
        && d.starts_with('/')
        && !d.ends_with('/')
        && !d.chars().any(|c| c.is_whitespace() || c.is_control())
        && d[1..].split('/').all(|p| !p.is_empty() && p != "." && p != "..")
}

/// Whether the working directory `cwd` (as the kernel shows it) is `dir` or below it.
pub fn inside(cwd: &[u8], dir: &str) -> bool {
    let d = dir.as_bytes();
    cwd.strip_prefix(d).is_some_and(|rest| rest.is_empty() || rest.first() == Some(&b'/'))
}

#[derive(Debug, Default)]
struct Usage {
    first_seen: Option<u64>,
    last_release: Option<u64>,
    /// (day number, count), oldest first, at most [`DAYS_KEPT`].
    releases: VecDeque<(u64, u32)>,
    asked: VecDeque<(u64, u32)>,
    rotate_by: Option<String>,
    /// The latest consumptions counted as releases: (request id, ts, `last_release` before it), newest last, at most
    /// [`RECENT_KEPT`]. A `release <id>` failure record that follows takes its count back: that value never left.
    recent: VecDeque<(String, u64, Option<u64>)>,
}

/// Consumptions per secret that a later "not released" record can still take back.
const RECENT_KEPT: usize = 32;

fn unbump(days: &mut VecDeque<(u64, u32)>, ts: u64) {
    let day = ts / DAY;
    // `bump` counts a record older than the newest day on the newest day.
    let k = days
        .iter()
        .position(|(d, _)| *d == day)
        .or_else(|| days.back().filter(|(d, _)| *d >= day).map(|_| days.len() - 1));
    if let Some((_, n)) = k.and_then(|k| days.get_mut(k)) {
        *n = n.saturating_sub(1);
    }
}

fn bump(days: &mut VecDeque<(u64, u32)>, ts: u64) {
    let day = ts / DAY;
    match days.back_mut() {
        // A record older than the newest day (the clock went back) counts on the newest day.
        Some((d, n)) if *d >= day => *n = n.saturating_add(1),
        _ => days.push_back((day, 1)),
    }
    while days.front().is_some_and(|(d, _)| d + DAYS_KEPT <= day) || days.len() > DAYS_KEPT as usize {
        days.pop_front();
    }
}

fn week(days: &VecDeque<(u64, u32)>, now: u64) -> u32 {
    let today = now / DAY;
    days.iter().filter(|(d, _)| d + 7 > today && *d <= today).map(|(_, n)| *n).fold(0u32, u32::saturating_add)
}

/// A secret's usage as listed (P7-05): the numbers, and the hints they give. Never a value.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct SecretUsage {
    /// When it was first stored (since its last deletion), from the journal.
    pub first_seen: Option<u64>,
    pub last_release: Option<u64>,
    /// Releases in the last 7 days (today and the 6 days before, UTC).
    pub releases_7d: u32,
    /// Owner approvals (phone or root terminal) in the last 7 days: how often it was asked for.
    pub asked_7d: u32,
    /// The owner's date to rotate it by, `YYYY-MM-DD` (root's terminal only).
    pub rotate_by: Option<String>,
}

impl SecretUsage {
    /// No release for [`UNUSED_DAYS`] days (or none at all since it was stored that long ago).
    pub fn unused(&self, now: u64) -> bool {
        let since = self.last_release.or(self.first_seen);
        since.is_some_and(|t| now.saturating_sub(t) >= UNUSED_DAYS * DAY)
    }

    /// The `rotate_by` date has come.
    pub fn rotate_due(&self, now: u64) -> bool {
        self.rotate_by.as_deref().and_then(date_days).is_some_and(|d| d <= now / DAY)
    }

    /// The hints as short words: `unused`, `asked-often` (only for policy `ask`), `rotate-due`. Hints only: they
    /// change nothing (ADR-0012: the phone only tightens).
    pub fn hints(&self, policy: &str, now: u64) -> Vec<&'static str> {
        let mut h = Vec::new();
        if self.unused(now) {
            h.push("unused");
        }
        if policy == "ask" && self.asked_7d >= ASKED_OFTEN {
            h.push("asked-often");
        }
        if self.rotate_due(now) {
            h.push("rotate-due");
        }
        h
    }
}

/// Days since 1970-01-01 of a `YYYY-MM-DD` date (years 2000 to 2999), or `None` if it is not one.
pub fn date_days(s: &str) -> Option<u64> {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let num = |r: std::ops::Range<usize>| -> Option<u64> {
        let p = s.get(r)?;
        if p.bytes().all(|c| c.is_ascii_digit()) { p.parse().ok() } else { None }
    };
    let (y, m, d) = (num(0..4)?, num(5..7)?, num(8..10)?);
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let len = [31, if leap { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    if !(2000..=2999).contains(&y) || !(1..=12).contains(&m) || d < 1 || d > len[(m - 1) as usize] {
        return None;
    }
    // Howard Hinnant's days_from_civil (years after 1970 only, so no negative eras).
    let (y, m) = if m <= 2 { (y - 1, m + 9) } else { (y, m - 3) };
    let era = y / 400;
    let yoe = y - era * 400;
    let doy = (153 * m + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

#[derive(Debug, Default)]
pub struct SecretLog {
    /// By secret name: every name ever stored (deleted ones keep their log).
    logs: HashMap<String, Log>,
    /// Request id → its secrets' names (several for a batch, P7-02), for requests still in a log.
    ids: HashMap<String, Vec<String>>,
    /// Groups whose `ask+grant` secrets may be approved together (P8-05), set at root's terminal only.
    group_grants: std::collections::HashSet<String>,
    /// Secrets reported leaked (`deny (leaked)`) and not stored again since: a GitHub App key among them signs no JWT
    /// (P7-08). From the journal, so it survives a restart and an older approver still reads every record. A delete
    /// keeps the mark until a new secret is stored under the name; a rename marks both names until it is done.
    leaked: std::collections::HashSet<String>,
    /// Renames journaled but not yet done (new → old; review L3): until `renamed-to` (or a failure) both names keep
    /// the binding and the leak mark, so a crash or a failed vault write never loses either.
    pending_renames: HashMap<String, String>,
    /// Deleted names whose binding and leak mark stay until a new secret is stored under the name (review L3).
    deleted: std::collections::HashSet<String>,
    /// By secret name: usage of the secrets that exist (P7-05). A deletion ends it.
    usage: HashMap<String, Usage>,
    /// Secret requests not yet final → their secrets' names (for the usage; independent of the bounded logs).
    open: HashMap<String, Vec<String>>,
    /// By secret name: the directories it is bound to (P8-04). A new secret stored under a deleted name ends it, a
    /// rename moves it once done.
    bindings: HashMap<String, Vec<String>>,
}

/// The policy label `rootnod admin secret leaked` journals.
pub const LEAKED_POLICY: &str = "deny (leaked)";

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
}

fn command(argv: &[Vec<u8>]) -> String {
    let mut s = argv.iter().map(|a| display_arg(a)).collect::<Vec<_>>().join(" ");
    if s.chars().count() > COMMAND_SHOWN {
        s = s.chars().take(COMMAND_SHOWN).collect::<String>() + "…";
    }
    s
}

impl SecretLog {
    /// Adds an entry to the log of its name. `create` is for what only happens to a secret that exists (a request
    /// the approver admitted, a store, a policy change, a delete), which starts a log; a refusal or failure for a name
    /// without one is dropped.
    fn push(&mut self, item: SecretLogItem, create: bool) {
        let log = match self.logs.get_mut(&item.name) {
            Some(l) => l,
            None if create => self.logs.entry(item.name.clone()).or_default(),
            None => return,
        };
        let (ring, cap) = if item.kind == SecretLogKind::Refused {
            (&mut log.refusals, REFUSALS_KEPT)
        } else {
            (&mut log.items, SECRET_LOG_LEN)
        };
        if ring.len() == cap
            && let Some(old) = ring.pop_front()
            && let Some(id) = old.id
            && let Some(names) = self.ids.get_mut(&id)
        {
            names.retain(|n| *n != old.name);
            if names.is_empty() {
                self.ids.remove(&id);
            }
        }
        if let Some(id) = &item.id {
            self.ids.entry(id.clone()).or_default().push(item.name.clone());
        }
        ring.push_back(item);
    }

    fn item(rec: &Record, name: &str, kind: SecretLogKind) -> SecretLogItem {
        SecretLogItem {
            seq: rec.seq,
            at: rec.ts,
            name: name.into(),
            kind,
            id: None,
            uid: None,
            env: None,
            command: None,
            cwd: None,
            session: None,
            state: None,
            unreleased: false,
            via: None,
            detail: None,
        }
    }

    fn update(&mut self, id: &str, f: impl Fn(&mut SecretLogItem)) {
        let Some(names) = self.ids.get(id) else { return };
        for name in names {
            if let Some(i) =
                self.logs.get_mut(name).and_then(|l| l.items.iter_mut().rev().find(|i| i.id.as_deref() == Some(id)))
            {
                f(i);
            }
        }
    }

    /// The usage of `name` (P7-05); all empty for a name the journal has not seen.
    pub fn usage(&self, name: &str, now: u64) -> SecretUsage {
        let Some(u) = self.usage.get(name) else { return SecretUsage::default() };
        SecretUsage {
            first_seen: u.first_seen,
            last_release: u.last_release,
            releases_7d: week(&u.releases, now),
            asked_7d: week(&u.asked, now),
            rotate_by: u.rotate_by.clone(),
        }
    }

    fn observe_usage(&mut self, rec: &Record) {
        match &rec.event {
            Event::Requested { id, c, .. } => {
                let Some(req) = unhex(c).and_then(|c| Request::decode(&c).ok()) else { return };
                let Action::Secret(s) = &req.action else { return };
                let names: Vec<String> = s.name.split(", ").map(str::to_string).collect();
                for n in &names {
                    self.usage.entry(n.clone()).or_default().first_seen.get_or_insert(rec.ts);
                }
                self.open.insert(id.clone(), names);
            }
            Event::Allowed { id, via, .. } if matches!(via.as_str(), "approval" | "unlock" | "terminal") => {
                for n in self.open.get(id).into_iter().flatten() {
                    if let Some(u) = self.usage.get_mut(n) {
                        bump(&mut u.asked, rec.ts);
                    }
                }
            }
            Event::Consumed { id } => {
                for n in self.open.remove(id).into_iter().flatten() {
                    if let Some(u) = self.usage.get_mut(&n) {
                        u.recent.push_back((id.clone(), rec.ts, u.last_release));
                        if u.recent.len() > RECENT_KEPT {
                            u.recent.pop_front();
                        }
                        u.last_release = Some(rec.ts);
                        bump(&mut u.releases, rec.ts);
                    }
                }
            }
            Event::Denied { id, .. } | Event::Recovered { id } => {
                self.open.remove(id);
            }
            Event::SecretStored { name, .. } => {
                self.usage.entry(name.clone()).or_default().first_seen.get_or_insert(rec.ts);
            }
            Event::SecretDeleted { name, .. } => {
                self.usage.remove(name);
            }
            // `release <id>`: the request was consumed but its value for `name` never left; it is no release.
            Event::VaultFailed { name, op, .. } if !name.is_empty() => {
                let Some(id) = op.strip_prefix(RELEASE_OP).and_then(|r| r.strip_prefix(' ')) else { return };
                let Some(u) = self.usage.get_mut(name) else { return };
                let Some(k) = u.recent.iter().position(|(i, ..)| i == id) else { return };
                let Some((_, ts, before)) = u.recent.remove(k) else { return };
                unbump(&mut u.releases, ts);
                match u.recent.get_mut(k) {
                    // A later release keeps `last_release`; its "before" now skips the taken-back one.
                    Some(next) => next.2 = before,
                    None => u.last_release = before,
                }
            }
            Event::SecretPolicy { name, policy, .. } if !name.is_empty() => {
                let u = self.usage.entry(name.clone()).or_default();
                u.first_seen.get_or_insert(rec.ts);
                if let Some(date) = policy.strip_prefix(ROTATE_BY) {
                    u.rotate_by = date_days(date).map(|_| date.to_string());
                }
            }
            _ => {}
        }
    }

    /// Moves everything kept under `from` to `to` (P8-02): the log, the usage (with `rotate_by`), the leak mark, and
    /// the names of requests still in a log or still open. What `to` already had (a deleted secret of that name) stays,
    /// merged in journal order.
    fn rename(&mut self, from: &str, to: &str, keep_source: bool) {
        if let Some(mut moved) = self.logs.remove(from) {
            for i in moved.items.iter_mut().chain(moved.refusals.iter_mut()) {
                i.name = to.into();
            }
            match self.logs.get_mut(to) {
                None => {
                    self.logs.insert(to.into(), moved);
                }
                Some(have) => {
                    for (ring, cap, add) in [
                        (&mut have.items, SECRET_LOG_LEN, moved.items),
                        (&mut have.refusals, REFUSALS_KEPT, moved.refusals),
                    ] {
                        ring.extend(add);
                        ring.make_contiguous().sort_by_key(|i| i.seq);
                        while ring.len() > cap {
                            ring.pop_front();
                        }
                    }
                }
            }
        }
        for names in self.ids.values_mut().chain(self.open.values_mut()) {
            for n in names.iter_mut().filter(|n| *n == from) {
                *n = to.into();
            }
        }
        if let Some(u) = self.usage.remove(from) {
            self.usage.insert(to.into(), u);
        }
        // The leak mark and the binding: `to` gets `from`'s (and loses what a deleted secret of that name had);
        // `from` keeps them too while the rename is not done (fail closed: both names are marked and bound).
        let leaked = if keep_source { self.leaked.contains(from) } else { self.leaked.remove(from) };
        if leaked {
            self.leaked.insert(to.into());
        } else {
            self.leaked.remove(to);
        }
        let binding = if keep_source { self.bindings.get(from).cloned() } else { self.bindings.remove(from) };
        match binding {
            Some(b) => {
                self.bindings.insert(to.into(), b);
            }
            None => {
                self.bindings.remove(to);
            }
        }
        self.deleted.remove(to);
    }

    /// Renames journaled whose vault step has not been confirmed (new, old): for the reconciliation at start.
    pub fn pending_renames(&self) -> Vec<(String, String)> {
        self.pending_renames.iter().map(|(n, o)| (n.clone(), o.clone())).collect()
    }

    /// Whether `group` is opted in to group grants (P8-05).
    pub fn group_grant(&self, group: &str) -> bool {
        self.group_grants.contains(group)
    }

    /// The directories `name` is bound to (P8-04); empty: unbound.
    pub fn binding(&self, name: &str) -> &[String] {
        self.bindings.get(name).map_or(&[], Vec::as_slice)
    }

    pub fn observe(&mut self, rec: &Record) {
        use SecretLogKind as K;
        // A group's record (P8-05): only the opt-in, never a secret's log or usage. Anything but `on` is off (closed).
        if let Event::SecretPolicy { name, policy, .. } = &rec.event
            && let Some(group) = name.strip_suffix('/')
        {
            if policy.strip_prefix(GROUP_GRANT) == Some("on") {
                self.group_grants.insert(group.to_string());
            } else {
                self.group_grants.remove(group);
            }
            return;
        }
        // The vault step of a rename is done: only now do the old name's binding and leak mark go. Bookkeeping only:
        // no entry in the old name's log or usage (they moved with the rename).
        if let Event::SecretPolicy { name, policy, .. } = &rec.event
            && let Some(new) = policy.strip_prefix(RENAMED_TO)
        {
            if self.pending_renames.get(new).is_some_and(|o| o == name) {
                self.pending_renames.remove(new);
                self.leaked.remove(name);
                self.bindings.remove(name);
            }
            return;
        }
        match &rec.event {
            Event::SecretPolicy { name, policy, .. } if !name.is_empty() => {
                if let Some(old) = policy.strip_prefix(RENAMED_FROM) {
                    self.rename(old, name, true);
                    self.pending_renames.insert(name.clone(), old.to_string());
                }

                if let Some(dirs) = policy.strip_prefix(BIND) {
                    let dirs: Vec<String> = dirs.split(' ').map(str::to_string).collect();
                    if dirs == ["off"] {
                        self.bindings.remove(name);
                    } else if dirs.len() <= MAX_BIND_DIRS && dirs.iter().all(|d| valid_bind_dir(d)) {
                        self.bindings.insert(name.clone(), dirs);
                    } else {
                        // Anything this approver would not have written binds to no directory: always outside
                        // (closed). A NUL is in no working directory.
                        self.bindings.insert(name.clone(), vec!["\0".into()]);
                    }
                }
            }
            // Journaled before the vault step: the binding and the leak mark stay (fail closed) until a new secret is
            // stored under the name.
            Event::SecretDeleted { name, .. } => {
                self.deleted.insert(name.clone());
            }
            Event::SecretStored { name, .. } => {
                if self.deleted.remove(name) {
                    self.bindings.remove(name);
                }
            }
            // The rename failed: what moved goes back (the vault record is still under the old name).
            Event::VaultFailed { name, op, .. } if !name.is_empty() => {
                if let Some(old) = op.strip_prefix(RENAMED_FROM) {
                    self.rename(name, old, false);
                    self.pending_renames.remove(name);
                }
            }
            _ => {}
        }
        self.observe_usage(rec);
        match &rec.event {
            Event::Requested { id, c, .. } => {
                let Some(req) = unhex(c).and_then(|c| Request::decode(&c).ok()) else { return };
                let Action::Secret(s) = &req.action else { return };
                // A batch (P7-02) names several secrets and variables, joined by `, `: each gets the entry.
                let envs: Vec<Option<String>> = match &s.env {
                    Some(e) => e.split(", ").map(|e| Some(e.to_string())).collect(),
                    None => vec![None],
                };
                for (k, name) in s.name.split(", ").enumerate() {
                    let mut i = Self::item(rec, name, K::Requested);
                    i.id = Some(id.clone());
                    i.uid = Some(req.requester.uid);
                    i.env = envs.get(k).cloned().flatten();
                    i.command = Some(command(&s.argv));
                    i.cwd = Some(display_arg(&s.cwd));
                    i.session = Some(req.ancestry.iter().map(|a| display_arg(&a.comm)).collect::<Vec<_>>().join("<"));
                    i.state = Some(HistoryState::Pending);
                    self.push(i, true);
                }
            }
            Event::Allowed { id, via, .. } => self.update(id, |i| {
                i.state = Some(HistoryState::Approved);
                i.via = Some(via.clone());
            }),
            Event::Consumed { id } => self.update(id, |i| i.state = Some(HistoryState::Ran)),
            Event::Denied { id, via, reason } => self.update(id, |i| {
                i.state = Some(HistoryState::Denied);
                i.via = Some(via.clone());
                i.detail = Some(reason.clone());
            }),
            Event::Recovered { id } => self.update(id, |i| i.state = Some(HistoryState::Recovered)),
            Event::SecretStored { name, via } => {
                // A new value (the rotated key) ends the leak.
                self.leaked.remove(name);
                let mut i = Self::item(rec, name, K::Stored);
                i.via = Some(via.clone());
                self.push(i, true);
            }
            Event::SecretDeleted { name, via } => {
                let mut i = Self::item(rec, name, K::Deleted);
                i.via = Some(via.clone());
                self.push(i, true);
            }
            // An empty name is a vault-wide record (the recovery copy, `crate::recovery`), not a secret's.
            Event::SecretPolicy { name, policy, via } if !name.is_empty() => {
                if policy == LEAKED_POLICY {
                    self.leaked.insert(name.clone());
                }
                let mut i = Self::item(rec, name, K::Policy);
                i.via = Some(via.clone());
                i.detail = Some(policy.clone());
                self.push(i, true);
            }
            Event::SecretRefused { name, uid, reason, .. } => {
                let mut i = Self::item(rec, name, K::Refused);
                i.uid = Some(*uid);
                i.detail = Some(reason.clone());
                self.push(i, false);
            }
            Event::VaultFailed { name, op, reason } if !name.is_empty() => {
                // `release <id>`: that request's value for `name` never left.
                if let Some(id) = op.strip_prefix(RELEASE_OP).and_then(|r| r.strip_prefix(' '))
                    && let Some(i) = self.logs.get_mut(name).and_then(|l| {
                        l.items.iter_mut().rev().find(|i| i.id.as_deref() == Some(id) && i.kind == K::Requested)
                    })
                {
                    i.unreleased = true;
                }
                let mut i = Self::item(rec, name, K::Failed);
                i.detail = Some(format!("{op}: {reason}"));
                self.push(i, false);
            }
            _ => {}
        }
    }

    /// Whether `name` was reported leaked and has not been stored again (or deleted) since.
    pub fn leaked(&self, name: &str) -> bool {
        self.leaked.contains(name)
    }

    /// Up to `limit` entries for `name` older than `before` (a `seq`), newest first, and whether more remain.
    pub fn page(&self, name: &str, before: Option<u64>, limit: usize) -> (Vec<SecretLogItem>, bool) {
        let Some(log) = self.logs.get(name) else { return (Vec::new(), false) };
        let mut all: Vec<&SecretLogItem> =
            log.items.iter().chain(log.refusals.iter()).filter(|i| before.is_none_or(|b| i.seq < b)).collect();
        all.sort_by_key(|a| std::cmp::Reverse(a.seq));
        let more = all.len() > limit;
        (all.into_iter().take(limit).cloned().collect(), more)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn rec(seq: u64, event: Event) -> Record {
        Record { seq, ts: 1000 + seq, event }
    }

    #[test]
    fn changes_refusals_and_failures_are_listed_per_name_newest_first() {
        let mut l = SecretLog::default();
        l.observe(&rec(1, Event::SecretStored { name: "a".into(), via: "terminal".into() }));
        l.observe(&rec(2, Event::SecretStored { name: "b".into(), via: "phone".into() }));
        l.observe(&rec(3, Event::SecretPolicy { name: "a".into(), policy: "allow".into(), via: "phone".into() }));
        l.observe(&rec(4, Event::SecretRefused { name: "a".into(), uid: 7, pid: 9, reason: "denied".into() }));
        l.observe(&rec(5, Event::VaultFailed { name: "a".into(), op: "store".into(), reason: "disk".into() }));
        l.observe(&rec(6, Event::SecretDeleted { name: "a".into(), via: "phone".into() }));
        // A sudo request is not a secret's business; an undecodable one is skipped.
        l.observe(&rec(
            7,
            Event::Requested { id: "x".into(), c: "00".into(), rule: "r".into(), verdict: "ask".into() },
        ));
        let (a, more) = l.page("a", None, 10);
        assert!(!more);
        let kinds: Vec<SecretLogKind> = a.iter().map(|i| i.kind).collect();
        use SecretLogKind as K;
        assert_eq!(kinds, [K::Deleted, K::Failed, K::Refused, K::Policy, K::Stored]);
        assert_eq!((a[2].uid, a[2].detail.as_deref()), (Some(7), Some("denied")));
        assert_eq!(a[3].detail.as_deref(), Some("allow"));
        assert_eq!(l.page("b", None, 10).0.len(), 1);
        let (first, more) = l.page("a", None, 2);
        assert!(more && first.len() == 2);
        assert_eq!(l.page("a", Some(first[1].seq), 10).0.len(), 3);
        // The name is not sent: the caller asked for it.
        assert!(!serde_json::to_string(&a[0]).unwrap().contains("\"name\""));
    }

    fn secret_request(name: &str, env: &str) -> String {
        let r = Request {
            host_id: "h".into(),
            requester: rootnod_core::Requester { uid: 1000, pid: 5, start_time: 1, boot_id: [0; 16] },
            ancestry: Vec::new(),
            action: Action::Secret(rootnod_core::SecretAction {
                name: name.into(),
                env: Some(env.into()),
                argv: vec![b"cmd".to_vec()],
                cwd: b"/".to_vec(),
            }),
            rule: rootnod_core::RuleRef { id: "secret:ask".into(), policy_hash: [0; 32] },
            nonce: [1; 32],
            created_at: 1,
            expires_at: 2,
        };
        r.encode().unwrap().iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn usage_counts_releases_and_approvals_per_week_and_the_rotate_date() {
        let mut l = SecretLog::default();
        let t0 = 100 * DAY;
        let at = |seq: u64, ts: u64, event: Event| Record { seq, ts, event };
        let allowed =
            |id: &str, via: &str| Event::Allowed { id: id.into(), via: via.into(), scope: None, credential: None };
        let policy = |p: &str| Event::SecretPolicy { name: "a".into(), policy: p.into(), via: "terminal".into() };
        l.observe(&at(1, t0, Event::SecretStored { name: "a".into(), via: "terminal".into() }));
        let req = |id: &str| Event::Requested {
            id: id.into(),
            c: secret_request("a, b", "A, B"),
            rule: "r".into(),
            verdict: "ask".into(),
        };
        // Ten approved releases on day 100 (a batch with b), one denied, one by policy on day 105.
        let mut seq = 2;
        for i in 0..10 {
            let id = format!("r{i}");
            l.observe(&at(seq, t0 + 10, req(&id)));
            l.observe(&at(seq + 1, t0 + 11, allowed(&id, "approval")));
            l.observe(&at(seq + 2, t0 + 12, Event::Consumed { id }));
            seq += 3;
        }
        l.observe(&at(seq, t0 + 20, req("d")));
        l.observe(&at(seq + 1, t0 + 21, Event::Denied { id: "d".into(), via: "hub".into(), reason: "x".into() }));
        l.observe(&at(seq + 2, t0 + 5 * DAY, req("p")));
        l.observe(&at(seq + 3, t0 + 5 * DAY, allowed("p", "policy")));
        l.observe(&at(seq + 4, t0 + 5 * DAY + 1, Event::Consumed { id: "p".into() }));
        l.observe(&at(seq + 5, t0 + 5 * DAY + 2, policy("rotate-by 2026-12-31")));
        let u = l.usage("a", t0 + 6 * DAY);
        assert_eq!(
            (u.first_seen, u.last_release, u.releases_7d, u.asked_7d),
            (Some(t0), Some(t0 + 5 * DAY + 1), 11, 10)
        );
        assert_eq!(u.rotate_by.as_deref(), Some("2026-12-31"));
        assert_eq!(u.hints("ask", t0 + 6 * DAY), ["asked-often"]);
        assert!(u.hints("ask+grant:60", t0 + 6 * DAY).is_empty(), "a hint for ask only");
        // A week later the day-100 counts are gone; 30 days after the last release it is unused.
        let later = l.usage("a", t0 + 7 * DAY);
        assert_eq!((later.releases_7d, later.asked_7d), (1, 0));
        assert!(later.unused(t0 + 35 * DAY + 1) && !later.unused(t0 + 34 * DAY));
        // b got counted through the batch too; "rotate-by off" clears the date.
        assert_eq!(l.usage("b", t0 + DAY).releases_7d, 10);
        l.observe(&at(500, t0 + 6 * DAY, policy("rotate-by off")));
        assert_eq!(l.usage("a", t0 + 6 * DAY).rotate_by, None);
        // A delete ends the usage; nothing of it carries over to a new secret of the same name.
        l.observe(&at(501, t0 + 6 * DAY, Event::SecretDeleted { name: "a".into(), via: "terminal".into() }));
        assert_eq!(l.usage("a", t0 + 6 * DAY), SecretUsage::default());
        assert!(l.open.is_empty());
    }

    #[test]
    fn a_consumed_request_whose_value_never_left_is_no_release() {
        let mut l = SecretLog::default();
        let t0 = 100 * DAY;
        let at = |seq: u64, ts: u64, event: Event| Record { seq, ts, event };
        let req = |id: &str| Event::Requested {
            id: id.into(),
            c: secret_request("a, b", "A, B"),
            rule: "r".into(),
            verdict: "allow".into(),
        };
        let allowed = |id: &str| Event::Allowed { id: id.into(), via: "policy".into(), scope: None, credential: None };
        let not_released = |name: &str, id: &str| Event::VaultFailed {
            name: name.into(),
            op: format!("{RELEASE_OP} {id}"),
            reason: "not released: denied".into(),
        };
        l.observe(&at(1, t0, Event::SecretStored { name: "a".into(), via: "terminal".into() }));
        l.observe(&at(2, t0, Event::SecretStored { name: "b".into(), via: "terminal".into() }));
        for (seq, id, ts) in [(3, "r1", t0 + 10), (6, "r2", t0 + 20)] {
            l.observe(&at(seq, ts, req(id)));
            l.observe(&at(seq + 1, ts, allowed(id)));
            l.observe(&at(seq + 2, ts + 1, Event::Consumed { id: id.into() }));
        }
        // r2's value for a never left: a counts one release, the last one r1's; b counts both.
        l.observe(&at(9, t0 + 30, not_released("a", "r2")));
        let a = l.usage("a", t0 + DAY);
        assert_eq!((a.releases_7d, a.last_release), (1, Some(t0 + 11)));
        assert_eq!(l.usage("b", t0 + DAY).releases_7d, 2);
        // Taking back the older one keeps the newer release; a repeated record changes nothing.
        l.observe(&at(10, t0 + 31, not_released("b", "r1")));
        l.observe(&at(11, t0 + 32, not_released("b", "r1")));
        let b = l.usage("b", t0 + DAY);
        assert_eq!((b.releases_7d, b.last_release), (1, Some(t0 + 21)));
        l.observe(&at(12, t0 + 33, not_released("b", "r2")));
        let b = l.usage("b", t0 + DAY);
        assert_eq!((b.releases_7d, b.last_release), (0, None));
        // A failure record of another kind is no take-back.
        l.observe(&at(13, t0 + 34, Event::VaultFailed { name: "a".into(), op: "store".into(), reason: "x".into() }));
        assert_eq!(l.usage("a", t0 + DAY).releases_7d, 1);
    }

    #[test]
    fn dates() {
        assert_eq!(date_days("2026-11-20"), Some(20_777));
        assert_eq!(date_days("2000-03-01"), Some(11_017));
        assert_eq!(date_days("2028-02-29"), Some(21_243));
        for bad in [
            "2027-02-29",
            "2026-13-01",
            "2026-00-10",
            "2026-1-01",
            "26-11-20",
            "2026/11/20",
            "1999-12-31",
            "2026-11-2x",
            "+026-11-20",
        ] {
            assert_eq!(date_days(bad), None, "{bad}");
        }
        let u = SecretUsage { rotate_by: Some("2026-11-20".into()), ..Default::default() };
        assert!(u.rotate_due(20_777 * DAY) && !u.rotate_due(20_777 * DAY - 1));
    }

    #[test]
    fn bounded_per_secret_and_refusals_cannot_push_out_the_rest() {
        let mut l = SecretLog::default();
        for i in 0..(SECRET_LOG_LEN as u64 + 5) {
            l.observe(&rec(i, Event::SecretStored { name: "a".into(), via: "terminal".into() }));
        }
        assert_eq!(l.logs["a"].items.len(), SECRET_LOG_LEN);
        l.observe(&rec(10_000, Event::SecretStored { name: "b".into(), via: "phone".into() }));
        for i in 0..500 {
            l.observe(&rec(20_000 + i, Event::SecretRefused { name: "b".into(), uid: 1, pid: 2, reason: "x".into() }));
            // Unknown names get no log at all.
            l.observe(&rec(
                30_000 + i,
                Event::SecretRefused { name: format!("n{i}"), uid: 1, pid: 2, reason: "x".into() },
            ));
        }
        assert_eq!(l.logs.len(), 2);
        assert_eq!(l.logs["b"].refusals.len(), REFUSALS_KEPT);
        let (b, _) = l.page("b", None, 100);
        assert_eq!(b.len(), REFUSALS_KEPT + 1);
        assert_eq!(b.last().unwrap().kind, SecretLogKind::Stored, "the real entry is still there");
    }
}
