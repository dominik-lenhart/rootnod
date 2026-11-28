//! sudo policy: allow, ask or deny for a sudo command line (P1-04, ADR-0011).
//!
//! # Semantics
//! - Every rule whose pattern matches the command is considered. **Deny beats ask beats allow**, so an `allow` rule can
//!   never override an `ask` or `deny` rule.
//! - `allow` applies only to a *plain* invocation: `sudo [-u root] [--] <command>` with no other option, no
//!   environment assignment, not sudoedit ([`sudo_args`]). Anything else that matches an allow rule falls through to the
//!   default.
//! - The default is `ask` or `deny`; a policy file cannot set `allow` as the default.
//! - A policy file that is missing, malformed, or not safely owned is replaced by [`Policy::fallback`] (no rules,
//!   default ask). The approver logs why.
//!
//! # Patterns
//! A rule's `command` is a list of tokens matched against the command argv: a literal token matches itself byte for
//! byte, `*` matches exactly one argument, and `**` (last token only) matches any number of remaining arguments. The
//! first token must be a literal. Wildcards err on the safe side for each verdict:
//! - in an **allow** rule they match only non-option arguments (not starting with `-`), so options must be spelled out:
//!   a wildcard in an option-value slot could swallow another option (journalctl's `-n` takes an optional value, so
//!   `-n --flush` would be `-n` plus `--flush`);
//! - in an **ask** or **deny** rule they match any argument, options included, so `deny rm **` catches `rm -rf /`.
//!
//! For `allow`, a bare command name (`systemctl`) matches only the bare name as typed; sudo resolves it through
//! `secure_path`, which `rootnod doctor` checks is set and root-owned. `ask` and `deny` rules also match by basename
//! (`/usr/bin/systemctl`).
//!
//! # No carve-outs from allow
//! A policy in which an `allow` rule can match a command that an `ask` or `deny` rule also matches is rejected at load
//! time. Literal ask/deny rules are easy to dodge by respelling a command (`ssh.service` for `ssh`, an extra option), and
//! a dodge must land on the default, never on a broader allow.
//!
//! # File
//! ```toml
//! version = 1
//! default = "ask"
//!
//! [[rule]]
//! id = "systemctl-status"
//! verdict = "allow"
//! command = ["systemctl", "status", "**"]
//! ```
#![forbid(unsafe_code)]

pub mod sudo_args;
pub mod suggest;

use std::collections::HashSet;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use serde::Deserialize;
use sha2::{Digest, Sha256};

pub use sudo_args::{Invocation, parse as parse_sudo};

pub const POLICY_VERSION: u32 = 1;
pub const MAX_POLICY_BYTES: u64 = 1024 * 1024;
pub const DEFAULT_RULE_ID: &str = "default";
/// The rule id of an ask that an allow rule would have given to a command that reads out what other services keep
/// secret ([`discloses_command`], review M2).
pub const DISCLOSES_RULE_ID: &str = "discloses";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    Allow,
    Ask,
    Deny,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Lit(Vec<u8>),
    One,
    Rest,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub id: String,
    pub verdict: Verdict,
    pattern: Vec<Token>,
}

impl Rule {
    fn matches(&self, cmd: &[Vec<u8>]) -> bool {
        // Allow wildcards skip options; ask/deny wildcards match anything (fail closed both ways).
        self.matches_with(cmd, self.verdict == Verdict::Allow)
    }

    /// Matches with allow semantics (wildcards never match options) when `strict`, else with ask/deny semantics.
    fn matches_with(&self, cmd: &[Vec<u8>], strict: bool) -> bool {
        let wild_ok = |a: &Vec<u8>| !strict || !is_option(a);
        let mut i = 0;
        for tok in &self.pattern {
            match tok {
                Token::Rest => return cmd[i.min(cmd.len())..].iter().all(wild_ok),
                Token::One => {
                    if !cmd.get(i).is_some_and(wild_ok) {
                        return false;
                    }
                }
                Token::Lit(l) => {
                    if cmd.get(i) != Some(l) {
                        return false;
                    }
                }
            }
            i += 1;
        }
        i == cmd.len()
    }
}

fn is_option(arg: &[u8]) -> bool {
    arg.first() == Some(&b'-')
}

fn basename(p: &[u8]) -> &[u8] {
    p.rsplit(|&b| b == b'/').next().unwrap_or(p)
}

/// Whether a command (as sudo runs it, argv[0] by basename) reads out what other services keep secret
/// ([`suggest::discloses`]). No allow rule covers such a command, and it never reaches the auto-approval judge.
///
/// Fail closed: the command is checked at every word that names one of the tools, so wrappers (`env`, `timeout`,
/// `nice`) do not hide it, and an argument that looks like a script (`sh -c "docker inspect x | head"`) is split into
/// words and checked the same way. A false hit only costs a card.
pub fn discloses_command(cmd: &[Vec<u8>]) -> bool {
    const TOOLS: &[&[u8]] = &[b"systemctl", b"docker", b"docker-compose", b"podman", b"journalctl", b"nginx", b"angie"];
    let check = |words: &[Vec<u8>]| -> bool {
        (0..words.len()).any(|i| {
            TOOLS.contains(&basename(&words[i])) && {
                let mut w = vec![String::from_utf8_lossy(basename(&words[i])).into_owned()];
                w.extend(words[i + 1..].iter().map(|a| String::from_utf8_lossy(a).into_owned()));
                suggest::discloses(&w)
            }
        })
    };
    if check(cmd) {
        return true;
    }
    // Arguments that hold a script: split on blanks and shell punctuation. A value like `--since "3 min ago"` holds
    // no tool name and so never matches. A net, not a boundary: shell quoting (`d''ocker`) defeats any tokenizer.
    // What a judge-approved script may do is ADR-0016's accepted risk; the policy's allow rules never match a
    // script, since their wildcards take whole arguments.
    cmd.iter().skip(1).filter(|a| a.iter().any(|c| c.is_ascii_whitespace() || b";|&()`$<>'\"".contains(c))).any(|a| {
        let words: Vec<Vec<u8>> = a
            .split(|c| c.is_ascii_whitespace() || b";|&()`$<>'\"".contains(c))
            .filter(|w| !w.is_empty())
            .map(<[u8]>::to_vec)
            .collect();
        check(&words)
    })
}

/// The command with argv[0] reduced to its basename, for ask/deny matching.
fn by_basename(cmd: &[Vec<u8>]) -> Option<Vec<Vec<u8>>> {
    let (first, rest) = cmd.split_first()?;
    let base = basename(first);
    if base == first.as_slice() {
        return None;
    }
    let mut v = vec![base.to_vec()];
    v.extend(rest.iter().cloned());
    Some(v)
}

/// Can some command match both the `allow` pattern `a` and the ask/deny pattern `r`? Allow wildcards match only
/// non-option arguments, ask/deny wildcards match anything, and command names are compared by basename, as ask/deny
/// match them.
fn overlap(a: &[Token], r: &[Token]) -> bool {
    // Can one argument satisfy allow token `x` and restrictive token `y`?
    fn one(x: &Token, y: &Token) -> bool {
        match (x, y) {
            (Token::Lit(l), Token::Lit(m)) => l == m,
            // An allow wildcard needs a non-option argument; it can meet a restrictive literal only if that is one.
            (Token::One | Token::Rest, Token::Lit(m)) => !is_option(m),
            // A restrictive wildcard accepts anything the allow side accepts.
            (_, Token::One | Token::Rest) => true,
        }
    }
    fn go(a: &[Token], r: &[Token]) -> bool {
        match (a.first(), r.first()) {
            (None, None) => true,
            // A restrictive `**` swallows whatever remains of the allow side (allow literals or non-options).
            (_, Some(Token::Rest)) => true,
            // An allow `**` covers the restrictive remainder if every restrictive token can be a non-option.
            (Some(Token::Rest), _) => r.iter().all(|t| one(&Token::Rest, t)),
            (None, Some(_)) | (Some(_), None) => false,
            (Some(x), Some(y)) => one(x, y) && go(&a[1..], &r[1..]),
        }
    }
    match (a.split_first(), r.split_first()) {
        (Some((Token::Lit(x), ra)), Some((Token::Lit(y), rr))) => basename(x) == basename(y) && go(ra, rr),
        _ => true,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    pub default: Verdict,
    pub rules: Vec<Rule>,
    /// SHA-256 of the policy file, bound into each request (`RuleRef::policy_hash`).
    pub hash: [u8; 32],
}

/// The result of evaluating one command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub verdict: Verdict,
    /// The deciding rule, or [`DEFAULT_RULE_ID`].
    pub rule_id: String,
    /// For an ask: the deciding rule would also have matched as an allow rule (a plain `sudo [-u root] cmd`, the exact
    /// command, no basename fallback, no option under a wildcard). Only such requests may be covered by a rule grant,
    /// which acts as a temporary allow rule.
    pub rule_grantable: bool,
}

#[derive(Debug)]
pub enum LoadError {
    Io(std::io::Error),
    /// The file or a parent directory is not owned by the expected user, is writable by others, or is a symlink.
    Unsafe(String),
    TooLarge,
    Parse(String),
    Invalid(String),
}

impl std::fmt::Display for LoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LoadError::Io(e) => write!(f, "policy unreadable: {e}"),
            LoadError::Unsafe(why) => write!(f, "policy not safely owned: {why}"),
            LoadError::TooLarge => write!(f, "policy larger than {MAX_POLICY_BYTES} bytes"),
            LoadError::Parse(e) => write!(f, "policy does not parse: {e}"),
            LoadError::Invalid(e) => write!(f, "policy invalid: {e}"),
        }
    }
}

impl std::error::Error for LoadError {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileFormat {
    version: u32,
    default: Verdict,
    #[serde(default)]
    rule: Vec<RuleFormat>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleFormat {
    id: String,
    verdict: Verdict,
    command: Vec<String>,
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id != DEFAULT_RULE_ID
        && id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn build_rule(id: String, verdict: Verdict, command: Vec<String>) -> Result<Rule, LoadError> {
    if !valid_id(&id) {
        return Err(LoadError::Invalid(format!("bad rule id {id:?}")));
    }
    let n = command.len();
    let mut pattern = Vec::with_capacity(n);
    for (i, t) in command.into_iter().enumerate() {
        pattern.push(match t.as_str() {
            "*" | "**" if i == 0 => {
                return Err(LoadError::Invalid(format!("rule {id}: the command name must be literal")));
            }
            "*" => Token::One,
            "**" if i + 1 == n => Token::Rest,
            "**" => return Err(LoadError::Invalid(format!("rule {id}: ** must be the last token"))),
            _ => Token::Lit(t.into_bytes()),
        });
    }
    if pattern.is_empty() {
        return Err(LoadError::Invalid(format!("rule {id}: empty command")));
    }
    Ok(Rule { id, verdict, pattern })
}

/// Refuses an allow rule that can match a command an ask or deny rule also matches (no carve-outs).
fn check_overlaps(rules: &[Rule]) -> Result<(), LoadError> {
    for a in rules.iter().filter(|r| r.verdict == Verdict::Allow) {
        if let Some(b) = rules.iter().find(|b| b.verdict != Verdict::Allow && overlap(&a.pattern, &b.pattern)) {
            return Err(LoadError::Invalid(format!(
                "allow rule {} overlaps {} rule {}; carve-outs from allow are not supported",
                a.id,
                if b.verdict == Verdict::Deny { "deny" } else { "ask" },
                b.id
            )));
        }
    }
    Ok(())
}

impl Rule {
    /// Whether the pattern holds a wildcard (`*` or `**`).
    pub fn has_wildcard(&self) -> bool {
        self.pattern.iter().any(|t| !matches!(t, Token::Lit(_)))
    }
}

impl Policy {
    /// This policy with `extra` added after its rules, checked as [`Policy::parse`] checks a file: rule ids unique,
    /// no allow rule overlapping an ask or deny rule (P8-03 validates a suggested rule against the policy in force).
    /// The hash stays this policy's.
    pub fn with_rules(&self, extra: Vec<Rule>) -> Result<Policy, LoadError> {
        let mut rules = self.rules.clone();
        for r in extra {
            if r.id == DEFAULT_RULE_ID || rules.iter().any(|o| o.id == r.id) {
                return Err(LoadError::Invalid(format!("duplicate rule id {}", r.id)));
            }
            rules.push(r);
        }
        check_overlaps(&rules)?;
        Ok(Policy { default: self.default, rules, hash: self.hash })
    }

    /// No rules, default ask: used whenever the policy file cannot be trusted or parsed.
    pub fn fallback() -> Self {
        Policy { default: Verdict::Ask, rules: Vec::new(), hash: [0; 32] }
    }

    /// Parses policy text. Ownership checks are [`Policy::load`]'s job.
    pub fn parse(text: &str) -> Result<Self, LoadError> {
        let f: FileFormat = toml::from_str(text).map_err(|e| LoadError::Parse(e.message().to_string()))?;
        if f.version != POLICY_VERSION {
            return Err(LoadError::Invalid(format!("version must be {POLICY_VERSION}")));
        }
        if f.default == Verdict::Allow {
            return Err(LoadError::Invalid("default cannot be allow".into()));
        }
        let mut seen = HashSet::new();
        let mut rules = Vec::with_capacity(f.rule.len());
        for r in f.rule {
            if !seen.insert(r.id.clone()) {
                return Err(LoadError::Invalid(format!("duplicate rule id {}", r.id)));
            }
            rules.push(build_rule(r.id, r.verdict, r.command)?);
        }
        check_overlaps(&rules)?;
        Ok(Policy { default: f.default, rules, hash: Sha256::digest(text.as_bytes()).into() })
    }

    /// Loads `path`, which must be a regular file owned by root, not readable or writable by group or others, in
    /// directories that are root-owned and not writable by group or others, with no symlink anywhere on the way.
    pub fn load(path: &Path) -> Result<Self, LoadError> {
        Self::load_with_owner(path, 0)
    }

    /// [`Policy::load`] with another expected owner, for tests that cannot create root-owned files.
    pub fn load_with_owner(path: &Path, owner: u32) -> Result<Self, LoadError> {
        if !path.is_absolute() {
            return Err(LoadError::Unsafe("path is not absolute".into()));
        }
        let mut dirs: Vec<PathBuf> = path.ancestors().skip(1).map(Path::to_path_buf).collect();
        dirs.reverse();
        for dir in &dirs {
            let m = std::fs::symlink_metadata(dir).map_err(LoadError::Io)?;
            if !m.file_type().is_dir() {
                return Err(LoadError::Unsafe(format!("{} is not a directory", dir.display())));
            }
            // "/" and system directories are owned by root even when tests use another owner.
            if m.uid() != owner && m.uid() != 0 {
                return Err(LoadError::Unsafe(format!("{} is owned by uid {}", dir.display(), m.uid())));
            }
            if m.mode() & 0o022 != 0 {
                return Err(LoadError::Unsafe(format!("{} is writable by group or others", dir.display())));
            }
        }
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .map_err(|e| {
                if e.raw_os_error() == Some(libc::ELOOP) {
                    LoadError::Unsafe("policy file is a symlink".into())
                } else {
                    LoadError::Io(e)
                }
            })?;
        let m = file.metadata().map_err(LoadError::Io)?;
        if !m.file_type().is_file() {
            return Err(LoadError::Unsafe("policy is not a regular file".into()));
        }
        if m.uid() != owner {
            return Err(LoadError::Unsafe(format!("policy file is owned by uid {}", m.uid())));
        }
        if m.mode() & 0o077 != 0 {
            return Err(LoadError::Unsafe(format!(
                "policy file mode {:o} is open to group or others",
                m.mode() & 0o777
            )));
        }
        if m.len() > MAX_POLICY_BYTES {
            return Err(LoadError::TooLarge);
        }
        let mut text = String::new();
        file.by_ref().take(MAX_POLICY_BYTES + 1).read_to_string(&mut text).map_err(LoadError::Io)?;
        if text.len() as u64 > MAX_POLICY_BYTES {
            return Err(LoadError::TooLarge);
        }
        Self::parse(&text)
    }

    /// [`Policy::load`], or the fallback with the reason it was needed.
    pub fn load_or_fallback(path: &Path) -> (Self, Option<LoadError>) {
        match Self::load(path) {
            Ok(p) => (p, None),
            Err(e) => (Self::fallback(), Some(e)),
        }
    }

    /// Evaluates a sudo command line: the full `/proc/<pid>/cmdline` of the sudo process, argv[0] included.
    pub fn evaluate_sudo(&self, argv: &[Vec<u8>]) -> Outcome {
        let inv = sudo_args::parse(argv);
        let default = Outcome { verdict: self.default, rule_id: DEFAULT_RULE_ID.to_string(), rule_grantable: false };
        let Some(cmd) = inv.command() else { return default };
        let base = by_basename(cmd);
        let matching: Vec<&Rule> = self
            .rules
            .iter()
            .filter(|r| {
                r.matches(cmd) || (r.verdict != Verdict::Allow && base.as_deref().is_some_and(|b| r.matches(b)))
            })
            .collect();
        let first = |v: Verdict| matching.iter().find(|r| r.verdict == v);
        let plain_root = matches!(inv, Invocation::Run { plain: true, target_root: true, .. });
        if let Some(r) = first(Verdict::Deny) {
            return Outcome { verdict: Verdict::Deny, rule_id: r.id.clone(), rule_grantable: false };
        }
        if let Some(r) = first(Verdict::Ask) {
            let rule_grantable = plain_root && r.matches_with(cmd, true);
            return Outcome { verdict: Verdict::Ask, rule_id: r.id.clone(), rule_grantable };
        }
        if let (Some(r), true) = (first(Verdict::Allow), plain_root) {
            // An allow would hand other services' secrets to every requester without a tap (review M2).
            if discloses_command(cmd) {
                return Outcome {
                    verdict: Verdict::Ask,
                    rule_id: DISCLOSES_RULE_ID.to_string(),
                    rule_grantable: false,
                };
            }
            return Outcome { verdict: Verdict::Allow, rule_id: r.id.clone(), rule_grantable: false };
        }
        default
    }
}
