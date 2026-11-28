//! What the PWA shows for a pending request, decoded from the canonical encoding C (never from fields the approver
//! sends next to it), so the display and the signed digest describe the same request.

use rootnod_core::{Action, Request, digest_of, display_arg};
use rootnod_judge::Risk;
use rootnod_policy::{Invocation, parse_sudo};
use serde::{Deserialize, Serialize};

use crate::explain::Explanation;

/// One entry of the approver's pending feed (`rootnod_approver::hub::PendingJson`).
#[derive(Debug, Clone, Deserialize)]
pub struct PendingEntry {
    pub id: String,
    pub code: String,
    pub expires_at: u64,
    pub c: String,
    pub d: String,
    pub rule: String,
    pub max_command_grant_secs: Option<u32>,
    pub max_rule_grant_secs: Option<u32>,
    /// The longest group grant (P8-05), if offered. Absent from an older approver.
    #[serde(default)]
    pub max_group_grant_secs: Option<u32>,
    /// The approver left `c` out: too large to show on the phone.
    #[serde(default)]
    pub too_large: bool,
    /// The card's labels of a secret request (P7-06), absent from an older approver.
    #[serde(default)]
    pub labels: Option<Labels>,
    /// The approver's judgement and why the request was not automatic (ADR-0016 §5), absent from an older approver.
    /// Kept raw: a field this hub does not know must never make the whole feed unreadable ([`JudgementView::parse`]).
    #[serde(default)]
    pub judgement: Option<serde_json::Value>,
}

/// What the owner sees of the approver's judgement (ADR-0016): the model's verdict and the reason a card was needed.
/// Model output, shown as text only. Every part is bounded here, whatever the approver sent.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct JudgementView {
    pub risk: Option<Risk>,
    pub summary: Option<String>,
    pub concerns: Vec<String>,
    /// Paths the judge read, as it read them.
    pub files: Vec<String>,
    /// What it could not read, and the read tool's reason.
    pub unread: Vec<UnreadView>,
    /// Why the request was not automatic: a code of the approver's fixed list.
    pub reason: Option<String>,
    /// The approver's fixed line for the requester (printable ASCII), pending requests only.
    pub note: Option<String>,
    /// Judged in `observe`: nothing ran or would run by itself, so the phone says what would have happened.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub observe: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UnreadView {
    pub path: String,
    pub why: String,
}

/// The summary line when the judge's own was missing or empty.
pub const NO_SUMMARY: &str = "The AI check gave no summary.";

fn clip_text(s: &str, n: usize) -> String {
    s.chars().filter(|c| !c.is_control() || *c == '\n').take(n).collect::<String>().trim().to_string()
}

impl JudgementView {
    /// A judgement from the feed's JSON, leniently: a part that is not what it should be is left out, an unknown risk
    /// word reads as no verdict. `None` when nothing usable is left.
    pub fn parse(v: &serde_json::Value) -> Option<Self> {
        let o = v.as_object()?;
        let text =
            |k: &str, n: usize| o.get(k).and_then(|x| x.as_str()).map(|s| clip_text(s, n)).filter(|s| !s.is_empty());
        let list = |k: &str| -> Vec<String> {
            o.get(k)
                .and_then(|x| x.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str())
                        .map(|s| clip_text(s, 300))
                        .filter(|s| !s.is_empty())
                        .take(16)
                        .collect()
                })
                .unwrap_or_default()
        };
        let risk = match o.get("risk").and_then(|x| x.as_str()) {
            Some("low") => Some(Risk::Low),
            Some("medium") => Some(Risk::Medium),
            Some("high") => Some(Risk::High),
            _ => None,
        };
        let unread = o
            .get("unread")
            .and_then(|x| x.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|u| {
                        let path = clip_text(u.get("path")?.as_str()?, 300);
                        let why = clip_text(u.get("why")?.as_str()?, 32);
                        (!path.is_empty()).then_some(UnreadView { path, why })
                    })
                    .take(16)
                    .collect()
            })
            .unwrap_or_default();
        let j = JudgementView {
            risk,
            summary: text("summary", 1000),
            concerns: list("concerns"),
            files: list("files"),
            unread,
            reason: text("reason", 32).filter(|r| r.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')),
            note: text("note", 200).filter(|n| n.bytes().all(|b| (0x20..0x7f).contains(&b))),
            observe: o.get("observe").and_then(serde_json::Value::as_bool) == Some(true),
        };
        (j != JudgementView::default()).then_some(j)
    }

    /// The explanation box's content when the judge gave a verdict (a risk). Without a usable summary the box says
    /// so: a judgement with a risk is never explained a second time.
    pub fn explanation(&self) -> Option<Explanation> {
        Some(Explanation {
            risk: self.risk?,
            summary: self.summary.clone().unwrap_or_else(|| NO_SUMMARY.to_string()),
            concerns: self.concerns.clone(),
            files: self.files.clone(),
        })
    }
}

/// A secret's recent use as the approver counts it (P7-05).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageView {
    #[serde(default)]
    pub first_seen: Option<u64>,
    #[serde(default)]
    pub last_release: Option<u64>,
    #[serde(default)]
    pub releases_7d: u32,
    #[serde(default)]
    pub asked_7d: u32,
    #[serde(default)]
    pub rotate_by: Option<String>,
}

/// One secret of a request on the card: how it reaches the command, what it is for, its recent use.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UseView {
    pub name: String,
    pub env: Option<String>,
    /// `env`, `file`, `dir`, `print` or `helper`.
    pub delivery: String,
    #[serde(default)]
    pub file: Option<String>,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub usage: UsageView,
}

/// Labels next to a secret request (P7-06), from the approver but not part of C or D. `session` is taken from the
/// requester's environment or terminal: the agent sets it, so it is shown as unverified.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Labels {
    #[serde(default)]
    pub session: Option<String>,
    #[serde(default)]
    pub repo: Option<String>,
    #[serde(default)]
    pub wait_secs: Option<u64>,
    #[serde(default)]
    pub uses: Vec<UseView>,
    /// The secrets a group grant would cover (P8-05), when the approver offers one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<GroupView>,
}

/// A group grant's group and its `ask+grant` secrets (P8-05), as the approver fixed them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupView {
    pub name: String,
    pub secrets: Vec<String>,
}

/// The group label for a request for the one secret `name`: only if it is that secret's group (`<group>/...`), it
/// lists that secret, and every listed secret is a valid name in that group (at most 64). Anything else is dropped, so
/// the card never offers a group grant it cannot describe.
fn group_for(g: &GroupView, name: &str) -> Option<GroupView> {
    let (group, _) = name.split_once('/')?;
    let prefix = format!("{group}/");
    let ok = g.name == group
        && g.secrets.len() <= 64
        && g.secrets.iter().any(|s| s == name)
        && g.secrets.iter().all(|s| {
            s.len() <= 64
                && s.starts_with(&prefix)
                && s.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"._-/".contains(&c))
        });
    ok.then(|| g.clone())
}

const DELIVERIES: &[&str] = &["env", "file", "dir", "print", "helper"];

/// The labels for a secret request whose names and variables (joined by `, ` for a batch) are those of C: one use per
/// secret C names, in C's order, each only if the labels have it under the same variable. Labels can only annotate
/// what C says, never add a secret or change a variable.
fn labels_for(l: &Labels, names: &str, envs: Option<&str>) -> Labels {
    let names: Vec<&str> = names.split(", ").collect();
    let envs: Vec<Option<&str>> = match envs {
        Some(e) => e.split(", ").map(Some).collect(),
        None => vec![None],
    };
    let clip = |s: &str, n: usize| -> String { s.chars().filter(|c| !c.is_control()).take(n).collect() };
    let uses = names
        .iter()
        .enumerate()
        .filter_map(|(i, n)| {
            let env = envs.get(i).copied().flatten();
            let u = l.uses.iter().find(|u| u.name == *n && u.env.as_deref() == env)?;
            Some(UseView {
                delivery: if DELIVERIES.contains(&u.delivery.as_str()) { u.delivery.clone() } else { "env".into() },
                file: u.file.as_deref().map(|f| clip(f, 64)),
                description: clip(&u.description, 200),
                usage: UsageView { rotate_by: u.usage.rotate_by.as_deref().map(|r| clip(r, 10)), ..u.usage.clone() },
                ..u.clone()
            })
        })
        .collect();
    Labels {
        session: l.session.as_deref().map(|s| clip(s, 64)),
        repo: l.repo.as_deref().map(|s| clip(s, 64)),
        wait_secs: l.wait_secs,
        uses,
        group: match (&l.group, names.as_slice()) {
            (Some(g), [one]) => group_for(g, one),
            _ => None,
        },
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RequestView {
    pub id: String,
    /// The short code the root terminal prints for the same D (THREAT_MODEL H-3).
    pub code: String,
    /// Hex; the PWA signs `approval_challenge(d, scope)`.
    pub d: String,
    pub host: String,
    pub created_at: u64,
    pub expires_at: u64,
    pub uid: u32,
    /// `sudo`, `sudo-i` or `secret`.
    pub kind: String,
    pub target_user: String,
    /// Every argument, escaped with [`display_arg`]; never truncated.
    pub argv: Vec<String>,
    pub cwd: String,
    /// `comm` of each ancestor, nearest first. An untrusted hint (the agent controls its process names).
    pub ancestry: Vec<String>,
    pub rule: String,
    pub max_command_grant_secs: Option<u32>,
    pub max_rule_grant_secs: Option<u32>,
    /// The longest group grant (P8-05), only with a group in the labels to show.
    pub max_group_grant_secs: Option<u32>,
    /// A shell, a login shell or a write into `/etc` or `/usr`: approving it is as good as giving root.
    pub root_equivalent: bool,
    /// A secret request (P3-02): the secret's name, and the variable it goes into (`None`: `secret get`, the agent
    /// receives the value itself).
    pub secret: Option<String>,
    pub env: Option<String>,
    /// What a grant on a secret request would cover: the agent process (`comm (pid N)`) and its children.
    pub session: Option<String>,
    /// Too large to show here (nothing above but id, code, d, expiry and rule is filled in): the phone may only deny
    /// it; the root terminal shows it in full.
    pub too_large: bool,
    /// A secret request's labels (P7-06): one use per secret C names, with delivery, description and recent use.
    pub labels: Option<Labels>,
    /// The approver's verdict (ADR-0016), when it has one: the phone shows it as the AI check, and the hub runs no
    /// explainer for the request.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub explanation: Option<Explanation>,
    /// Why this request was not automatic, in the approver's fixed words (the note it sent the requester).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auto_reason: Option<String>,
    /// The judgement was made in `observe`: `auto_reason` says why it would have come to the owner anyway.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub auto_observe: bool,
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
}

const SHELLS: &[&[u8]] = &[b"sh", b"bash", b"dash", b"zsh", b"fish", b"ksh", b"su", b"sudo", b"env", b"busybox"];
const WRITERS: &[&[u8]] = &[b"install", b"tee", b"cp", b"mv", b"ln", b"rsync", b"dd", b"chmod", b"chown", b"sed"];

/// The `root_equivalent` badge (P2-04): a warning, not a decision. Anything that is not a plain `sudo [-u root] cmd`
/// (sudo options such as `-E`, environment assignments, sudoedit, another target user) or that the parser does not
/// understand counts as root-equivalent, as do shells, interpreters and writes into system directories.
pub fn root_equivalent(service: &str, argv: &[Vec<u8>]) -> bool {
    if service == "sudo-i" {
        return true;
    }
    let Invocation::Run { plain: true, target_root: true, command, .. } = parse_sudo(argv) else { return true };
    let Some(cmd) = command.first() else { return true };
    let base = cmd.rsplit(|&b| b == b'/').next().unwrap_or(cmd);
    let base = base.strip_suffix(b"\0").unwrap_or(base);
    if SHELLS.contains(&base) || base.starts_with(b"python") || base.starts_with(b"perl") {
        return true;
    }
    WRITERS.contains(&base)
        && command[1..].iter().any(|a| {
            let v = a.rsplit(|&b| b == b'=').next().unwrap_or(a);
            v.starts_with(b"/etc") || v.starts_with(b"/usr") || v.starts_with(b"/boot") || v.starts_with(b"/root")
        })
}

impl RequestView {
    /// Decodes an entry; `None` when C does not decode or does not hash to D (the approver never sends such an entry,
    /// so it is dropped rather than shown).
    pub fn from_entry(e: &PendingEntry) -> Option<Self> {
        if e.too_large {
            if e.d.len() != 64 || unhex(&e.d).is_none() {
                return None;
            }
            return Some(RequestView {
                id: e.id.clone(),
                code: e.code.clone(),
                d: e.d.clone(),
                host: String::new(),
                created_at: 0,
                expires_at: e.expires_at,
                uid: 0,
                kind: String::new(),
                target_user: String::new(),
                argv: Vec::new(),
                cwd: String::new(),
                ancestry: Vec::new(),
                rule: e.rule.clone(),
                max_command_grant_secs: None,
                max_rule_grant_secs: None,
                max_group_grant_secs: None,
                root_equivalent: true,
                secret: None,
                env: None,
                session: None,
                too_large: true,
                labels: None,
                explanation: None,
                auto_reason: None,
                auto_observe: false,
            });
        }
        let c = unhex(&e.c)?;
        let d = unhex(&e.d)?;
        if digest_of(&c).as_slice() != d.as_slice() {
            return None;
        }
        let r = Request::decode(&c).ok()?;
        let labels = match (&r.action, &e.labels) {
            (Action::Secret(s), Some(l)) => Some(labels_for(l, &s.name, s.env.as_deref())),
            _ => None,
        };
        let judgement = e.judgement.as_ref().and_then(JudgementView::parse);
        let has_group = labels.as_ref().is_some_and(|l| l.group.is_some());
        let (kind, target_user, argv, cwd, root_eq) = match &r.action {
            Action::Sudo(s) => {
                (s.service.clone(), s.target_user.clone(), &s.argv, &s.cwd, root_equivalent(&s.service, &s.argv))
            }
            Action::Secret(s) => ("secret".into(), String::new(), &s.argv, &s.cwd, false),
        };
        Some(RequestView {
            id: e.id.clone(),
            code: e.code.clone(),
            d: e.d.clone(),
            host: r.host_id.clone(),
            created_at: r.created_at,
            expires_at: r.expires_at,
            uid: r.requester.uid,
            kind,
            target_user,
            argv: argv.iter().map(|a| display_arg(a)).collect(),
            cwd: display_arg(cwd),
            ancestry: r.ancestry.iter().map(|a| display_arg(&a.comm)).collect(),
            rule: r.rule.id.clone(),
            max_command_grant_secs: e.max_command_grant_secs,
            max_rule_grant_secs: e.max_rule_grant_secs,
            max_group_grant_secs: e.max_group_grant_secs.filter(|_| has_group),
            root_equivalent: root_eq,
            secret: match &r.action {
                Action::Secret(s) => Some(s.name.clone()),
                Action::Sudo(_) => None,
            },
            env: match &r.action {
                Action::Secret(s) => s.env.clone(),
                Action::Sudo(_) => None,
            },
            session: match &r.action {
                Action::Secret(_) => rootnod_core::secret_args::session_anchor(&r.ancestry, r.requester.uid)
                    .map(|i| format!("{} (pid {})", display_arg(&r.ancestry[i].comm), r.ancestry[i].pid)),
                Action::Sudo(_) => None,
            },
            too_large: false,
            labels,
            explanation: judgement.as_ref().and_then(JudgementView::explanation),
            auto_observe: judgement.as_ref().is_some_and(|j| j.observe && j.note.is_some()),
            auto_reason: judgement.and_then(|j| j.note),
        })
    }
}

/// One entry of the approver's history (`rootnod_approver::history::HistoryItem`).
#[derive(Debug, Clone, Deserialize)]
pub struct HistoryEntry {
    pub seq: u64,
    pub id: String,
    pub c: String,
    pub rule: String,
    pub verdict: String,
    pub requested_at: u64,
    pub state: String,
    pub via: Option<String>,
    pub scope: Option<String>,
    pub reason: Option<String>,
    pub decided_at: Option<u64>,
    #[serde(default)]
    pub too_large: bool,
    /// The judgement of an automatic approval or of a request that came to the phone, absent from an older approver.
    #[serde(default)]
    pub judgement: Option<serde_json::Value>,
}

/// A decided request for the PWA's history: how it ended, and the request decoded from C like a pending one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HistoryView {
    pub seq: u64,
    /// approved, ran, denied or recovered.
    pub state: String,
    pub via: Option<String>,
    pub scope: Option<String>,
    pub reason: Option<String>,
    /// The policy's verdict at admission.
    pub verdict: String,
    pub decided_at: Option<u64>,
    /// The judge's verdict and the reason a card was needed, when the approver kept one (never a note).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub judgement: Option<JudgementView>,
    pub request: RequestView,
}

impl HistoryView {
    /// `None` for an entry whose C does not decode or whose state is unknown (dropped, not shown).
    pub fn from_entry(e: &HistoryEntry) -> Option<Self> {
        if !["approved", "ran", "denied", "recovered"].contains(&e.state.as_str()) {
            return None;
        }
        let d: String = if e.too_large {
            "0".repeat(64)
        } else {
            digest_of(&unhex(&e.c)?).iter().map(|b| format!("{b:02x}")).collect()
        };
        let pending = PendingEntry {
            id: e.id.clone(),
            code: String::new(),
            expires_at: 0,
            c: e.c.clone(),
            d,
            rule: e.rule.clone(),
            max_command_grant_secs: None,
            max_rule_grant_secs: None,
            max_group_grant_secs: None,
            too_large: e.too_large,
            labels: None,
            judgement: None,
        };
        Some(HistoryView {
            seq: e.seq,
            state: e.state.clone(),
            via: e.via.clone(),
            scope: e.scope.clone(),
            reason: e.reason.clone(),
            verdict: e.verdict.clone(),
            decided_at: e.decided_at,
            judgement: e.judgement.as_ref().and_then(JudgementView::parse).map(|j| JudgementView { note: None, ..j }),
            request: RequestView::from_entry(&pending)?,
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn argv(s: &str) -> Vec<Vec<u8>> {
        s.split(' ').map(|a| a.as_bytes().to_vec()).collect()
    }

    #[test]
    fn root_equivalent_flags() {
        for s in [
            "sudo sh -c id",
            "sudo /bin/bash",
            "sudo -u root env X=1 id",
            "sudo tee /etc/sudoers.d/x",
            "sudo cp a /usr/local/bin/x",
            "sudo install -m755 x /usr/bin/y",
            "sudo dd of=/etc/passwd",
            "sudo python3 x.py",
            "sudo -s",
            "sudo -E systemctl restart nginx",
            "sudo -u bob systemctl restart nginx",
            "sudo LD_PRELOAD=/tmp/x.so systemctl status x",
            "sudo -e /etc/hosts",
        ] {
            assert!(root_equivalent("sudo", &argv(s)), "{s}");
        }
        assert!(root_equivalent("sudo-i", &argv("sudo -i")));
        for s in ["sudo systemctl restart nginx", "sudo cp a /srv/b", "sudo journalctl -u x"] {
            assert!(!root_equivalent("sudo", &argv(s)), "{s}");
        }
    }

    #[test]
    fn mismatched_c_and_d_are_dropped() {
        let e = PendingEntry {
            id: "0011223344556677".into(),
            code: "X".into(),
            expires_at: 0,
            c: "00".into(),
            d: "11".repeat(32),
            rule: "r".into(),
            max_command_grant_secs: None,
            max_rule_grant_secs: None,
            max_group_grant_secs: None,
            too_large: false,
            labels: None,
            judgement: None,
        };
        assert!(RequestView::from_entry(&e).is_none());
        // Too large: shown as such, with nothing from the (absent) encoding; a bad D is still dropped.
        let big = PendingEntry { c: String::new(), too_large: true, ..e.clone() };
        let v = RequestView::from_entry(&big).unwrap();
        assert!(v.too_large && v.argv.is_empty() && v.root_equivalent && v.max_command_grant_secs.is_none());
        assert!(RequestView::from_entry(&PendingEntry { d: "zz".into(), ..big }).is_none());
        assert!(unhex("abc").is_none());
        assert!(unhex("zz").is_none());
    }

    #[test]
    fn labels_only_annotate_the_secrets_c_names() {
        let u = |name: &str, env: Option<&str>, delivery: &str| UseView {
            name: name.into(),
            env: env.map(str::to_string),
            delivery: delivery.into(),
            file: Some("x\u{7}y".into()),
            description: "d".repeat(300),
            usage: UsageView::default(),
        };
        let l = Labels {
            session: Some("T3 thread abc".into()),
            repo: Some("rootnod".into()),
            wait_secs: Some(600),
            uses: vec![
                u("b", Some("B"), "file"),
                u("a", Some("A"), "weird"),
                u("extra", Some("X"), "env"),
                u("c", Some("WRONG"), "env"),
            ],
            group: None,
        };
        let got = labels_for(&l, "a, b, c", Some("A, B, C"));
        let names: Vec<(&str, &str)> = got.uses.iter().map(|u| (u.name.as_str(), u.delivery.as_str())).collect();
        // C's order; not the extra secret, not a use under another variable; an unknown delivery reads as env.
        assert_eq!(names, [("a", "env"), ("b", "file")]);
        assert_eq!((got.uses[0].description.chars().count(), got.uses[0].file.as_deref()), (200, Some("xy")));
        assert_eq!((got.session.as_deref(), got.wait_secs), (Some("T3 thread abc"), Some(600)));
        let print = labels_for(&Labels { uses: vec![u("a", None, "print")], ..l }, "a", None);
        assert_eq!(print.uses.len(), 1);
    }

    /// P8-05: a group label is kept only for a request for one secret of that group that the label lists, and only
    /// if every listed secret is in that group; otherwise the card offers no group grant.
    #[test]
    fn a_group_label_must_match_the_secret_c_names() {
        let g = |name: &str, secrets: &[&str]| GroupView {
            name: name.into(),
            secrets: secrets.iter().map(|s| s.to_string()).collect(),
        };
        let l = |grp| Labels { group: Some(grp), ..Labels::default() };
        let ok = g("cloud", &["cloud/a", "cloud/b"]);
        assert_eq!(labels_for(&l(ok.clone()), "cloud/a", Some("A")).group, Some(ok.clone()));
        for (bad, name) in [
            (ok.clone(), "cloud/c"),                        // C's secret is not listed
            (ok.clone(), "other/a"),                        // another group
            (ok.clone(), "cloud"),                          // no group
            (g("other", &["cloud/a"]), "cloud/a"),          // the label's group is not the secret's
            (g("cloud", &["cloud/a", "dev/x"]), "cloud/a"), // a secret outside the group
            (g("cloud", &["cloud/a", "cloud/B\u{202e}"]), "cloud/a"),
        ] {
            assert_eq!(labels_for(&l(bad), name, Some("A")).group, None, "{name}");
        }
        // A batch never gets one.
        assert_eq!(labels_for(&l(ok), "cloud/a, cloud/b", Some("A, B")).group, None);
    }
}
