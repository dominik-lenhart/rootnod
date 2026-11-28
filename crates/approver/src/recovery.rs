//! What the journal says about the paper copy of the KEK (P7-01): which key versions root exported and which a
//! typed copy matched. Recorded as `secret_policy` events with an empty name (no secret has one) and the policy
//! `recovery exported <v>:<fingerprint>,...` or `recovery verified <v>:<fingerprint>`, so an approver without P7-01
//! still reads the journal (rollback): a new event type would stop it from starting. Fingerprints, never key bytes
//! ([`rootnod_vault::recovery::fingerprint`]).

use std::collections::BTreeMap;

use crate::journal::{Event, Record};

const EXPORTED: &str = "recovery exported ";
const VERIFIED: &str = "recovery verified ";

/// The paper copy's state for the loaded keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryStatus {
    /// A typed copy matched every loaded key version.
    Verified,
    /// Every loaded version was exported, but not every one verified.
    Exported,
    /// Some loaded version was never exported (or was replaced by another key of the same version).
    Missing,
}

impl RecoveryStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            RecoveryStatus::Verified => "verified",
            RecoveryStatus::Exported => "exported",
            RecoveryStatus::Missing => "missing",
        }
    }
}

/// `(version, fingerprint)` pairs.
pub type Keys = [(u32, String)];

#[derive(Debug, Default)]
pub struct RecoveryLog {
    exported: BTreeMap<u32, String>,
    verified: BTreeMap<u32, String>,
}

fn label(prefix: &str, keys: &Keys) -> String {
    let list: Vec<String> = keys.iter().map(|(v, f)| format!("{v}:{f}")).collect();
    format!("{prefix}{}", list.join(","))
}

/// The journal event for an export (`verified == false`) or a matching typed copy of `keys`.
pub fn event(verified: bool, keys: &Keys) -> Event {
    Event::SecretPolicy {
        name: String::new(),
        policy: label(if verified { VERIFIED } else { EXPORTED }, keys),
        via: "terminal".into(),
    }
}

/// Whether `rec` is one of these records (and so not about a secret).
pub fn is_recovery(event: &Event) -> bool {
    matches!(event, Event::SecretPolicy { name, .. } if name.is_empty())
}

impl RecoveryLog {
    pub fn observe(&mut self, rec: &Record) {
        let Event::SecretPolicy { name, policy, .. } = &rec.event else { return };
        if !name.is_empty() {
            return;
        }
        let (map, list) = if let Some(l) = policy.strip_prefix(EXPORTED) {
            (&mut self.exported, l)
        } else if let Some(l) = policy.strip_prefix(VERIFIED) {
            (&mut self.verified, l)
        } else {
            return;
        };
        for item in list.split(',') {
            if let Some((v, f)) = item.split_once(':')
                && let Ok(v) = v.parse::<u32>()
            {
                map.insert(v, f.to_string());
            }
        }
    }

    /// The state for the loaded keys. An empty key list (no vault) is `Missing`: nothing could be restored.
    pub fn status(&self, loaded: &Keys) -> RecoveryStatus {
        let all_in = |m: &BTreeMap<u32, String>| loaded.iter().all(|(v, f)| m.get(v) == Some(f));
        if loaded.is_empty() {
            RecoveryStatus::Missing
        } else if all_in(&self.verified) {
            RecoveryStatus::Verified
        } else if loaded.iter().all(|(v, f)| self.exported.get(v) == Some(f) || self.verified.get(v) == Some(f)) {
            RecoveryStatus::Exported
        } else {
            RecoveryStatus::Missing
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(event: Event) -> Record {
        Record { seq: 1, ts: 1, event }
    }

    #[test]
    fn status_follows_the_fingerprints() {
        let k1 = vec![(1, "aa".to_string())];
        let k12 = vec![(1, "aa".to_string()), (2, "bb".to_string())];
        let mut l = RecoveryLog::default();
        assert_eq!(l.status(&k1), RecoveryStatus::Missing);
        assert_eq!(l.status(&[]), RecoveryStatus::Missing);
        l.observe(&rec(event(false, &k1)));
        assert_eq!(l.status(&k1), RecoveryStatus::Exported);
        // Another key under the same version is not covered.
        assert_eq!(l.status(&[(1, "cc".to_string())]), RecoveryStatus::Missing);
        l.observe(&rec(event(true, &k1)));
        assert_eq!(l.status(&k1), RecoveryStatus::Verified);
        // A new version after a rotation needs its own copy.
        assert_eq!(l.status(&k12), RecoveryStatus::Missing);
        l.observe(&rec(event(false, &k12)));
        assert_eq!(l.status(&k12), RecoveryStatus::Exported);
        l.observe(&rec(event(true, &k12[1..])));
        assert_eq!(l.status(&k12), RecoveryStatus::Verified);
        // A real policy change of a secret is not one of these.
        l.observe(&rec(Event::SecretPolicy {
            name: "x".into(),
            policy: "recovery verified 3:dd".into(),
            via: "t".into(),
        }));
        assert_eq!(l.status(&[(3, "dd".to_string())]), RecoveryStatus::Missing);
        assert!(is_recovery(&event(true, &k1)) && !is_recovery(&Event::Consumed { id: String::new() }));
    }
}
