//! Append-only, hash-chained journal (ADR-0005). The hash-chain pattern follows Dove's `src/audit.rs`; the storage is
//! a plain file here instead of SQLite.
//!
//! One record per line: `<json>\t<hash>\n`, where `json` is `{"seq":..,"ts":..,"event":{..}}` and
//! `hash = hex(SHA-256(prev_hash || json))`, with an all-zero `prev_hash` for the first record. Every append is
//! fsynced before it returns, so a caller that acts after `append` returns knows the record is on disk.
//!
//! Opening verifies the whole chain. A torn last line (a crash in the middle of a write, no trailing newline) is cut
//! off; any other damage is an error, and the approver refuses to start (fail closed). The chain detects accidental
//! damage and naive edits; it is not tamper-proof against root, which could rewrite the whole file.
//!
//! The journal never holds secret values.

use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Seek, SeekFrom, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// What happened. Field values are display data and identifiers, never secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Event {
    /// The approver started (after recovery).
    Started { boot_id: String },
    /// A request arrived. `c` is the canonical encoding (hex), from which every display field can be recovered.
    Requested { id: String, c: String, rule: String, verdict: String },
    /// The request may run. `via`: policy, grant, approval or terminal.
    Allowed { id: String, via: String, scope: Option<String>, credential: Option<usize> },
    /// The request may not run. `via`: policy, approval, terminal, expired, abandoned or invalid.
    Denied { id: String, via: String, reason: String },
    /// The allow was handed to sudo. Written and fsynced before the reply.
    Consumed { id: String },
    /// An assertion for a pending request failed verification; the request stays pending.
    AssertionRejected { id: String, code: String },
    /// A grant was added (approval with a grant scope).
    GrantAdded { id: String, uid: u32, kind: String, key: String, expires_at: u64 },
    /// A request found without a final record at startup; it can never be allowed.
    Recovered { id: String },
    /// Root issued an enrolment token. `enrolment` is a hash prefix of the token, never the token.
    EnrolmentIssued { enrolment: String },
    /// A device started an attempt with the token; the token cannot start another.
    EnrolmentBegun { enrolment: String },
    /// An enrolment attempt failed; the token is spent.
    EnrolmentFailed { enrolment: String, reason: String },
    /// A device registered a credential; it is not trusted until root confirms the fingerprint.
    EnrolmentRegistered { enrolment: String, fingerprint: String },
    /// Root refused (or the fingerprint did not match, the confirmation lapsed, or the voucher changed); nothing pinned.
    EnrolmentRejected { enrolment: String },
    /// Root confirmed: the credential is pinned from here on. Keys are public; hex.
    CredentialEnrolled {
        enrolment: String,
        credential_id: String,
        alg: i64,
        public_key: String,
        sign_count: u32,
        backup_eligible: bool,
        fingerprint: String,
    },
    /// The credential never verifies again.
    CredentialRevoked { credential_id: String },
    /// A passkey unlocked a device key until `expires_at` (ADR-0014): the key may approve requests once each. Keys
    /// are public; hex.
    Unlocked { credential_id: String, key: String, expires_at: u64 },
    /// A device key was locked again before its unlock ran out (signed out on the phone).
    Locked { key: String },
    /// A verified assertion raised the credential's signature counter (synced passkeys stay at 0 and never log this).
    CredentialCounter { credential_id: String, sign_count: u32 },
    /// Root stores or replaces a secret in the vault (P3-01). The name only, never the value. Journaled before the
    /// change; a `vault_failed` record for the same name right after says it did not take effect.
    SecretStored { name: String, via: String },
    /// Root deletes a secret from the vault (journaled before, like `secret_stored`).
    SecretDeleted { name: String, via: String },
    /// Root sets a secret's policy (ask, ask+grant:N, allow, deny), journaled before it takes effect.
    SecretPolicy { name: String, policy: String, via: String },
    /// A secret request that could only be refused (unknown secret, policy `deny`, vault off), recorded compactly: the
    /// requester's command line is not kept, so a looping requester cannot grow the journal much.
    SecretRefused { name: String, uid: u32, pid: u32, reason: String },
    /// A journaled vault change did not take effect. `reason` names the secret and the error, never a value.
    VaultFailed { name: String, op: String, reason: String },
    /// The vault's DEKs were re-wrapped under KEK `version`.
    VaultRotated { version: u32, rewrapped: usize },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub seq: u64,
    pub ts: u64,
    pub event: Event,
}

#[derive(Debug)]
pub enum JournalError {
    Io(std::io::Error),
    /// Line `line` (1-based) is malformed or breaks the hash chain.
    Corrupt {
        line: usize,
        why: &'static str,
    },
}

impl std::fmt::Display for JournalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            JournalError::Io(e) => write!(f, "journal: {e}"),
            JournalError::Corrupt { line, why } => write!(f, "journal corrupt at line {line}: {why}"),
        }
    }
}

impl std::error::Error for JournalError {}

impl From<std::io::Error> for JournalError {
    fn from(e: std::io::Error) -> Self {
        JournalError::Io(e)
    }
}

#[derive(Debug)]
pub struct Journal {
    file: File,
    prev: [u8; 32],
    next_seq: u64,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn link(prev: &[u8; 32], json: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(prev);
    h.update(json);
    h.finalize().into()
}

impl Journal {
    /// Opens (or creates, mode 0600) the journal and verifies it. Returns the journal and every record in it.
    pub fn open(path: &Path) -> Result<(Self, Vec<Record>), JournalError> {
        let mut file = OpenOptions::new().read(true).append(true).create(true).mode(0o600).open(path)?;
        let mut prev = [0u8; 32];
        let mut records = Vec::new();
        let mut good_len = 0u64;
        {
            let mut reader = BufReader::new(&file);
            let mut line = Vec::new();
            let mut n = 0;
            loop {
                line.clear();
                let read = reader.read_until(b'\n', &mut line)?;
                if read == 0 {
                    break;
                }
                n += 1;
                if line.last() != Some(&b'\n') {
                    // A torn final write: drop it below.
                    break;
                }
                let body = &line[..line.len() - 1];
                let tab =
                    body.iter().rposition(|&b| b == b'\t').ok_or(JournalError::Corrupt { line: n, why: "no hash" })?;
                let (json, hash) = (&body[..tab], &body[tab + 1..]);
                if hash != hex(&link(&prev, json)).as_bytes() {
                    return Err(JournalError::Corrupt { line: n, why: "hash chain broken" });
                }
                let rec: Record =
                    serde_json::from_slice(json).map_err(|_| JournalError::Corrupt { line: n, why: "bad record" })?;
                if rec.seq != records.len() as u64 + 1 {
                    return Err(JournalError::Corrupt { line: n, why: "sequence gap" });
                }
                prev = link(&prev, json);
                good_len += line.len() as u64;
                records.push(rec);
            }
        }
        if file.metadata()?.len() != good_len {
            file.set_len(good_len)?;
            file.sync_all()?;
        }
        file.seek(SeekFrom::End(0))?;
        let next_seq = records.len() as u64 + 1;
        Ok((Journal { file, prev, next_seq }, records))
    }

    /// Appends one record and fsyncs it.
    pub fn append(&mut self, ts: u64, event: Event) -> Result<Record, JournalError> {
        let rec = Record { seq: self.next_seq, ts, event };
        let json = serde_json::to_vec(&rec).map_err(|e| JournalError::Io(std::io::Error::other(e)))?;
        let hash = link(&self.prev, &json);
        let mut line = json;
        line.push(b'\t');
        line.extend_from_slice(hex(&hash).as_bytes());
        line.push(b'\n');
        self.file.write_all(&line)?;
        self.file.sync_data()?;
        self.prev = hash;
        self.next_seq += 1;
        Ok(rec)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    fn tmp(name: &str) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("journal-{name}-{}", std::process::id()));
        let _ = std::fs::remove_file(&p);
        p
    }

    fn ev(i: u32) -> Event {
        Event::Consumed { id: format!("r{i}") }
    }

    #[test]
    fn append_reopen_verify() {
        let p = tmp("reopen");
        {
            let (mut j, recs) = Journal::open(&p).unwrap();
            assert!(recs.is_empty());
            for i in 0..5 {
                j.append(100 + u64::from(i), ev(i)).unwrap();
            }
        }
        let (mut j, recs) = Journal::open(&p).unwrap();
        assert_eq!(recs.len(), 5);
        assert_eq!(recs[4].event, ev(4));
        j.append(200, ev(9)).unwrap();
        let (_, recs) = Journal::open(&p).unwrap();
        assert_eq!(recs.len(), 6);
        assert_eq!(recs[5].seq, 6);
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
    }

    #[test]
    fn torn_tail_is_cut() {
        let p = tmp("torn");
        {
            let (mut j, _) = Journal::open(&p).unwrap();
            j.append(1, ev(1)).unwrap();
            j.append(2, ev(2)).unwrap();
        }
        let full = std::fs::read(&p).unwrap();
        // Every possible torn point inside the last record.
        let second_start = full.iter().position(|&b| b == b'\n').unwrap() + 1;
        for cut in second_start..full.len() {
            std::fs::write(&p, &full[..cut]).unwrap();
            let (mut j, recs) = Journal::open(&p).unwrap();
            assert_eq!(recs.len(), 1, "cut at {cut}");
            j.append(3, ev(3)).unwrap();
            let (_, recs) = Journal::open(&p).unwrap();
            assert_eq!(recs.len(), 2);
        }
    }

    #[test]
    fn edits_are_detected() {
        let p = tmp("edit");
        {
            let (mut j, _) = Journal::open(&p).unwrap();
            for i in 0..3 {
                j.append(1, ev(i)).unwrap();
            }
        }
        let full = std::fs::read_to_string(&p).unwrap();
        // Change a value in the first record, delete the middle record, swap two records.
        let lines: Vec<&str> = full.lines().collect();
        let edited = full.replacen("\"r0\"", "\"rX\"", 1);
        let deleted = format!("{}\n{}\n", lines[0], lines[2]);
        let swapped = format!("{}\n{}\n{}\n", lines[1], lines[0], lines[2]);
        for (name, text) in [("edited", edited), ("deleted", deleted), ("swapped", swapped)] {
            std::fs::write(&p, text).unwrap();
            assert!(matches!(Journal::open(&p), Err(JournalError::Corrupt { .. })), "{name}");
        }
    }
}
