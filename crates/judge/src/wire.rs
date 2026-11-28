//! The judge's answer: exactly one JSON line (ADR-0016 §2).

use serde::{Deserialize, Serialize};

/// The longest answer line the approver reads, newline included.
pub const MAX_LINE: usize = 64 * 1024;
pub const MAX_SUMMARY: usize = 240;
pub const MAX_CONCERNS: usize = 3;
pub const MAX_CONCERN: usize = 200;
pub const MAX_FILES: usize = 8;
pub const MAX_UNREAD: usize = 16;
pub const MAX_PATH: usize = 300;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Risk {
    Low,
    Medium,
    High,
}

/// A file the read tool showed the model, as the tool itself reported it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileRead {
    pub path: String,
    /// SHA-256 of the whole file, 64 lowercase hex characters; absent when the tool did not hash it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// The model saw less than the whole file.
    pub partial: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UnreadWhy {
    SecretName,
    NotAllowed,
    NotText,
    Limit,
    Missing,
}

/// A file the model asked for and the read tool refused or could not show.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Unread {
    pub path: String,
    pub why: UnreadWhy,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Judgement {
    pub risk: Risk,
    pub summary: String,
    pub concerns: Vec<String>,
    pub files: Vec<FileRead>,
    pub unread: Vec<Unread>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LineError {
    TooLong,
    NotOneLine,
    Invalid(&'static str),
}

/// At most `max` characters, trimmed; a cut text ends in an ellipsis (so up to `max + 1` characters).
pub(crate) fn clip(s: &str, max: usize) -> String {
    let s = s.trim();
    if s.chars().count() <= max { s.to_owned() } else { s.chars().take(max).collect::<String>() + "…" }
}

/// At most `max` characters, trimmed, no ellipsis: a path must stay a path.
pub(crate) fn cut(s: &str, max: usize) -> String {
    s.trim().chars().take(max).collect()
}

/// Control characters replaced by U+FFFD.
pub(crate) fn tame(s: &str) -> String {
    s.chars().map(|c| if c.is_control() { '\u{fffd}' } else { c }).collect()
}

/// The answer as one line: `{"v":1,...}` and a newline.
pub fn encode_line(j: &Judgement) -> String {
    #[derive(Serialize)]
    struct Line<'a> {
        v: u8,
        #[serde(flatten)]
        j: &'a Judgement,
    }
    // Serializing plain strings and enums cannot fail; an empty line would be refused by every reader anyway.
    let mut s = serde_json::to_string(&Line { v: 1, j }).unwrap_or_default();
    s.push('\n');
    s
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLine {
    v: u8,
    risk: Risk,
    summary: String,
    concerns: Vec<String>,
    files: Vec<FileRead>,
    unread: Vec<Unread>,
}

fn path_ok(p: &str) -> Result<String, LineError> {
    if !p.starts_with('/') || p.chars().count() > MAX_PATH {
        return Err(LineError::Invalid("a path is not absolute or too long"));
    }
    Ok(tame(p))
}

/// Reads the judge's answer, strictly: one line of at most [`MAX_LINE`] bytes, `"v":1`, known fields only, bounded
/// counts, absolute paths, a hash that is 64 lowercase hex characters or absent. Text is clipped and control
/// characters are replaced; anything else that does not fit is an error, never a guess.
pub fn parse_line(bytes: &[u8]) -> Result<Judgement, LineError> {
    if bytes.len() > MAX_LINE {
        return Err(LineError::TooLong);
    }
    let body = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    if body.contains(&b'\n') {
        return Err(LineError::NotOneLine);
    }
    let raw: RawLine = serde_json::from_slice(body).map_err(|_| LineError::Invalid("not an answer line"))?;
    if raw.v != 1 {
        return Err(LineError::Invalid("unknown version"));
    }
    if raw.concerns.len() > MAX_CONCERNS || raw.files.len() > MAX_FILES || raw.unread.len() > MAX_UNREAD {
        return Err(LineError::Invalid("too many entries"));
    }
    let summary = tame(&clip(&raw.summary, MAX_SUMMARY));
    if summary.is_empty() {
        return Err(LineError::Invalid("empty summary"));
    }
    let concerns = raw.concerns.iter().map(|c| tame(&clip(c, MAX_CONCERN))).collect();
    let mut files = Vec::new();
    for f in raw.files {
        if f.sha256.as_deref().is_some_and(|h| !hash_ok(h)) {
            return Err(LineError::Invalid("a hash is not 64 lowercase hex characters"));
        }
        files.push(FileRead { path: path_ok(&f.path)?, ..f });
    }
    let mut unread = Vec::new();
    for u in raw.unread {
        // Display-only: what the model asked for, even a relative path the tool refused.
        if u.path.is_empty() || u.path.chars().count() > MAX_PATH {
            return Err(LineError::Invalid("an unread path is empty or too long"));
        }
        unread.push(Unread { path: tame(&u.path), ..u });
    }
    Ok(Judgement { risk: raw.risk, summary, concerns, files, unread })
}

/// 64 lowercase hex characters.
pub fn hash_ok(h: &str) -> bool {
    h.len() == 64 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn sample() -> Judgement {
        Judgement {
            risk: Risk::Medium,
            summary: "Startet nginx.".into(),
            concerns: vec!["liest compose.yml".into()],
            files: vec![
                FileRead { path: "/srv/app/compose.yml".into(), sha256: Some("ab".repeat(32)), partial: false },
                FileRead { path: "/srv/app/big.sh".into(), sha256: None, partial: true },
            ],
            unread: vec![Unread { path: "/srv/app/.env".into(), why: UnreadWhy::SecretName }],
        }
    }

    fn raw(v: serde_json::Value) -> Vec<u8> {
        format!("{v}\n").into_bytes()
    }

    fn base() -> serde_json::Value {
        serde_json::json!({"v":1,"risk":"low","summary":"x","concerns":[],"files":[],"unread":[]})
    }

    #[test]
    fn a_line_round_trips() {
        let line = encode_line(&sample());
        assert!(line.starts_with("{\"v\":1,"));
        assert!(line.ends_with('\n') && line.matches('\n').count() == 1);
        assert_eq!(parse_line(line.as_bytes()).unwrap(), sample());
        assert!(line.contains("\"why\":\"secret-name\""));
    }

    #[test]
    fn an_unknown_field_is_refused() {
        for place in ["top", "file", "unread"] {
            let mut v = base();
            match place {
                "top" => v["extra"] = 1.into(),
                "file" => {
                    v["files"] = serde_json::json!([{"path":"/a","partial":false,"extra":1}]);
                }
                _ => v["unread"] = serde_json::json!([{"path":"/a","why":"missing","extra":1}]),
            }
            assert!(parse_line(&raw(v)).is_err(), "{place}");
        }
        assert!(parse_line(&raw(base())).is_ok());
        let mut v = base();
        v["v"] = 2.into();
        assert!(parse_line(&raw(v)).is_err());
        let mut v = base();
        v["risk"] = "none".into();
        assert!(parse_line(&raw(v)).is_err());
    }

    #[test]
    fn two_lines_are_refused() {
        let mut two = raw(base());
        two.extend(raw(base()));
        assert_eq!(parse_line(&two), Err(LineError::NotOneLine));
        assert!(parse_line(b"").is_err());
        assert!(parse_line(b"\n").is_err());
        // The newline is optional; a line with a newline inside is not one line.
        assert!(parse_line(raw(base()).strip_suffix(b"\n").unwrap()).is_ok());
        assert!(parse_line(b"{\"v\":1,\n\"risk\":\"low\"}\n").is_err());
    }

    #[test]
    fn an_oversized_line_is_refused() {
        let mut v = base();
        v["summary"] = "x".repeat(MAX_LINE).into();
        assert_eq!(parse_line(&raw(v)), Err(LineError::TooLong));
        // A line of exactly MAX_LINE bytes is fine.
        let pad = MAX_LINE - raw(base()).len();
        let mut v = base();
        v["files"] = serde_json::json!([]);
        let mut line = raw(v);
        line.pop();
        line.extend(std::iter::repeat_n(b' ', pad));
        line.push(b'\n');
        assert_eq!(line.len(), MAX_LINE);
        assert!(parse_line(&line).is_ok());
        line.insert(line.len() - 1, b' ');
        assert_eq!(parse_line(&line), Err(LineError::TooLong));
    }

    #[test]
    fn a_relative_path_is_refused() {
        let mut v = base();
        v["files"] = serde_json::json!([{"path":"compose.yml","partial":false}]);
        assert!(parse_line(&raw(v)).is_err());
        let mut v = base();
        v["files"] = serde_json::json!([{"path":"/".to_owned() + &"a".repeat(MAX_PATH),"partial":false}]);
        assert!(parse_line(&raw(v)).is_err());
    }

    #[test]
    fn an_unread_relative_path_is_accepted() {
        let mut v = base();
        v["unread"] = serde_json::json!([{"path":"./x\ty","why":"missing"},{"path":"compose.yml","why":"not-allowed"}]);
        let j = parse_line(&raw(v)).unwrap();
        assert_eq!(j.unread[0].path, "./x\u{fffd}y");
        assert_eq!(j.unread[1].path, "compose.yml");
        for bad in [String::new(), "a".repeat(MAX_PATH + 1)] {
            let mut v = base();
            v["unread"] = serde_json::json!([{"path":bad,"why":"missing"}]);
            assert!(parse_line(&raw(v)).is_err());
        }
    }

    #[test]
    fn a_bad_hash_is_refused() {
        for bad in ["AB".repeat(32), "ab".repeat(31), "ab".repeat(32) + "0", "g".repeat(64), String::new()] {
            let mut v = base();
            v["files"] = serde_json::json!([{"path":"/a","sha256":bad,"partial":false}]);
            assert!(parse_line(&raw(v)).is_err(), "{bad}");
        }
        let mut v = base();
        v["files"] = serde_json::json!([{"path":"/a","sha256":"0f".repeat(32),"partial":false}]);
        assert!(parse_line(&raw(v)).is_ok());
    }

    #[test]
    fn counts_are_bounded() {
        let mut v = base();
        v["concerns"] = serde_json::json!(["a", "b", "c", "d"]);
        assert!(parse_line(&raw(v)).is_err());
        let mut v = base();
        v["files"] = (0..9).map(|i| serde_json::json!({"path":format!("/f{i}"),"partial":false})).collect();
        assert!(parse_line(&raw(v)).is_err());
        let mut v = base();
        v["unread"] = (0..17).map(|i| serde_json::json!({"path":format!("/f{i}"),"why":"limit"})).collect();
        assert!(parse_line(&raw(v)).is_err());
        let mut v = base();
        v["unread"] = (0..16).map(|i| serde_json::json!({"path":format!("/f{i}"),"why":"limit"})).collect();
        assert!(parse_line(&raw(v)).is_ok());
    }

    #[test]
    fn text_is_clipped_and_control_characters_replaced() {
        let mut v = base();
        v["summary"] = format!("  {}  ", "ä".repeat(500)).into();
        v["concerns"] = serde_json::json!(["c".repeat(500), "a\u{1b}[31mb\nc"]);
        v["files"] = serde_json::json!([{"path":"/a\tb\u{7}","partial":false}]);
        let j = parse_line(&raw(v)).unwrap();
        assert_eq!(j.summary.chars().count(), MAX_SUMMARY + 1);
        assert!(j.summary.ends_with('…'));
        assert_eq!(j.concerns[0].chars().count(), MAX_CONCERN + 1);
        assert_eq!(j.concerns[1], "a\u{fffd}[31mb\u{fffd}c");
        assert_eq!(j.files[0].path, "/a\u{fffd}b\u{fffd}");
        let mut v = base();
        v["summary"] = " \n ".into();
        assert!(parse_line(&raw(v)).is_err());
    }
}
