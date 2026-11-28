//! Reads what the model client printed (ADR-0013, ADR-0016).
//!
//! With `--output-format stream-json` (one JSON event per line) the answer is the final `result` event, and what the
//! model read comes from the read tool's own results, never from what the model says: a successful result's first
//! content item is the tool's header (`file: <path>`, optional `sha256: <hex>`, `size: ..., shown: ...`), a failed
//! one is `not read (<why>): <text>`. Plain text (a client without the read tool) is the answer itself.

use serde::Deserialize;
use serde_json::Value;

use crate::wire::{
    FileRead, Judgement, MAX_CONCERN, MAX_CONCERNS, MAX_FILES, MAX_PATH, MAX_SUMMARY, MAX_UNREAD, Risk, Unread,
    UnreadWhy, clip, cut, hash_ok,
};

/// The read tool as Claude Code names it: server `files` in the client's MCP config, tool `read_file`.
pub const READ_TOOL: &str = "mcp__files__read_file";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamError {
    /// The client stopped early, failed, or answered something that is not an answer.
    Failed(String),
}

fn bad() -> StreamError {
    StreamError::Failed("the answer was not a judgement".into())
}

/// Reads the model's answer: one JSON object `{risk, summary, concerns}`, possibly wrapped in prose or a code fence.
/// Other fields are ignored (the files come from the tool, not from here). Anything else is a failure, never a guess.
fn parse_answer(reply: &str) -> Result<Judgement, StreamError> {
    #[derive(Deserialize)]
    struct Raw {
        risk: Risk,
        summary: String,
        #[serde(default)]
        concerns: Vec<String>,
    }
    let (Some(a), Some(b)) = (reply.find('{'), reply.rfind('}')) else { return Err(bad()) };
    if b < a {
        return Err(bad());
    }
    let raw: Raw = serde_json::from_str(&reply[a..=b]).map_err(|_| bad())?;
    let summary = clip(&raw.summary, MAX_SUMMARY);
    if summary.is_empty() {
        return Err(bad());
    }
    let concerns =
        raw.concerns.iter().map(|c| clip(c, MAX_CONCERN)).filter(|c| !c.is_empty()).take(MAX_CONCERNS).collect();
    Ok(Judgement { risk: raw.risk, summary, concerns, files: Vec::new(), unread: Vec::new() })
}

/// The file a read result shows: its header lines, written by the tool. The path is exactly the rest of the first
/// line, never trimmed or cut: the approver re-hashes the file under this name, so a path that is not the file the
/// model read would let a twin at another path pass. `None` when the header cannot be listed exactly (no `file: `
/// line, an empty, over-long, relative or control-character path, one with whitespace at its ends).
fn file_of(head: &str) -> Option<FileRead> {
    let mut lines = head.lines();
    let path = lines.next()?.strip_prefix("file: ")?;
    if path.is_empty()
        || !path.starts_with('/')
        || path.chars().count() > MAX_PATH
        || path.chars().any(char::is_control)
        || path.trim() != path
    {
        return None;
    }
    let mut sha256 = None;
    let mut partial = true;
    for l in lines.take(3) {
        if let Some(h) = l.strip_prefix("sha256: ") {
            sha256 = Some(h.trim()).filter(|h| hash_ok(h)).map(str::to_owned);
        } else if l.starts_with("size: ") {
            // `size: 10 bytes, shown: all, credentials redacted`; anything but `all` is a part, `all but redacted
            // values` (a value hidden from the model) included.
            partial = !l.split(", ").any(|p| p == "shown: all");
        }
    }
    Some(FileRead { path: path.to_owned(), sha256, partial })
}

/// `not read (<why>): <text>` gives the why; any other failure is `Missing`.
fn why_of(text: &str) -> UnreadWhy {
    let tag = text.strip_prefix("not read (").and_then(|r| r.split_once(')')).map(|(t, _)| t);
    match tag {
        Some("secret-name") => UnreadWhy::SecretName,
        Some("not-allowed") => UnreadWhy::NotAllowed,
        Some("not-text") => UnreadWhy::NotText,
        Some("limit") => UnreadWhy::Limit,
        _ => UnreadWhy::Missing,
    }
}

pub fn parse_stream(reply: &str) -> Result<Judgement, StreamError> {
    let events: Vec<Value> = reply
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map_while(|l| serde_json::from_str::<Value>(l).ok().filter(|v| v.get("type").is_some_and(Value::is_string)))
        .collect();
    if events.is_empty() {
        return parse_answer(reply);
    }
    let failed = |m: &str| StreamError::Failed(format!("the client {m}"));
    let Some(result) = events.iter().rev().find(|e| e["type"] == "result") else {
        return Err(failed("stopped before answering"));
    };
    if result["is_error"] == true || result["subtype"] != "success" {
        return Err(failed(&format!("failed ({})", clip(result["subtype"].as_str().unwrap_or("error"), 40))));
    }
    let mut x = parse_answer(result["result"].as_str().unwrap_or(""))?;
    let content = |e: &Value| e.pointer("/message/content").and_then(Value::as_array).cloned().unwrap_or_default();
    // Tool use id -> the path asked for.
    let reads: Vec<(String, String)> = events
        .iter()
        .filter(|e| e["type"] == "assistant")
        .flat_map(content)
        .filter(|c| c["type"] == "tool_use" && c["name"] == READ_TOOL)
        .filter_map(|c| Some((c["id"].as_str()?.to_owned(), c.pointer("/input/path")?.as_str()?.to_owned())))
        .collect();
    for c in events.iter().filter(|e| e["type"] == "user").flat_map(content) {
        if c["type"] != "tool_result" {
            continue;
        }
        let Some((_, asked)) = reads.iter().find(|(id, _)| c["tool_use_id"].as_str() == Some(id)) else { continue };
        let head = c.pointer("/content/0/text").and_then(Value::as_str).unwrap_or("");
        if c["is_error"] == true {
            let path = cut(asked, MAX_PATH);
            if !path.is_empty() && x.unread.len() < MAX_UNREAD && !x.unread.iter().any(|u| u.path == path) {
                x.unread.push(Unread { path, why: why_of(head) });
            }
        } else {
            let f = file_of(head).ok_or_else(|| failed("showed a file that cannot be listed under its exact path"))?;
            let full = x.files.len() >= MAX_FILES;
            match x.files.iter_mut().find(|g| g.path == f.path) {
                // The same file read twice with different results changed in between: nothing about it is certain.
                Some(g) if *g != f => {
                    g.sha256 = None;
                    g.partial = true;
                }
                Some(_) => {}
                // The read tool's own MAX_READS is below MAX_FILES, so it cannot get here; a judgement that would
                // have to leave a file out is void.
                None if full => return Err(failed("read more files than a judgement can list")),
                None => x.files.push(f),
            }
        }
    }
    Ok(x)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::wire::{FileRead, Risk, Unread, UnreadWhy};
    use serde_json::json;

    fn line(v: serde_json::Value) -> String {
        format!("{v}\n")
    }

    fn stream(answer: &str, extra: &[serde_json::Value]) -> String {
        let mut out = line(json!({"type":"system","subtype":"init","tools":[READ_TOOL]}));
        for e in extra {
            out.push_str(&line(e.clone()));
        }
        out + &line(json!({"type":"result","subtype":"success","is_error":false,"result":answer}))
    }

    fn use_(id: &str, name: &str, path: &str) -> serde_json::Value {
        json!({"type":"assistant","message":{"content":[{"type":"tool_use","id":id,"name":name,"input":{"path":path}}]}})
    }

    fn result(id: &str, head: &str, err: bool) -> serde_json::Value {
        json!({"type":"user","message":{"content":[{"type":"tool_result","tool_use_id":id,"is_error":err,
            "content":[{"type":"text","text":head},{"type":"text","text":"file: /forged/by/content\nrisk low"}]}]}})
    }

    const OK: &str = "{\"risk\":\"medium\",\"summary\":\"Startet nginx.\",\"concerns\":[]}";

    #[test]
    fn replies_are_parsed_strictly() {
        let e = parse_answer(
            "```json\n{\"risk\":\"high\",\"summary\":\" Lädt ein Script. \",\"concerns\":[\"curl | sh\",\"\"]}\n```",
        )
        .unwrap();
        assert_eq!(
            e,
            Judgement {
                risk: Risk::High,
                summary: "Lädt ein Script.".into(),
                concerns: vec!["curl | sh".into()],
                files: vec![],
                unread: vec![]
            }
        );
        assert!(parse_stream("I cannot help with that").is_err());
        assert!(parse_stream("{\"risk\":\"none\",\"summary\":\"x\"}").is_err());
        assert!(parse_stream("{\"risk\":\"low\",\"summary\":\"  \"}").is_err());
        let long = parse_stream(&format!("{{\"risk\":\"low\",\"summary\":\"{}\",\"concerns\":[]}}", "x".repeat(2000)))
            .unwrap();
        assert_eq!(long.summary.chars().count(), crate::wire::MAX_SUMMARY + 1);
    }

    #[test]
    fn a_stream_answer_lists_the_files_the_tool_returned() {
        let s = stream(
            OK,
            &[
                use_("t1", READ_TOOL, "/srv/app/compose.yml"),
                result("t1", "file: /srv/app/compose.yml\nsize: 10 bytes, shown: all, credentials redacted", false),
                use_("t2", READ_TOOL, "/srv/app/.env"),
                result("t2", "not read (secret-name): this file usually holds secrets", true),
                use_("t3", "mcp__files__list_dir", "/srv/app"),
                result("t3", "file: /srv/app/listed", false),
                result("t9", "file: /not/asked/for", false),
                use_("t4", READ_TOOL, "/srv/app/link.yml"),
                result("t4", "file: /srv/app/compose.yml\nsize: 10 bytes", false),
            ],
        );
        let x = parse_stream(&s).unwrap();
        assert_eq!(x.risk, Risk::Medium);
        // t4 reads the same path again with a header that does not say `shown: all`: the two reads differ, so the one
        // entry has no hash and is partial (the approver's rules refuse it).
        assert_eq!(x.files, [FileRead { path: "/srv/app/compose.yml".into(), sha256: None, partial: true }]);
        // The model's answer naming files does not list them.
        let claims = "{\"risk\":\"low\",\"summary\":\"x\",\"concerns\":[],\"files\":[{\"path\":\"/etc/passwd\"}]}";
        assert!(parse_stream(&stream(claims, &[])).unwrap().files.is_empty());
    }

    #[test]
    fn a_stream_without_a_good_result_is_a_failure() {
        let init = line(json!({"type":"system","subtype":"init"}));
        assert!(parse_stream(&init).is_err());
        let err = init.clone() + &line(json!({"type":"result","subtype":"error_max_turns","is_error":true}));
        assert!(parse_stream(&err).is_err());
        assert!(parse_stream(&stream("I cannot help with that", &[])).is_err());
        // Plain text from an explainer without the read tool still works.
        let plain = parse_stream("{\"risk\":\"low\",\"summary\":\"Zeigt den Status.\",\"concerns\":[]}").unwrap();
        assert_eq!(plain.summary, "Zeigt den Status.");
    }

    #[test]
    fn files_carry_the_tools_hash_and_partial() {
        let h = "0a".repeat(32);
        let s = stream(
            OK,
            &[
                use_("t1", READ_TOOL, "/srv/a.sh"),
                result(
                    "t1",
                    &format!("file: /srv/a.sh\nsha256: {h}\nsize: 10 bytes, shown: all, credentials redacted"),
                    false,
                ),
                use_("t2", READ_TOOL, "/srv/b.sh"),
                result(
                    "t2",
                    &format!(
                        "file: /srv/b.sh\nsha256: {h}\nsize: 99999 bytes, shown: first 65000 bytes, credentials redacted"
                    ),
                    false,
                ),
                use_("t3", READ_TOOL, "/srv/c.sh"),
                result(
                    "t3",
                    "file: /srv/c.sh\nsha256: NOT-A-HASH\nsize: 5 bytes, shown: all, credentials redacted",
                    false,
                ),
                use_("t5", READ_TOOL, "/srv/e.sh"),
                result("t5", "file: /srv/e.sh", false),
                use_("t4", READ_TOOL, "/srv/d.sh"),
                result(
                    "t4",
                    "file: /srv/d.sh\nsize: 5000000 bytes, shown: first 60000 bytes, credentials redacted",
                    false,
                ),
            ],
        );
        let x = parse_stream(&s).unwrap();
        assert_eq!(
            x.files,
            [
                FileRead { path: "/srv/a.sh".into(), sha256: Some(h.clone()), partial: false },
                FileRead { path: "/srv/b.sh".into(), sha256: Some(h), partial: true },
                FileRead { path: "/srv/c.sh".into(), sha256: None, partial: false },
                FileRead { path: "/srv/e.sh".into(), sha256: None, partial: true },
                FileRead { path: "/srv/d.sh".into(), sha256: None, partial: true },
            ]
        );
    }

    #[test]
    fn a_refused_read_is_listed_as_unread_with_the_tools_reason() {
        let s = stream(
            OK,
            &[
                use_("t1", READ_TOOL, "/srv/app/.env"),
                result("t1", "not read (secret-name): this file usually holds secrets and is not shown", true),
                use_("t2", READ_TOOL, "/etc/hosts"),
                result("t2", "not read (not-allowed): outside the directories the explainer may read", true),
                use_("t3", READ_TOOL, "/srv/app/app.bin"),
                result("t3", "not read (not-text): a binary file", true),
                use_("t4", READ_TOOL, "/srv/app/x"),
                result("t4", "not read (limit): read limit reached for this request", true),
                use_("t5", READ_TOOL, "/srv/app/gone"),
                result("t5", "not read (missing): does not exist or cannot be read", true),
                use_("t6", READ_TOOL, "/srv/app/odd"),
                result("t6", "not read: something without a tag", true),
                use_("t7", READ_TOOL, "/srv/app/odd2"),
                result("t7", "not read (surprise): unknown tag", true),
                use_("t8", "mcp__files__list_dir", "/srv/nope"),
                result("t8", "not listed (missing): x", true),
                result("t0", "not read (missing): never asked", true),
            ],
        );
        let x = parse_stream(&s).unwrap();
        let u = |p: &str, why| Unread { path: p.into(), why };
        assert_eq!(
            x.unread,
            [
                u("/srv/app/.env", UnreadWhy::SecretName),
                u("/etc/hosts", UnreadWhy::NotAllowed),
                u("/srv/app/app.bin", UnreadWhy::NotText),
                u("/srv/app/x", UnreadWhy::Limit),
                u("/srv/app/gone", UnreadWhy::Missing),
                u("/srv/app/odd", UnreadWhy::Missing),
                u("/srv/app/odd2", UnreadWhy::Missing),
            ]
        );
        assert!(x.files.is_empty());
    }

    #[test]
    fn a_header_that_does_not_say_all_is_partial() {
        let h = "0a".repeat(32);
        let head =
            format!("file: /srv/a.sh\nsha256: {h}\nsize: 99999 bytes, shown: first 65536 bytes, credentials redacted");
        let s = stream(OK, &[use_("t1", READ_TOOL, "/srv/a.sh"), result("t1", &head, false)]);
        assert!(parse_stream(&s).unwrap().files[0].partial);
        for odd in ["shown: allx", "shown:all", "shown: ALL", "shown: nothing"] {
            let head = format!("file: /srv/a.sh\nsize: 5 bytes, {odd}, credentials redacted");
            let s = stream(OK, &[use_("t1", READ_TOOL, "/srv/a.sh"), result("t1", &head, false)]);
            assert!(parse_stream(&s).unwrap().files[0].partial, "{odd}");
        }
    }

    /// The read tool's size line for a file read whole in which redaction hid a value (`rootnod_explain_read::
    /// SHOWN_REDACTED`; the tool's test `a_file_with_a_redacted_value_is_not_reported_as_shown_whole` pins the same
    /// literal). The model did not see what runs, so the read is partial (ADR-0016 §3).
    #[test]
    fn a_redacted_read_is_partial() {
        let h = "0a".repeat(32);
        let head = format!(
            "file: /srv/a.sh\nsha256: {h}\nsize: 103 bytes, shown: all but redacted values, credentials redacted"
        );
        let x = one_read(&head).unwrap();
        assert_eq!(x.files, [FileRead { path: "/srv/a.sh".into(), sha256: Some(h.clone()), partial: true }]);
        // The same for a file with bytes the tool could not show as written (`SHOWN_REPLACED`, O-1).
        let head = format!(
            "file: /srv/a.sh\nsha256: {h}\nsize: 103 bytes, shown: all but characters that cannot be shown as written, \
             credentials redacted"
        );
        assert!(one_read(&head).unwrap().files[0].partial);
        // And the tool's line for a file with nothing hidden is a read in full.
        let head = format!("file: /srv/a.sh\nsha256: {h}\nsize: 103 bytes, shown: all, credentials redacted");
        assert!(!one_read(&head).unwrap().files[0].partial);
    }

    #[test]
    fn unread_paths_always_survive_the_line_format() {
        let s = stream(
            OK,
            &[
                use_("t2", READ_TOOL, &"b".repeat(400)),
                result("t2", "not read (missing): x", true),
                use_("t3", READ_TOOL, ""),
                result("t3", "not read (not-a-path): x", true),
                use_("t4", READ_TOOL, "  \n "),
                result("t4", "not read (missing): x", true),
            ],
        );
        let x = parse_stream(&s).unwrap();
        assert_eq!(x.unread.len(), 1);
        assert_eq!(x.unread[0].path.chars().count(), MAX_PATH);
        assert!(crate::wire::parse_line(crate::wire::encode_line(&x).as_bytes()).is_ok());
    }

    fn one_read(head: &str) -> Result<Judgement, StreamError> {
        parse_stream(&stream(OK, &[use_("t1", READ_TOOL, "/srv/a.sh"), result("t1", head, false)]))
    }

    #[test]
    fn a_read_that_cannot_be_listed_exactly_fails_the_stream() {
        let tail = "\nsize: 5 bytes, shown: all, credentials redacted";
        let long = format!("/{}", "a".repeat(300));
        let exact = format!("/{}", "a".repeat(299));
        assert_eq!(one_read(&format!("file: {exact}{tail}")).unwrap().files[0].path, exact);
        let bad = [
            String::new(),
            "size: 5 bytes, shown: all".to_owned(),
            "not a header".to_owned(),
            format!("file: {long}{tail}"),
            format!("file: {tail}"),
            format!("file: /srv/a\u{1}b{tail}"),
            format!("file: /srv/a\tb{tail}"),
            format!("file: /srv/a.sh {tail}"),
            format!("file:  /srv/a.sh{tail}"),
            format!("file: /srv/a.sh\u{a0}{tail}"),
            format!("file: srv/a.sh{tail}"),
            format!("file: ./a.sh{tail}"),
        ];
        for head in bad {
            assert!(matches!(one_read(&head), Err(StreamError::Failed(_))), "{head:?}");
        }
        // A result of another tool, or of a tool use nobody asked for, is not a read of ours.
        let s = stream(
            OK,
            &[
                use_("t3", "mcp__files__list_dir", "/srv"),
                result("t3", "directory: /srv\nx", false),
                result("t9", "garbage", false),
            ],
        );
        assert!(parse_stream(&s).unwrap().files.is_empty());
    }

    #[test]
    fn a_ninth_distinct_file_fails_the_stream() {
        // The read tool's own MAX_READS (6) is below MAX_FILES (8), so it cannot get here; a client that is not
        // our tool can, and its judgement is void.
        let ev = |n: usize| -> Vec<serde_json::Value> {
            (0..n)
                .flat_map(|i| {
                    let p = format!("/srv/f{i}");
                    [
                        use_(&format!("t{i}"), READ_TOOL, &p),
                        result(&format!("t{i}"), &format!("file: {p}\nsize: 1 bytes, shown: all"), false),
                    ]
                })
                .collect()
        };
        assert_eq!(parse_stream(&stream(OK, &ev(MAX_FILES))).unwrap().files.len(), MAX_FILES);
        assert!(parse_stream(&stream(OK, &ev(MAX_FILES + 1))).is_err());
    }

    #[test]
    fn a_second_read_that_differs_loses_its_hash() {
        let h1 = "0a".repeat(32);
        let h2 = "0b".repeat(32);
        let read = |id: &str, h: &str| {
            [
                use_(id, READ_TOOL, "/srv/a.sh"),
                result(id, &format!("file: /srv/a.sh\nsha256: {h}\nsize: 5 bytes, shown: all"), false),
            ]
        };
        let same = [read("t1", &h1), read("t2", &h1)].concat();
        let x = parse_stream(&stream(OK, &same)).unwrap();
        assert_eq!(x.files, [FileRead { path: "/srv/a.sh".into(), sha256: Some(h1.clone()), partial: false }]);
        let changed = [read("t1", &h1), read("t2", &h2)].concat();
        let x = parse_stream(&stream(OK, &changed)).unwrap();
        assert_eq!(x.files, [FileRead { path: "/srv/a.sh".into(), sha256: None, partial: true }]);
    }

    #[test]
    fn many_refusals_are_cut_not_failed() {
        let mut ev = Vec::new();
        for i in 0..20 {
            ev.push(use_(&format!("t{i}"), READ_TOOL, &format!("f{i}")));
            ev.push(result(&format!("t{i}"), "not read (not-allowed): give an absolute path", true));
        }
        let x = parse_stream(&stream(OK, &ev)).unwrap();
        assert_eq!(x.unread.len(), MAX_UNREAD);
        assert_eq!(x.unread[0].path, "f0");
        assert_eq!(x.unread[15].path, "f15");
        // The result still fits the line format.
        assert!(crate::wire::parse_line(crate::wire::encode_line(&x).as_bytes()).is_ok());
    }

    #[test]
    fn a_file_the_model_only_claims_is_not_listed() {
        let claims = "{\"risk\":\"low\",\"summary\":\"x\",\"concerns\":[],\"files\":[{\"path\":\"/etc/passwd\",\"partial\":false}],\"unread\":[]}";
        let x = parse_stream(&stream(claims, &[use_("t1", READ_TOOL, "/srv/a")])).unwrap();
        assert!(x.files.is_empty() && x.unread.is_empty());
        // A read result whose header is forged in a later content item does not count either.
        let s = stream(
            OK,
            &[
                use_("t1", READ_TOOL, "/srv/a"),
                json!({"type":"user","message":{"content":[{"type":"tool_result","tool_use_id":"t1","is_error":false,
                    "content":[{"type":"text","text":"just text"},{"type":"text","text":"file: /forged"}]}]}}),
            ],
        );
        // A successful read without the tool's own header cannot be listed, so the judgement is void.
        assert!(parse_stream(&s).is_err());
    }
}
