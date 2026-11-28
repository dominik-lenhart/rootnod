//! The wrapper binary driven with `sh` scripts standing in for the model client.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::Write;
use std::process::{Command, Output, Stdio};

const GOOD: &str = r#"{"risk":"medium","summary":"Starts nginx.","concerns":[]}"#;

fn stream_script(answer: &str) -> String {
    let result = serde_json::json!({"type":"result","subtype":"success","is_error":false,"result":answer});
    format!("printf '%s\\n' '{{\"type\":\"system\",\"subtype\":\"init\"}}' '{result}'")
}

fn run(stdin: &[u8], client: &[&str]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_rootnod-judge"))
        .arg("--")
        .args(client)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut si = child.stdin.take().unwrap();
    let data = stdin.to_vec();
    let w = std::thread::spawn(move || {
        let _ = si.write_all(&data);
    });
    let out = child.wait_with_output().unwrap();
    w.join().unwrap();
    out
}

#[test]
fn a_good_stream_becomes_one_line() {
    let out = run(b"{}", &["sh", "-c", &format!("cat >/dev/null; {}", stream_script(GOOD))]);
    assert_eq!(out.status.code(), Some(0));
    let line = String::from_utf8(out.stdout).unwrap();
    assert_eq!(line.matches('\n').count(), 1);
    let j = rootnod_judge::parse_line(line.as_bytes()).unwrap();
    assert_eq!(j.risk, rootnod_judge::Risk::Medium);
    assert_eq!(j.summary, "Starts nginx.");
}

#[test]
fn a_failed_stream_prints_nothing_and_exits_1() {
    for script in [
        "cat >/dev/null; echo 'not an answer'",
        "cat >/dev/null; printf '%s\\n' '{\"type\":\"system\"}'",
        "cat >/dev/null",
    ] {
        let out = run(b"{}", &["sh", "-c", script]);
        assert_eq!(out.status.code(), Some(1), "{script}");
        assert!(out.stdout.is_empty(), "{script}");
        let err = String::from_utf8(out.stderr).unwrap();
        assert_eq!(err.lines().count(), 1, "{script}");
    }
    // a client that exits non-zero fails even when it printed a good stream
    let out = run(b"{}", &["sh", "-c", &format!("cat >/dev/null; {}; exit 3", stream_script(GOOD))]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    let out = run(b"{}", &["/nonexistent/client"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    let out = run(b"{}", &[]);
    assert_eq!(out.status.code(), Some(1));
    // a request over 64 KiB is refused
    let big = vec![b'x'; 64 * 1024 + 1];
    let out = run(&big, &["sh", "-c", &format!("cat >/dev/null; {}", stream_script(GOOD))]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
}

#[test]
fn the_request_reaches_the_clients_stdin() {
    let dir = std::env::temp_dir().join(format!("rootnod-judge-wrapper-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let seen = dir.join("seen");
    let req = b"{\"kind\":\"sudo\",\"argv\":[\"ls\"]}\n\xc3\xa4".to_vec();
    let script = format!("cat > '{}'; {}", seen.display(), stream_script(GOOD));
    let out = run(&req, &["sh", "-c", &script]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(std::fs::read(&seen).unwrap(), req);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_client_that_floods_stdout_is_cut_off_and_fails() {
    // After the flood the client would sleep for a minute: the wrapper must kill it, not wait.
    let t = std::time::Instant::now();
    let out = run(b"{}", &["sh", "-c", "head -c 5000000 /dev/zero; sleep 60"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert!(t.elapsed() < std::time::Duration::from_secs(20));
}
