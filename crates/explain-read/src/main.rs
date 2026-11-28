//! `rootnod-explain-read --root DIR [--root DIR ...]`: the explainer's read tool as an MCP server on stdin and stdout
//! (see the library). Started by Claude Code inside the explainer unit, never by hand.

use std::io::{BufRead, BufReader, Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use rootnod_explain_read::{MAX_LINE, Reader, handle};

fn main() -> ExitCode {
    let mut roots = Vec::new();
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match (a.as_str(), args.next()) {
            ("--root", Some(r)) => roots.push(PathBuf::from(r)),
            _ => {
                eprintln!("usage: rootnod-explain-read --root DIR [--root DIR ...]");
                return ExitCode::from(2);
            }
        }
    }
    let mut reader = match Reader::new(&roots) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("rootnod-explain-read: {e}");
            return ExitCode::from(2);
        }
    };
    let mut input = BufReader::new(std::io::stdin().lock());
    let mut out = std::io::stdout().lock();
    let mut line = Vec::new();
    loop {
        line.clear();
        match (&mut input).take(MAX_LINE as u64 + 1).read_until(b'\n', &mut line) {
            Ok(0) => return ExitCode::SUCCESS,
            Ok(_) if line.len() > MAX_LINE => {
                eprintln!("rootnod-explain-read: message too long");
                return ExitCode::FAILURE;
            }
            Ok(_) => {}
            Err(e) => {
                eprintln!("rootnod-explain-read: {e}");
                return ExitCode::FAILURE;
            }
        }
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let reply = match serde_json::from_slice::<serde_json::Value>(&line) {
            Ok(msg) if msg.is_object() => handle(&mut reader, &msg),
            _ => Some(serde_json::json!({
                "jsonrpc": "2.0", "id": null, "error": {"code": -32700, "message": "not a JSON-RPC message"}
            })),
        };
        if let Some(r) = reply
            && writeln!(out, "{r}").and_then(|()| out.flush()).is_err()
        {
            return ExitCode::FAILURE;
        }
    }
}
