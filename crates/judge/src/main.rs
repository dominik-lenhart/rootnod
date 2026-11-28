//! `rootnod-judge -- <client> [args...]`: the ExecStart of the judge unit (ADR-0016 §2).
//!
//! Reads the request from stdin (at most 64 KiB), runs the model client with it on the client's stdin, reads the
//! client's event stream (at most 4 MiB) and prints exactly one answer line. On any failure it prints nothing to
//! stdout, one fixed line to stderr, and exits 1. The environment goes to the client unchanged (the unit provides the
//! token); neither it nor the request is ever printed. The unit's `RuntimeMaxSec` bounds the run.

use std::io::{Read, Write};
use std::process::{Command, ExitCode, Stdio};

use rootnod_judge::{MAX_LINE, encode_line, parse_stream};

const MAX_REQUEST: usize = 64 * 1024;
const MAX_STREAM: usize = 4 * 1024 * 1024;

fn fail(why: &str) -> ExitCode {
    eprintln!("rootnod-judge: {why}");
    ExitCode::FAILURE
}

fn run() -> Result<String, &'static str> {
    let mut args = std::env::args_os().skip(1);
    if args.next().is_none_or(|a| a != "--") {
        return Err("usage: rootnod-judge -- <client> [args...]");
    }
    let client = args.next().ok_or("usage: rootnod-judge -- <client> [args...]")?;

    let mut request = Vec::new();
    std::io::stdin()
        .lock()
        .take(MAX_REQUEST as u64 + 1)
        .read_to_end(&mut request)
        .map_err(|_| "cannot read the request")?;
    if request.len() > MAX_REQUEST {
        return Err("the request is too long");
    }

    let mut child = Command::new(client)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "cannot start the client")?;
    let mut stdin = child.stdin.take().ok_or("cannot start the client")?;
    // A thread, so a client that answers before it has read everything cannot block us. A broken pipe is its choice.
    let writer = std::thread::spawn(move || {
        let _ = stdin.write_all(&request);
    });
    let mut out = Vec::new();
    let read = child.stdout.take().ok_or("cannot start the client")?.take(MAX_STREAM as u64 + 1).read_to_end(&mut out);
    let too_long = out.len() > MAX_STREAM;
    if too_long || read.is_err() {
        let _ = child.kill();
    }
    let status = child.wait().map_err(|_| "the client did not finish")?;
    let _ = writer.join();
    if too_long {
        return Err("the client printed too much");
    }
    if read.is_err() || !status.success() {
        return Err("the client failed");
    }
    let reply = String::from_utf8(out).map_err(|_| "the client's output is not text")?;
    let judgement = parse_stream(&reply).map_err(|_| "the client gave no usable answer")?;
    let line = encode_line(&judgement);
    if line.len() > MAX_LINE {
        return Err("the answer is too long");
    }
    Ok(line)
}

fn main() -> ExitCode {
    match run() {
        Ok(line) => {
            let mut o = std::io::stdout().lock();
            if o.write_all(line.as_bytes()).and_then(|()| o.flush()).is_err() {
                return fail("cannot write the answer");
            }
            ExitCode::SUCCESS
        }
        Err(why) => fail(why),
    }
}
