//! `fake_judge <socket> <control-file>`: a stand-in for the judge's socket in tests (no model, no network).
//!
//! Listens on `<socket>` (mode 0600, a stale file is removed first) and runs until killed. Per connection it reads the
//! request to EOF, appends it to `<control-file>.seen`, then acts on the control file's content, re-read each time:
//! `line <json>` writes that line and a newline; `raw <text>` writes the text as is; `sleep <secs>` sleeps, then
//! closes; `after <secs> <json>` sleeps, then writes that line and a newline; `drip <secs>` writes one byte a second for that long; `close` closes at once;
//! `pipe <program> [args...]` (split on whitespace) runs the program with the request on its stdin and writes back
//! what it prints (the container suite runs the real `rootnod-judge` wrapper and read tool this way).

#![allow(clippy::expect_used)]

use std::fs::{self, OpenOptions, Permissions};
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

fn serve(mut conn: UnixStream, control: &Path) {
    let mut request = Vec::new();
    if conn.read_to_end(&mut request).is_err() {
        return;
    }
    let mut seen = control.as_os_str().to_owned();
    seen.push(".seen");
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(seen) {
        let _ = f.write_all(&request);
    }
    let Ok(text) = fs::read_to_string(control) else { return };
    let (verb, rest) = text.split_once(' ').unwrap_or((text.trim_end(), ""));
    let secs = || rest.trim().parse::<u64>().unwrap_or(0);
    match verb {
        "line" => {
            let _ = conn.write_all(rest.trim_end_matches('\n').as_bytes());
            let _ = conn.write_all(b"\n");
        }
        "raw" => {
            let _ = conn.write_all(rest.as_bytes());
        }
        "sleep" => std::thread::sleep(Duration::from_secs(secs())),
        "after" => {
            let (secs, line) = rest.split_once(' ').unwrap_or((rest, ""));
            std::thread::sleep(Duration::from_secs(secs.trim().parse::<u64>().unwrap_or(0)));
            let _ = conn.write_all(line.trim_end_matches('\n').as_bytes());
            let _ = conn.write_all(b"\n");
        }
        "pipe" => {
            let mut words = rest.split_whitespace();
            let Some(program) = words.next() else { return };
            let Ok(mut child) = std::process::Command::new(program)
                .args(words)
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .spawn()
            else {
                return;
            };
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(&request);
            }
            let mut out = Vec::new();
            if let Some(mut stdout) = child.stdout.take() {
                let _ = stdout.read_to_end(&mut out);
            }
            let _ = child.wait();
            let _ = conn.write_all(&out);
        }
        "drip" => {
            for _ in 0..secs() {
                if conn.write_all(b"x").is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_secs(1));
            }
        }
        _ => {}
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [socket, control] = args.as_slice() else {
        eprintln!("usage: fake_judge <socket> <control-file>");
        std::process::exit(2);
    };
    let control = PathBuf::from(control);
    let _ = fs::remove_file(socket);
    let listener = UnixListener::bind(socket).expect("bind");
    fs::set_permissions(socket, Permissions::from_mode(0o600)).expect("chmod");
    for conn in listener.incoming().flatten() {
        let control = control.clone();
        std::thread::spawn(move || serve(conn, &control));
    }
}
