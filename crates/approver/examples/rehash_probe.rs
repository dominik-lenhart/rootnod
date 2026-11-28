//! Checks the approver's re-hash in a given sandbox: `rehash_probe <canonical path>` hashes the file with a plain
//! read, then re-hashes it with [`rootnod_approver::auto::rehash`]. Prints `rehash ok` (exit 0) or `rehash FAILED`
//! (exit 1). For example under `systemd-run --user --wait --pipe -p RestrictSUIDSGID=yes`.
#![forbid(unsafe_code)]

use std::process::ExitCode;

use rootnod_approver::auto::rehash;
use rootnod_judge::FileRead;
use sha2::{Digest, Sha256};

fn main() -> ExitCode {
    let Some(path) = std::env::args().nth(1) else {
        eprintln!("usage: rehash_probe <path>");
        return ExitCode::from(2);
    };
    let ok = std::fs::read(&path).is_ok_and(|content| {
        let want: String = Sha256::digest(&content).iter().map(|b| format!("{b:02x}")).collect();
        rehash(&[FileRead { path, sha256: Some(want), partial: false }]).is_ok_and(|c| c == [content])
    });
    println!("{}", if ok { "rehash ok" } else { "rehash FAILED" });
    if ok { ExitCode::SUCCESS } else { ExitCode::FAILURE }
}
