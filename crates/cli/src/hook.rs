//! `rootnod hook pre-commit` (P7-04): refuses a commit whose staged files hold a known token format
//! ([`crate::tokens`]). It reads the staged blobs (what would be committed, not the working tree) through `git
//! cat-file` and prints path, size and format only, never any part of a value.
//!
//! Install it per repository with a one-line hook: `printf '#!/bin/sh\nexec rootnod hook pre-commit\n' >
//! .git/hooks/pre-commit && chmod +x .git/hooks/pre-commit` (or point `core.hooksPath` at a directory holding it).

use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

/// Largest staged blob read; the rest of a larger one is not scanned (and the report says so).
const MAX_BLOB: u64 = 64 << 20;

/// One staged file: its blob id and path.
fn staged(repo: &Path) -> Result<Vec<(String, Vec<u8>)>, String> {
    let out = Command::new("git")
        .current_dir(repo)
        .args(["diff", "--cached", "--raw", "-z", "--no-abbrev", "--no-renames", "--diff-filter=ACMT"])
        .stderr(Stdio::inherit())
        .output()
        .map_err(|e| format!("git: {e}"))?;
    if !out.status.success() {
        return Err("git diff --cached failed".into());
    }
    // `:<old mode> <new mode> <old id> <new id> <status>\0<path>\0`, repeated.
    let mut files = Vec::new();
    let mut fields = out.stdout.split(|&b| b == 0);
    while let Some(meta) = fields.next() {
        if meta.is_empty() {
            continue;
        }
        let path = fields.next().ok_or("bad git diff output")?;
        let meta = std::str::from_utf8(meta).map_err(|_| "bad git diff output")?;
        let parts: Vec<&str> = meta.trim_start_matches(':').split(' ').collect();
        let [_, mode, _, id, _] = parts.as_slice() else { return Err("bad git diff output".into()) };
        // Regular and executable files only: symlinks hold a path, gitlinks a commit.
        if *mode == "100644" || *mode == "100755" {
            files.push(((*id).to_string(), path.to_vec()));
        }
    }
    Ok(files)
}

/// Scans the staged files of `repo`; writes one line per finding to `out` and returns how many files hold a token.
pub fn pre_commit(repo: &Path, out: &mut dyn Write) -> Result<usize, String> {
    let mut bad = 0;
    for (id, path) in staged(repo)? {
        let mut child = Command::new("git")
            .current_dir(repo)
            .args(["cat-file", "blob", &id])
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| format!("git: {e}"))?;
        let stdout = child.stdout.take().ok_or("no pipe from git")?;
        let scanned = crate::tokens::scan(stdout, MAX_BLOB);
        // A blob larger than the limit: stop git rather than wait for it to write the rest.
        let _ = child.kill();
        let _ = child.wait();
        let (size, found) = scanned.map_err(|e| format!("git cat-file: {e}"))?;
        if !found.is_empty() {
            bad += 1;
            let _ = writeln!(
                out,
                "rootnod: {} ({size} bytes{}) holds a {}",
                rootnod_core::display_arg(&path),
                if size >= MAX_BLOB { ", only the start scanned" } else { "" },
                found.join(", ")
            );
        }
    }
    if bad > 0 {
        let _ = writeln!(
            out,
            "rootnod: commit refused. Keep credentials in the vault (rootnod admin secret import), unstage the file \
             (git restore --staged <path>), and if the value is real, treat it as leaked: rotate it and run \
             rootnod admin secret leaked <name>."
        );
    }
    Ok(bad)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::tokens::tests::planted;

    fn git(repo: &Path, args: &[&str]) {
        let ok = Command::new("git")
            .current_dir(repo)
            .args(args)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .stdout(Stdio::null())
            .status()
            .unwrap()
            .success();
        assert!(ok, "git {args:?}");
    }

    #[test]
    fn refuses_a_staged_token_and_prints_none_of_it() {
        let repo = std::env::temp_dir().join(format!("rootnod-hook-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&repo);
        std::fs::create_dir_all(&repo).unwrap();
        git(&repo, &["init", "-q"]);
        std::fs::write(repo.join("README.md"), "ghp_ placeholders like ghp_xxxx are fine\n").unwrap();
        git(&repo, &["add", "README.md"]);
        let mut out = Vec::new();
        assert_eq!(pre_commit(&repo, &mut out).unwrap(), 0);
        assert!(out.is_empty());

        let token = planted("ghp_", 36);
        std::fs::write(repo.join("deploy.env"), format!("GH_TOKEN={token}\n")).unwrap();
        git(&repo, &["add", "deploy.env"]);
        // What counts is the staged blob: emptying the working copy does not hide it.
        std::fs::write(repo.join("deploy.env"), "").unwrap();
        let mut out = Vec::new();
        assert_eq!(pre_commit(&repo, &mut out).unwrap(), 1);
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("deploy.env (") && text.contains("bytes) holds a GitHub token"), "{text}");
        for part in [&token[..], &token[4..], &token[4..12], &token[30..]] {
            assert!(!text.contains(part), "{text}");
        }
        std::fs::remove_dir_all(&repo).unwrap();
    }
}
