//! `rootnod admin vault recovery export|verify|restore` (P7-01): the KEK on paper.
//!
//! - **export** prints every loaded key version as checksummed groups ([`rootnod_vault::recovery`]) to root's
//!   terminal, and only there: this program refuses a stdout that is not a terminal, and the approver checks the
//!   requester's stdout itself before it answers (never a file, a pipe or the journal). The journal records
//!   "recovery exported" with key fingerprints only.
//! - **verify** reads a typed copy at the terminal (hidden, group by group, each checked as it is typed) and lets the
//!   approver compare it with the loaded key in constant time; a match is journaled as "recovery verified", which
//!   ends `rootnod doctor`'s warning.
//! - **restore** reads a typed copy the same way, checks that it opens every secret of the vault directory, and writes
//!   a new `systemd-creds` credential from it (refusing to replace one). For a rebuilt host with the old vault
//!   directory restored from a backup.
//!
//! A typed copy is never read from a file or a pipe: stdin must be a terminal. Errors name the group's position,
//! never what was typed.

use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};

use rootnod_vault::recovery::{GROUPS, encode, parse_group};
use zeroize::Zeroizing;

/// Where `restore` writes the credential the approver unit imports (`ImportCredential=vault-kek`).
pub const CREDSTORE: &str = "/etc/credstore.encrypted/vault-kek";
/// Fixed location only: root never resolves programs through PATH.
const SYSTEMD_CREDS: &str = "/usr/bin/systemd-creds";
/// Wrong groups in a row before a typed copy is given up.
const MAX_TRIES: usize = 5;

/// One line of input after showing `prompt`; `None` at the end of input.
pub type Input<'a> = dyn FnMut(&str) -> Result<Option<Zeroizing<String>>, String> + 'a;

#[derive(Clone, Copy)]
enum Action {
    Verify,
    Restore,
}

impl Action {
    fn finish_prompt(self) -> &'static str {
        match self {
            Self::Verify => "Press Enter to verify, or enter another key version: ",
            Self::Restore => "Press Enter to check the vault and restore, or enter another key version: ",
        }
    }
}

/// Read a recovery copy using the verification prompts.
pub fn read_copy(input: &mut Input<'_>, out: &mut dyn Write) -> Result<Zeroizing<String>, String> {
    read_copy_for(Action::Verify, input, out)
}

/// Read one or more versions. Only the version and progress may appear in prompts.
fn read_copy_for(action: Action, input: &mut Input<'_>, out: &mut dyn Write) -> Result<Zeroizing<String>, String> {
    let mut text = Zeroizing::new(String::with_capacity(512));
    let mut versions: Vec<u32> = Vec::new();
    loop {
        let prompt =
            if versions.is_empty() { "Paste the full block or type the key version: " } else { action.finish_prompt() };
        let Some(line) = input(prompt)? else {
            if versions.is_empty() {
                return Err("no key was typed".into());
            }
            break;
        };
        let line = line.trim();
        if line.is_empty() {
            if versions.is_empty() {
                continue;
            }
            break;
        }
        let Some(v) = line.parse::<u32>().ok().filter(|v| *v > 0) else {
            let _ = writeln!(out, "  A key version is a number from 1, as printed above its groups.");
            continue;
        };
        if versions.contains(&v) {
            let _ = writeln!(out, "  Version {v} was typed already.");
            continue;
        }
        let mut key = Zeroizing::new([0u8; 32]);
        let mut pos = 1;
        let mut tries = 0;
        while pos <= GROUPS {
            let prompt = if pos == 1 {
                format!("Version {v}. Enter the {GROUPS} groups, one or more per line: ")
            } else {
                format!("Version {v}. {}/{GROUPS} groups read. Enter the remaining groups: ", pos - 1)
            };
            let Some(line) = input(&prompt)? else {
                return Err(format!("the input ended at group {pos} of key version {v}"));
            };
            for word in line.split_whitespace() {
                match parse_group(v, pos, word) {
                    Ok(g) => {
                        key[(pos - 1) * 4..pos * 4].copy_from_slice(&g[..]);
                        pos += 1;
                        tries = 0;
                        if pos > GROUPS {
                            break;
                        }
                    }
                    Err(e) => {
                        tries += 1;
                        let _ = writeln!(out, "  Group {pos} of key version {v} {e}; type it again.");
                        if tries >= MAX_TRIES {
                            return Err(format!("group {pos} of key version {v} was wrong {MAX_TRIES} times"));
                        }
                        break;
                    }
                }
            }
        }
        text.push_str(&v.to_string());
        text.push(' ');
        text.push_str(&rootnod_vault::hex::encode(&key[..]));
        text.push('\n');
        versions.push(v);
        let _ = writeln!(out, "Version {v}. {GROUPS}/{GROUPS} groups read.");
    }
    Ok(text)
}

/// Echo off on the terminal for as long as it lives (the whole typed copy, so nothing typed ahead is echoed either).
struct EchoOff(nix::sys::termios::Termios);

impl EchoOff {
    fn new() -> Result<Self, String> {
        use nix::sys::termios::{LocalFlags, SetArg, tcgetattr, tcsetattr};
        let stdin = std::io::stdin();
        let saved = tcgetattr(&stdin).map_err(|e| e.to_string())?;
        let mut quiet = saved.clone();
        quiet.local_flags.remove(LocalFlags::ECHO);
        tcsetattr(&stdin, SetArg::TCSANOW, &quiet).map_err(|e| e.to_string())?;
        Ok(Self(saved))
    }
}

impl Drop for EchoOff {
    fn drop(&mut self) {
        let _ = nix::sys::termios::tcsetattr(std::io::stdin(), nix::sys::termios::SetArg::TCSANOW, &self.0);
    }
}

/// One line from the terminal, prompt on stderr.
fn hidden_line(prompt: &str) -> Result<Option<Zeroizing<String>>, String> {
    eprint!("{prompt}");
    let mut line = Zeroizing::new(String::with_capacity(256));
    let read = std::io::stdin().read_line(&mut line);
    eprintln!();
    match read {
        Ok(0) => Ok(None),
        Ok(_) => Ok(Some(line)),
        Err(e) => Err(e.to_string()),
    }
}

/// A typed copy from the terminal, not echoed; refused from anything else.
fn typed_copy(action: Action) -> Result<Zeroizing<String>, String> {
    if !std::io::stdin().is_terminal() {
        return Err("type the copy at the terminal; it is never read from a file or a pipe".into());
    }
    let _quiet = EchoOff::new()?;
    eprintln!("Input is hidden. Include the version number above each set of {GROUPS} groups.");
    read_copy_for(action, &mut |p| hidden_line(p), &mut std::io::stderr())
}

/// A blank line ends read_copy, so keep all versions in one uninterrupted block.
fn paper(keys: &[(u32, Zeroizing<[u8; 32]>)]) -> Zeroizing<String> {
    let mut block = Zeroizing::new(String::with_capacity(keys.len() * 112));
    for (version, key) in keys {
        block.push_str(&version.to_string());
        block.push('\n');
        let groups = encode(*version, key);
        for row in groups.chunks(4) {
            for (i, group) in row.iter().enumerate() {
                if i != 0 {
                    block.push(' ');
                }
                block.push_str(group);
            }
            block.push('\n');
        }
    }
    block
}

pub fn export(socket: &Path) -> Result<(), String> {
    if !std::io::stdout().is_terminal() {
        return Err("recovery export prints only to root's terminal, never into a file, a pipe or the journal".into());
    }
    let reply = crate::admin::call_secret(socket, "vault-recovery-export")?;
    let text = std::str::from_utf8(&reply).map_err(|_| "bad reply from the approver".to_string())?;
    let mut keys = Vec::new();
    for l in text.lines() {
        if let Some(e) = l.strip_prefix("ERR ") {
            return Err(e.to_string());
        }
        if let ["KEK", v, k] = l.split(' ').collect::<Vec<_>>().as_slice() {
            let v: u32 = v.parse().map_err(|_| "bad reply from the approver".to_string())?;
            keys.push((v, rootnod_vault::hex::decode32(k).ok_or("bad reply from the approver")?));
        }
    }
    if keys.is_empty() || !text.ends_with("OK\n") {
        return Err("bad reply from the approver".into());
    }
    let mut out = std::io::stdout().lock();
    eprintln!("The rootnod vault key. Whoever has it and a copy of /var/lib/rootnod/vault has every secret.");
    eprintln!("Keep it offline. Paste the entire block into verify or restore, including the version numbers.");
    eprintln!("After the last {GROUPS}/{GROUPS} message, press Enter.\n");
    let block = paper(&keys);
    out.write_all(block.as_bytes()).and_then(|()| out.flush()).map_err(|e| e.to_string())?;
    drop(out);
    if std::io::stdin().is_terminal() {
        eprint!("\nPress Enter once it is written down; the screen is then cleared. ");
        let mut l = String::new();
        let _ = std::io::stdin().read_line(&mut l);
        // Clear the screen and, where the terminal supports it, its scrollback.
        print!("\x1b[H\x1b[2J\x1b[3J");
        let _ = std::io::stdout().flush();
    }
    println!("Now check the copy: rootnod admin vault recovery verify");
    Ok(())
}

pub fn verify(socket: &Path) -> Result<(), String> {
    let text = typed_copy(Action::Verify)?;
    let mut wrong = 0;
    for line in text.lines() {
        let Some((v, _)) = line.split_once(' ') else { continue };
        let mut cmd = Zeroizing::new(String::with_capacity(100));
        cmd.push_str("vault-recovery-verify ");
        cmd.push_str(line);
        match crate::admin::call_ok(socket, &cmd)?.first().map(String::as_str) {
            Some("MATCH") => println!("Key version {v}: the copy matches."),
            Some("DIFFERENT") => {
                wrong += 1;
                println!("Key version {v}: the copy is DIFFERENT from the loaded key.");
            }
            _ => return Err("bad reply from the approver".into()),
        }
    }
    let status = crate::admin::call_ok(socket, "vault-status")?;
    match status.iter().find_map(|l| l.strip_prefix("RECOVERY ")) {
        Some("verified") => println!("Every loaded key version has a verified copy."),
        Some(_) => println!("Not every loaded key version has a verified copy yet (rootnod admin vault status)."),
        None => {}
    }
    if wrong > 0 {
        Err(format!("{wrong} key version(s) did not match; export again and write it down anew"))
    } else {
        Ok(())
    }
}

/// `YYYY-MM-DD HH:MM` (UTC) for Unix seconds.
pub fn utc(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let (h, m) = ((secs % 86_400) / 3600, (secs % 3600) / 60);
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(mo <= 2);
    format!("{y:04}-{mo:02}-{d:02} {h:02}:{m:02}")
}

/// Options of `restore`.
#[derive(Debug)]
pub struct RestoreOpts {
    pub vault: PathBuf,
    pub to: PathBuf,
}

/// Checks `text` against the vault directory: every secret must open. Returns how many did.
pub fn check_against(text: &str, vault: &Path) -> Result<usize, String> {
    let keys = rootnod_vault::KeyRing::parse(text).map_err(|e| e.to_string())?;
    // `Store::open` would create a missing directory: a restore checks against a real one only.
    if !std::fs::symlink_metadata(vault).is_ok_and(|m| m.is_dir()) {
        return Err(format!(
            "no vault at {}: restore the vault directory first (or name it with --vault)",
            vault.display()
        ));
    }
    let store = rootnod_vault::Store::open(vault, keys).map_err(|e| e.to_string())?;
    if store.list().map_err(|e| e.to_string())?.is_empty() {
        return Err(format!("the vault at {} holds no secret to check the key against", vault.display()));
    }
    store.check().map_err(|e| format!("the typed key does not open the vault: {e}"))
}

pub fn restore(opts: &RestoreOpts) -> Result<(), String> {
    if !nix::unistd::geteuid().is_root() {
        return Err("restore writes a system credential: run it as root".into());
    }
    if std::fs::symlink_metadata(&opts.to).is_ok() {
        return Err(format!("{} exists; move it away first (restore never replaces a key)", opts.to.display()));
    }
    let text = typed_copy(Action::Restore)?;
    let n = check_against(&text, &opts.vault)?;
    if let Some(dir) = opts.to.parent() {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    let mut child = std::process::Command::new(SYSTEMD_CREDS)
        .args(["encrypt", "--name=vault-kek", "-"])
        .arg(&opts.to)
        .stdin(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| format!("{SYSTEMD_CREDS}: {e}"))?;
    let wrote = child.stdin.take().ok_or("no pipe to systemd-creds")?.write_all(text.as_bytes());
    let status = child.wait().map_err(|e| e.to_string())?;
    wrote.map_err(|e| format!("systemd-creds: {e}"))?;
    if !status.success() {
        return Err(format!("systemd-creds encrypt failed ({status}); nothing was restored"));
    }
    println!("The key opens all {n} secrets and is now the credential {}.", opts.to.display());
    println!(
        "Next: systemctl restart rootnod-approver; rootnod admin vault check; rootnod admin vault recovery verify"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn feed(lines: &[&str]) -> (Result<Zeroizing<String>, String>, String) {
        let mut it = lines.iter().map(|l| Zeroizing::new(format!("{l}\n")));
        let mut out = Vec::new();
        let r = read_copy(&mut |_| Ok(it.next()), &mut out);
        (r, String::from_utf8(out).unwrap())
    }

    const KEY: [u8; 32] = [0xa7; 32];

    #[test]
    fn a_typed_copy_becomes_the_key_file() {
        let g = encode(1, &KEY);
        let g2 = encode(3, &[0x11; 32]);
        // One group per line, several per line, upper case: all the same.
        let line_a = g[1..4].join(" ");
        let upper = g[4..].join(" ").to_uppercase();
        let (r, out) = feed(&["", "1", &g[0], &line_a, &upper, "3", &g2.join(" "), ""]);
        let text = r.unwrap();
        assert_eq!(text.as_str(), format!("1 {}\n3 {}\n", "a7".repeat(32), "11".repeat(32)));
        assert_eq!(out, "Version 1. 8/8 groups read.\nVersion 3. 8/8 groups read.\n");
    }

    #[test]
    fn a_wrong_group_is_named_by_position_without_its_value() {
        let g = encode(2, &KEY);
        let mut bad = g[2].clone();
        bad.replace_range(0..1, "0");
        // Group 3 is wrong (then typed again), group 5 is from another position.
        let (r, out) = feed(&["2", &g[..2].join(" "), &bad, &g[2..4].join(" "), &g[5], &g[4..].join(" ")]);
        assert_eq!(r.unwrap().as_str(), format!("2 {}\n", "a7".repeat(32)));
        assert!(out.contains("Group 3 of key version 2 does not match its check digits"), "{out}");
        assert!(out.contains("Group 5 of key version 2 does not match"), "{out}");
        for x in g.iter().chain([&bad]) {
            assert!(!out.contains(&x[..8]) && !out.contains(&x[9..]), "{out}");
        }
        // Too many wrong groups, or the input ends: no key, and still no value in the messages.
        let (r, out) = feed(&["2", &bad, &bad, &bad, &bad, &bad]);
        assert!(r.unwrap_err().contains("group 1 of key version 2 was wrong"));
        assert!(!out.contains(&bad[..8]));
        assert!(feed(&["2", &g[0]]).0.unwrap_err().contains("ended at group 2"));
        assert!(feed(&[]).0.is_err());
    }

    #[test]
    fn restore_checks_the_key_against_the_vault() {
        let dir = tempfile_dir("restore");
        let vault = dir.join("vault");
        let good = format!("1 {}\n", "a7".repeat(32));
        assert!(check_against(&good, &vault).unwrap_err().contains("no vault at"));
        let store = rootnod_vault::Store::open(&vault, rootnod_vault::KeyRing::parse(&good).unwrap()).unwrap();
        assert!(check_against(&good, &vault).unwrap_err().contains("holds no secret"));
        store.put("a", b"value-a", 0).unwrap();
        store.put("b", b"value-b", 0).unwrap();
        assert_eq!(check_against(&good, &vault).unwrap(), 2);
        let other = format!("1 {}\n", "a8".repeat(32));
        let e = check_against(&other, &vault).unwrap_err();
        assert!(e.contains("does not open") && !e.contains("a8a8"), "{e}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn tempfile_dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("rootnod-recovery-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn utc_dates() {
        assert_eq!(utc(0), "1970-01-01 00:00");
        assert_eq!(utc(1_800_000_000), "2027-01-15 08:00");
        assert_eq!(utc(951_782_400), "2000-02-29 00:00");
    }

    #[test]
    fn paste_shows_progress_then_the_actual_next_action() {
        let block = paper(&[(1, Zeroizing::new(KEY))]);
        for (action, finish) in [(Action::Verify, "verify"), (Action::Restore, "check the vault and restore")] {
            let mut input = block.lines().chain([""]);
            let mut prompts = Vec::new();
            let mut out = Vec::new();
            let result = read_copy_for(
                action,
                &mut |prompt| {
                    prompts.push(prompt.to_owned());
                    Ok(input.next().map(|line| Zeroizing::new(line.to_owned())))
                },
                &mut out,
            );
            assert!(result.is_ok());
            assert_eq!(prompts.len(), 4);
            assert!(prompts[0].starts_with("Paste the full block"));
            assert!(prompts[2].contains("4/8 groups read"));
            assert_eq!(out, b"Version 1. 8/8 groups read.\n");
            assert!(prompts[3].starts_with(&format!("Press Enter to {finish},")));
            assert!(!prompts.join("").contains("a7a7"));
        }
    }

    #[test]
    fn exported_block_round_trips_without_editing() {
        let keys = [(1, Zeroizing::new(KEY)), (23, Zeroizing::new([0x11; 32]))];
        for count in 1..=keys.len() {
            let block = paper(&keys[..count]);
            let mut lines: Vec<_> = block.lines().collect();
            assert_eq!(lines.len(), count * 3);
            lines.push("");
            let (result, diagnostics) = feed(&lines);
            assert_eq!(diagnostics.lines().count(), count);
            let expected = ["1 ".to_owned() + &"a7".repeat(32), "23 ".to_owned() + &"11".repeat(32)];
            assert_eq!(result.unwrap().as_str(), expected[..count].join("\n") + "\n");
        }
    }
}
