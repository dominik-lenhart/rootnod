//! Parses a sudo-rs command line the way sudo-rs 0.2.13 does (`SudoArg::normalize_arguments` in
//! `src/sudo/cli/mod.rs`), but only to classify it: is it a plain `sudo [-u root] [--] <command>`, and what is the
//! command? Anything this parser does not understand is [`Invocation::Unparsed`], which policy never allows.

/// Short options that take a value (sudo-rs `TAKES_ARGUMENT_SHORT`).
const SHORT_WITH_VALUE: &[u8] = b"DghpRUu";
/// Long options that take a value (sudo-rs `TAKES_ARGUMENT`).
const LONG_WITH_VALUE: &[&str] = &["chdir", "group", "host", "chroot", "other-user", "user", "prompt"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Invocation {
    /// sudo runs `command`. `plain` is true only when there were no options other than `-u root` and `--`, no
    /// environment assignments, and neither argv[0] nor the command is sudoedit.
    Run { plain: bool, target_root: bool, target_user: Vec<u8>, command: Vec<Vec<u8>> },
    /// No command (`-v`, `-l`, `-k`, `-i` without a command, ...), or a form this parser does not model.
    Unparsed,
}

impl Invocation {
    pub fn command(&self) -> Option<&[Vec<u8>]> {
        match self {
            Invocation::Run { command, .. } => Some(command),
            Invocation::Unparsed => None,
        }
    }
}

enum Item {
    Flag,
    Value(String, Vec<u8>),
    Env,
}

fn is_root(user: &[u8]) -> bool {
    user == b"root" || user == b"#0"
}

fn basename(p: &[u8]) -> &[u8] {
    p.rsplit(|&b| b == b'/').next().unwrap_or(p)
}

fn is_sudoedit(p: &[u8]) -> bool {
    !p.ends_with(b"/") && (p.ends_with(b"sudoedit") || p.ends_with(b"sudoedit-rs"))
}

/// Classifies `argv` (the full `/proc/<pid>/cmdline` of the sudo process, argv[0] included).
pub fn parse(argv: &[Vec<u8>]) -> Invocation {
    let Some((argv0, rest)) = argv.split_first() else { return Invocation::Unparsed };
    if basename(argv0) != b"sudo" {
        // sudoedit, or something else entirely.
        return Invocation::Unparsed;
    }
    let mut items = Vec::new();
    let mut it = rest.iter();
    let mut command: Option<Vec<Vec<u8>>> = None;
    while let Some(arg) = it.next() {
        if arg == b"--" {
            command = Some(it.by_ref().cloned().collect());
            break;
        } else if let Some(long) = arg.strip_prefix(b"--") {
            let Ok(long) = std::str::from_utf8(long) else { return Invocation::Unparsed };
            if let Some((key, value)) = long.split_once('=') {
                if !LONG_WITH_VALUE.contains(&key) && key != "preserve-env" {
                    return Invocation::Unparsed;
                }
                items.push(Item::Value(format!("--{key}"), value.as_bytes().to_vec()));
            } else if LONG_WITH_VALUE.contains(&long) {
                let Some(v) = it.next() else { return Invocation::Unparsed };
                items.push(Item::Value(format!("--{long}"), v.clone()));
            } else {
                items.push(Item::Flag);
            }
        } else if let Some(short) = arg.strip_prefix(b"-") {
            if std::str::from_utf8(short).is_err() {
                return Invocation::Unparsed;
            }
            let mut i = 0;
            while i < short.len() {
                let c = short[i];
                if !c.is_ascii() {
                    return Invocation::Unparsed;
                }
                if SHORT_WITH_VALUE.contains(&c) {
                    let rest = &short[i + 1..];
                    if rest.first() == Some(&b'=') {
                        return Invocation::Unparsed;
                    }
                    if !rest.is_empty() {
                        items.push(Item::Value(format!("-{}", c as char), rest.to_vec()));
                    } else if let Some(v) = it.next() {
                        items.push(Item::Value(format!("-{}", c as char), v.clone()));
                    } else {
                        // `-h` alone is help; any other value option without a value is an error in sudo-rs.
                        return Invocation::Unparsed;
                    }
                    break;
                }
                items.push(Item::Flag);
                i += 1;
            }
        } else if arg.contains(&b'=') {
            // sudo-rs takes `NAME=value` before the command as an environment assignment (or rejects it).
            items.push(Item::Env);
        } else {
            let mut cmd = vec![arg.clone()];
            cmd.extend(it.by_ref().cloned());
            command = Some(cmd);
            break;
        }
    }
    let Some(command) = command.filter(|c| !c.is_empty()) else { return Invocation::Unparsed };
    let mut plain = !is_sudoedit(&command[0]);
    let mut target_root = true;
    let mut target_user = b"root".to_vec();
    for item in &items {
        match item {
            Item::Value(opt, user) if opt == "-u" || opt == "--user" => {
                target_user = user.clone();
                if !is_root(user) {
                    plain = false;
                    target_root = false;
                }
            }
            Item::Flag | Item::Value(..) | Item::Env => plain = false,
        }
    }
    Invocation::Run { plain, target_root, target_user, command }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    fn p(s: &str) -> Invocation {
        parse(&s.split(' ').map(|a| a.as_bytes().to_vec()).collect::<Vec<_>>())
    }
    /// Classification only: plain, target_root and command (the target user is tested separately).
    fn pc(s: &str) -> Invocation {
        match p(s) {
            Invocation::Run { plain, target_root, command, .. } => {
                Invocation::Run { plain, target_root, target_user: b"root".to_vec(), command }
            }
            Invocation::Unparsed => Invocation::Unparsed,
        }
    }
    fn cmd(s: &str) -> Vec<Vec<u8>> {
        s.split(' ').map(|a| a.as_bytes().to_vec()).collect()
    }
    fn run(plain: bool, target_root: bool, c: &str) -> Invocation {
        Invocation::Run { plain, target_root, target_user: b"root".to_vec(), command: cmd(c) }
    }
    fn user(i: Invocation) -> Vec<u8> {
        match i {
            Invocation::Run { target_user, .. } => target_user,
            Invocation::Unparsed => panic!("unparsed"),
        }
    }

    #[test]
    fn plain_forms() {
        assert_eq!(pc("sudo systemctl status nginx"), run(true, true, "systemctl status nginx"));
        assert_eq!(pc("/usr/bin/sudo id"), run(true, true, "id"));
        assert_eq!(pc("sudo -u root id"), run(true, true, "id"));
        assert_eq!(pc("sudo -uroot id"), run(true, true, "id"));
        assert_eq!(pc("sudo --user=root id"), run(true, true, "id"));
        assert_eq!(pc("sudo --user root id"), run(true, true, "id"));
        assert_eq!(pc("sudo -u #0 id"), run(true, true, "id"));
        assert_eq!(pc("sudo -- id -u"), run(true, true, "id -u"));
        // Options after the command belong to the command.
        assert_eq!(pc("sudo ls -la /root"), run(true, true, "ls -la /root"));
    }

    #[test]
    fn target_user_is_reported() {
        assert_eq!(user(p("sudo -u nobody id")), b"nobody");
        assert_eq!(user(p("sudo -unobody id")), b"nobody");
        assert_eq!(user(p("sudo --user=root -u nobody id")), b"nobody");
        assert_eq!(user(p("sudo -u #0 id")), b"#0");
        assert_eq!(user(p("sudo id")), b"root");
    }

    #[test]
    fn option_bearing_forms() {
        assert_eq!(pc("sudo -u nobody id"), run(false, false, "id"));
        assert_eq!(pc("sudo -E id"), run(false, true, "id"));
        assert_eq!(pc("sudo --preserve-env id"), run(false, true, "id"));
        assert_eq!(pc("sudo --preserve-env=PATH id"), run(false, true, "id"));
        assert_eq!(pc("sudo -s id"), run(false, true, "id"));
        assert_eq!(pc("sudo -i id"), run(false, true, "id"));
        assert_eq!(pc("sudo -iu root id"), run(false, true, "id"));
        assert_eq!(pc("sudo -n id"), run(false, true, "id"));
        assert_eq!(pc("sudo -D /tmp id"), run(false, true, "id"));
        assert_eq!(pc("sudo -g root id"), run(false, true, "id"));
        assert_eq!(pc("sudo -R /mnt id"), run(false, true, "id"));
        assert_eq!(pc("sudo --chroot=/mnt id"), run(false, true, "id"));
        assert_eq!(pc("sudo -b id"), run(false, true, "id"));
        assert_eq!(pc("sudo PATH=/tmp id"), run(false, true, "id"));
        assert_eq!(pc("sudo =x id"), run(false, true, "id"));
        assert_eq!(pc("sudo -u root -u nobody id"), run(false, false, "id"));
        assert_eq!(pc("sudo sudoedit /etc/shadow"), run(false, true, "sudoedit /etc/shadow"));
        assert_eq!(pc("sudo /usr/bin/sudoedit-rs x"), run(false, true, "/usr/bin/sudoedit-rs x"));
    }

    #[test]
    fn no_command_or_unknown() {
        for s in [
            "sudo",
            "sudo -v",
            "sudo -l",
            "sudo -k",
            "sudo -i",
            "sudo -s",
            "sudo --",
            "sudo -u",
            "sudo -u=root id",
            "sudoedit /etc/shadow",
            "su id",
            "sudo --bogus=1 id",
        ] {
            assert_eq!(p(s), Invocation::Unparsed, "{s}");
        }
        assert_eq!(parse(&[]), Invocation::Unparsed);
        assert_eq!(parse(&[b"sudo".to_vec(), b"-\xff".to_vec(), b"id".to_vec()]), Invocation::Unparsed);
    }
}
