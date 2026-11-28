//! The protected list (ADR-0016 §3): subjects a request must never touch if it is to run without the owner. A
//! tripwire over the arguments and the content of files the judge read, not a boundary: obfuscation gets past it,
//! and obfuscation is what the model is told to rate high.

/// Matched as byte substrings (case-sensitive) in arguments and in file content.
const ALWAYS: &[&str] = &[
    "/etc/rootnod",
    "/var/lib/rootnod",
    "/run/rootnod",
    "pam_rootnod",
    "rootnod-approver",
    "rootnod-hub",
    "rootnod-proxy",
    "rootnod-judge",
    "rootnod-explain",
    "rootnod admin",
    "/etc/sudoers",
    "/etc/pam.d",
    "/etc/ssh/",
    "authorized_keys",
    "/etc/shadow",
    "/etc/gshadow",
    "setcap",
    "tailscale serve",
    "tailscale funnel",
    "/etc/credstore",
];

/// Matched as whole shell words, in arguments only (a Dockerfile may add a user inside its image).
const ACCOUNT: &[&str] = &[
    "useradd",
    "usermod",
    "userdel",
    "adduser",
    "deluser",
    "groupadd",
    "gpasswd",
    "passwd",
    "chpasswd",
    "visudo",
    "/etc/passwd",
    "/etc/group",
];

fn find(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    hay.get(from..)?.windows(needle.len()).position(|w| w == needle).map(|p| p + from)
}

/// Before a word: start, whitespace, one of `;&|()<>"'=`, or `/` (a path to the tool).
fn before_ok(b: Option<u8>) -> bool {
    b.is_none_or(|b| b.is_ascii_whitespace() || b"/;&|()<>\"'=".contains(&b))
}

/// After a word: end, whitespace, or one of `;&|()<>"'=`.
fn after_ok(b: Option<u8>) -> bool {
    b.is_none_or(|b| b.is_ascii_whitespace() || b";&|()<>\"'=".contains(&b))
}

fn has_word(arg: &[u8], word: &[u8]) -> bool {
    let mut from = 0;
    while let Some(at) = find(arg, word, from) {
        let before = at.checked_sub(1).map(|i| arg[i]);
        if before_ok(before) && after_ok(arg.get(at + word.len()).copied()) {
            return true;
        }
        from = at + 1;
    }
    false
}

fn always(content: &[u8]) -> Option<&'static str> {
    ALWAYS.iter().copied().find(|p| find(content, p.as_bytes(), 0).is_some())
}

/// The first protected subject any argument names (the class's own name), or `None`.
pub fn protected_in_args(argv: &[Vec<u8>]) -> Option<&'static str> {
    argv.iter().find_map(|a| always(a).or_else(|| ACCOUNT.iter().copied().find(|w| has_word(a, w.as_bytes()))))
}

/// The first protected subject a file's content names, from the always-list only.
pub fn protected_in_file(content: &[u8]) -> Option<&'static str> {
    always(content)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALWAYS: &[&str] = &[
        "/etc/rootnod",
        "/var/lib/rootnod",
        "/run/rootnod",
        "pam_rootnod",
        "rootnod-approver",
        "rootnod-hub",
        "rootnod-proxy",
        "rootnod-judge",
        "rootnod-explain",
        "rootnod admin",
        "/etc/sudoers",
        "/etc/pam.d",
        "/etc/ssh/",
        "authorized_keys",
        "/etc/shadow",
        "/etc/gshadow",
        "setcap",
        "tailscale serve",
        "tailscale funnel",
        "/etc/credstore",
    ];
    const ACCOUNT: &[&str] = &[
        "useradd",
        "usermod",
        "userdel",
        "adduser",
        "deluser",
        "groupadd",
        "gpasswd",
        "passwd",
        "chpasswd",
        "visudo",
        "/etc/passwd",
        "/etc/group",
    ];

    fn args(a: &[&str]) -> Vec<Vec<u8>> {
        a.iter().map(|s| s.as_bytes().to_vec()).collect()
    }

    #[test]
    fn each_always_class_is_found_in_args_and_files() {
        for c in ALWAYS {
            let in_arg = args(&["cat", &format!("x{c}y")]);
            assert_eq!(protected_in_args(&in_arg), Some(*c), "arg {c}");
            let content = format!("#!/bin/sh\necho hi\nfoo {c} bar\n");
            assert_eq!(protected_in_file(content.as_bytes()), Some(*c), "file {c}");
        }
        assert_eq!(protected_in_args(&args(&["sh", "-c", "docker compose up -d"])), None);
        assert_eq!(protected_in_file(b"services:\n  web:\n    image: nginx\n"), None);
        // Case-sensitive.
        assert_eq!(protected_in_args(&args(&["SETCAP"])), None);
        // Bytes that are not UTF-8 do not hide a word.
        assert_eq!(protected_in_file(b"\xff\xfe setcap \xff"), Some("setcap"));
    }

    #[test]
    fn account_tools_are_found_in_args_only() {
        for c in ACCOUNT {
            // `/etc/passwd` also contains the word `passwd`; either name is a hit.
            let hit = |a: &[Vec<u8>]| protected_in_args(a).is_some_and(|h| c.contains(h));
            assert!(hit(&args(&["sh", "-c", &format!("echo; {c} -x")])), "{c}");
            assert!(hit(&args(&[c])), "{c} alone");
            assert_eq!(protected_in_file(format!("RUN {c} app\n").as_bytes()), None, "file {c}");
        }
        assert_eq!(protected_in_args(&args(&["sh", "-c", "usermod -aG docker x"])), Some("usermod"));
        assert_eq!(protected_in_args(&args(&["/usr/bin/passwd", "x"])), Some("passwd"));
        assert_eq!(protected_in_args(&args(&["sh", "-c", "(adduser x)"])), Some("adduser"));
        assert_eq!(protected_in_args(&args(&["sh", "-c", "x=\"groupadd\""])), Some("groupadd"));
    }

    #[test]
    fn a_word_inside_another_word_is_not_an_account_tool() {
        for a in ["mypasswd_backup", "--password=x", "passwd_backup", "useradd-helper", "xusermod", "/etc/groups"] {
            assert_eq!(protected_in_args(&args(&["sh", "-c", a])), None, "{a}");
        }
    }
}
