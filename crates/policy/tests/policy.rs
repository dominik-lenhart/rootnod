//! P1-04 acceptance: no option-bearing argv matches `allow`, and a malformed or unsafe policy never allows.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use proptest::prelude::*;
use rootnod_policy::*;

const SHIPPED: &str = include_str!("../../../deploy/etc/policy.toml");

fn argv(s: &str) -> Vec<Vec<u8>> {
    s.split(' ').map(|a| a.as_bytes().to_vec()).collect()
}

/// A policy that allows everything it can: every command name the tests use, with any arguments.
fn permissive() -> Policy {
    let mut text = String::from("version = 1\ndefault = \"ask\"\n");
    for (i, c) in ["id", "ls", "systemctl", "sh", "bash", "sudoedit", "sudo", "env", "-u", "root"].iter().enumerate() {
        text.push_str(&format!("[[rule]]\nid = \"r{i}\"\nverdict = \"allow\"\ncommand = [\"{c}\", \"**\"]\n"));
    }
    Policy::parse(&text).unwrap()
}

/// sudo options and pre-command tokens that must disqualify `allow`. Each entry is one or two argv tokens.
const BAD: &[&[&str]] = &[
    &["-E"],
    &["--preserve-env"],
    &["--preserve-env=PATH"],
    &["-s"],
    &["--shell"],
    &["-i"],
    &["--login"],
    &["-n"],
    &["-S"],
    &["-A"],
    &["-B"],
    &["-b"],
    &["-H"],
    &["-P"],
    &["-k"],
    &["-K"],
    &["-V"],
    &["-e"],
    &["-u", "nobody"],
    &["-unobody"],
    &["--user=nobody"],
    &["--user", "nobody"],
    &["-u", "#1000"],
    &["-g", "root"],
    &["-groot"],
    &["--group=root"],
    &["-D", "/tmp"],
    &["--chdir=/tmp"],
    &["-R", "/mnt"],
    &["--chroot=/mnt"],
    &["-p", "x"],
    &["-U", "root"],
    &["-h", "host"],
    &["--host=x"],
    &["-C", "3"],
    &["-T", "1"],
    &["PATH=/tmp"],
    &["LD_PRELOAD=/tmp/x.so"],
    &["=x"],
    &["-Eu", "root"],
    &["-iuroot"],
    &["-r", "role"],
    &["-t", "type"],
    &["--bogus"],
    &["-x"],
    &["-Z"],
];
/// Tokens that keep an invocation plain.
const OK: &[&[&str]] = &[&["-u", "root"], &["-uroot"], &["--user=root"], &["--user", "root"], &["-u", "#0"]];

fn tokens(groups: &[&[&str]]) -> Vec<Vec<u8>> {
    groups.iter().flat_map(|g| g.iter().map(|t| t.as_bytes().to_vec())).collect()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4000))]

    /// Any invocation with at least one disqualifying token before the command never gets `allow`, whatever the
    /// policy allows and however the tokens are mixed with harmless ones.
    #[test]
    fn option_bearing_never_allowed(
        ok_before in proptest::collection::vec(0..OK.len(), 0..3),
        bad in proptest::collection::vec(0..BAD.len(), 1..4),
        ok_after in proptest::collection::vec(0..OK.len(), 0..3),
        dashdash in any::<bool>(),
        cmd in prop::sample::select(vec!["id", "ls -la", "systemctl status nginx", "sh -c id", "sudoedit /etc/x"]),
    ) {
        let mut groups: Vec<&[&str]> = ok_before.iter().map(|&i| OK[i]).collect();
        groups.extend(bad.iter().map(|&i| BAD[i]));
        groups.extend(ok_after.iter().map(|&i| OK[i]));
        let mut a = vec![b"sudo".to_vec()];
        a.extend(tokens(&groups));
        if dashdash {
            a.push(b"--".to_vec());
        }
        a.extend(argv(cmd));
        prop_assert_ne!(permissive().evaluate_sudo(&a).verdict, Verdict::Allow, "{:?}", String::from_utf8_lossy(&a.concat()));
    }

    /// The same commands with only harmless tokens are allowed (so the property above is not vacuous).
    #[test]
    fn plain_is_allowed(ok in proptest::collection::vec(0..OK.len(), 0..3), dashdash in any::<bool>()) {
        let mut a = vec![b"sudo".to_vec()];
        a.extend(tokens(&ok.iter().map(|&i| OK[i]).collect::<Vec<_>>()));
        if dashdash {
            a.push(b"--".to_vec());
        }
        a.extend(argv("id nobody"));
        prop_assert_eq!(permissive().evaluate_sudo(&a).verdict, Verdict::Allow);
    }

    /// Arbitrary argv: `allow` implies the parser saw a plain root invocation.
    #[test]
    fn allow_implies_plain(raw in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..6), 0..8)) {
        let mut a = vec![b"sudo".to_vec()];
        a.extend(raw);
        if permissive().evaluate_sudo(&a).verdict == Verdict::Allow {
            let plain = matches!(parse_sudo(&a), Invocation::Run { plain: true, target_root: true, .. });
            prop_assert!(plain);
        }
    }

    /// Arbitrary text either fails to parse or yields a policy whose default is not allow; the fallback never allows.
    #[test]
    fn arbitrary_policy_text(text in ".{0,200}", raw in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..6), 0..6)) {
        if let Ok(p) = Policy::parse(&text) {
            prop_assert_ne!(p.default, Verdict::Allow);
        }
        let mut a = vec![b"sudo".to_vec()];
        a.extend(raw);
        prop_assert_ne!(Policy::fallback().evaluate_sudo(&a).verdict, Verdict::Allow);
    }
}

#[test]
fn precedence_deny_over_ask_over_allow() {
    let p = Policy::parse(
        r#"
version = 1
default = "ask"
[[rule]]
id = "status"
verdict = "allow"
command = ["systemctl", "status", "**"]
[[rule]]
id = "all-stop"
verdict = "ask"
command = ["systemctl", "stop", "**"]
[[rule]]
id = "no-ssh-stop"
verdict = "deny"
command = ["systemctl", "stop", "ssh"]
"#,
    )
    .unwrap();
    let v = |s: &str| p.evaluate_sudo(&argv(s));
    assert_eq!(
        v("sudo systemctl status x"),
        Outcome { verdict: Verdict::Allow, rule_id: "status".into(), rule_grantable: false }
    );
    assert_eq!(
        v("sudo systemctl stop x"),
        Outcome { verdict: Verdict::Ask, rule_id: "all-stop".into(), rule_grantable: true }
    );
    assert_eq!(
        v("sudo systemctl stop ssh"),
        Outcome { verdict: Verdict::Deny, rule_id: "no-ssh-stop".into(), rule_grantable: false }
    );
    // Deny still applies to an option-bearing invocation, and to the command by path.
    assert_eq!(v("sudo -E systemctl stop ssh").verdict, Verdict::Deny);
    assert_eq!(v("sudo /usr/bin/systemctl stop ssh").verdict, Verdict::Deny);
    // Dodging the deny by respelling lands on ask, never allow.
    assert_eq!(v("sudo systemctl stop ssh.service").verdict, Verdict::Ask);
    assert_eq!(v("sudo systemctl --no-block stop ssh").verdict, Verdict::Ask);
    // An allow-matching command with a sudo option goes to the default.
    assert_eq!(
        v("sudo -E systemctl status x"),
        Outcome { verdict: Verdict::Ask, rule_id: "default".into(), rule_grantable: false }
    );
    // A command option where the allow rule has a wildcard is not allowed (e.g. systemctl -H user@host).
    assert_eq!(v("sudo systemctl status -H root@elsewhere").verdict, Verdict::Ask);
    assert_eq!(v("sudo -v").verdict, Verdict::Ask);
    // A rule grant may cover an ask only where the rule would have matched as an allow rule.
    let g = |s: &str| {
        let o = v(s);
        assert_eq!((o.verdict, o.rule_id.as_str()), (Verdict::Ask, "all-stop"), "{s}");
        o.rule_grantable
    };
    assert!(g("sudo systemctl stop x"));
    assert!(g("sudo -u root -- systemctl stop x"));
    assert!(!g("sudo systemctl stop --force x"), "option under a wildcard");
    assert!(!g("sudo -E systemctl stop x"), "sudo option");
    assert!(!g("sudo -u bob systemctl stop x"), "other target user");
    assert!(!g("sudo /tmp/evil/systemctl stop x"), "basename fallback");
}

/// ask/deny wildcards match options too, so restrictive rules over-match rather than under-match.
#[test]
fn restrictive_wildcards_match_options() {
    let p = Policy::parse(
        "version = 1\ndefault = \"ask\"\n[[rule]]\nid = \"no-rm\"\nverdict = \"deny\"\ncommand = [\"rm\", \"**\"]\n[[rule]]\nid = \"no-kill\"\nverdict = \"deny\"\ncommand = [\"kill\", \"*\", \"1\"]\n",
    )
    .unwrap();
    let v = |s: &str| p.evaluate_sudo(&argv(s)).verdict;
    assert_eq!(v("sudo rm -rf /"), Verdict::Deny);
    assert_eq!(v("sudo /bin/rm --no-preserve-root -rf /"), Verdict::Deny);
    assert_eq!(v("sudo kill -9 1"), Verdict::Deny);
    // An allow rule cannot sit next to a deny rule whose wildcard reaches an allow-side option literal.
    assert!(
        Policy::parse(
            "version = 1\ndefault = \"ask\"\n[[rule]]\nid = \"a\"\nverdict = \"allow\"\ncommand = [\"x\", \"--dry-run\"]\n[[rule]]\nid = \"b\"\nverdict = \"deny\"\ncommand = [\"x\", \"*\"]\n"
        )
        .is_err()
    );
}

#[test]
fn allow_overlapping_ask_or_deny_is_rejected() {
    let rules = |allow: &str, other: &str, verdict: &str| {
        format!(
            "version = 1\ndefault = \"ask\"\n[[rule]]\nid = \"a\"\nverdict = \"allow\"\ncommand = {allow}\n[[rule]]\nid = \"b\"\nverdict = \"{verdict}\"\ncommand = {other}\n"
        )
    };
    let overlapping = [
        (r#"["systemctl", "**"]"#, r#"["systemctl", "stop", "ssh"]"#),
        (r#"["systemctl", "*", "*"]"#, r#"["systemctl", "stop", "ssh"]"#),
        (r#"["systemctl", "stop", "ssh"]"#, r#"["/usr/bin/systemctl", "stop", "**"]"#),
        (r#"["x", "a"]"#, r#"["x", "*"]"#),
        (r#"["x", "**"]"#, r#"["x"]"#),
    ];
    for (a, b) in overlapping {
        for verdict in ["ask", "deny"] {
            assert!(Policy::parse(&rules(a, b, verdict)).is_err(), "{a} vs {b} ({verdict})");
        }
    }
    let disjoint = [
        (r#"["systemctl", "status", "**"]"#, r#"["systemctl", "stop", "**"]"#),
        (r#"["x", "a"]"#, r#"["x", "b"]"#),
        (r#"["x", "*"]"#, r#"["x", "--flush"]"#),
        (r#"["x"]"#, r#"["y", "**"]"#),
    ];
    for (a, b) in disjoint {
        assert!(Policy::parse(&rules(a, b, "deny")).is_ok(), "{a} vs {b}");
    }
}

/// Wildcards never swallow an option, which closes optional-value tricks like journalctl `-n --flush`.
#[test]
fn wildcards_never_match_options() {
    let p = Policy::parse(SHIPPED).unwrap();
    let v = |s: &str| p.evaluate_sudo(&argv(s)).verdict;
    for s in [
        "sudo journalctl -u x -n --flush",
        "sudo journalctl -u x -n --vacuum-size=1",
        "sudo journalctl -u --rotate",
        "sudo journalctl -u x -n -1 --no-pager",
        "sudo systemctl status -H root@elsewhere",
        "sudo systemctl status --root=/mnt",
        "sudo systemctl show x --host=y",
        "sudo docker logs -f x",
    ] {
        assert_eq!(v(s), Verdict::Ask, "{s}");
    }
    assert_eq!(v("sudo journalctl -u nginx -n 100 --no-pager"), Verdict::Allow);
    assert_eq!(v("sudo systemctl status nginx --no-pager"), Verdict::Allow);
}

#[test]
fn patterns() {
    let p = Policy::parse(
        "version = 1\ndefault = \"deny\"\n[[rule]]\nid = \"a\"\nverdict = \"allow\"\ncommand = [\"journalctl\", \"-u\", \"*\"]\n",
    )
    .unwrap();
    let v = |s: &str| p.evaluate_sudo(&argv(s)).verdict;
    assert_eq!(v("sudo journalctl -u nginx"), Verdict::Allow);
    assert_eq!(v("sudo journalctl -u"), Verdict::Deny);
    assert_eq!(v("sudo journalctl -u nginx -f"), Verdict::Deny);
    assert_eq!(v("sudo journalctl --vacuum-size=1"), Verdict::Deny);
    // The command name is matched as typed: a path or a local file is a different command.
    assert_eq!(v("sudo ./journalctl -u nginx"), Verdict::Deny);
    assert_eq!(v("sudo /tmp/journalctl -u nginx"), Verdict::Deny);
}

#[test]
fn shipped_policy_is_valid_and_conservative() {
    let p = Policy::parse(SHIPPED).unwrap();
    assert_eq!(p.default, Verdict::Ask);
    let v = |s: &str| p.evaluate_sudo(&argv(s)).verdict;
    assert_eq!(v("sudo systemctl status nginx"), Verdict::Allow);
    assert_eq!(v("sudo journalctl -u nginx -n 100"), Verdict::Allow);
    for s in [
        "sudo systemctl restart nginx",
        "sudo systemctl stop ssh",
        "sudo journalctl --vacuum-size=1M",
        "sudo journalctl --rotate",
        "sudo sh -c id",
        "sudo bash",
        "sudo cat /etc/shadow",
        "sudo tee /etc/sudoers",
        "sudo -s systemctl status x",
        "sudo docker run -v /:/host alpine",
        "sudo iptables -F",
        "sudo apt install x",
    ] {
        assert_eq!(v(s), Verdict::Ask, "{s}");
    }
}

#[test]
fn invalid_policies_are_rejected() {
    let cases = [
        ("", "missing fields"),
        ("version = 1\ndefault = \"allow\"\n", "default allow"),
        ("version = 2\ndefault = \"ask\"\n", "unknown version"),
        ("version = 1\ndefault = \"ask\"\nextra = 1\n", "unknown field"),
        ("version = 1\ndefault = \"maybe\"\n", "unknown verdict"),
        ("version = 1\ndefault = \"ask\"\n[[rule]]\nid = \"a\"\nverdict = \"allow\"\ncommand = []\n", "empty command"),
        (
            "version = 1\ndefault = \"ask\"\n[[rule]]\nid = \"a\"\nverdict = \"allow\"\ncommand = [\"*\"]\n",
            "wildcard name",
        ),
        (
            "version = 1\ndefault = \"ask\"\n[[rule]]\nid = \"a\"\nverdict = \"allow\"\ncommand = [\"**\"]\n",
            "rest name",
        ),
        (
            "version = 1\ndefault = \"ask\"\n[[rule]]\nid = \"a\"\nverdict = \"allow\"\ncommand = [\"x\", \"**\", \"y\"]\n",
            "rest not last",
        ),
        ("version = 1\ndefault = \"ask\"\n[[rule]]\nid = \"A b\"\nverdict = \"allow\"\ncommand = [\"x\"]\n", "bad id"),
        (
            "version = 1\ndefault = \"ask\"\n[[rule]]\nid = \"default\"\nverdict = \"allow\"\ncommand = [\"x\"]\n",
            "reserved id",
        ),
        (
            "version = 1\ndefault = \"ask\"\n[[rule]]\nid = \"a\"\nverdict = \"allow\"\ncommand = [\"x\"]\n[[rule]]\nid = \"a\"\nverdict = \"deny\"\ncommand = [\"y\"]\n",
            "duplicate id",
        ),
        (
            "version = 1\ndefault = \"ask\"\n[[rule]]\nid = \"a\"\nverdict = \"allow\"\ncommand = [\"x\"]\nunknown = true\n",
            "unknown rule field",
        ),
    ];
    for (text, why) in cases {
        assert!(Policy::parse(text).is_err(), "{why}");
    }
}

// ---------- file safety ----------

struct Tmp(PathBuf);
impl Tmp {
    fn new(name: &str) -> Self {
        // Under the target dir: /tmp is world-writable (sticky), which the loader rightly refuses as a parent.
        let base = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("policy-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
        Tmp(base)
    }
    fn write(&self, name: &str, text: &str, mode: u32) -> PathBuf {
        let p = self.0.join(name);
        std::fs::write(&p, text).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        p
    }
}
impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o700));
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn me() -> u32 {
    std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(env!("CARGO_TARGET_TMPDIR")).unwrap())
}

/// Every ancestor of the target tmp dir must itself be safe for the positive case; on a normal checkout it is.
fn ancestors_safe() -> bool {
    Path::new(env!("CARGO_TARGET_TMPDIR")).ancestors().all(|d| {
        std::fs::symlink_metadata(d)
            .map(|m| m.is_dir() && std::os::unix::fs::PermissionsExt::mode(&m.permissions()) & 0o022 == 0)
            .unwrap_or(false)
    })
}

#[test]
fn load_checks_file_safety() {
    let t = Tmp::new("safety");
    let good = t.write("policy.toml", SHIPPED, 0o600);
    // Shared dev hosts often have group-writable parents, which the loader rightly refuses; CI and the container
    // set ROOTNOD_REQUIRE_SAFE_LOAD so the positive case cannot be skipped there.
    if std::env::var_os("ROOTNOD_REQUIRE_SAFE_LOAD").is_some() {
        assert!(ancestors_safe(), "parents of CARGO_TARGET_TMPDIR are not strict");
    }
    if ancestors_safe() {
        assert!(Policy::load_with_owner(&good, me()).is_ok());
    }
    // Wrong expected owner (the real loader expects root).
    assert!(matches!(Policy::load_with_owner(&good, me() + 1), Err(LoadError::Unsafe(_))));
    if me() != 0 {
        assert!(matches!(Policy::load(&good), Err(LoadError::Unsafe(_))));
    }
    // Readable or writable by others.
    for mode in [0o604, 0o620, 0o640, 0o666] {
        let p = t.write("open.toml", SHIPPED, mode);
        assert!(matches!(Policy::load_with_owner(&p, me()), Err(LoadError::Unsafe(_))), "{mode:o}");
    }
    // A symlink to a good file.
    let link = t.0.join("link.toml");
    std::os::unix::fs::symlink(&good, &link).unwrap();
    assert!(matches!(Policy::load_with_owner(&link, me()), Err(LoadError::Unsafe(_))));
    // Relative path, missing file, directory.
    assert!(matches!(Policy::load_with_owner(Path::new("policy.toml"), me()), Err(LoadError::Unsafe(_))));
    assert!(Policy::load_with_owner(&t.0.join("missing.toml"), me()).is_err());
    // A group-writable parent directory.
    let sub = t.0.join("sub");
    std::fs::create_dir(&sub).unwrap();
    std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o770)).unwrap();
    let p = sub.join("policy.toml");
    std::fs::write(&p, SHIPPED).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(matches!(Policy::load_with_owner(&p, me()), Err(LoadError::Unsafe(_))));
    // /tmp itself is world-writable.
    assert!(matches!(Policy::load_with_owner(Path::new("/tmp/rootnod-policy.toml"), me()), Err(LoadError::Unsafe(_))));
}

#[test]
fn load_or_fallback_never_allows() {
    let t = Tmp::new("fallback");
    let bad = t.write("policy.toml", "version = 1\ndefault = \"allow\"\n", 0o600);
    // Root-owned is required, so every file here falls back; so does a missing one.
    for p in [bad.clone(), t.0.join("missing.toml")] {
        let (policy, err) = Policy::load_or_fallback(&p);
        assert!(err.is_some());
        assert_eq!(policy, Policy::fallback());
        for s in ["sudo id", "sudo systemctl status x", "sudo -u root id"] {
            assert_eq!(policy.evaluate_sudo(&argv(s)).verdict, Verdict::Ask);
        }
    }
}

fn pattern() -> impl Strategy<Value = Vec<&'static str>> {
    (
        prop::sample::select(vec!["x", "/bin/x", "y"]),
        proptest::collection::vec(prop::sample::select(vec!["a", "b", "-o", "*"]), 0..3),
        any::<bool>(),
    )
        .prop_map(|(name, mut rest, tail)| {
            let mut p = vec![name];
            p.append(&mut rest);
            if tail {
                p.push("**");
            }
            p
        })
}

fn rule(id: &str, verdict: &str, p: &[&str]) -> String {
    let cmd: Vec<String> = p.iter().map(|t| format!("{t:?}")).collect();
    format!("[[rule]]\nid = \"{id}\"\nverdict = \"{verdict}\"\ncommand = [{}]\n", cmd.join(", "))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4000))]

    /// Soundness of the overlap check: when a policy with an allow rule and an ask/deny rule loads, no command matches
    /// both, by any spelling the ask/deny rule recognises.
    #[test]
    fn loaded_policies_have_no_allow_overlap(
        a in pattern(), b in pattern(), deny in any::<bool>(),
        cmd in (prop::sample::select(vec!["x", "/bin/x", "/usr/bin/x", "y"]),
                proptest::collection::vec(prop::sample::select(vec!["a", "b", "c", "-o", "-p"]), 0..5)),
    ) {
        let v = if deny { "deny" } else { "ask" };
        let head = "version = 1\ndefault = \"ask\"\n";
        let both = format!("{head}{}{}", rule("a", "allow", &a), rule("b", v, &b));
        if Policy::parse(&both).is_ok() {
            let only_a = Policy::parse(&format!("{head}{}", rule("a", "allow", &a))).unwrap();
            let only_b = Policy::parse(&format!("{head}{}", rule("b", "deny", &b))).unwrap();
            let mut argv = vec![b"sudo".to_vec(), cmd.0.as_bytes().to_vec()];
            argv.extend(cmd.1.iter().map(|t| t.as_bytes().to_vec()));
            let allowed = only_a.evaluate_sudo(&argv).verdict == Verdict::Allow;
            let caught = only_b.evaluate_sudo(&argv).verdict == Verdict::Deny;
            prop_assert!(!(allowed && caught), "a={a:?} b={b:?} cmd={cmd:?}");
        }
    }
}

#[test]
fn the_vault_key_export_is_never_allowed_or_asked_through_sudo() {
    let p = Policy::parse(SHIPPED).unwrap();
    let v = |s: &str| p.evaluate_sudo(&argv(s)).verdict;
    for s in [
        "sudo rootnod admin vault recovery export",
        "sudo /usr/local/bin/rootnod admin vault recovery export",
        "sudo -E rootnod admin vault recovery export",
        "sudo -u root rootnod admin vault recovery verify",
        "sudo rootnod admin --socket /run/rootnod/admin.sock vault recovery export",
        "sudo /usr/bin/rootnod admin vault recovery restore --vault /var/lib/rootnod/vault",
    ] {
        assert_eq!(v(s), Verdict::Deny, "{s}");
    }
    // Other admin commands keep the default.
    assert_eq!(v("sudo rootnod admin vault status"), Verdict::Ask);
}

/// Review M2 (`suggest::discloses`): commands that read out what other services keep secret (unit files and
/// environment, container configuration, environment and output, the whole journal or every field of it, the whole
/// web server configuration) never get an allow rule from the suggester. The shipped template must not hand them out
/// either, or every requester reads them without a tap.
#[test]
fn the_shipped_policy_allows_nothing_that_discloses() {
    let p = Policy::parse(SHIPPED).unwrap();
    for s in [
        "systemctl cat rootnod-hub",
        "systemctl show rootnod-hub",
        "systemctl show -p Environment rootnod-hub",
        "docker inspect web",
        "docker logs web",
        "docker logs --tail 100 web",
        "docker ps --no-trunc",
        "journalctl",
        "journalctl -n 100",
        "journalctl -u nginx -o json",
        "journalctl -u nginx -o verbose",
        "nginx -T",
        "systemctl status user@1000.service",
        "systemctl status system.slice",
        "journalctl -u system.slice",
        "journalctl -u user@1000.service -n 50",
    ] {
        let words: Vec<String> = s.split(' ').map(String::from).collect();
        assert!(rootnod_policy::suggest::discloses(&words), "case is not a disclosing one: {s}");
        assert_ne!(p.evaluate_sudo(&argv(&format!("sudo {s}"))).verdict, Verdict::Allow, "{s}");
    }
}

/// An allow rule never hands out what other services keep secret, whatever the owner's policy says: such a command
/// becomes an ask under the rule id `discloses` (review M2). Every other allow is untouched.
#[test]
fn an_allow_rule_never_covers_a_disclosing_command() {
    let rules = [
        r#"["docker", "inspect", "**"]"#,
        r#"["/usr/bin/docker", "logs", "**"]"#,
        r#"["systemctl", "show", "**"]"#,
        r#"["systemctl", "status", "**"]"#,
        r#"["journalctl", "**"]"#,
        r#"["uptime"]"#,
    ];
    let mut text = String::from("version = 1\ndefault = \"deny\"\n");
    for (i, r) in rules.iter().enumerate() {
        text.push_str(&format!("[[rule]]\nid = \"r{i}\"\nverdict = \"allow\"\ncommand = {r}\n"));
    }
    let p = Policy::parse(&text).unwrap();
    for s in [
        "sudo docker inspect web",
        "sudo /usr/bin/docker logs web",
        "sudo systemctl show nginx",
        "sudo systemctl status user@1000.service",
        "sudo systemctl status",
        "sudo systemctl status nginx*",
        "sudo systemctl status /home",
        "sudo journalctl",
    ] {
        let o = p.evaluate_sudo(&argv(s));
        assert_eq!((o.verdict, o.rule_id.as_str(), o.rule_grantable), (Verdict::Ask, DISCLOSES_RULE_ID, false), "{s}");
    }
    for s in ["sudo systemctl status nginx", "sudo uptime"] {
        assert_eq!(p.evaluate_sudo(&argv(s)).verdict, Verdict::Allow, "{s}");
    }
}

/// The check reaches commands inside wrappers and shell strings too, and the narrow forms an owner relies on stay
/// allowed (a `--since` value with spaces is one argument, not a script).
#[test]
fn disclosing_commands_are_found_behind_wrappers_and_narrow_forms_stay_allowed() {
    let w = |s: &str| -> Vec<Vec<u8>> { s.split(' ').map(|a| a.as_bytes().to_vec()).collect() };
    for s in [
        "env docker inspect web",
        "timeout 5 journalctl -n 50",
        "nice -n 5 systemctl cat nginx",
        "/usr/bin/env /usr/bin/docker logs web",
        "env docker-compose config",
        "timeout 9 podman logs web",
    ] {
        assert!(discloses_command(&w(s)), "{s}");
    }
    assert!(discloses_command(&[b"sh".to_vec(), b"-c".to_vec(), b"docker inspect web | head".to_vec()]));
    assert!(discloses_command(&[b"bash".to_vec(), b"-c".to_vec(), b"cd /srv && journalctl".to_vec()]));
    for s in [
        "systemctl status nginx",
        "systemctl status nginx --no-pager",
        "systemctl --no-pager -n 50 status nginx rootnod-hub.service",
        "systemctl status -l --lines=20 nginx",
        "docker image ls --no-trunc",
        "docker restart web",
        "journalctl -u nginx",
        "journalctl -u nginx -n 100 --no-pager",
        "journalctl --unit=nginx --lines=50 -r",
        "journalctl -u nginx -f",
        "journalctl -u nginx -o short-iso -p err",
        "journalctl --disk-usage",
        "docker ps",
        "docker images --no-trunc",
        "uptime",
    ] {
        assert!(!discloses_command(&w(s)), "{s}");
    }
    let since = [
        b"journalctl".to_vec(),
        b"-u".to_vec(),
        b"nginx".to_vec(),
        b"--since".to_vec(),
        b"3 min ago".to_vec(),
        b"--no-pager".to_vec(),
    ];
    assert!(!discloses_command(&since));
}
