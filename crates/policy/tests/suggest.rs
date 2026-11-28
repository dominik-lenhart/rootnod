//! P8-03: allow-rule suggestions from the owner's decisions. A rule is offered only for a command line on the safe
//! list; it parses, the policy in force accepts it, and with it exactly the approved command line is allowed. Any other
//! command line approved as often is listed without a rule.
#![allow(clippy::unwrap_used)]

use rootnod_policy::suggest::{
    DISCLOSES, Decision, FILES, MAX_DAYS, NOT_PLAIN, NOT_SAFE, Suggestion, safe_for_rule, suggest,
};
use rootnod_policy::{DEFAULT_RULE_ID, Policy, Verdict};

/// The file check the approver passes; here everything passes, so each test sees the other checks alone.
fn any(_: &[Vec<u8>]) -> bool {
    true
}

const NOW: u64 = 1_800_000_000;
const DAY: u64 = 86_400;

fn argv(s: &str) -> Vec<Vec<u8>> {
    s.split(' ').map(|a| a.as_bytes().to_vec()).collect()
}

fn approved(s: &str, n: usize, at: u64) -> Vec<Decision> {
    (0..n).map(|i| Decision { at: at - i as u64 * 60, argv: argv(s), approved: true }).collect()
}

fn denied(s: &str, at: u64) -> Decision {
    Decision { at, argv: argv(s), approved: false }
}

/// The command lines with a rule, and those listed without one (with the reason).
fn split(s: &[Suggestion]) -> (Vec<String>, Vec<(String, &'static str)>) {
    let with = s.iter().filter(|x| x.rule.is_some()).map(|x| x.command.join(" ")).collect();
    let without = s.iter().filter_map(|x| x.no_rule.map(|w| (x.command.join(" "), w))).collect();
    (with, without)
}

fn toml(s: &Suggestion) -> &str {
    &s.rule.as_ref().unwrap().1
}

const BASE: &str = r#"version = 1
default = "ask"

[[rule]]
id = "systemctl-status"
verdict = "allow"
command = ["systemctl", "status", "**"]

[[rule]]
id = "no-shadow"
verdict = "deny"
command = ["cat", "/etc/shadow"]

[[rule]]
id = "ask-reboot"
verdict = "ask"
command = ["systemctl", "reboot", "**"]
"#;

#[test]
fn a_command_approved_three_times_gets_an_exact_rule_the_policy_accepts() {
    let policy = Policy::parse(BASE).unwrap();
    let mut d = approved("sudo systemctl restart nginx", 3, NOW - DAY);
    d.extend(approved("sudo journalctl -u nginx -n 50", 4, NOW - 2 * DAY));
    let s = suggest(&policy, &d, NOW, 14, 3, &any);
    assert_eq!(s.len(), 2, "{s:?}");
    // Most approvals first.
    assert_eq!((s[0].approvals, s[0].command.join(" ")), (4, "journalctl -u nginx -n 50".into()));
    assert_eq!((s[1].approvals, s[1].command.join(" ")), (3, "systemctl restart nginx".into()));
    assert_eq!(
        toml(&s[1]),
        "[[rule]]\nid = \"allow-systemctl-restart-nginx\"\nverdict = \"allow\"\ncommand = [\"systemctl\", \"restart\", \"nginx\"]\n"
    );
    assert_eq!(s[1].rule.as_ref().unwrap().0, "allow-systemctl-restart-nginx");

    // Pasted into the policy file, the rules load, and allow exactly those command lines.
    let pasted = Policy::parse(&format!("{BASE}\n{}\n{}", toml(&s[0]), toml(&s[1]))).unwrap();
    for (cmd, verdict) in [
        ("sudo systemctl restart nginx", Verdict::Allow),
        ("sudo -u root systemctl restart nginx", Verdict::Allow),
        ("sudo journalctl -u nginx -n 50", Verdict::Allow),
        ("sudo systemctl restart nginx sshd", Verdict::Ask),
        ("sudo systemctl restart sshd", Verdict::Ask),
        ("sudo -E systemctl restart nginx", Verdict::Ask),
        ("sudo journalctl -u nginx -n 50 --flush", Verdict::Ask),
        ("sudo /usr/bin/systemctl restart nginx", Verdict::Ask),
    ] {
        assert_eq!(pasted.evaluate_sudo(&argv(cmd)).verdict, verdict, "{cmd}");
    }
    // Once pasted, nothing is listed again for them.
    assert!(suggest(&pasted, &d, NOW, 14, 3, &any).is_empty());
}

#[test]
fn too_few_too_old_or_denied_is_not_listed_and_not_plain_gets_no_rule() {
    let policy = Policy::parse(BASE).unwrap();
    let mut d = approved("sudo systemctl restart a", 2, NOW);
    d.extend(approved("sudo systemctl restart old", 3, NOW - 15 * DAY));
    d.extend(approved("sudo systemctl restart b", 3, NOW));
    d.push(denied("sudo systemctl restart b", NOW - DAY));
    d.extend(approved("sudo systemctl restart d", 3, NOW + DAY));
    assert!(suggest(&policy, &d, NOW, 14, 3, &any).is_empty(), "{:?}", suggest(&policy, &d, NOW, 14, 3, &any));
    // A longer window brings the old one in; at most MAX_DAYS.
    let (with, _) = split(&suggest(&policy, &d, NOW, 30, 3, &any));
    assert_eq!(with, ["systemctl restart old"]);
    assert!(suggest(&policy, &approved("sudo systemctl restart x", 3, NOW - 100 * DAY), NOW, 1000, 3, &any).is_empty());
    assert_eq!(MAX_DAYS, 90);
    // `min` below 2 counts as 2: one approval is no pattern.
    assert!(suggest(&policy, &approved("sudo systemctl restart y", 1, NOW), NOW, 14, 0, &any).is_empty());
    assert_eq!(suggest(&policy, &approved("sudo systemctl restart y", 2, NOW), NOW, 14, 0, &any).len(), 1);
    // Not a plain `sudo cmd` as root, or a literal wildcard: listed, no rule.
    let mut d = approved("sudo -E systemctl restart c", 3, NOW);
    d.extend(approved("sudo -u postgres psql -c x", 3, NOW));
    d.extend(approved("sudo systemctl restart *", 3, NOW));
    let (with, mut without) = split(&suggest(&policy, &d, NOW, 14, 3, &any));
    assert!(with.is_empty());
    without.sort();
    assert_eq!(
        without,
        [
            ("-E systemctl restart c".to_string(), NOT_PLAIN),
            ("-u postgres psql -c x".to_string(), NOT_PLAIN),
            ("systemctl restart *".to_string(), NOT_SAFE)
        ]
    );
}

#[test]
fn nothing_a_deny_or_ask_rule_matches_and_nothing_an_allow_rule_already_has() {
    let policy = Policy::parse(BASE).unwrap();
    let mut d = approved("sudo cat /etc/shadow", 5, NOW);
    d.extend(approved("sudo /bin/cat /etc/shadow", 5, NOW));
    d.extend(approved("sudo systemctl reboot", 5, NOW));
    d.extend(approved("sudo systemctl status nginx", 5, NOW));
    let (with, without) = split(&suggest(&policy, &d, NOW, 14, 3, &any));
    assert!(with.is_empty());
    // Whatever the deny rule does with `/bin/cat`, it never gets a rule.
    assert!(without.iter().all(|(c, w)| c == "/bin/cat /etc/shadow" && *w == NOT_SAFE), "{without:?}");
    let ask_any = Policy::parse(&format!(
        "{BASE}\n[[rule]]\nid = \"ask-ip\"\nverdict = \"ask\"\ncommand = [\"ip\", \"*\", \"*\"]\n"
    ))
    .unwrap();
    // `ip link show` matches the ask rule: not by the default, so not listed.
    assert!(suggest(&ask_any, &approved("sudo ip link show", 5, NOW), NOW, 14, 3, &any).is_empty());
    assert_eq!(ask_any.evaluate_sudo(&argv("sudo ip link show")).rule_id, "ask-ip");
    // A taken id gets a suffix.
    let taken = Policy::parse(&format!(
        "{BASE}\n[[rule]]\nid = \"allow-ss-tlnp\"\nverdict = \"allow\"\ncommand = [\"ss\", \"-tlnp\", \"x\"]\n"
    ))
    .unwrap();
    let s = suggest(&taken, &approved("sudo ss -tlnp", 3, NOW), NOW, 14, 3, &any);
    assert_eq!(s[0].rule.as_ref().unwrap().0, "allow-ss-tlnp-2");
    assert_eq!(s[0].command, ["ss", "-tlnp"]);
    assert_ne!(s[0].rule.as_ref().unwrap().0, DEFAULT_RULE_ID);
}

/// Each safe family gets a rule the loader accepts and that allows exactly that command line.
#[test]
fn the_safe_list_gets_rules_the_loader_accepts() {
    let policy = Policy::parse(BASE).unwrap();
    let safe = [
        "sudo systemctl restart nginx.service php8.3-fpm",
        "sudo systemctl --no-pager is-active getty@tty1.service",
        "sudo systemctl daemon-reload",
        "sudo systemctl --failed",
        "sudo journalctl -u nginx --since today -n 100 --no-pager",
        "sudo journalctl --unit=nginx --lines=20",
        "sudo ss -tlnp",
        "sudo ip -br addr",
        "sudo ip link show dev eth0",
        "sudo tailscale serve status",
        "sudo docker ps -a",
        "sudo docker stats --no-stream",
        "sudo nginx -t",
        "sudo angie -t",
        "sudo uname -a",
        "sudo df -h /srv/data",
        "sudo ls -la /etc/nginx",
        "sudo ufw status verbose",
        "sudo nft list ruleset",
        "sudo iptables -t nat -nvL --line-numbers",
        "sudo fail2ban-client status sshd",
    ];
    for cmd in safe {
        let words: Vec<String> = cmd.split(' ').skip(1).map(String::from).collect();
        assert!(safe_for_rule(&words), "{cmd}");
    }
    // In two batches (at most MAX_SUGGESTIONS are listed at once).
    for batch in safe.chunks(12) {
        let mut d = Vec::new();
        for cmd in batch {
            d.extend(approved(cmd, 3, NOW));
        }
        let s = suggest(&policy, &d, NOW, 14, 3, &any);
        let (with, without) = split(&s);
        assert!(without.is_empty(), "{without:?}");
        assert_eq!(with.len(), batch.len());
        let pasted = Policy::parse(&format!("{BASE}\n{}", s.iter().map(toml).collect::<Vec<_>>().join("\n"))).unwrap();
        for cmd in batch {
            assert_eq!(pasted.evaluate_sudo(&argv(cmd)).verdict, Verdict::Allow, "{cmd}");
            assert_eq!(pasted.evaluate_sudo(&argv(&format!("{cmd} --x"))).verdict, Verdict::Ask, "{cmd} --x");
        }
    }
}

/// Coordinator review of P8-03: not a denylist. Anything off the safe list, or in a shape the list does not name, is
/// listed with its count and no rule: build tools reading the working directory, interpreters and editors under any
/// name, relative words, `--opt=./x`, user-writable absolute paths, a path as the command name.
#[test]
fn off_the_safe_list_is_listed_without_a_rule() {
    let policy = Policy::parse(BASE).unwrap();
    let off = [
        "sudo make install",
        "sudo node x.mjs",
        "sudo vim.basic /etc/hosts",
        "sudo pip3.12 install x",
        "sudo tclsh8.6",
        "sudo bash -c id",
        "sudo tool restart",
        "sudo cargo build",
        "sudo docker run --rm -v /:/h alpine",
        "sudo docker compose up",
        "sudo systemctl edit nginx",
        "sudo systemctl link /home/agent/x.service",
        "sudo systemctl restart ./x",
        "sudo systemctl restart a/b",
        "sudo systemctl -H host restart nginx",
        "sudo journalctl -u nginx --since=-1h",
        "sudo ls /home/agent/x",
        "sudo ls /tmp",
        "sudo df -h /etc/../home/agent",
        "sudo ls -la x",
        "sudo stat ./x",
        "sudo /usr/bin/systemctl restart nginx",
        "sudo ./systemctl restart nginx",
        "sudo nginx -c /home/agent/n.conf",
        "sudo ip -b /home/agent/cmds",
        "sudo ss -K",
        "sudo docker stats web-1",
        "sudo systemctl restart --now",
        "sudo ls /srv/a\nb",
    ];
    for cmd in off {
        let s = suggest(&policy, &approved(cmd, 3, NOW), NOW, 14, 3, &any);
        assert_eq!(s.len(), 1, "{cmd}: listed");
        assert_eq!((s[0].rule.is_none(), s[0].no_rule), (true, Some(NOT_SAFE)), "{cmd}");
        assert_eq!(s[0].approvals, 3);
    }
    // Not UTF-8: listed (lossy), no rule.
    let d: Vec<Decision> = (0..3)
        .map(|i| Decision { at: NOW - i, argv: vec![b"sudo".to_vec(), b"ls".to_vec(), vec![0xff]], approved: true })
        .collect();
    let s = suggest(&policy, &d, NOW, 14, 3, &any);
    assert_eq!((s.len(), s[0].no_rule), (1, Some(NOT_SAFE)));
}

/// The approver's file check has the last word: it gets the full sudo command line, and a refusal leaves no rule.
#[test]
fn a_refusal_of_the_file_check_leaves_no_rule() {
    let policy = Policy::parse(BASE).unwrap();
    let seen = std::cell::RefCell::new(Vec::new());
    let no = |argv: &[Vec<u8>]| {
        seen.borrow_mut().push(argv.to_vec());
        false
    };
    let s = suggest(&policy, &approved("sudo systemctl restart nginx", 3, NOW), NOW, 14, 3, &no);
    assert_eq!((s.len(), s[0].rule.is_none(), s[0].no_rule), (1, true, Some(FILES)));
    assert_eq!(seen.borrow().as_slice(), [argv("sudo systemctl restart nginx")]);
}

/// Review M2: forms that print what root keeps from other users get no rule, listed with that reason: another
/// service's unit file or environment, a container's configuration or output, full container command lines, the
/// whole web server configuration, the journal beyond one unit or with every field.
#[test]
fn forms_that_disclose_root_only_data_get_no_rule() {
    let policy = Policy::parse(BASE).unwrap();
    for cmd in [
        "sudo docker inspect web-1",
        "sudo docker logs web-1",
        "sudo docker ps --no-trunc",
        "sudo nginx -T",
        "sudo angie -T",
        "sudo systemctl cat nginx",
        "sudo systemctl show nginx",
        "sudo systemctl --no-pager show nginx",
        "sudo journalctl",
        "sudo journalctl -n 100",
        "sudo journalctl -k",
        "sudo journalctl -u nginx -o verbose",
        "sudo journalctl -u nginx --output=json",
        "sudo journalctl -u nginx -ojson-pretty",
        "sudo journalctl -u nginx -o export",
        // A unit that stands for many (review): a slice, a scope, the root slice, a user manager, other kinds.
        "sudo journalctl -u system.slice",
        "sudo journalctl -u -.slice",
        "sudo journalctl -u user.slice",
        "sudo journalctl -u init.scope",
        "sudo journalctl -u user@1000.service",
        "sudo journalctl -u home.mount",
        "sudo journalctl -u nginx -u system.slice",
        "sudo journalctl --unit=system.slice",
        "sudo journalctl -usystem.slice",
        "sudo systemctl --no-pager status system.slice",
        "sudo systemctl --no-pager status user@1000.service",
        "sudo systemctl --no-pager status nginx init.scope",
        "sudo systemctl --no-pager status -.slice",
        // An all-digit word is a PID to systemctl status (PID 1: the whole system), also after options.
        "sudo systemctl --no-pager status 1",
        "sudo systemctl --no-pager status 1234",
        "sudo systemctl --no-pager -n 50 status nginx 1",
        "sudo journalctl -u 1",
        // Review of the M2 check (2026-11-28): forms the deny list missed. The journal check is an allow list now.
        "sudo docker ps --no-trunc=true",
        "sudo docker container ls --no-trunc",
        "sudo docker compose config",
        "sudo nginx -qT",
        "sudo journalctl -u nginx + _COMM=sshd",
        "sudo journalctl -u nginx _PID=1",
        "sudo journalctl -u nginx --merge",
        "sudo journalctl -u nginx -D /var/log/journal/remote",
        "sudo journalctl -u nginx --file=/tmp/x.journal",
        "sudo journalctl -u nginx -M other",
        "sudo journalctl -eo json -u nginx",
        "sudo journalctl -u nginx --outp=json",
        "sudo journalctl -u nginx -k",
        "sudo journalctl -u nginx --file=./x",
        "sudo journalctl -u nginx -D /home/agent/j",
        // Second review: status options outside the narrow ones, and more docker reads.
        "sudo systemctl status nginx -o verbose",
        "sudo systemctl status nginx --output=json",
        "sudo systemctl status nginx --with-dependencies",
        "sudo systemctl -M other status nginx",
        "sudo docker cp web:/app/.env /tmp/x",
        "sudo docker export web",
        "sudo docker save app:latest",
        "sudo docker top web",
        "sudo docker compose convert",
        "sudo docker --context prod images --no-trunc",
        "sudo docker history --no-trunc app",
        "sudo docker attach web",
        "sudo docker stack config -c stack.yml",
        "sudo docker-compose config",
        "sudo docker-compose logs web",
        "sudo podman inspect web",
        "sudo podman ps --no-trunc",
        "sudo podman generate kube web",
        "sudo podman kube generate web",
        "sudo podman generate systemd web",
    ] {
        let s = suggest(&policy, &approved(cmd, 3, NOW), NOW, 14, 3, &any);
        assert_eq!(s.len(), 1, "{cmd}");
        assert_eq!((s.len(), s[0].rule.is_none(), s[0].no_rule), (1, true, Some(DISCLOSES)), "{cmd}");
        let words: Vec<String> = cmd.split(' ').skip(1).map(String::from).collect();
        assert!(!safe_for_rule(&words), "{cmd}");
    }
    // Globs never make a rule (not in a unit name's characters).
    for cmd in ["sudo journalctl -u ngin?", "sudo journalctl -u [a]nginx", "sudo journalctl -u ngin*"] {
        let s = suggest(&policy, &approved(cmd, 3, NOW), NOW, 14, 3, &any);
        assert!(s[0].rule.is_none(), "{cmd}");
    }
    // Controlling a unit that stands for many, or a word systemd reads otherwise (a PID, a leading digit), is not on
    // the safe list either. (`-unginx` names one unit, so its reason is the shape.)
    for cmd in [
        "sudo systemctl restart system.slice",
        "sudo systemctl stop user@1000.service",
        "sudo systemctl restart 1234",
        "sudo systemctl restart 9nginx",
        "sudo journalctl -unginx",
        "sudo tailscale netcheck",
    ] {
        let s = suggest(&policy, &approved(cmd, 3, NOW), NOW, 14, 3, &any);
        assert_eq!((s[0].rule.is_none(), s[0].no_rule), (true, Some(NOT_SAFE)), "{cmd}");
    }
    // A journal field match reaches past the unit, so it discloses (the journal check is an allow list).
    for cmd in [
        "sudo journalctl -u nginx _PID=1",
        "sudo journalctl -u nginx _SYSTEMD_UNIT=sshd.service",
        "sudo journalctl -u nginx --priority=_UID=0",
        "sudo journalctl -u nginx _UID=0",
    ] {
        let s = suggest(&policy, &approved(cmd, 3, NOW), NOW, 14, 3, &any);
        assert_eq!((s[0].rule.is_none(), s[0].no_rule), (true, Some(DISCLOSES)), "{cmd}");
    }
    // One service's unit stays narrow, also with its kind; option values that are numbers are not PIDs; listings
    // without entries need no unit; full image IDs disclose nothing.
    for cmd in [
        "sudo systemctl --no-pager -n 50 status nginx",
        "sudo journalctl --disk-usage",
        "sudo journalctl --list-boots",
        "sudo docker images --no-trunc",
        "sudo journalctl -u nginx.service",
        "sudo journalctl -u docker.socket",
        "sudo journalctl -u certbot.timer",
        "sudo systemctl --no-pager status nginx.service",
    ] {
        let s = suggest(&policy, &approved(cmd, 3, NOW), NOW, 14, 3, &any);
        assert_eq!(s[0].no_rule, None, "{cmd}");
    }
    // One unit's log in a short form is still on the list.
    assert_eq!(
        suggest(&policy, &approved("sudo journalctl -u nginx -o cat", 3, NOW), NOW, 14, 3, &any)[0].no_rule,
        None
    );
}
