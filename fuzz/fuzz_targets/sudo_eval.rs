//! The sudo argv parser and policy evaluation on arbitrary argv. Oracles: an allow (or a rule-grantable ask) only
//! for a plain `sudo [-u root] cmd`; an argv that parses as something else is never allowed.
#![no_main]
use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use rootnod_policy::{Invocation, Policy, Verdict, parse_sudo};

fn policy() -> &'static Policy {
    static P: OnceLock<Policy> = OnceLock::new();
    P.get_or_init(|| {
        Policy::parse(
            r#"
version = 1
default = "ask"
[[rule]]
id = "status"
verdict = "allow"
command = ["systemctl", "status", "**"]
[[rule]]
id = "restart"
verdict = "ask"
command = ["systemctl", "restart", "*"]
[[rule]]
id = "no-shadow"
verdict = "deny"
command = ["cat", "/etc/shadow"]
"#,
        )
        .expect("policy")
    })
}

fuzz_target!(|data: &[u8]| {
    // NUL separates argv elements, like /proc/<pid>/cmdline.
    let argv: Vec<Vec<u8>> = data.split(|&b| b == 0).map(<[u8]>::to_vec).collect();
    let o = policy().evaluate_sudo(&argv);
    let plain_root = matches!(parse_sudo(&argv), Invocation::Run { plain: true, target_root: true, .. });
    if o.verdict == Verdict::Allow || o.rule_grantable {
        assert!(plain_root, "allow or rule grant for a non-plain invocation: {argv:?}");
    }
    if o.verdict == Verdict::Allow {
        // Allow wildcards never match options.
        if let Invocation::Run { command, .. } = parse_sudo(&argv) {
            assert!(command.iter().skip(2).all(|a| a.first() != Some(&b'-')), "{argv:?}");
        }
    }
});
