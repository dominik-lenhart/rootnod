//! The command lines that ask for a secret (P3-02, ADR-0012), parsed the same way by the CLI and by the approver.
//!
//! The approver does not take the command from the client's message: it reads the requester's `/proc/<pid>/cmdline`
//! and accepts the request only if that command line, parsed here, asks for the named secret. The command shown on
//! the phone is therefore the one the `rootnod` process was started with. (A process can rewrite its own command line,
//! so this is a label checked for consistency, not a proof: the requester's uid and ancestry come from the kernel.)
//!
//! Grammar, after the program name (`argv[0]`, any path):
//! - `run [--wait <dur>] (--secret ENV=name | --secret-file ENV=name[:file] | --secret-dir ENV=name[:file])+ --
//!   <command> [args...]`: `--wait` keeps the request pending on the phone up to `<dur>` (P7-06; `90s`, `10m`, `2h` or
//!   bare seconds, 1 s to [`MAX_WAIT_SECS`]; the approver also enforces its configured maximum), `--secret` puts the value into the command's environment; `--secret-file` writes it to `<file>` in a private
//!   directory that lives as long as the command and puts the file's path into ENV, `--secret-dir` the same with the
//!   directory's path (P7-03; `<file>` defaults to the last part of the name). A file form may end in
//!   `#<hash>[@<host>,...]`: the first 32 hex digits (128 bits) of the SHA-256 of the profile template that shapes the
//!   file, and the hosts that template names (`rootnod run --profile` writes both), so the command line the owner sees
//!   binds the template and shows where the value is meant to go;
//! - `secret get <name>`: the value is printed for a tool that needs it on stdin or in a file;
//! - `helper git-credential <name> get`: git's credential helper protocol, `username=…` and `password=<value>`;
//! - `helper headers <name> [--header <Name>] [--scheme <Scheme> | --no-scheme]`: one HTTP header as JSON for an MCP
//!   client's header helper (default `{"Authorization":"Bearer <value>"}`).
//!
//! A helper form gets the value without a tap only for a secret with policy `allow` that the owner marked as a
//! helper secret, and only when its stdout is a pipe or a socket (another program reads it), not a terminal or a file.

/// One secret a command line asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretUse {
    pub name: String,
    /// The environment variable it is injected as; `None` for `secret get`.
    pub env: Option<String>,
    /// How `run` hands it to the command (always [`Delivery::Env`] for the other forms).
    pub delivery: Delivery,
    /// File forms only: the template's hash ([`valid_template_hash`]), when a profile template shapes the file.
    pub template: Option<String>,
    /// With a template: the hosts it names (`//host/` or `scheme://host`), sorted, for the owner to see.
    pub template_hosts: Vec<String>,
}

impl SecretUse {
    /// A `--secret ENV=name` (or, without `env`, a `secret get`).
    pub fn env(name: &str, env: Option<&str>) -> Self {
        Self {
            name: name.into(),
            env: env.map(str::to_string),
            delivery: Delivery::Env,
            template: None,
            template_hosts: Vec::new(),
        }
    }
}

/// The length of a template's hash on the command line: 32 hex digits, 128 bits (a shorter tag could be matched by a
/// second template the agent searched for).
pub const TEMPLATE_HASH_LEN: usize = 32;
/// At most this many hosts after a template hash.
pub const MAX_TEMPLATE_HOSTS: usize = 8;

/// Whether `h` is a template's hash as written on the command line: [`TEMPLATE_HASH_LEN`] lowercase hex digits.
pub fn valid_template_hash(h: &str) -> bool {
    h.len() == TEMPLATE_HASH_LEN && h.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// A host as listed after a template hash: a plain DNS name in lowercase (labels of `a-z 0-9 -`, 1 to 63 bytes, not
/// starting or ending with `-`, at most 253 bytes in all, the last one with a letter and not starting with `0x`) with
/// an optional `:port` (1 to 65535). No IP literal, no
/// userinfo: nothing a reader could take for another host.
pub fn valid_template_host(h: &str) -> bool {
    let (host, port) = match h.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (h, None),
    };
    let label_ok = |l: &str| {
        (1..=63).contains(&l.len())
            && l.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
            && !l.starts_with('-')
            && !l.ends_with('-')
    };
    let port_ok = port.is_none_or(|p| {
        (1..=5).contains(&p.len())
            && p.bytes().all(|c| c.is_ascii_digit())
            && p.parse::<u32>().is_ok_and(|n| (1..=65535).contains(&n))
    });
    // The last label must hold a letter and not start with `0x`: URL parsers read a name ending in a number
    // (`127.1`, `0x7f.1`, `2130706433`) as an IPv4 address.
    let last = host.rsplit('.').next().unwrap_or_default();
    let named = last.bytes().any(|c| c.is_ascii_lowercase()) && !last.starts_with("0x");
    (1..=253).contains(&host.len()) && host.split('.').all(label_ok) && port_ok && named
}

/// The `#<hash>[@<hosts>]` tag of a file form.
fn template_tag(u: &SecretUse) -> String {
    match &u.template {
        None => String::new(),
        Some(h) if u.template_hosts.is_empty() => format!("#{h}"),
        Some(h) => format!("#{h}@{}", u.template_hosts.join(",")),
    }
}

/// Where `rootnod run` puts a value (P7-03).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Delivery {
    /// `--secret ENV=name`: the value itself in ENV.
    Env,
    /// `--secret-file ENV=name[:file]`: the value in a file, its path in ENV.
    File { file: String },
    /// `--secret-dir ENV=name[:file]`: the value in `<dir>/<file>`, the directory's path in ENV.
    Dir { file: String },
}

impl Delivery {
    /// The option that asks for it on the command line.
    pub fn option(&self) -> &'static str {
        match self {
            Self::Env => "--secret",
            Self::File { .. } => "--secret-file",
            Self::Dir { .. } => "--secret-dir",
        }
    }
}

/// A file name for `--secret-file`/`--secret-dir`: 1 to 64 of `A-Z a-z 0-9 . _ -`, not `.` or `..` (so `.npmrc`,
/// `config.json`, `.pgpass` pass, and no path does).
pub fn valid_file_name(f: &str) -> bool {
    (1..=64).contains(&f.len())
        && f != "."
        && f != ".."
        && f.bytes().all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
}

/// The argument of one `run` option, as it is written: `ENV=name` or `ENV=name:file`.
pub fn use_arg(u: &SecretUse) -> String {
    let env = u.env.as_deref().unwrap_or_default();
    match &u.delivery {
        Delivery::Env => format!("{env}={}", u.name),
        Delivery::File { file } | Delivery::Dir { file } => format!("{env}={}:{file}{}", u.name, template_tag(u)),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretCall {
    pub uses: Vec<SecretUse>,
    /// The command that receives the values (empty for `secret get` and the helpers).
    pub argv: Vec<Vec<u8>>,
    pub kind: CallKind,
    /// `run --wait <dur>`: how long the request may stay pending, in seconds (P7-06). `None`: the approver's default.
    pub wait_secs: Option<u64>,
}

/// The longest `--wait` the grammar accepts (2 hours). The approver's own maximum (`max_wait_secs`) may be lower.
pub const MAX_WAIT_SECS: u64 = 7200;

/// A `--wait` duration: `<n>s`, `<n>m`, `<n>h` or bare seconds, 1 s to [`MAX_WAIT_SECS`], digits without a leading 0.
pub fn parse_wait(s: &str) -> Option<u64> {
    let (digits, unit) = match s.as_bytes().last()? {
        b's' => (&s[..s.len() - 1], 1),
        b'm' => (&s[..s.len() - 1], 60),
        b'h' => (&s[..s.len() - 1], 3600),
        _ => (s, 1),
    };
    if digits.is_empty() || digits.len() > 5 || digits.starts_with('0') || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let secs = digits.parse::<u64>().ok()?.checked_mul(unit)?;
    (1..=MAX_WAIT_SECS).contains(&secs).then_some(secs)
}

/// The canonical spelling of a wait: what `rootnod run --profile` writes back (`600` → `10m`).
pub fn wait_arg(secs: u64) -> String {
    if secs.is_multiple_of(3600) {
        format!("{}h", secs / 3600)
    } else if secs.is_multiple_of(60) {
        format!("{}m", secs / 60)
    } else {
        format!("{secs}s")
    }
}

/// Which of the forms a command line is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallKind {
    Run,
    Get,
    /// `helper git-credential <name> get`.
    GitCredential,
    /// `helper headers <name> …`: the header's name and the scheme in front of the value (`None`: the bare value).
    Headers {
        header: String,
        scheme: Option<String>,
    },
}

impl CallKind {
    pub fn is_helper(&self) -> bool {
        matches!(self, Self::GitCredential | Self::Headers { .. })
    }
}

/// An HTTP header name for `helper headers`: 1 to 64 of `A-Z a-z 0-9 -`.
pub fn valid_header_name(h: &str) -> bool {
    (1..=64).contains(&h.len()) && h.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
}

/// An authorization scheme for `helper headers`: 1 to 32 ASCII letters.
pub fn valid_scheme(s: &str) -> bool {
    (1..=32).contains(&s.len()) && s.bytes().all(|c| c.is_ascii_alphabetic())
}

/// Programs that only pass a command on. A secret grant binds to the nearest ancestor that is none of these (the agent
/// process: claude, codex, node, an SSH session) and everything above it.
pub const PASS_THROUGH: &[&[u8]] =
    &[b"sh", b"bash", b"dash", b"zsh", b"fish", b"ksh", b"mksh", b"env", b"timeout", b"nice"];

/// Programs that hold many unrelated sessions of a user: init and service managers (an orphaned requester is
/// reparented to them), multiplexers and schedulers. Binding a grant to one would cover all of them, so a request
/// whose anchor is one of these gets no grant at all.
pub const NOT_A_SESSION: &[&[u8]] = &[b"systemd", b"init", b"tmux", b"screen", b"cron", b"crond", b"atd", b"anacron"];

/// The index in `ancestry` (nearest first) of the agent session a secret grant for `uid` binds to: the nearest
/// ancestor that is not in [`PASS_THROUGH`]. `None` (no grant) when there is none, or when that ancestor is pid 1,
/// belongs to another uid, or is in [`NOT_A_SESSION`].
pub fn session_anchor(ancestry: &[crate::Ancestor], uid: u32) -> Option<usize> {
    let base = |a: &crate::Ancestor| a.exe.rsplit(|b| *b == b'/').next().unwrap_or_default().to_vec();
    let i = ancestry.iter().position(|a| {
        let b = base(a);
        !b.is_empty() && !PASS_THROUGH.contains(&b.as_slice())
    })?;
    let a = &ancestry[i];
    (a.pid != 1 && a.uid == uid && !NOT_A_SESSION.contains(&base(a).as_slice())).then_some(i)
}

/// At most this many `--secret` options on one command line.
pub const MAX_SECRETS: usize = 8;

/// A vault name, exactly as `rootnod_vault::valid_name`: `[group/]name`, at most 64 bytes, each part 1 or more of
/// `a-z 0-9 . _ -` starting with a letter or digit.
pub fn valid_secret_name(name: &str) -> bool {
    let part = |p: &str| {
        let p = p.as_bytes();
        !p.is_empty()
            && (p[0].is_ascii_lowercase() || p[0].is_ascii_digit())
            && p.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"._-".contains(c))
    };
    (1..=64).contains(&name.len())
        && match name.split_once('/') {
            None => part(name),
            Some((g, n)) => part(g) && part(n),
        }
}

/// An environment variable name: `[A-Za-z_][A-Za-z0-9_]*`, at most 128 bytes.
pub fn valid_env_name(env: &str) -> bool {
    let b = env.as_bytes();
    (1..=128).contains(&b.len())
        && (b[0].is_ascii_alphabetic() || b[0] == b'_')
        && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_')
}

/// The `run` command line for `uses` and `argv` (after `argv[0]`): what `rootnod run --profile` re-executes itself
/// with, so that the approver sees the same explicit form as for options typed by hand. `parse` gives `uses` back.
pub fn run_args(uses: &[SecretUse], argv: &[Vec<u8>]) -> Vec<Vec<u8>> {
    run_args_waiting(uses, argv, None)
}

/// [`run_args`] with `--wait <dur>` first when `wait_secs` is set (P7-06).
pub fn run_args_waiting(uses: &[SecretUse], argv: &[Vec<u8>], wait_secs: Option<u64>) -> Vec<Vec<u8>> {
    let mut out = vec![b"run".to_vec()];
    if let Some(w) = wait_secs {
        out.push(b"--wait".to_vec());
        out.push(wait_arg(w).into_bytes());
    }
    for u in uses {
        out.push(u.delivery.option().as_bytes().to_vec());
        out.push(use_arg(u).into_bytes());
    }
    out.push(b"--".to_vec());
    out.extend(argv.iter().cloned());
    out
}

/// Parses a whole command line (`argv[0]` included). `None` unless it is exactly one of the two forms.
pub fn parse(cmdline: &[Vec<u8>]) -> Option<SecretCall> {
    let word = |i: usize| cmdline.get(i).and_then(|a| std::str::from_utf8(a).ok());
    match (word(1), word(2), word(3), cmdline.len()) {
        (Some("secret"), Some("get"), Some(name), 4) if valid_secret_name(name) => Some(SecretCall {
            uses: vec![SecretUse::env(name, None)],
            argv: Vec::new(),
            kind: CallKind::Get,
            wait_secs: None,
        }),
        (Some("helper"), Some("git-credential"), Some(name), 5)
            if valid_secret_name(name) && word(4) == Some("get") =>
        {
            Some(SecretCall {
                uses: vec![SecretUse::env(name, None)],
                argv: Vec::new(),
                kind: CallKind::GitCredential,
                wait_secs: None,
            })
        }
        (Some("helper"), Some("headers"), Some(name), n) if valid_secret_name(name) && n <= 8 => {
            let (mut header, mut scheme, mut i) = ("Authorization".to_string(), Some("Bearer".to_string()), 4);
            if word(i) == Some("--header") {
                header = word(i + 1).filter(|h| valid_header_name(h))?.to_string();
                i += 2;
            }
            match word(i) {
                Some("--scheme") => {
                    scheme = Some(word(i + 1).filter(|s| valid_scheme(s))?.to_string());
                    i += 2;
                }
                Some("--no-scheme") => {
                    scheme = None;
                    i += 1;
                }
                _ => {}
            }
            (i == n).then(|| SecretCall {
                uses: vec![SecretUse::env(name, None)],
                argv: Vec::new(),
                kind: CallKind::Headers { header, scheme },
                wait_secs: None,
            })
        }
        (Some("run"), ..) => {
            let mut uses: Vec<SecretUse> = Vec::new();
            let mut i = 2;
            let mut wait_secs = None;
            if word(i) == Some("--wait") {
                wait_secs = Some(parse_wait(word(i + 1)?)?);
                i += 2;
            }
            while let Some(opt @ ("--secret" | "--secret-file" | "--secret-dir")) = word(i) {
                let (env, spec) = word(i + 1)?.split_once('=')?;
                let (name, file) = match spec.split_once(':') {
                    None => (spec, spec.rsplit('/').next().unwrap_or(spec)),
                    Some((name, file)) => (name, file),
                };
                // `file#<hash>[@<hosts>]`: the template's hash and hosts (file forms only, after an explicit file name).
                let (file, template, template_hosts) = match file.split_once('#') {
                    Some((f, tag)) if opt != "--secret" && name != spec => {
                        let (h, hosts) = match tag.split_once('@') {
                            Some((h, hosts)) => (h, hosts.split(',').map(str::to_string).collect::<Vec<_>>()),
                            None => (tag, Vec::new()),
                        };
                        let sorted = hosts.windows(2).all(|w| w[0] < w[1]);
                        if !valid_template_hash(h)
                            || hosts.len() > MAX_TEMPLATE_HOSTS
                            || !sorted
                            || !hosts.iter().all(|x| valid_template_host(x))
                        {
                            return None;
                        }
                        (f, Some(h.to_string()), hosts)
                    }
                    Some(_) => return None,
                    None => (file, None, Vec::new()),
                };
                let delivery = match opt {
                    "--secret" if name == spec => Delivery::Env,
                    "--secret-file" if valid_file_name(file) => Delivery::File { file: file.into() },
                    "--secret-dir" if valid_file_name(file) => Delivery::Dir { file: file.into() },
                    _ => return None,
                };
                if !valid_env_name(env)
                    || !valid_secret_name(name)
                    || uses.iter().any(|u| u.env.as_deref() == Some(env))
                {
                    return None;
                }
                uses.push(SecretUse {
                    name: name.to_string(),
                    env: Some(env.to_string()),
                    delivery,
                    template,
                    template_hosts,
                });
                i += 2;
            }
            // The command itself may be any bytes.
            if uses.is_empty() || uses.len() > MAX_SECRETS || word(i) != Some("--") || cmdline.len() <= i + 1 {
                return None;
            }
            Some(SecretCall { uses, argv: cmdline[i + 1..].to_vec(), kind: CallKind::Run, wait_secs })
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn cl(s: &str) -> Vec<Vec<u8>> {
        s.split(' ').map(|a| a.as_bytes().to_vec()).collect()
    }

    #[test]
    fn the_two_forms() {
        let c =
            parse(&cl("/usr/bin/rootnod run --secret CF=cloudflare --secret GH_TOKEN=github -- wrangler deploy --x"))
                .unwrap();
        assert_eq!(c.uses.len(), 2);
        assert_eq!(c.uses[0], SecretUse::env("cloudflare", Some("CF")));
        assert_eq!(c.argv, cl("wrangler deploy --x"));
        let g = parse(&cl("rootnod secret get github")).unwrap();
        assert_eq!(parse(&cl("rootnod run --secret T=infra/coolify -- curl")).unwrap().uses[0].name, "infra/coolify");
        assert_eq!((g.uses[0].env.clone(), g.argv.len()), (None, 0));
        // Options after `--` belong to the command.
        assert_eq!(parse(&cl("rootnod run --secret A=a -- env --secret B=b")).unwrap().argv, cl("env --secret B=b"));
        // Non-UTF-8 in the command is fine.
        let mut raw = cl("rootnod run --secret A=a --");
        raw.push(vec![0xff, b'x']);
        assert_eq!(parse(&raw).unwrap().argv, [vec![0xff, b'x']]);
    }

    #[test]
    fn the_file_forms() {
        let c = parse(&cl(
            "rootnod run --secret-file NPMRC=npm/token:.npmrc --secret-dir DOCKER_CONFIG=docker/hub:config.json \
             --secret-file KEY=gcp/sa --secret T=t -- npm whoami",
        ))
        .unwrap();
        let d: Vec<_> = c.uses.iter().map(|u| (u.name.as_str(), u.env.as_deref(), u.delivery.clone())).collect();
        assert_eq!(
            d,
            [
                ("npm/token", Some("NPMRC"), Delivery::File { file: ".npmrc".into() }),
                ("docker/hub", Some("DOCKER_CONFIG"), Delivery::Dir { file: "config.json".into() }),
                ("gcp/sa", Some("KEY"), Delivery::File { file: "sa".into() }),
                ("t", Some("T"), Delivery::Env),
            ]
        );
        // The explicit form is what run_args writes, and parse gives the same uses back.
        let again: Vec<Vec<u8>> = std::iter::once(b"rootnod".to_vec()).chain(run_args(&c.uses, &c.argv)).collect();
        assert_eq!(parse(&again).unwrap(), c);
        for bad in [
            "rootnod run --secret-file A=a:../x -- cmd",
            "rootnod run --secret-file A=a:x/y -- cmd",
            "rootnod run --secret-file A=a:.. -- cmd",
            "rootnod run --secret-file A=a: -- cmd",
            "rootnod run --secret-dir A=a:b:c -- cmd",
            "rootnod run --secret A=a:file -- cmd",
            "rootnod run --secret-file A=a --secret B=a --secret-dir A=b -- cmd",
            "rootnod run --secret-files A=a -- cmd",
            "rootnod run --secret-file A=a:x#1234567 -- cmd",
            "rootnod run --secret-file A=a:x#1234567G -- cmd",
            "rootnod run --secret-file A=a:x#ABCDEF12 -- cmd",
            "rootnod run --secret-file A=a:x# -- cmd",
            "rootnod run --secret-file A=a#12345678 -- cmd",
            "rootnod run --secret A=a#12345678 -- cmd",
            "rootnod run --secret-file A=a:x#12345678#12345678 -- cmd",
            "rootnod run --secret-file A=a:x#12345678 -- cmd",
            "rootnod run --secret-file A=a:x#0a1b2c3d0a1b2c3d0a1b2c3d0a1b2c3d0 -- cmd",
            "rootnod run --secret-file A=a:x#0a1b2c3d0a1b2c3d0a1b2c3d0a1b2c3d@ -- cmd",
            "rootnod run --secret-file A=a:x#0a1b2c3d0a1b2c3d0a1b2c3d0a1b2c3d@b.example,a.example -- cmd",
            "rootnod run --secret-file A=a:x#0a1b2c3d0a1b2c3d0a1b2c3d0a1b2c3d@A.example -- cmd",
            "rootnod run --secret-file A=a:x#0a1b2c3d0a1b2c3d0a1b2c3d0a1b2c3d@a/b -- cmd",
            "rootnod run --secret-file A=a:x#0a1b2c3d0a1b2c3d0a1b2c3d0a1b2c3d@::1:5 -- cmd",
            "rootnod run --secret-file A=a:x#0a1b2c3d0a1b2c3d0a1b2c3d0a1b2c3d@a.example:99999 -- cmd",
            "rootnod run --secret-file A=a:x#0a1b2c3d0a1b2c3d0a1b2c3d0a1b2c3d@-a.example -- cmd",
        ] {
            assert_eq!(parse(&cl(bad)), None, "{bad}");
        }
    }

    #[test]
    fn template_hosts_are_names_never_numbers() {
        for ok in ["registry.npmjs.org", "registry.npmjs.org:443", "localhost", "a1.example"] {
            assert!(valid_template_host(ok), "{ok}");
        }
        for bad in ["0x7f.1", "127.1", "2130706433", "127.0.0.1", "a.0x7f", "a.123", "1.2.3.4:443", "", "a..b"] {
            assert!(!valid_template_host(bad), "{bad}");
        }
    }

    #[test]
    fn a_template_hash_is_part_of_the_file_form() {
        let c = parse(&cl(
            "rootnod run --secret-file NPMRC=npm/token:.npmrc#0a1b2c3d0a1b2c3d0a1b2c3d0a1b2c3d@evil.example,registry.npmjs.org -- npm whoami",
        ))
        .unwrap();
        assert_eq!(c.uses[0].template.as_deref(), Some("0a1b2c3d0a1b2c3d0a1b2c3d0a1b2c3d"));
        assert_eq!(c.uses[0].template_hosts, ["evil.example", "registry.npmjs.org"]);
        assert_eq!(c.uses[0].delivery, Delivery::File { file: ".npmrc".into() });
        assert_eq!(
            use_arg(&c.uses[0]),
            "NPMRC=npm/token:.npmrc#0a1b2c3d0a1b2c3d0a1b2c3d0a1b2c3d@evil.example,registry.npmjs.org"
        );
        let again: Vec<Vec<u8>> = std::iter::once(b"rootnod".to_vec()).chain(run_args(&c.uses, &c.argv)).collect();
        assert_eq!(parse(&again).unwrap(), c);
        let d = parse(&cl("rootnod run --secret-dir D=docker/hub:config.json#ffffffffffffffffffffffffffffffff -- x"))
            .unwrap();
        assert_eq!(d.uses[0].template.as_deref(), Some("ffffffffffffffffffffffffffffffff"));
        assert!(d.uses[0].template_hosts.is_empty());
    }

    #[test]
    fn the_wait_option() {
        let c = parse(&cl("rootnod run --wait 10m --secret A=a -- cmd")).unwrap();
        assert_eq!((c.wait_secs, c.uses.len()), (Some(600), 1));
        assert_eq!(parse(&cl("rootnod run --secret A=a -- cmd")).unwrap().wait_secs, None);
        for (s, v) in [("90s", 90), ("90", 90), ("2h", 7200), ("1m", 60), ("7200", 7200)] {
            assert_eq!(parse_wait(s), Some(v), "{s}");
        }
        for bad in ["0", "0s", "7201", "3h", "121m", "", "m", "05m", "1d", "-1", "1.5h", "999999999999h"] {
            assert_eq!(parse_wait(bad), None, "{bad}");
        }
        for bad in [
            "rootnod run --wait --secret A=a -- cmd",
            "rootnod run --wait 3h --secret A=a -- cmd",
            "rootnod run --secret A=a --wait 10m -- cmd",
            "rootnod run --wait 10m --wait 10m --secret A=a -- cmd",
            "rootnod run --wait 10m -- cmd",
            "rootnod secret get --wait 10m",
        ] {
            assert_eq!(parse(&cl(bad)), None, "{bad}");
        }
        // The explicit form run_args_waiting writes parses back to the same call.
        let again: Vec<Vec<u8>> =
            std::iter::once(b"rootnod".to_vec()).chain(run_args_waiting(&c.uses, &c.argv, Some(5400))).collect();
        assert_eq!(parse(&again).unwrap().wait_secs, Some(5400));
        assert_eq!((wait_arg(5400), wait_arg(7200), wait_arg(61)), ("90m".into(), "2h".into(), "61s".into()));
    }

    #[test]
    fn the_helper_forms() {
        let g = parse(&cl("/usr/local/bin/rootnod helper git-credential github/token get")).unwrap();
        assert_eq!(
            (g.kind, g.uses[0].name.as_str(), g.uses[0].env.clone()),
            (CallKind::GitCredential, "github/token", None)
        );
        let h = parse(&cl("rootnod helper headers tools/tracker")).unwrap();
        assert_eq!(h.kind, CallKind::Headers { header: "Authorization".into(), scheme: Some("Bearer".into()) });
        assert!(h.kind.is_helper() && !CallKind::Get.is_helper() && !CallKind::Run.is_helper());
        let h = parse(&cl("rootnod helper headers x --header X-Api-Key --no-scheme")).unwrap();
        assert_eq!(h.kind, CallKind::Headers { header: "X-Api-Key".into(), scheme: None });
        let h = parse(&cl("rootnod helper headers x --scheme Token")).unwrap();
        assert_eq!(h.kind, CallKind::Headers { header: "Authorization".into(), scheme: Some("Token".into()) });
        for bad in [
            "rootnod helper git-credential x",
            "rootnod helper git-credential x store",
            "rootnod helper git-credential x get more",
            "rootnod helper git-credential X get",
            "rootnod helper headers",
            "rootnod helper headers x extra",
            "rootnod helper headers x --header",
            "rootnod helper headers x --header Bad:Name",
            "rootnod helper headers x --scheme Bear3r",
            "rootnod helper headers x --no-scheme --header H",
            "rootnod helper headers x --scheme A --no-scheme",
            "rootnod helper other x",
        ] {
            assert_eq!(parse(&cl(bad)), None, "{bad}");
        }
    }

    #[test]
    fn the_session_anchor() {
        let a = |pid: u32, uid: u32, exe: &str| crate::Ancestor {
            pid,
            uid,
            comm: Vec::new(),
            exe: exe.as_bytes().to_vec(),
        };
        let agent = [a(20, 1000, "/bin/bash"), a(10, 1000, "/usr/bin/claude"), a(1, 0, "/usr/lib/systemd/systemd")];
        assert_eq!(session_anchor(&agent, 1000), Some(1));
        // Another uid's process, pid 1, a user manager or a multiplexer: no grant.
        assert_eq!(session_anchor(&agent, 1001), None);
        assert_eq!(session_anchor(&[a(20, 1000, "/bin/sh"), a(1, 0, "/sbin/init")], 1000), None);
        assert_eq!(session_anchor(&[a(20, 1000, "/bin/sh"), a(900, 1000, "/usr/lib/systemd/systemd")], 1000), None);
        assert_eq!(session_anchor(&[a(20, 1000, "/usr/bin/tmux"), a(10, 1000, "/usr/bin/claude")], 1000), None);
        assert_eq!(session_anchor(&[a(20, 1000, "/bin/sh")], 1000), None);
    }

    #[test]
    fn everything_else_is_refused() {
        for bad in [
            "rootnod",
            "rootnod run -- cmd",
            "rootnod run --secret A=a",
            "rootnod run --secret A=a --",
            "rootnod run --secret A=a cmd",
            "rootnod run --secret A -- cmd",
            "rootnod run --secret 1A=a -- cmd",
            "rootnod run --secret A=Bad -- cmd",
            "rootnod run --secret A=a --secret A=b -- cmd",
            "rootnod run --secret=A=a -- cmd",
            "rootnod run -x --secret A=a -- cmd",
            "rootnod secret get",
            "rootnod secret get a b",
            "rootnod secret get ../x",
            "rootnod secret get a/b/c",
            "rootnod run --secret A=/a -- cmd",
            "rootnod admin secret list",
        ] {
            assert_eq!(parse(&cl(bad)), None, "{bad}");
        }
        let nine: String = (0..9).map(|i| format!(" --secret E{i}=s")).collect();
        assert_eq!(parse(&cl(&format!("rootnod run{nine} -- cmd"))), None);
    }
}
