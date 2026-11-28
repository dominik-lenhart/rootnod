//! Allow-rule suggestions from the owner's decisions (P8-03, P4-03): sudo command lines the owner approved again and
//! again that still reach `ask` by the default.
//!
//! The output is for the owner to review on root's terminal, never a policy change: the owner adds a rule to the
//! policy file through an approved sudo. A ready `[[rule]]` is offered only for a command line on the safe list
//! ([`safe_for_rule`]): a curated set of command families whose arguments, as allowed there, name no file from the
//! working directory and run no code the requester wrote (unit and container names from a narrow charset, numbers,
//! fixed words, absolute paths outside user-writable places). Any other command line seen as often is listed with its
//! count and command, and no rule. The list is an allowlist on purpose: a denylist of dangerous commands is never
//! complete (`vim.basic`, `pip3.12`, `tclsh8.6`, tools that read a config from the working directory, ...).
//!
//! A rule is the exact command line as literals (no wildcards), it must parse as a policy file on its own, it must
//! not overlap any ask or deny rule of the policy in force ([`Policy::with_rules`]), with it that policy must allow
//! that command line by that rule, and the approver's file check must accept the binary sudo resolves and every
//! absolute path in it.
//!
//! Never on it (review M2, [`discloses`]): forms that print what root keeps from other users, such as another
//! service's unit file or environment, a container's configuration or output, the whole web server configuration, or
//! the journal beyond one unit (also a unit that stands for many: a slice, a scope, a user manager, see
//! [`narrow_unit`]). Still on it, by judgment: `systemctl status <unit>` and `journalctl -u <unit>` (that
//! unit's recent log lines), `ss -p` (process names), `ls`/`stat`/`du`/`df` of root's paths (names and sizes, no
//! content), `docker ps` (truncated command lines), `tailscale status` (peer names), `docker info` (Docker masks
//! credentials in proxy URLs since 20.10).
//!
//! Parser differentials checked (review 2026-11-21): an all-digit word is a PID to `systemctl status`, so a unit
//! starts with a letter; journalctl reads `FIELD=value` words as matches, and no journalctl form here takes a
//! positional word or a value with `=`; `journalctl -b` takes the next word if it is a boot ID, and here only an
//! option can follow it; `ip` matches abbreviated objects and flags by prefix in a fixed order (`n` is `neighbour`,
//! `-br` is `-brief`, never `-batch`); `tailscale netcheck` talks to other hosts and is off the list.
//!
//! What the safe list relies on: sudo resets the environment and runs the binary it finds through `secure_path`;
//! systemd's pager runs in secure mode under sudo (systemd 246 and later); sudo sets `HOME` to root's (the default on
//! Debian and Ubuntu), so `docker` reads root's client config.

use std::collections::{BTreeMap, HashSet};

use crate::{DEFAULT_RULE_ID, Invocation, Policy, Verdict, parse_sudo};

/// One decision of the owner on a sudo request that reached `ask` by the default: when, the full sudo command line,
/// approved or denied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    pub at: u64,
    pub argv: Vec<Vec<u8>>,
    pub approved: bool,
}

/// A command line approved often, with a suggested allow rule or the reason there is none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Suggestion {
    /// What follows `sudo` on the command line (lossy UTF-8 for display).
    pub command: Vec<String>,
    /// The same words as received, for an escaped display (`rootnod_core::display_arg`).
    pub words: Vec<Vec<u8>>,
    /// Owner approvals in the window, and the latest.
    pub approvals: u32,
    pub last: u64,
    /// The rule: its id and the `[[rule]]` table. `None` with a reason in `no_rule`.
    pub rule: Option<(String, String)>,
    pub no_rule: Option<&'static str>,
}

pub const DEFAULT_DAYS: u64 = 14;
pub const MAX_DAYS: u64 = 90;
pub const DEFAULT_MIN: u32 = 3;
/// At least two approvals: one is no pattern.
pub const MIN_MIN: u32 = 2;
pub const MAX_SUGGESTIONS: usize = 20;
const DAY: u64 = 86_400;
/// Longest command line a rule is offered for.
const MAX_ARGS: usize = 24;

pub const NOT_SAFE: &str = "not on the safe list; write one by hand if you are sure";
pub const DISCLOSES: &str = "discloses root-only data (other services' configuration, environment or logs)";
pub const NOT_PLAIN: &str = "not a plain `sudo <command>` as root";
pub const FILES: &str = "a file it relies on is not root's alone";
pub const OVERLAPS: &str = "an ask or deny rule of the policy overlaps it";

/// A token class of the safe list.
#[derive(Clone, Copy)]
enum T {
    Lit(&'static str),
    Any(&'static [&'static str]),
    /// One service's systemd unit ([`narrow_unit`]): `[A-Za-z0-9:_.@-]`, starting with a letter (no `/`, so never a
    /// path; no leading digit, so never a PID).
    Unit,
    /// A container, image, interface or jail name: `[A-Za-z0-9:_.-]`, starting with a letter or digit.
    Name,
    Num,
    /// `-` and one or more of these letters (`-tlnp`).
    Short(&'static str),
    /// An absolute, normalized path outside user-writable places (the approver's file check then requires a root-only
    /// chain).
    Abs,
}

/// A pattern element.
#[derive(Clone, Copy)]
enum P {
    One(T),
    Opt(T),
    Many(T),
    /// Zero or more options in any order: a flag (`T::Lit` or `T::Short`) alone or with a value (`-n 50`, and for a
    /// long flag also `--lines=50`).
    Options(&'static [(T, Option<T>)]),
}

const UNIT_VERBS: &[&str] = &[
    "status",
    "is-active",
    "is-enabled",
    "is-failed",
    "start",
    "stop",
    "restart",
    "try-restart",
    "reload",
    "reload-or-restart",
    "list-dependencies",
];
const SYSTEMCTL_LISTS: &[&str] = &[
    "daemon-reload",
    "list-units",
    "list-timers",
    "list-unit-files",
    "list-sockets",
    "list-jobs",
    "is-system-running",
];
const SYSTEMCTL_OPTS: &[(T, Option<T>)] = &[
    (T::Lit("--no-pager"), None),
    (T::Lit("--no-legend"), None),
    (T::Lit("--full"), None),
    (T::Lit("-l"), None),
    (T::Lit("--all"), None),
    (T::Lit("-a"), None),
    (T::Lit("--quiet"), None),
    (T::Lit("-q"), None),
    (T::Lit("--failed"), None),
    (T::Lit("-n"), Some(T::Num)),
    (T::Lit("--lines"), Some(T::Num)),
    (T::Lit("--type"), Some(T::Name)),
    (T::Lit("-t"), Some(T::Name)),
    (T::Lit("--state"), Some(T::Name)),
];
const WHEN: T = T::Any(&["today", "yesterday", "now"]);
const JOURNALCTL_OPTS: &[(T, Option<T>)] = &[
    (T::Lit("-u"), Some(T::Unit)),
    (T::Lit("--unit"), Some(T::Unit)),
    (T::Lit("-n"), Some(T::Num)),
    (T::Lit("--lines"), Some(T::Num)),
    (T::Lit("-p"), Some(T::Name)),
    (T::Lit("--priority"), Some(T::Name)),
    (T::Lit("-o"), Some(T::Any(&["short", "short-iso", "short-precise", "cat"]))),
    (T::Lit("--output"), Some(T::Any(&["short", "short-iso", "short-precise", "cat"]))),
    (T::Lit("-S"), Some(WHEN)),
    (T::Lit("--since"), Some(WHEN)),
    (T::Lit("-U"), Some(WHEN)),
    (T::Lit("--until"), Some(WHEN)),
    (T::Lit("-b"), None),
    (T::Lit("--boot"), None),
    (T::Lit("-k"), None),
    (T::Lit("--dmesg"), None),
    (T::Lit("-x"), None),
    (T::Lit("-f"), None),
    (T::Lit("--follow"), None),
    (T::Lit("-r"), None),
    (T::Lit("--reverse"), None),
    (T::Lit("-q"), None),
    (T::Lit("--no-pager"), None),
    (T::Lit("--no-hostname"), None),
    (T::Lit("--utc"), None),
    (T::Lit("--disk-usage"), None),
    (T::Lit("--list-boots"), None),
];
const IP_FLAGS: T = T::Any(&["-br", "-brief", "-4", "-6", "-s", "-d", "-c", "-j", "-p", "-o"]);
const IP_OBJECTS: T =
    T::Any(&["a", "addr", "address", "l", "link", "r", "route", "n", "neigh", "neighbour", "rule", "maddr"]);
const IP_SHOW: T = T::Any(&["show", "list", "ls"]);
const IPTABLES_OPTS: &[(T, Option<T>)] = &[
    (T::Short("LSnvx"), None),
    (T::Lit("--line-numbers"), None),
    (T::Lit("-t"), Some(T::Any(&["filter", "nat", "mangle", "raw", "security"]))),
];

/// The safe list: command families (bare names) whose argument shapes, as listed, read no file from the working
/// directory and run no code the requester wrote. Read forms and service control only: nothing that edits, installs,
/// runs a given program, opens an editor or a non-secure pager, or talks to another host.
const SAFE: &[(&str, &[P])] = &[
    (
        "systemctl",
        &[
            P::Options(SYSTEMCTL_OPTS),
            P::One(T::Any(UNIT_VERBS)),
            P::One(T::Unit),
            P::Many(T::Unit),
            P::Options(SYSTEMCTL_OPTS),
        ],
    ),
    ("systemctl", &[P::Options(SYSTEMCTL_OPTS), P::One(T::Any(SYSTEMCTL_LISTS)), P::Options(SYSTEMCTL_OPTS)]),
    ("systemctl", &[P::Options(SYSTEMCTL_OPTS)]),
    ("journalctl", &[P::Options(JOURNALCTL_OPTS)]),
    ("ss", &[P::Many(T::Short("tulnpaxsemoi46HOw"))]),
    ("ip", &[P::Many(IP_FLAGS), P::One(IP_OBJECTS), P::Opt(IP_SHOW)]),
    ("ip", &[P::Many(IP_FLAGS), P::One(IP_OBJECTS), P::One(IP_SHOW), P::Opt(T::Lit("dev")), P::One(T::Name)]),
    ("tailscale", &[P::One(T::Any(&["status", "ip", "version"])), P::Opt(T::Lit("--json"))]),
    ("tailscale", &[P::One(T::Any(&["serve", "funnel"])), P::One(T::Lit("status")), P::Opt(T::Lit("--json"))]),
    (
        "docker",
        &[P::One(T::Lit("ps")), P::Many(T::Any(&["-a", "--all", "-q", "--quiet", "-s", "--size", "-l", "--latest"]))],
    ),
    ("docker", &[P::One(T::Lit("images")), P::Many(T::Any(&["-a", "--all", "-q", "--quiet", "--no-trunc"]))]),
    ("docker", &[P::One(T::Lit("stats")), P::One(T::Lit("--no-stream")), P::Many(T::Name)]),
    ("docker", &[P::One(T::Any(&["version", "info"]))]),
    ("nginx", &[P::One(T::Lit("-t")), P::Opt(T::Lit("-q"))]),
    ("nginx", &[P::One(T::Lit("-s")), P::One(T::Lit("reload"))]),
    ("angie", &[P::One(T::Lit("-t")), P::Opt(T::Lit("-q"))]),
    ("angie", &[P::One(T::Lit("-s")), P::One(T::Lit("reload"))]),
    ("uname", &[P::Many(T::Short("asnrvmpio"))]),
    ("uptime", &[]),
    ("free", &[P::Many(T::Short("hmgwt"))]),
    ("df", &[P::Many(T::Short("hTiPl")), P::Many(T::Abs)]),
    ("du", &[P::Many(T::Short("shcx")), P::Many(T::Abs)]),
    ("lsblk", &[P::Many(T::Short("fpam"))]),
    ("ls", &[P::Many(T::Short("lahdtrS1i")), P::Many(T::Abs)]),
    ("stat", &[P::One(T::Abs), P::Many(T::Abs)]),
    ("ufw", &[P::One(T::Lit("status")), P::Opt(T::Any(&["verbose", "numbered"]))]),
    ("nft", &[P::One(T::Lit("list")), P::One(T::Lit("ruleset"))]),
    ("iptables", &[P::Options(IPTABLES_OPTS)]),
    ("ip6tables", &[P::Options(IPTABLES_OPTS)]),
    ("certbot", &[P::One(T::Lit("certificates"))]),
    ("fail2ban-client", &[P::One(T::Lit("status")), P::Opt(T::Name)]),
    ("fail2ban-client", &[P::One(T::Lit("ping"))]),
];

/// Directories a user (or every user) can write: a path below one could be a file the requester controls.
const USER_WRITABLE: &[&str] =
    &["/home", "/root", "/tmp", "/var/tmp", "/dev/shm", "/run/user", "/var/run/user", "/media", "/mnt", "/srv/tmp"];

/// One service's unit: a unit name without a suffix or ending in `.service`, `.socket`, `.timer` or `.target`, and
/// not a user manager (`user@1000.service`). A slice, scope, mount, device, path, swap or automount, or a user
/// manager, stands for many units at once (`journalctl -u system.slice` prints every service's log), so it is not
/// narrow. Globs never pass: `*`, `?` and `[` are not in the name's characters, nor is `=` (a journal field match
/// such as `_PID=1`). It starts with a letter: `systemctl status 1` reads an all-digit word as a PID and shows that
/// process's unit (PID 1: the whole system).
pub fn narrow_unit(a: &str) -> bool {
    const KINDS: &[&str] = &["service", "socket", "timer", "target"];
    a.starts_with(|c: char| c.is_ascii_alphabetic())
        && name_like(a, b":_.@-", 256)
        && !a.starts_with("user@")
        && a.rsplit_once('.').is_none_or(|(_, kind)| KINDS.contains(&kind) || !UNIT_KINDS.contains(&kind))
}

/// The unit kinds systemd knows (`systemd.unit(5)`); a dot followed by anything else is part of the name.
const UNIT_KINDS: &[&str] =
    &["service", "socket", "device", "mount", "automount", "swap", "target", "path", "timer", "slice", "scope"];

fn name_like(a: &str, extra: &[u8], max: usize) -> bool {
    let b = a.as_bytes();
    !b.is_empty()
        && b.len() <= max
        && b[0].is_ascii_alphanumeric()
        && b.iter().all(|c| c.is_ascii_alphanumeric() || extra.contains(c))
}

fn tok(t: T, a: &str) -> bool {
    match t {
        T::Lit(l) => a == l,
        T::Any(l) => l.contains(&a),
        T::Unit => narrow_unit(a),
        T::Name => name_like(a, b":_.-", 128),
        T::Num => !a.is_empty() && a.len() <= 9 && a.bytes().all(|c| c.is_ascii_digit()),
        T::Short(letters) => {
            a.strip_prefix('-').is_some_and(|f| !f.is_empty() && f.bytes().all(|c| letters.as_bytes().contains(&c)))
        }
        T::Abs => {
            a.len() <= 1024
                && a.starts_with('/')
                && a.bytes().all(|c| c.is_ascii_alphanumeric() || b"/_.@+:-".contains(&c))
                && (a == "/" || a[1..].split('/').all(|s| !s.is_empty() && s != "." && s != ".."))
                && !USER_WRITABLE.iter().any(|d| a == *d || a.strip_prefix(d).is_some_and(|r| r.starts_with('/')))
        }
    }
}

fn matches(ps: &[P], args: &[&str]) -> bool {
    let Some((p, rest)) = ps.split_first() else { return args.is_empty() };
    let one = |t: T| args.first().is_some_and(|a| tok(t, a)) && matches(rest, &args[1..]);
    match *p {
        P::One(t) => one(t),
        P::Opt(t) => matches(rest, args) || one(t),
        P::Many(t) => matches(rest, args) || (args.first().is_some_and(|a| tok(t, a)) && matches(ps, &args[1..])),
        P::Options(opts) => {
            matches(rest, args)
                || opts.iter().any(|&(flag, value)| {
                    let Some(a) = args.first() else { return false };
                    match value {
                        None => tok(flag, a) && matches(ps, &args[1..]),
                        Some(v) => {
                            let pair = tok(flag, a) && args.get(1).is_some_and(|b| tok(v, b)) && matches(ps, &args[2..]);
                            let joined = matches!(flag, T::Lit(l) if l.starts_with("--"))
                                && matches!(flag, T::Lit(l) if a.strip_prefix(l).and_then(|r| r.strip_prefix('=')).is_some_and(|x| tok(v, x)))
                                && matches(ps, &args[1..]);
                            pair || joined
                        }
                    }
                })
        }
    }
}

/// Whether `command` (as sudo runs it, without `sudo`) is on the safe list: a bare command name of a listed family
/// and arguments of one of its listed shapes.
pub fn safe_for_rule(command: &[String]) -> bool {
    let Some((first, args)) = command.split_first() else { return false };
    if args.len() > MAX_ARGS {
        return false;
    }
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    !discloses(command) && SAFE.iter().any(|(name, ps)| first == name && matches(ps, &args))
}

/// Whether `command` reads out data only root may see and that other services keep secret (review M2): their unit
/// files and environment (`systemctl cat`, `show`), container configuration and environment (`docker inspect`, full
/// command lines with `docker ps --no-trunc`), a container's output (`docker logs`), the whole web server
/// configuration (`nginx -T`, `angie -T`), and the journal beyond one unit or in a form with every field
/// (`journalctl` without `-u <unit>`, `-o verbose|json|export|...`). Such a command line gets no rule: an allow rule
/// would hand that data to every requester without a tap.
pub fn discloses(command: &[String]) -> bool {
    let Some((first, args)) = command.split_first() else { return false };
    let has = |w: &str| args.iter().any(|a| a == w);
    match first.as_str() {
        // `status` must name one service's unit or more, with only the options that shape its own output: no unit
        // prints every process of the system, a slice, user manager, PID, glob or path stands for many, and options
        // like `-o verbose` (every journal field), `--with-dependencies` or `-M` reach further (review).
        "systemctl" => {
            if has("cat") || has("show") {
                return true;
            }
            if !has("status") {
                return false;
            }
            let mut units = 0;
            let mut it = args.iter().map(String::as_str);
            while let Some(a) = it.next() {
                let lines = |v: Option<&str>| {
                    v.is_some_and(|v| !v.is_empty() && v.len() <= 9 && v.bytes().all(|c| c.is_ascii_digit()))
                };
                match a {
                    "status" | "--no-pager" | "-l" | "--full" => {}
                    "-n" | "--lines" => {
                        if !lines(it.next()) {
                            return true;
                        }
                    }
                    _ if a.starts_with("--lines=") => {
                        if !lines(a.strip_prefix("--lines=")) {
                            return true;
                        }
                    }
                    _ if a.starts_with('-') => return true,
                    _ if narrow_unit(a) => units += 1,
                    _ => return true,
                }
            }
            units == 0
        }
        // Container configuration, environment, files, processes and output, and full command lines (`--no-trunc`
        // except for a plain image listing, whose full IDs disclose nothing). Running a command in a container
        // (`exec`) is execution, not a read, and is left to the owner's rules and the judge like a shell.
        // `docker-compose` and `podman` read the same data through the same words.
        "docker" | "docker-compose" | "podman" => {
            const READS: &[&str] = &["inspect", "logs", "cp", "export", "save", "top", "attach"];
            let compose = first == "docker-compose" || has("compose") || has("stack");
            let image_listing = matches!(args.first().map(String::as_str), Some("images"))
                || (args.first().is_some_and(|a| a == "image")
                    && matches!(args.get(1).map(String::as_str), Some("ls" | "list")));
            READS.iter().any(|w| has(w))
                // `podman generate kube|systemd|spec` writes the container's spec, environment included.
                || (first == "podman" && has("generate"))
                || (compose && (has("config") || has("convert")))
                || (args.iter().any(|a| a.starts_with("--no-trunc")) && !image_listing)
        }
        "nginx" | "angie" => args.iter().any(|a| !a.starts_with("--") && a.starts_with('-') && a.contains('T')),
        "journalctl" => journal_discloses(args),
        _ => false,
    }
}

/// `journalctl` stays narrow only in known forms: entries of named single services (`-u`/`--unit`), limited by count,
/// time, priority or direction, in a short output format; or a form that prints no entries. Everything else, from a
/// field match (`_PID=1`, `+`) and another journal (`-D`, `--file`, `-M`, `--merge`) to an unknown or bundled option,
/// discloses: an allow list, so a form this check does not know asks.
/// A journalctl option with a value: its short and long spelling, and the check of the value.
type Valued<'a> = (&'a str, &'a str, &'a dyn Fn(&str) -> bool);

fn journal_discloses(args: &[String]) -> bool {
    const FLAGS: &[&str] = &[
        "--no-pager",
        "-r",
        "--reverse",
        "-f",
        "--follow",
        "-e",
        "--pager-end",
        "-q",
        "--quiet",
        "-x",
        "--catalog",
        "-l",
        "--full",
        "-a",
        "--all",
        "--no-hostname",
        "--utc",
        "-b",
        "--boot",
    ];
    const OUTPUTS: &[&str] = &[
        "short",
        "short-iso",
        "short-iso-precise",
        "short-precise",
        "short-monotonic",
        "short-unix",
        "short-full",
        "cat",
        "with-unit",
    ];
    let num = |v: &str| !v.is_empty() && v.len() <= 9 && v.bytes().all(|c| c.is_ascii_digit());
    let priority = |v: &str| {
        let names = ["emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"];
        v.split("..").all(|p| names.contains(&p) || (p.len() == 1 && p.as_bytes()[0].is_ascii_digit()))
    };
    let time = |v: &str| {
        !v.is_empty() && v.len() <= 64 && v.bytes().all(|c| c.is_ascii_alphanumeric() || b" :-+.".contains(&c))
    };
    // Options with a value, spelled `-x v`, `-xv` (short) or `--long v`, `--long=v`.
    let valued: &[Valued] = &[
        ("-u", "--unit", &narrow_unit),
        ("-n", "--lines", &num),
        ("-p", "--priority", &priority),
        ("-S", "--since", &time),
        ("-U", "--until", &time),
        ("-o", "--output", &|v: &str| OUTPUTS.contains(&v)),
    ];
    let (mut units, mut no_entries) = (0, false);
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        let next = args.get(i + 1).map(String::as_str);
        let mut step = None;
        for (short, long, ok) in valued {
            if a == *short || a == *long {
                step = Some(if next.is_some_and(ok) { 2 } else { 0 });
            } else if let Some(v) = a.strip_prefix(long).and_then(|r| r.strip_prefix('=')) {
                step = Some(if ok(v) { 1 } else { 0 });
            } else if let Some(v) = a.strip_prefix(short).filter(|v| !v.is_empty() && !a.starts_with("--")) {
                step = Some(if ok(v) { 1 } else { 0 });
            }
            if step.is_some() {
                if *short == "-u" && step != Some(0) {
                    units += 1;
                }
                break;
            }
        }
        match step {
            Some(0) => return true,
            Some(n) => i += n,
            None if FLAGS.contains(&a) => i += 1,
            None if a == "--disk-usage" || a == "--list-boots" => {
                no_entries = true;
                i += 1;
            }
            // A field match, `+`, another journal, an unknown or bundled option.
            None => return true,
        }
    }
    let follows = has_any(args, &["-f", "--follow"]);
    !(units > 0 || (no_entries && !follows))
}

fn has_any(args: &[String], words: &[&str]) -> bool {
    args.iter().any(|a| words.contains(&a.as_str()))
}

/// A rule id from the command: lowercase letters, digits and `-`, at most 64 bytes, not taken.
fn rule_id(command: &[String], taken: &HashSet<String>) -> String {
    let mut base = String::from("allow");
    for part in command {
        let p = part.rsplit('/').next().unwrap_or(part);
        let word: String = p
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' })
            .collect::<String>()
            .split('-')
            .filter(|w| !w.is_empty())
            .collect::<Vec<_>>()
            .join("-");
        if !word.is_empty() && base.len() + 1 + word.len() <= 56 {
            base.push('-');
            base.push_str(&word);
        }
    }
    let mut id = base.clone();
    let mut n = 2;
    while taken.contains(&id) || id == DEFAULT_RULE_ID {
        id = format!("{base}-{n}");
        n += 1;
    }
    id
}

/// The rule for a safe command line, or why there is none.
fn rule_for(
    policy: &Policy,
    command: &[String],
    argv: &[Vec<u8>],
    taken: &HashSet<String>,
    files_ok: &dyn Fn(&[Vec<u8>]) -> bool,
) -> Result<(String, String), &'static str> {
    if discloses(command) {
        return Err(DISCLOSES);
    }
    if !safe_for_rule(command) {
        return Err(NOT_SAFE);
    }
    if !files_ok(argv) {
        return Err(FILES);
    }
    // The safe charsets need no escaping; quote anyway so the text stays a TOML string whatever the list grows into.
    let quoted: Vec<String> =
        command.iter().map(|a| format!("\"{}\"", a.replace('\\', "\\\\").replace('"', "\\\""))).collect();
    let id = rule_id(command, taken);
    let toml = format!("[[rule]]\nid = \"{id}\"\nverdict = \"allow\"\ncommand = [{}]\n", quoted.join(", "));
    // The text parses on its own as the same exact rule, and the policy in force accepts it and then allows exactly
    // this command line by it.
    let Ok(alone) = Policy::parse(&format!("version = 1\ndefault = \"ask\"\n\n{toml}")) else { return Err(NOT_SAFE) };
    let Some(rule) = alone.rules.into_iter().next().filter(|r| r.id == id && !r.has_wildcard()) else {
        return Err(NOT_SAFE);
    };
    let Ok(with) = policy.with_rules(vec![rule]) else { return Err(OVERLAPS) };
    let o = with.evaluate_sudo(argv);
    if o.verdict != Verdict::Allow || o.rule_id != id {
        return Err(OVERLAPS);
    }
    Ok((id, toml))
}

/// The command lines of `decisions` approved at least `min` times in the last `days` days before `now`, never denied
/// in them, and still reaching `ask` by the default under `policy`: most approvals first, at most
/// [`MAX_SUGGESTIONS`], each with a rule if [`safe_for_rule`] and every check holds, else the reason. `files_ok` gets
/// the full sudo command line and must say whether the binary sudo resolves and every path in it sit on a chain only
/// root can write (the approver's `Trust::rule_files_ok`).
pub fn suggest(
    policy: &Policy,
    decisions: &[Decision],
    now: u64,
    days: u64,
    min: u32,
    files_ok: &dyn Fn(&[Vec<u8>]) -> bool,
) -> Vec<Suggestion> {
    let days = days.clamp(1, MAX_DAYS);
    let min = min.max(MIN_MIN);
    let since = now.saturating_sub(days * DAY);
    // By what sudo runs (for a plain `sudo [-u root] cmd`: the command; else the whole line): approvals, latest
    // approval, a full sudo command line, denied in the window.
    type Seen = (u32, u64, Vec<Vec<u8>>, bool);
    let mut by: BTreeMap<(bool, Vec<Vec<u8>>), Seen> = BTreeMap::new();
    for d in decisions.iter().filter(|d| d.at >= since && d.at <= now) {
        let key = match parse_sudo(&d.argv) {
            Invocation::Run { plain: true, target_root: true, command, .. } => (true, command),
            _ => (false, d.argv.get(1..).unwrap_or_default().to_vec()),
        };
        let e = by.entry(key).or_insert((0, 0, d.argv.clone(), false));
        if d.approved {
            e.0 = e.0.saturating_add(1);
            e.1 = e.1.max(d.at);
            e.2 = d.argv.clone();
        } else {
            e.3 = true;
        }
    }
    let mut taken: HashSet<String> = policy.rules.iter().map(|r| r.id.clone()).collect();
    let mut out = Vec::new();
    for ((plain, words), (approvals, last, argv, denied)) in by {
        if denied || approvals < min {
            continue;
        }
        // Still reaching ask by the default under the policy in force (no rule took it since).
        let now_outcome = policy.evaluate_sudo(&argv);
        if now_outcome.verdict != Verdict::Ask || now_outcome.rule_id != DEFAULT_RULE_ID {
            continue;
        }
        let command: Vec<String> = words.iter().map(|w| String::from_utf8_lossy(w).into_owned()).collect();
        let utf8 = words.iter().all(|w| std::str::from_utf8(w).is_ok());
        let rule = if !plain {
            Err(NOT_PLAIN)
        } else if !utf8 {
            Err(NOT_SAFE)
        } else {
            rule_for(policy, &command, &argv, &taken, files_ok)
        };
        if let Ok((id, _)) = &rule {
            taken.insert(id.clone());
        }
        let (rule, no_rule) = match rule {
            Ok(r) => (Some(r), None),
            Err(why) => (None, Some(why)),
        };
        out.push(Suggestion { command, words, approvals, last, rule, no_rule });
    }
    out.sort_by(|a, b| b.approvals.cmp(&a.approvals).then(b.last.cmp(&a.last)));
    out.truncate(MAX_SUGGESTIONS);
    out
}
