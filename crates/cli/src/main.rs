//! rootnod CLI. Implemented so far, all on the root-only admin socket (the approver accepts uid 0 only):
//! - `rootnod admin pending|approve <id>|deny <id>` (P1-07), the root-terminal path for development and break-glass;
//! - `rootnod admin enroll [--no-tailscale]` (P2-05): issues a single-use token, serves root's own enrolment page for
//!   the length of the enrolment (`rootnod_cli::enroll_web`, exposed with `tailscale serve` in the foreground), waits for
//!   the device, and pins the passkey only if root, at a terminal, types the end of the fingerprint the device shows;
//! - `rootnod admin credentials` and `rootnod admin revoke <fingerprint>`;
//! - `rootnod run --secret ENV=name -- <cmd>` and `rootnod secret get <name>` (P3-02, `rootnod_cli::secret`), with
//!   `--secret-file`/`--secret-dir` (P7-03, `rootnod_cli::files`) and `run [--profile p] -- <cmd>` (P7-02,
//!   `rootnod_cli::profile`);
//! - `rootnod admin secret list|set <name>|rm <name>|policy <name> <policy>` and `rootnod admin vault status|check|rotate|keygen <version>` (P3-01).
#![forbid(unsafe_code)]

use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rootnod_cli::admin::{self, DEFAULT_ADMIN_SOCKET};
use rootnod_cli::enroll_web::{EnrollWeb, Listener, PAGE_BUILT};

const ENROLL_SOCKET: &str = "/run/rootnod/enroll.sock";
/// Fixed locations only: root never resolves `tailscale` through PATH.
use rootnod_cli::tailscale::TAILSCALE;

fn usage() -> ExitCode {
    eprintln!(
        "usage: rootnod --version\n       rootnod run [--wait <dur>] (--secret ENV=name | --secret-file ENV=name[:file] | --secret-dir ENV=name[:file])... -- <command> [args...]\n       rootnod run [--wait <dur>] [--profile <p>] -- <command> [args...]   (secrets named in .rootnod.toml; --wait keeps the request on the phone up to <dur>, e.g. 30m)\n       rootnod secret list\n       rootnod secret get <name>   (always asks the owner)\n       rootnod helper git-credential <name> get|store|erase   (git credential helper)\n       rootnod helper headers <name> [--header <Name>] [--scheme <Scheme>|--no-scheme]   (MCP header helper)\n       rootnod doctor [--scan]\n       rootnod hook pre-commit   (refuses staged files with a known token format)\n       rootnod admin [--socket <path>] pending\n       rootnod admin [--socket <path>] approve <id>\n       rootnod admin [--socket <path>] deny <id>\n       rootnod admin [--socket <path>] enroll [--no-tailscale]\n       rootnod admin [--socket <path>] credentials\n       rootnod admin [--socket <path>] revoke <fingerprint>\n       rootnod admin tailscale setup [--dry-run] [--port <port>] [--hub-config <path>] [--approver-config <path>]\n       rootnod admin [--socket <path>] secret list|set <name>|rm <name>|rename <old> <new>|bind <name> [<dir>...|off]|group-grant <group> [on|off]|policy <name> <policy>|describe <name> <text>|helper <name> on|off|rotate-by <name> <YYYY-MM-DD>|off|leaked <name>\n       rootnod admin [--socket <path>] secret import <manifest> [--dry-run] [--allow-loose] [--owner <uid>]|verify <manifest>|quarantine <manifest> --confirm-switched [--strip-keys|--whole-files]\n       rootnod admin [--socket <path>] secret proxy <name> <https url> [--header <Name>] [--scheme <S>|--no-scheme] | proxy <name> off\n       rootnod admin [--socket <path>] secret github-app <key> --token <name> --app-id <n> --installation <n> [--repo <r>]... [--permission <p>=<level>]... [--api <url>] | github-app <key> off\n       rootnod admin [--socket <path>] auto status|pause|resume\n       rootnod admin auto eval <corpus-dir> [--runs <n>] [--judge-socket <path>] [--language <tag>] [--timeout <secs>]   (root: asks the real judge)\n       rootnod admin [--socket <path>] vault status|check|rotate\n       rootnod admin [--socket <path>] sudo suggest [--days <n>] [--min <n>]   (allow rules for command lines approved often)\n       rootnod admin [--socket <path>] vault recovery export|verify|restore [--vault <dir>] [--to <credential>]\n       rootnod admin vault keygen <version> | systemd-creds encrypt ..."
    );
    ExitCode::from(2)
}

fn report(r: Result<(), String>) -> ExitCode {
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("rootnod: {e}");
            ExitCode::FAILURE
        }
    }
}

/// `rootnod admin auto eval <corpus-dir> ...`: exit 0 when every case passed, 1 when one failed (a judge that gave no
/// usable answer included), 2 on a usage or setup error.
fn auto_eval(args: &[&str]) -> ExitCode {
    let opts = match rootnod_cli::auto::EvalOpts::parse(args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("rootnod: {e}\n{}", rootnod_cli::auto::USAGE);
            return ExitCode::from(2);
        }
    };
    match rootnod_cli::auto::run_eval(&opts, &mut std::io::stdout()) {
        Ok(s) if s.failed == 0 => ExitCode::SUCCESS,
        Ok(_) => ExitCode::FAILURE,
        Err(e) => {
            eprintln!("rootnod: {e}");
            ExitCode::from(2)
        }
    }
}

fn admin_ok(socket: &Path, line: &str) -> Result<Vec<String>, String> {
    admin::call_ok(socket, line)
}

/// `rootnod admin sudo suggest [--days N] [--min N]` (P8-03): sudo command lines the owner approved again and again,
/// each with an allow rule to paste into the policy file. Read-only; the approver checks every rule against the
/// policy in force.
fn sudo_suggest(socket: &Path, args: &[&str]) -> Result<(), String> {
    use rootnod_policy::suggest::{DEFAULT_DAYS, DEFAULT_MIN, MAX_DAYS, MIN_MIN};
    let (mut days, mut min) = (DEFAULT_DAYS, u64::from(DEFAULT_MIN));
    let usage = || "usage: rootnod admin sudo suggest [--days <1-90>] [--min <2 or more>]".to_string();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let v: u64 = it.next().and_then(|v| v.parse().ok()).ok_or_else(usage)?;
        match *a {
            "--days" if (1..=MAX_DAYS).contains(&v) => days = v,
            "--min" if v >= u64::from(MIN_MIN) && v <= 10_000 => min = v,
            _ => return Err(usage()),
        }
    }
    let lines = admin_ok(socket, &format!("sudo-suggest {days} {min}"))?;
    // The approver escapes command lines already; anything outside printable ASCII is escaped again here, so no
    // control, bidi or zero-width character reaches the terminal whatever the socket sends.
    let clean = printable;
    let (mut rules, mut seen) = (Vec::new(), Vec::new());
    let mut head = None;
    for l in &lines {
        if let Some(s) = l.strip_prefix("SUGGEST ") {
            let mut f = s.splitn(3, '\t');
            if let (Some(count), Some(_last), Some(cmd)) = (f.next(), f.next(), f.next()) {
                head = Some(format!("# approved {} times in {days} days: sudo {}\n", clean(count), clean(cmd)));
            }
        } else if let Some(h) = l.strip_prefix("RULE ") {
            let text = rootnod_vault::hex::decode(h).and_then(|b| String::from_utf8(b.to_vec()).ok());
            if let (Some(head), Some(text)) = (head.take(), text) {
                rules.push(format!("{head}{text}"));
            }
        } else if let Some(s) = l.strip_prefix("SEEN ") {
            let mut f = s.splitn(4, '\t');
            if let (Some(count), Some(_last), Some(why), Some(cmd)) = (f.next(), f.next(), f.next(), f.next()) {
                seen.push(format!(
                    "  {}x  sudo {}\n       no rule suggested: {}\n",
                    clean(count),
                    clean(cmd),
                    clean(why)
                ));
            }
        }
    }
    if rules.is_empty() && seen.is_empty() {
        println!("Nothing approved {min} times in {days} days that still asks by the default.");
        return Ok(());
    }
    if !rules.is_empty() {
        println!(
            "# {} suggested allow rule(s) for /etc/rootnod/policy.toml, for you to review. Each runs exactly the",
            rules.len()
        );
        println!("# command line shown as root without asking, from any directory and for any requester. Add only the");
        println!("# ones you are sure of, through an approved sudo (e.g. `sudoedit /etc/rootnod/policy.toml`).\n");
        for r in &rules {
            println!("{r}");
        }
    }
    if !seen.is_empty() {
        println!("Also approved often (no ready rule):");
        for s in &seen {
            print!("{s}");
        }
    }
    Ok(())
}

/// Lists the credentials; returns how many are active.
fn credentials(socket: &Path) -> Result<usize, String> {
    let mut active = 0;
    for l in admin_ok(socket, "credentials")? {
        let f: Vec<&str> = l.split('\t').collect();
        if let [fp, alg, be, state] = f.as_slice() {
            let alg = match *alg {
                "-7" => "ES256",
                "-8" => "EdDSA",
                other => other,
            };
            let synced = if *be == "true" { "synced passkey" } else { "device-bound key" };
            println!("{fp}  {state:7}  {alg}  {synced}");
            active += usize::from(*state == "active");
        }
    }
    Ok(active)
}

/// `tailscale serve --https=<port> unix:<socket>` in the foreground for the length of the enrolment: the mapping goes
/// away with the process. It refuses a port that another serve handler already uses.
struct Serve {
    child: Child,
    bin: &'static str,
    port: u16,
}

impl Serve {
    fn bin() -> Result<&'static str, String> {
        TAILSCALE
            .iter()
            .copied()
            .find(|p| Path::new(p).is_file())
            .ok_or_else(|| "tailscale not found (use --no-tailscale and expose the socket yourself)".into())
    }

    /// The enrolment origin is only trustworthy if nobody but root can change what tailscale serves: with an operator
    /// user, the agent (as the owner) could remap the port to its own page mid-enrolment and read the token.
    fn check_no_operator(bin: &str) -> Result<(), String> {
        let out = Command::new(bin)
            .args(["debug", "prefs"])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .map_err(|e| format!("tailscale debug prefs: {e}"))?;
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).map_err(|_| "tailscale debug prefs: no JSON")?;
        match v.get("OperatorUser").and_then(|o| o.as_str()) {
            Some(op) if !op.is_empty() => Err(format!(
                "tailscale has an operator user ({op}), who could take over the enrolment page; remove it with \
                 `tailscale set --operator=` first"
            )),
            _ => Ok(()),
        }
    }

    fn start(bin: &'static str, port: u16, socket: &Path) -> Result<Self, String> {
        if Self::port_in_use(bin, port)? {
            return Err(format!(
                "port {port} already has a tailscale serve handler; set enroll_port in approver.toml to a free port, or if \
                 it is left over from an enrolment that was killed, remove it with: {bin} serve --https={port} off"
            ));
        }
        let child = Command::new(bin)
            .args(["serve", &format!("--https={port}"), &format!("unix:{}", socket.display())])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("tailscale serve: {e}"))?;
        let mut serve = Serve { child, bin, port };
        std::thread::sleep(Duration::from_secs(1));
        if let Ok(Some(status)) = serve.child.try_wait() {
            return Err(format!("tailscale serve exited ({status})"));
        }
        if !Self::port_in_use(bin, port)? {
            serve.stop();
            return Err("tailscale serve did not take the port".into());
        }
        Ok(serve)
    }

    fn port_in_use(bin: &str, port: u16) -> Result<bool, String> {
        let out = Command::new(bin)
            .args(["serve", "status", "--json"])
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("tailscale serve status: {e}"))?;
        if !out.status.success() {
            return Err("tailscale serve status failed".into());
        }
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or(serde_json::Value::Null);
        // The enrolment's own serve runs in the foreground, so it is listed under `Foreground`, not at the top.
        Ok(rootnod_cli::tailscale::serves_port(&v, port))
    }

    fn stop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if Self::port_in_use(self.bin, self.port).unwrap_or(false) {
            eprintln!(
                "rootnod: the enrolment port is still served; remove it with: {} serve --https={} off",
                self.bin, self.port
            );
        }
    }
}

impl Drop for Serve {
    fn drop(&mut self) {
        self.stop();
    }
}

/// The root-only socket the enrolment page is served on; removed again when dropped.
struct EnrollSocket(PathBuf);

impl EnrollSocket {
    fn bind(path: &Path) -> Result<(Self, std::os::unix::net::UnixListener), String> {
        match std::fs::symlink_metadata(path) {
            Ok(m) if std::os::unix::fs::FileTypeExt::is_socket(&m.file_type()) => {
                std::fs::remove_file(path).map_err(|e| e.to_string())?
            }
            Ok(_) => return Err(format!("{} exists and is not a socket", path.display())),
            Err(_) => {}
        }
        let l = std::os::unix::net::UnixListener::bind(path).map_err(|e| format!("{}: {e}", path.display()))?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())?;
        Ok((EnrollSocket(path.to_path_buf()), l))
    }
}

impl Drop for EnrollSocket {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// What one enrolment leaves running: the `tailscale serve` mapping, the page socket and the token. Taken down when
/// enrol returns, whichever way, and also on SIGINT, SIGTERM or SIGHUP (Ctrl-C, `kill`, a closed SSH session), where
/// no destructor would run: a mapping must never outlive the enrolment.
#[derive(Default)]
struct Session {
    serve: Option<Serve>,
    sock: Option<EnrollSocket>,
    token: Option<String>,
}

struct Teardown {
    session: Arc<Mutex<Session>>,
    admin: PathBuf,
}

impl Teardown {
    fn new(admin: &Path) -> Result<Self, String> {
        let t = Teardown { session: Arc::default(), admin: admin.to_path_buf() };
        let mut signals = signal_hook::iterator::Signals::new([
            signal_hook::consts::SIGINT,
            signal_hook::consts::SIGTERM,
            signal_hook::consts::SIGHUP,
        ])
        .map_err(|e| format!("signals: {e}"))?;
        let (session, admin) = (t.session.clone(), t.admin.clone());
        std::thread::spawn(move || {
            if let Some(sig) = signals.forever().next() {
                Self::run(&session, &admin);
                eprintln!();
                eprintln!("rootnod: interrupted, nothing enrolled");
                std::process::exit(128 + sig);
            }
        });
        Ok(t)
    }

    /// Under the lock, so a signal waits until a half-started mapping is recorded.
    fn with<T>(&self, f: impl FnOnce(&mut Session) -> T) -> T {
        f(&mut self.session.lock().unwrap_or_else(std::sync::PoisonError::into_inner))
    }

    /// The token is cancelled whatever its state (after a successful enrolment it is already gone, and the call fails
    /// harmlessly). The mapping goes before the socket.
    fn run(session: &Mutex<Session>, admin: &Path) {
        let mut s = std::mem::take(&mut *session.lock().unwrap_or_else(std::sync::PoisonError::into_inner));
        if let Some(token) = s.token.take() {
            let _ = admin::call(admin, &format!("enroll-cancel {token}"));
        }
        drop(s.serve.take());
        drop(s.sock.take());
    }
}

impl Drop for Teardown {
    fn drop(&mut self) {
        Self::run(&self.session, &self.admin);
    }
}

/// The enrolment ceremony on the root terminal (ADR-0003 §6 and its P2-05 amendment, THREAT_MODEL H-6). Root must be
/// at a terminal: the confirmation is the last four characters of the fingerprint the device shows, which input piped
/// or typed ahead of time cannot know. The page the device uses is served by this process, not by the hub.
fn enroll(socket: &Path, tailscale: bool) -> Result<(), String> {
    use std::io::IsTerminal;
    if !std::io::stdin().is_terminal() {
        return Err("enroll needs a terminal: root confirms the fingerprint by typing part of it".into());
    }
    // Nothing the agent could reach may see this terminal: it would read the link and could type the confirmation.
    // Every process that sees it must run as root (rootnod_cli::tty).
    rootnod_cli::tty::check(&rootnod_cli::tty::Proc::default(), std::process::id()).map_err(|why| {
        format!(
            "enroll needs a terminal only root can see, and this one is not: {why}. Log in as root (SSH as root or \
             the console), outside tmux or screen: your own SSH session runs as you, and so does the agent"
        )
    })?;
    if !PAGE_BUILT {
        return Err("this rootnod binary was built without the enrolment page (build web/ first)".into());
    }
    // Everything that can fail before a device is involved fails before a token exists.
    let tailscale = if tailscale { Some(Serve::bin()?) } else { None };
    if let Some(bin) = tailscale {
        Serve::check_no_operator(bin)?;
    }
    let teardown = Teardown::new(socket)?;
    let lines = admin_ok(socket, "enroll")?;
    let f: Vec<&str> = lines.first().map(|l| l.split(' ').collect()).unwrap_or_default();
    let [_, token, secs, origin] = f.as_slice() else { return Err("unexpected answer".into()) };
    let port: u16 = origin.rsplit(':').next().and_then(|p| p.parse().ok()).ok_or("enroll origin has no port")?;

    teardown.with(|s| s.token = Some(token.to_string()));
    let (sock, listener) = EnrollSocket::bind(Path::new(ENROLL_SOCKET))?;
    teardown.with(|s| s.sock = Some(sock));
    let web = Arc::new(EnrollWeb::new(socket.to_path_buf(), origin.to_string()));
    std::thread::spawn(move || web.serve(Listener::Unix(listener)));
    if let Some(bin) = tailscale {
        teardown.with(|s| Serve::start(bin, port, Path::new(ENROLL_SOCKET)).map(|v| s.serve = Some(v)))?;
    } else {
        println!("Serving the enrolment page on {ENROLL_SOCKET}; expose it at {origin} yourself.");
    }

    println!(
        "Open this link on the device you want to enrol (valid for {} min, single use):",
        secs.parse::<u64>().unwrap_or(0) / 60
    );
    println!();
    println!("    {origin}/#{token}");
    println!();
    println!("Waiting for the device...");
    let (fingerprint, alg, synced, voucher) = loop {
        std::thread::sleep(Duration::from_secs(1));
        let status = admin_ok(socket, &format!("enroll-status {token}"))?;
        let s = status.first().map(String::as_str).unwrap_or_default();
        if let Some(rest) = s.strip_prefix("REGISTERED ") {
            let p: Vec<&str> = rest.split(' ').collect();
            let [fp, alg, be, v] = p.as_slice() else { return Err("unexpected answer".into()) };
            if fp.len() != 19 || !fp.is_ascii() {
                return Err("unexpected fingerprint".into());
            }
            break (fp.to_string(), alg.to_string(), *be == "true", v.to_string());
        }
        if let Some(why) = s.strip_prefix("FAILED ") {
            return Err(format!("enrolment failed: {why}"));
        }
    };
    let kind = match alg.as_str() {
        "-7" => "ES256",
        "-8" => "EdDSA",
        _ => "unknown algorithm",
    };
    println!();
    println!(
        "The device registered a passkey ({kind}, {}).",
        if synced { "synced passkey" } else { "device-bound key" }
    );
    if voucher == "first" {
        println!("This is the first passkey, so no enrolled passkey vouched for it.");
    } else {
        println!("The enrolled passkey {voucher} vouched for it.");
    }
    println!();
    // The end is not shown here, so the answer has to come from the device.
    println!("Its fingerprint begins");
    println!();
    println!("    {}-····", &fingerprint[..fingerprint.len() - 5]);
    println!();
    println!("Compare it with the device. If it matches, type the last four characters the DEVICE shows;");
    print!("anything else cancels: ");
    std::io::stdout().flush().map_err(|e| e.to_string())?;
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer).map_err(|e| e.to_string())?;
    let tail = &fingerprint[fingerprint.len() - 4..];
    if !answer.trim().eq_ignore_ascii_case(tail) {
        admin_ok(socket, &format!("enroll-confirm {token} no"))?;
        return Err("not enrolled (fingerprint not confirmed)".into());
    }
    admin_ok(socket, &format!("enroll-confirm {token} yes {fingerprint}"))?;
    println!("Enrolled. Passkeys:");
    if credentials(socket)? < 2 {
        println!();
        println!("Enrol a second passkey (another device or a security key) before switching rootnod on: with one, a");
        println!("lost device leaves only the break-glass path.");
    }
    Ok(())
}

/// Reads a secret value: hidden from a terminal (one line), or all of stdin otherwise. One trailing newline is
/// dropped either way.
fn read_value(name: &str) -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
    use std::io::{IsTerminal, Read};
    use zeroize::Zeroizing;
    let max = rootnod_vault::MAX_VALUE;
    let stdin = std::io::stdin();
    let mut value = Zeroizing::new(Vec::with_capacity(max + 3));
    if stdin.is_terminal() {
        use nix::sys::termios::{LocalFlags, SetArg, tcgetattr, tcsetattr};
        let saved = tcgetattr(&stdin).map_err(|e| e.to_string())?;
        let mut quiet = saved.clone();
        quiet.local_flags.remove(LocalFlags::ECHO);
        eprint!("Value for {name} (not shown): ");
        tcsetattr(&stdin, SetArg::TCSAFLUSH, &quiet).map_err(|e| e.to_string())?;
        let mut line = Zeroizing::new(String::with_capacity(max + 2));
        let read = stdin.read_line(&mut line);
        // Input still waiting after the line means a multi-line paste: only the first line was read.
        let more = {
            use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
            use std::os::fd::AsFd;
            let mut fds = [PollFd::new(stdin.as_fd(), PollFlags::POLLIN)];
            poll(&mut fds, PollTimeout::ZERO).is_ok_and(|n| n > 0)
        };
        let _ = tcsetattr(&stdin, SetArg::TCSAFLUSH, &saved);
        eprintln!();
        read.map_err(|e| e.to_string())?;
        // The terminal drops what is typed past 4095 bytes on a line, so a line that long may be cut off.
        if more || line.len() >= 4095 || !line.ends_with('\n') {
            return Err(format!(
                "a value at the terminal is one line under 4 KiB; pipe longer or multi-line values in: \
                 rootnod admin secret set {name} < file"
            ));
        }
        value.extend_from_slice(line.as_bytes());
    } else {
        // One byte past a value of the largest size and its newline: anything longer is refused, never cut.
        stdin.lock().take(max as u64 + 3).read_to_end(&mut value).map_err(|e| e.to_string())?;
    }
    if value.ends_with(b"\n") {
        value.pop();
        if value.ends_with(b"\r") {
            value.pop();
        }
    }
    if value.is_empty() || value.len() > max {
        return Err(format!("a secret value is 1 byte to {} KiB", max / 1024));
    }
    Ok(value)
}

fn owner_opt(opts: &[&str]) -> Result<Option<u32>, String> {
    match opts {
        [] => Ok(None),
        ["--owner", u] => u.parse().map(Some).map_err(|_| "--owner needs a uid".into()),
        _ => Err("unknown option; only --owner <uid>".into()),
    }
}

fn read_manifest(path: &str, owner: u32) -> Result<Vec<rootnod_cli::import::Entry>, String> {
    rootnod_cli::import::read_manifest(Path::new(path), owner)
}

fn secret(socket: &Path, args: &[&str]) -> Result<(), String> {
    match args {
        ["list"] => {
            let lines = admin_ok(socket, "secrets")?;
            if lines.is_empty() {
                println!("No secrets.");
            }
            for l in lines {
                let f: Vec<&str> = l.split('\t').collect();
                if let [name, kek, _created, updated, policy, rest @ ..] = f.as_slice() {
                    let desc = rest.first().copied().unwrap_or("");
                    let updated = updated.parse().map_or_else(|_| (*updated).to_string(), rootnod_cli::recovery::utc);
                    println!("{}", format!("{name}  {policy}  key v{kek}  updated {updated}  {desc}").trim_end());
                    if let Some(u) = rest.get(1..).and_then(rootnod_cli::secret::Usage::parse) {
                        println!("    {}", u.words());
                    }
                }
            }
            Ok(())
        }
        ["set", name] if rootnod_vault::valid_name(name) => {
            let value = read_value(name)?;
            let hex = rootnod_vault::hex::encode(&value);
            // Sized up front: no reallocation leaves a copy of the value behind.
            let mut line = zeroize::Zeroizing::new(String::with_capacity(12 + name.len() + hex.len()));
            line.push_str("secret-set ");
            line.push_str(name);
            line.push(' ');
            line.push_str(&hex);
            admin_ok(socket, &line)?;
            println!("Stored {name}.");
            Ok(())
        }
        ["rotate-by", name, date] if rootnod_vault::valid_name(name) => {
            admin_ok(socket, &format!("secret-rotate-by {name} {date}"))?;
            if *date == "off" {
                println!("{name}: no rotation date");
            } else {
                println!("{name}: rotate by {date} (shown in the lists and on the phone; a reminder, it changes no policy)");
            }
            Ok(())
        }
        ["helper", name, on @ ("on" | "off")] if rootnod_vault::valid_name(name) => {
            admin_ok(socket, &format!("secret-helper {name} {on}"))?;
            println!("{name}: helper {on}");
            Ok(())
        }
        ["leaked", name] if rootnod_vault::valid_name(name) => {
            let rows = admin_ok(socket, &format!("secret-leaked {name}"))?;
            println!("{name} is now never released (policy deny); requests still waiting for it were denied.");
            let rows: Vec<Vec<&str>> =
                rows.iter().filter_map(|l| l.strip_prefix("RELEASE ")).map(|l| l.split('\t').collect()).collect();
            if rows.is_empty() {
                println!("The access log holds no release of {name}.");
            } else {
                println!("Released {} time(s) recently, newest first (time UTC, uid, session, cwd, variable, command):", rows.len());
                for r in &rows {
                    if let [at, uid, session, cwd, env, cmd] = r.as_slice() {
                        let at = at.parse().map_or_else(|_| (*at).to_string(), rootnod_cli::recovery::utc);
                        println!("  {at}  uid {uid}  {session}  in {cwd}  as {env}  {cmd}");
                    }
                }
            }
            println!("Next: revoke and rotate it at its provider, then `rootnod admin secret set {name}` with the new");
            println!("value and `rootnod admin secret policy {name} <policy>` to release it again.");
            Ok(())
        }
        ["rm", name] if rootnod_vault::valid_name(name) => {
            admin_ok(socket, &format!("secret-rm {name}"))?;
            println!("Deleted {name}.");
            Ok(())
        }
        ["group-grant", group] => {
            let on = admin_ok(socket, &format!("secret-group-grant {group}"))?.iter().any(|l| l == "ON");
            println!("{group}: group grants {}", if on { "on" } else { "off" });
            Ok(())
        }
        ["group-grant", group, on @ ("on" | "off")] => {
            admin_ok(socket, &format!("secret-group-grant {group} {on}"))?;
            if *on == "on" {
                println!("{group}: the phone may now offer one approval for all ask+grant secrets of {group}/ in one agent session.");
            } else {
                println!("{group}: no more group grants (grants already made run out as they would).");
            }
            Ok(())
        }
        ["bind", name] if rootnod_vault::valid_name(name) => {
            let dirs = admin_ok(socket, &format!("secret-bind {name}"))?;
            let dirs: Vec<&str> = dirs.iter().filter_map(|l| l.strip_prefix("BOUND ")).collect();
            if dirs.is_empty() {
                println!("{name}: not bound to a project (released as its policy says, from any directory)");
            } else {
                println!("{name}: bound to {}", dirs.join(", "));
            }
            Ok(())
        }
        ["bind", name, "off"] if rootnod_vault::valid_name(name) => {
            admin_ok(socket, &format!("secret-bind {name} off"))?;
            println!("{name}: no longer bound to a project.");
            Ok(())
        }
        ["bind", name, dirs @ ..] if rootnod_vault::valid_name(name) => {
            // The kernel shows a working directory with symlinks resolved, so the binding is too.
            let mut real = Vec::new();
            for d in dirs {
                let p = std::fs::canonicalize(d).map_err(|e| format!("{d}: {e}"))?;
                if !p.is_dir() {
                    return Err(format!("{d} is not a directory"));
                }
                real.push(p.to_str().ok_or_else(|| format!("{d}: not UTF-8"))?.to_string());
            }
            admin_ok(socket, &format!("secret-bind {name} {}", real.join(" ")))?;
            println!("{name}: bound to {}. From any other directory, allow and granted requests ask.", real.join(", "));
            println!("A label against mix-ups, not a boundary: the agent's user can change its working directory.");
            Ok(())
        }
        ["rename", old, new] if rootnod_vault::valid_name(old) && rootnod_vault::valid_name(new) => {
            admin_ok(socket, &format!("secret-rename {old} {new}"))?;
            println!("Renamed {old} to {new}. Update the profiles and commands that name {old}.");
            Ok(())
        }
        ["policy", name, policy] if rootnod_vault::valid_name(name) => {
            let p: rootnod_vault::SecretPolicy = policy.parse()?;
            admin_ok(socket, &format!("secret-policy {name} {p}"))?;
            println!("{name}: {p}");
            Ok(())
        }
        ["describe", name, words @ ..] if rootnod_vault::valid_name(name) => {
            let d = words.join(" ");
            if !rootnod_vault::valid_description(&d) {
                return Err(rootnod_vault::VaultError::BadDescription.to_string());
            }
            let hex = rootnod_vault::hex::encode(d.as_bytes());
            admin_ok(socket, format!("secret-describe {name} {}", hex.as_str()).trim_end())?;
            println!("{name}: {}", if d.is_empty() { "no description" } else { &d });
            Ok(())
        }
        ["import", manifest, opts @ ..] => {
            let (mut dry, mut loose, mut owner) = (false, false, None);
            let mut it = opts.iter();
            while let Some(o) = it.next() {
                match *o {
                    "--dry-run" => dry = true,
                    "--allow-loose" => loose = true,
                    "--owner" => owner = Some(it.next().and_then(|u| u.parse().ok()).ok_or("--owner needs a uid")?),
                    _ => {
                        return Err(
                            "usage: rootnod admin secret import <manifest> [--dry-run] [--allow-loose] [--owner <uid>]"
                                .into(),
                        );
                    }
                }
            }
            let owner = rootnod_cli::import::file_owner(owner)?;
            let entries = read_manifest(manifest, owner)?;
            // A policy looser than ask must be visible on the command line the owner approves, not only in the file.
            let loose_ones: Vec<&str> = entries
                .iter()
                .filter(|e| matches!(e.policy.parse(), Ok(rootnod_vault::SecretPolicy::Allow | rootnod_vault::SecretPolicy::AskGrant { .. })))
                .map(|e| e.name.as_str())
                .collect();
            if !loose && !loose_ones.is_empty() {
                return Err(format!(
                    "{} would be released with fewer prompts than ask ({}); add --allow-loose to confirm",
                    loose_ones.len(),
                    loose_ones.join(", ")
                ));
            }
            rootnod_cli::import::import(socket, &entries, dry, owner)
        }
        ["verify", manifest, opts @ ..] => {
            let owner = rootnod_cli::import::file_owner(owner_opt(opts)?)?;
            let entries = read_manifest(manifest, owner)?;
            let r = rootnod_cli::import::verify(socket, &entries, owner)?;
            let bad = r.iter().filter(|(_, ok)| !ok).count();
            if bad > 0 { Err(format!("{bad} of {} do not match", r.len())) } else { Ok(()) }
        }
        ["quarantine", manifest, "--confirm-switched", opts @ ..] => {
            use rootnod_cli::import::KeyFiles;
            let mut key_files = KeyFiles::Keep;
            let mut rest: Vec<&str> = Vec::new();
            for o in opts.iter().copied() {
                match (o, key_files) {
                    ("--strip-keys", KeyFiles::Keep) => key_files = KeyFiles::StripKeys,
                    ("--whole-files", KeyFiles::Keep) => key_files = KeyFiles::Whole,
                    ("--strip-keys" | "--whole-files", _) => {
                        return Err("pass one of --strip-keys and --whole-files".into());
                    }
                    _ => rest.push(o),
                }
            }
            let owner = rootnod_cli::import::file_owner(owner_opt(&rest)?)?;
            let entries = read_manifest(manifest, owner)?;
            let stamp = {
                let secs = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs());
                let days = secs / 86_400;
                // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
                let z = days as i64 + 719_468;
                let era = z.div_euclid(146_097);
                let doe = z - era * 146_097;
                let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
                let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
                let mp = (5 * doy + 2) / 153;
                let d = doy - (153 * mp + 2) / 5 + 1;
                let m = if mp < 10 { mp + 3 } else { mp - 9 };
                let y = yoe + era * 400 + i64::from(m <= 2);
                format!("{y:04}{m:02}{d:02}")
            };
            rootnod_cli::import::quarantine(
                socket,
                &entries,
                Path::new(rootnod_cli::import::QUARANTINE_DIR),
                &stamp,
                owner,
                key_files,
            )
        }
        ["quarantine", ..] => Err(
            "quarantine moves the files away: first switch every user of them to the vault, then run \
             rootnod admin secret quarantine <manifest> --confirm-switched"
                .into(),
        ),
        // Proxy routes and GitHub Apps (P7-07, P7-08).
        [cmd @ ("proxy" | "github-app"), rest @ ..] => rootnod_cli::proxy_admin::run(socket, cmd, rest),
        ["set" | "rm" | "policy" | "describe", ..] => Err(format!("{}", rootnod_vault::VaultError::BadName)),
        _ => Err("usage: rootnod admin secret list|set <name>|rm <name>|policy <name> ask|ask+grant[:<minutes>]|allow|deny\n\
                  \x20      rootnod admin secret describe <name> <text>|import <manifest> [--dry-run]|verify <manifest>\n\
                  \x20      rootnod admin secret quarantine <manifest> --confirm-switched [--strip-keys|--whole-files]"
            .into()),
    }
}

fn vault(socket: &Path, args: &[&str]) -> Result<(), String> {
    match args {
        ["status"] => {
            for l in admin_ok(socket, "vault-status")? {
                if let ["STATUS", keys, in_use, n] = l.split(' ').collect::<Vec<_>>().as_slice() {
                    println!("Vault on: {n} secrets. Key versions loaded: {keys}; in use: {in_use}.");
                }
                match l.strip_prefix("RECOVERY ") {
                    Some("verified") => println!("Paper copy of the key: verified."),
                    Some("exported") => {
                        println!("Paper copy of the key: exported, never checked: rootnod admin vault recovery verify")
                    }
                    Some(_) => println!(
                        "Paper copy of the key: none for every loaded version: rootnod admin vault recovery export"
                    ),
                    None => {}
                }
                if let ["STATUS", keys, in_use, _] = l.split(' ').collect::<Vec<_>>().as_slice() {
                    let newest = keys.rsplit(',').next();
                    if in_use.split(',').any(|v| v != "-" && Some(v) != newest) {
                        println!("Some secrets use an older key: run `rootnod admin vault rotate`.");
                    }
                }
            }
            Ok(())
        }
        ["check"] => {
            for l in admin_ok(socket, "vault-check")? {
                if let Some(n) = l.strip_prefix("CHECKED ") {
                    println!("All {n} secrets open with the loaded keys.");
                }
            }
            Ok(())
        }
        ["rotate"] => {
            for l in admin_ok(socket, "vault-rotate")? {
                if let ["ROTATED", n, current] = l.split(' ').collect::<Vec<_>>().as_slice() {
                    println!("Re-wrapped {n} secrets under the newest key ({current} already were).");
                    println!("Once `rootnod admin vault status` shows only the newest version in use, the older keys");
                    println!("can be removed from the key file; then `rootnod admin vault check`.");
                }
            }
            Ok(())
        }
        ["recovery", "export"] => rootnod_cli::recovery::export(socket),
        ["recovery", "verify"] => rootnod_cli::recovery::verify(socket),
        ["recovery", "restore", opts @ ..] => {
            let mut o = rootnod_cli::recovery::RestoreOpts {
                vault: rootnod_vault::DEFAULT_DIR.into(),
                to: rootnod_cli::recovery::CREDSTORE.into(),
            };
            let mut it = opts.iter();
            while let Some(a) = it.next() {
                match *a {
                    "--vault" => o.vault = it.next().ok_or("--vault needs a directory")?.into(),
                    "--to" => o.to = it.next().ok_or("--to needs a path")?.into(),
                    other => return Err(format!("unknown option {other}")),
                }
            }
            rootnod_cli::recovery::restore(&o)
        }
        ["keygen", v] => {
            use std::io::IsTerminal;
            let v: u32 = v.parse().ok().filter(|v| *v > 0).ok_or("the version is a number from 1")?;
            if std::io::stdout().is_terminal() {
                return Err("keygen writes a key: pipe it into `systemd-creds encrypt`, never to the terminal".into());
            }
            let line = rootnod_vault::new_key_line(v).map_err(|e| e.to_string())?;
            std::io::stdout().write_all(line.as_bytes()).map_err(|e| e.to_string())
        }
        _ => {
            Err("usage: rootnod admin vault status|check|rotate|keygen <version>|recovery export|verify|restore".into())
        }
    }
}

/// P2-07: publish the hub on the tailnet and point both configs at it.
fn tailscale_setup(args: &[&str]) -> Result<(), String> {
    use rootnod_cli::tailscale::{Cli, Opts, setup};
    let mut opts = Opts {
        hub_config: PathBuf::from("/etc/rootnod/hub.toml"),
        approver_config: PathBuf::from("/etc/rootnod/approver.toml"),
        dry_run: false,
        port: rootnod_cli::tailscale::HUB_PORT,
    };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match *a {
            "--dry-run" => opts.dry_run = true,
            "--port" => {
                opts.port = it.next().and_then(|p| p.parse().ok()).filter(|p| *p > 0).ok_or("--port needs a port")?
            }
            "--hub-config" => opts.hub_config = it.next().ok_or("--hub-config needs a path")?.into(),
            "--approver-config" => opts.approver_config = it.next().ok_or("--approver-config needs a path")?.into(),
            other => return Err(format!("unknown option {other}")),
        }
    }
    if !opts.dry_run && !std::fs::metadata("/proc/self").is_ok_and(|m| std::os::unix::fs::MetadataExt::uid(&m) == 0) {
        return Err("must run as root (or try --dry-run)".into());
    }
    setup(&opts, &Cli::find()?, &rootnod_cli::tailscale::port_in_use, &mut std::io::stdout())
}

/// `rootnod run [--profile p] -- <command>`: expands the profile and `exec`s this binary with the explicit options
/// (same pid), so the approver reads and the owner sees the explicit command line. Returns only on an error.
fn profile_run(raw: &[Vec<u8>], profile: &str, argv: &[Vec<u8>], wait: Option<u64>) -> Result<(), String> {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::process::CommandExt;
    let cwd = std::env::current_dir().map_err(|e| format!("working directory: {e}"))?;
    let (mut args, path, e) = rootnod_cli::profile::resolve(&cwd, profile, argv)?;
    // `run --wait <dur>` goes right after `run`, as the grammar wants it.
    if let Some(w) = wait {
        args.splice(1..1, [b"--wait".to_vec(), rootnod_core::secret_args::wait_arg(w).into_bytes()]);
    }
    let shown: Vec<String> = e.uses.iter().map(rootnod_core::secret_args::use_arg).collect();
    eprintln!("rootnod: profile {profile} ({}): {}", path.display(), shown.join(" "));
    let err = Command::new("/proc/self/exe")
        .arg0(std::ffi::OsStr::from_bytes(&raw[0]))
        .args(args.iter().map(|a| std::ffi::OsStr::from_bytes(a)))
        .env(rootnod_cli::profile::FILE_ENV, &path)
        .env(rootnod_cli::profile::NAME_ENV, profile)
        .exec();
    Err(format!("cannot re-execute rootnod: {err}"))
}

fn main() -> ExitCode {
    use std::os::unix::ffi::OsStringExt;
    // Raw bytes: a command after `run ... --` need not be UTF-8.
    let raw: Vec<Vec<u8>> = std::env::args_os().map(OsStringExt::into_vec).collect();
    match raw.get(1).map(Vec::as_slice) {
        Some(b"--version") if raw.len() == 2 => {
            println!("rootnod {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        Some(b"secret") if raw.len() == 3 && raw[2] == b"list" => return report(rootnod_cli::secret::list()),
        Some(b"doctor") if raw.len() == 2 => return report(rootnod_cli::doctor::run(false)),
        Some(b"doctor") if raw.len() == 3 && raw[2] == b"--scan" => return report(rootnod_cli::doctor::run(true)),
        Some(b"hook") if raw.len() == 3 && raw[2] == b"pre-commit" => {
            return match rootnod_cli::hook::pre_commit(Path::new("."), &mut std::io::stderr()) {
                Ok(0) => ExitCode::SUCCESS,
                Ok(_) => ExitCode::FAILURE,
                Err(e) => {
                    // Fail closed: a hook that cannot look refuses the commit.
                    eprintln!("rootnod: {e}; commit refused");
                    ExitCode::FAILURE
                }
            };
        }
        // `run [--wait <dur>] [--profile p] -- <command>` (P7-02): re-executes itself with the profile's explicit
        // options (and the wait, P7-06).
        Some(b"run") => {
            let (wait, rest) = match raw.get(2).map(Vec::as_slice) {
                Some(b"--wait") => {
                    let Some(w) = raw
                        .get(3)
                        .and_then(|w| std::str::from_utf8(w).ok())
                        .and_then(rootnod_core::secret_args::parse_wait)
                    else {
                        return usage();
                    };
                    (Some(w), &raw[4..])
                }
                _ => (None, &raw[2..]),
            };
            if rest.first().map(Vec::as_slice) == Some(b"--") && rest.len() > 1 {
                return report(profile_run(&raw, rootnod_cli::profile::DEFAULT_PROFILE, &rest[1..], wait));
            }
            if rest.first().map(Vec::as_slice) == Some(b"--profile")
                && rest.get(2).map(Vec::as_slice) == Some(b"--")
                && rest.len() > 3
            {
                let Ok(p) = std::str::from_utf8(&rest[1]) else { return usage() };
                return report(profile_run(&raw, p, &rest[3..], wait));
            }
            // The same grammar the approver applies to this process's command line.
            let Some(call) = rootnod_core::secret_args::parse(&raw) else { return usage() };
            return match rootnod_cli::secret::run_waiting(&call.uses, &call.argv, call.wait_secs) {
                Ok(code) => ExitCode::from(code),
                Err(why) => {
                    eprintln!("rootnod: {why}");
                    ExitCode::FAILURE
                }
            };
        }
        Some(b"secret") => {
            // The same grammar the approver applies to this process's command line.
            let Some(call) = rootnod_core::secret_args::parse(&raw) else { return usage() };
            if call.argv.is_empty() {
                return report(call.uses.first().ok_or_else(String::new).and_then(rootnod_cli::secret::get));
            }
            return match rootnod_cli::secret::run(&call.uses, &call.argv) {
                Ok(code) => ExitCode::from(code),
                Err(why) => {
                    eprintln!("rootnod: {why}");
                    ExitCode::FAILURE
                }
            };
        }
        Some(b"helper") => {
            // git also calls a credential helper with `store` and `erase`: nothing to do, and no secret asked for.
            if raw.len() == 5 && raw[2] == b"git-credential" && (raw[4] == b"store" || raw[4] == b"erase") {
                let mut sink = Vec::new();
                let _ = std::io::Read::read_to_end(&mut std::io::Read::take(std::io::stdin(), 64 * 1024), &mut sink);
                return ExitCode::SUCCESS;
            }
            let Some(call) = rootnod_core::secret_args::parse(&raw).filter(|c| c.kind.is_helper()) else {
                return usage();
            };
            return report(rootnod_cli::secret::helper(&call));
        }
        Some(b"admin") => {}
        _ => return usage(),
    }
    let Some(args) = raw[1..].iter().map(|a| String::from_utf8(a.clone()).ok()).collect::<Option<Vec<String>>>() else {
        return usage();
    };
    let mut a: Vec<&str> = args.iter().map(String::as_str).collect();
    a.remove(0);
    let mut socket = PathBuf::from(DEFAULT_ADMIN_SOCKET);
    if a.first() == Some(&"--socket") && a.len() >= 2 {
        socket = PathBuf::from(a[1]);
        a.drain(..2);
    }
    let socket = socket.as_path();
    let valid_id = |id: &str| id.len() == 16 && id.bytes().all(|b| b.is_ascii_hexdigit());
    let valid_fp = |f: &str| f.len() == 19 && f.bytes().all(|b| b == b'-' || b.is_ascii_hexdigit());
    let line = match a.as_slice() {
        ["pending"] => "pending".to_string(),
        [cmd @ ("approve" | "deny"), id] if valid_id(id) => format!("{cmd} {id}"),
        ["enroll"] => return report(enroll(socket, true)),
        ["enroll", "--no-tailscale"] => return report(enroll(socket, false)),
        ["credentials"] => return report(credentials(socket).map(|_| ())),
        ["revoke", fp] if valid_fp(fp) => format!("revoke {}", fp.to_ascii_uppercase()),
        ["tailscale", "setup", rest @ ..] => return report(tailscale_setup(rest)),
        ["secret", rest @ ..] => return report(secret(socket, rest)),
        ["vault", rest @ ..] => return report(vault(socket, rest)),
        ["sudo", "suggest", rest @ ..] => return report(sudo_suggest(socket, rest)),
        ["auto", "status"] => {
            return report(rootnod_cli::auto::status(socket).map(|ls| ls.iter().for_each(|l| println!("{l}"))));
        }
        ["auto", verb @ ("pause" | "resume")] => {
            return report(rootnod_cli::auto::switch(socket, verb).map(|()| {
                println!("{}", if *verb == "pause" { "Paused: every request goes to your phone." } else { "Resumed." });
            }));
        }
        ["auto", "eval", rest @ ..] => return auto_eval(rest),
        _ => return usage(),
    };
    match admin::call(socket, &line) {
        Ok(lines) => {
            let mut code = ExitCode::SUCCESS;
            for l in lines {
                if l == "END" {
                    continue;
                }
                if let Some(e) = l.strip_prefix("ERR ") {
                    eprintln!("rootnod: {e}");
                    code = ExitCode::FAILURE;
                } else if line == "pending" {
                    // id, code, expires, uid, service, rule, cwd, ancestry, argv
                    let f: Vec<&str> = l.split('\t').collect();
                    if let [id, code, exp, uid, service, rule, cwd, anc, argv] = f.as_slice() {
                        println!("{id}  code {code}  expires in {exp}  {uid}  {service}  rule {rule}");
                        println!("    cwd {cwd}  via {anc}");
                        println!("    {argv}");
                    } else {
                        println!("{l}");
                    }
                } else {
                    println!("{l}");
                }
            }
            code
        }
        Err(e) => {
            eprintln!("rootnod: {e}");
            ExitCode::FAILURE
        }
    }
}

/// A line from the approver as it may reach the terminal: as is if printable ASCII, else escaped as a whole
/// ([`rootnod_core::display_arg`]), so no control, bidi or zero-width character is printed.
fn printable(s: &str) -> String {
    if s.bytes().all(|b| b == b' ' || b.is_ascii_graphic()) {
        s.to_string()
    } else {
        rootnod_core::display_arg(s.as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::printable;

    #[test]
    fn only_printable_ascii_reaches_the_terminal() {
        assert_eq!(printable("systemctl restart nginx"), "systemctl restart nginx");
        for bad in ["ls /srv/\u{202e}x", "ls a\u{200b}b", "ls a\u{1b}[2Jb", "ls a\nb"] {
            let shown = printable(bad);
            assert!(shown.bytes().all(|b| b == b' ' || b.is_ascii_graphic()), "{shown}");
        }
    }
}
