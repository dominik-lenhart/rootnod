//! The agent side of secret release (P3-02, ADR-0012): `rootnod run --secret ENV=name -- <cmd>` and
//! `rootnod secret get <name>`.
//!
//! Each secret is asked for on the approver's secret socket; several of one `run` in one batch request, so the owner
//! taps once (P7-02; an approver without batches gets one request per secret). The approver reads this process's command line from
//! `/proc` and shows it to the owner, so this process must be started with exactly the command line that asks
//! (see `rootnod_core::secret_args`). After approval the value arrives in hex; `run` puts it into the environment of
//! the command (no shell) and scrubs the value from its output, `get` prints it (and always needs an approval).

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::Duration;

use rootnod_core::secret_args::SecretUse;
use zeroize::{Zeroize, Zeroizing};

pub const DEFAULT_SECRET_SOCKET: &str = "/run/rootnod/secret.sock";
/// Overrides the socket (tests only; the command line itself must stay in the canonical form).
pub const SOCKET_ENV: &str = "ROOTNOD_SECRET_SOCKET";
const PROTOCOL: &str = "rootnod-secret/1";
/// `VALUE ` + hex of the largest value + newline, with room to spare.
const MAX_REPLY: usize = 2 * rootnod_vault::MAX_VALUE + 256;

fn socket() -> PathBuf {
    std::env::var_os(SOCKET_ENV).map_or_else(|| PathBuf::from(DEFAULT_SECRET_SOCKET), PathBuf::from)
}

/// Reads one reply line into a buffer allocated once at full size and wiped when dropped.
fn read_reply(stream: &mut UnixStream) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut line = Zeroizing::new(Vec::with_capacity(MAX_REPLY));
    let mut b = [0u8; 1];
    // Byte by byte: nothing past the line is read, and no unwiped buffer holds part of a value.
    loop {
        match stream.read(&mut b) {
            Ok(0) => return Err(CLOSED.into()),
            Ok(_) if b[0] == b'\n' => break,
            Ok(_) if line.len() < MAX_REPLY => line.push(b[0]),
            Ok(_) => return Err("the approver's reply is too long".into()),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(format!("no answer from the approver: {e}")),
        }
    }
    b.zeroize();
    Ok(line)
}

/// Connects to the secret socket and sends `line`.
fn send(line: &str) -> Result<UnixStream, String> {
    let path = socket();
    let mut s =
        UnixStream::connect(&path).map_err(|e| format!("{}: {e} (is rootnod-approver running?)", path.display()))?;
    s.set_read_timeout(Some(Duration::from_secs(30))).map_err(|e| e.to_string())?;
    if let Err(e) = s.write_all(line.as_bytes()) {
        // The approver refuses some callers (a uid outside secret_users) before it reads: its DENY line is already
        // there, so read it rather than report the broken pipe.
        return Err(match read_reply(&mut s) {
            Ok(line) => match std::str::from_utf8(&line).ok().and_then(|t| t.strip_prefix("DENY")) {
                Some(why) => clean(why),
                None => e.to_string(),
            },
            Err(_) => e.to_string(),
        });
    }
    Ok(s)
}

fn clean(why: &str) -> String {
    let why: String = why.trim().chars().filter(|c| c.is_ascii_graphic() || *c == ' ').collect();
    if why.is_empty() { "denied".into() } else { why }
}

/// One line of the reply after the request.
enum Reply {
    Value(Zeroizing<Vec<u8>>),
    Pending { code: String, secs: u64 },
}

fn next_reply(s: &mut UnixStream) -> Result<Reply, String> {
    let line = read_reply(s)?;
    let text = std::str::from_utf8(&line).map_err(|_| "the approver's reply is not text".to_string())?;
    if let Some(hex) = text.strip_prefix("VALUE ") {
        return rootnod_vault::hex::decode(hex)
            .map(Reply::Value)
            .ok_or_else(|| "the approver's value is not hex".into());
    }
    if let Some(why) = text.strip_prefix("DENY") {
        return Err(clean(why));
    }
    match text.split(' ').collect::<Vec<_>>().as_slice() {
        ["PENDING", _id, code, secs] => {
            let code: String = code.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-').collect();
            let secs: u64 = secs.parse().map_err(|_| "bad reply from the approver".to_string())?;
            // The owner decides; the approver ends the wait at expiry.
            s.set_read_timeout(Some(Duration::from_secs(secs + 30))).map_err(|e| e.to_string())?;
            Ok(Reply::Pending { code, secs })
        }
        _ => Err("bad reply from the approver".into()),
    }
}

/// Why an ask did not give a value: refused, or cut off while the owner was asked (the approver restarted).
enum AskError {
    Refused(String),
    /// The connection ended after `PENDING`: the request is gone (a restarted approver journals it as `recovered`
    /// and never allows it). With `--wait` time left, a new request is made.
    Interrupted(String),
}

impl From<String> for AskError {
    fn from(s: String) -> Self {
        AskError::Refused(s)
    }
}

/// How long `run --wait` may still wait (P7-06); `None` without `--wait`.
#[derive(Debug, Clone, Copy)]
struct Deadline(Option<std::time::Instant>);

impl Deadline {
    fn left(self) -> bool {
        self.0.is_some_and(|d| std::time::Instant::now() < d)
    }
}

/// Asks again while `deadline` has time left, after an interruption (or while the socket is gone during a restart).
fn retrying<T>(deadline: Deadline, what: &str, mut once: impl FnMut() -> Result<T, AskError>) -> Result<T, String> {
    loop {
        match once() {
            Ok(v) => return Ok(v),
            Err(AskError::Interrupted(why)) if deadline.left() => {
                eprintln!(
                    "rootnod: {why}; the request for {what} expired with it. Asking again (a new request on your phone)"
                );
                // Give a restarting approver a moment to listen again.
                while deadline.left() && UnixStream::connect(socket()).is_err() {
                    std::thread::sleep(Duration::from_millis(500));
                }
            }
            Err(AskError::Interrupted(why)) => {
                return Err(format!("{why}; the request expired, ask again"));
            }
            Err(AskError::Refused(why)) => return Err(why),
        }
    }
}

/// Asks for one secret and returns its value, or why not.
pub fn ask(use_: &SecretUse) -> Result<Zeroizing<Vec<u8>>, String> {
    retrying(Deadline(None), &use_.name, || ask_once(use_))
}

fn ask_once(use_: &SecretUse) -> Result<Zeroizing<Vec<u8>>, AskError> {
    let env = use_.env.as_deref().unwrap_or("-");
    let mut s = send(&format!("{PROTOCOL} {} {env}\n", use_.name))?;
    let mut pending = false;
    loop {
        match next_reply(&mut s) {
            Ok(Reply::Value(v)) => return Ok(v),
            Ok(Reply::Pending { code, secs }) if !pending => {
                eprintln!(
                    "rootnod: waiting for approval of secret {} on your phone, code {code} (up to {secs}s)",
                    use_.name
                );
                pending = true;
            }
            Ok(Reply::Pending { .. }) => return Err("bad reply from the approver".to_string().into()),
            Err(why) if pending && why == CLOSED => return Err(AskError::Interrupted(why)),
            Err(why) => return Err(why.into()),
        }
    }
}

/// [`read_reply`]'s error when the approver went away without a reply.
const CLOSED: &str = "the approver closed the connection";

/// Asks for several secrets of one `run` in one batch request (P7-02): the owner gets one request for all that need
/// a tap. `Ok(None)` when the approver does not know batches (it refuses the line as a bad request); the caller then
/// asks for each on its own. Every value or none.
pub fn ask_batch(uses: &[SecretUse]) -> Result<Option<Vec<Zeroizing<Vec<u8>>>>, String> {
    let names = uses.iter().map(|u| u.name.as_str()).collect::<Vec<_>>().join(", ");
    retrying(Deadline(None), &names, || ask_batch_once(uses))
}

fn ask_batch_once(uses: &[SecretUse]) -> Result<Option<Vec<Zeroizing<Vec<u8>>>>, AskError> {
    let mut line = format!("{PROTOCOL} BATCH");
    for u in uses {
        line.push_str(&format!(
            " {} {}",
            u.name,
            u.env.as_deref().ok_or_else(|| "a batch is for run only".to_string())?
        ));
    }
    line.push('\n');
    let names = uses.iter().map(|u| u.name.as_str()).collect::<Vec<_>>().join(", ");
    let mut s = match send(&line) {
        Ok(s) => s,
        Err(why) if why == "bad request" => return Ok(None),
        Err(why) => return Err(why.into()),
    };
    let mut values = Vec::with_capacity(uses.len());
    let mut pending = false;
    while values.len() < uses.len() {
        match next_reply(&mut s) {
            Ok(Reply::Value(v)) => values.push(v),
            Ok(Reply::Pending { code, secs }) => {
                pending = true;
                eprintln!(
                    "rootnod: waiting for approval of secrets {names} on your phone, code {code} (up to {secs}s)"
                );
            }
            Err(why) if why == "bad request" && values.is_empty() => return Ok(None),
            // Values come all in one write: cut off before them, none was released to this process.
            Err(why) if pending && values.is_empty() && why == CLOSED => return Err(AskError::Interrupted(why)),
            Err(why) => return Err(format!("secrets {names}: {why}").into()),
        }
    }
    Ok(Some(values))
}

/// The values for `uses`, in order: one batch request when there are several, else (or with an approver without
/// batches) one request each, stopping at the first refusal. With `--wait` (`wait_secs`), a request cut off by an
/// approver restart is asked again while the wait lasts (a new request, a new push); never otherwise.
fn ask_all(uses: &[SecretUse], wait_secs: Option<u64>) -> Result<Vec<Zeroizing<Vec<u8>>>, String> {
    let deadline = Deadline(wait_secs.map(|w| std::time::Instant::now() + Duration::from_secs(w)));
    if uses.len() >= 2 {
        let names = uses.iter().map(|u| u.name.as_str()).collect::<Vec<_>>().join(", ");
        if let Some(values) = retrying(deadline, &names, || ask_batch_once(uses))? {
            return Ok(values);
        }
    }
    let mut values = Vec::with_capacity(uses.len());
    for u in uses {
        values.push(retrying(deadline, &u.name, || ask_once(u)).map_err(|why| format!("secret {}: {why}", u.name))?);
    }
    Ok(values)
}

/// `rootnod run`: asks for every secret (in one batch request when there are several; a refusal releases none, and
/// nothing is started), then runs the command with each value in its environment (`--secret`) or in a private file
/// whose path is there (`--secret-file`, `--secret-dir`; [`crate::files`], removed once the command has ended). Its
/// stdout and stderr pass through [`crate::scrub`], so a value it prints by accident (`curl -v`) shows as
/// `[redacted:<name>]`; stdin is passed through untouched. Returns the command's exit status (128 + signal when a
/// signal ended it), or why it could not run.
pub fn run(uses: &[SecretUse], argv: &[Vec<u8>]) -> Result<u8, String> {
    run_waiting(uses, argv, None)
}

/// [`run`] for `rootnod run --wait <dur>` (P7-06): the approver keeps the request pending up to `wait_secs` (it reads
/// the wait from this process's command line, so `wait_secs` here only bounds asking again after a restart).
pub fn run_waiting(uses: &[SecretUse], argv: &[Vec<u8>], wait_secs: Option<u64>) -> Result<u8, String> {
    use rootnod_core::secret_args::Delivery;
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let Some((program, args)) = argv.split_first() else { return Err("no command".into()) };
    let mut cmd = std::process::Command::new(OsStr::from_bytes(program));
    cmd.args(args.iter().map(|a| OsStr::from_bytes(a)));
    // The templates of a profile run, checked against this command line before anything is asked.
    let templates = crate::profile::templates_for(uses)?;
    cmd.env_remove(crate::profile::FILE_ENV).env_remove(crate::profile::NAME_ENV);
    let files = uses.iter().any(|u| u.delivery != Delivery::Env);
    // A run killed with SIGKILL left its files behind: they go now, at the next start.
    let base = if files { Some(crate::files::base()?) } else { crate::files::existing_base() };
    if let Some(b) = &base {
        crate::files::clean_leftovers(b);
    }
    let values = ask_all(uses, wait_secs)?;
    let dir = match (&base, files) {
        (Some(b), true) => Some(crate::files::RunDir::create_in(b)?),
        _ => None,
    };
    for (u, v) in uses.iter().zip(&values) {
        let Some(env) = &u.env else { continue };
        match (&u.delivery, &dir) {
            // A NUL cannot be in the environment; refuse rather than cut it.
            (Delivery::Env, _) if v.contains(&0) => {
                return Err(format!("secret {} holds a NUL byte and cannot go into the environment", u.name));
            }
            (Delivery::Env, _) => {
                cmd.env(env, OsStr::from_bytes(v));
            }
            (Delivery::File { file } | Delivery::Dir { file }, Some(d)) => {
                let content = crate::files::render(templates.get(env).map(String::as_str), v);
                let path = d.write(env, file, &content)?;
                let shown = match &u.delivery {
                    Delivery::Dir { .. } => path.parent().map(std::path::Path::to_path_buf).unwrap_or_default(),
                    _ => path,
                };
                cmd.env(env, shown);
            }
            (_, None) => return Err("no private directory for the files".into()),
        }
        if v.len() < crate::scrub::MIN_PATTERN {
            eprintln!("rootnod: secret {} is too short to be redacted from the output", u.name);
        }
    }
    let scrubber = || crate::scrub::Scrubber::new(uses.iter().zip(&values).map(|(u, v)| (u.name.as_str(), &v[..])));
    let code = run_scrubbed(cmd, scrubber(), scrubber())
        .map_err(|e| format!("cannot run {}: {e}", String::from_utf8_lossy(program)));
    // The files go with the command (also when it could not start).
    drop(dir);
    code
}

/// How long output is still passed on after the command has ended, at most (see [`run_scrubbed`]).
pub const AFTER_EXIT: std::time::Duration = std::time::Duration::from_secs(2);

/// Runs `cmd` with its stdout and stderr piped through the two scrubbers to this process's stdout and stderr, and
/// forwards SIGINT, SIGTERM, SIGHUP and SIGQUIT to it. Output this process cannot write any more is dropped, so the
/// command never blocks on a full pipe. Returns once the command has ended and its output has gone quiet, even when
/// a process it started in the background still holds the pipes; the exit code is the command's.
pub fn run_scrubbed(
    mut cmd: std::process::Command,
    mut out_s: crate::scrub::Scrubber,
    mut err_s: crate::scrub::Scrubber,
) -> std::io::Result<u8> {
    use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
    use std::os::fd::AsFd;
    use std::os::unix::process::ExitStatusExt;
    use std::process::Stdio;
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    // Handlers first: a signal that arrives while the command starts is forwarded once it runs, not lost (which
    // would end this process and orphan the command).
    let sigs = [
        signal_hook::consts::SIGINT,
        signal_hook::consts::SIGTERM,
        signal_hook::consts::SIGHUP,
        signal_hook::consts::SIGQUIT,
    ];
    let mut signals = signal_hook::iterator::Signals::new(sigs)?;
    let handle = signals.handle();
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            handle.close();
            return Err(e);
        }
    };
    let pid = nix::unistd::Pid::from_raw(i32::try_from(child.id()).unwrap_or(i32::MAX));
    let mut forwarder = Some(std::thread::spawn(move || {
        for sig in signals.forever() {
            if let Ok(s) = nix::sys::signal::Signal::try_from(sig) {
                let _ = nix::sys::signal::kill(pid, s);
            }
        }
    }));
    // Stops forwarding signals: once the command has been reaped its pid may belong to another process.
    let quiet = |forwarder: &mut Option<std::thread::JoinHandle<()>>| {
        handle.close();
        if let Some(f) = forwarder.take() {
            let _ = f.join();
        }
    };
    let stop = |child: &mut std::process::Child| {
        let _ = child.kill();
        let _ = child.wait();
    };
    let (mut cout, mut cerr) = (child.stdout.take(), child.stderr.take());
    let (mut out_ok, mut err_ok) = (true, true);
    let mut buf = vec![0u8; 64 * 1024];
    let write = |ok: &mut bool, data: &[u8], to_err: bool| {
        if *ok && !data.is_empty() {
            let r = if to_err {
                std::io::Write::write_all(&mut std::io::stderr().lock(), data)
            } else {
                let mut o = std::io::stdout().lock();
                std::io::Write::write_all(&mut o, data).and_then(|()| std::io::Write::flush(&mut o))
            };
            // A reader that went away (EPIPE) gets nothing more; the command keeps running.
            if r.is_err() {
                *ok = false;
            }
        }
    };
    // The command may leave a background process that inherited stdout or stderr (`sh -c 'server &'`), so the pipes
    // never reach EOF. Once the command itself has ended, what is already there is still passed on, and the first
    // quiet poll (or [`AFTER_EXIT`] at the latest, for a process that keeps writing) ends the run.
    let mut exited: Option<(std::process::ExitStatus, std::time::Instant)> = None;
    while cout.is_some() || cerr.is_some() {
        if exited.is_none() {
            match child.try_wait() {
                Ok(Some(st)) => {
                    exited = Some((st, std::time::Instant::now()));
                    quiet(&mut forwarder);
                }
                Ok(None) => {}
                Err(e) => {
                    stop(&mut child);
                    quiet(&mut forwarder);
                    return Err(e);
                }
            }
        }
        if exited.is_some_and(|(_, at)| at.elapsed() >= AFTER_EXIT) {
            break;
        }
        let mut fds = Vec::new();
        if let Some(o) = &cout {
            fds.push(PollFd::new(o.as_fd(), PollFlags::POLLIN));
        }
        if let Some(e) = &cerr {
            fds.push(PollFd::new(e.as_fd(), PollFlags::POLLIN));
        }
        let n = match poll(&mut fds, PollTimeout::from(200u16)) {
            Ok(n) => n,
            Err(nix::errno::Errno::EINTR) => continue,
            Err(e) => {
                drop(fds);
                stop(&mut child);
                quiet(&mut forwarder);
                return Err(std::io::Error::from(e));
            }
        };
        let ready: Vec<bool> = fds.iter().map(|f| f.revents().is_some_and(|r| !r.is_empty())).collect();
        drop(fds);
        if n == 0 {
            if exited.is_some() {
                break;
            }
            // A pause: release a short held tail so a prompt shows.
            write(&mut out_ok, &out_s.idle(), false);
            write(&mut err_ok, &err_s.idle(), true);
            continue;
        }
        let mut idx = 0;
        if cout.is_some() {
            if ready[idx] {
                let r = cout.as_mut().map_or(Ok(0), |o| std::io::Read::read(o, &mut buf));
                match r {
                    Ok(0) | Err(_) => {
                        cout = None;
                        write(&mut out_ok, &out_s.finish(), false);
                    }
                    Ok(k) => write(&mut out_ok, &out_s.push(&buf[..k]), false),
                }
            }
            idx += 1;
        }
        if cerr.is_some() && ready[idx] {
            let r = cerr.as_mut().map_or(Ok(0), |e| std::io::Read::read(e, &mut buf));
            match r {
                Ok(0) | Err(_) => {
                    cerr = None;
                    write(&mut err_ok, &err_s.finish(), true);
                }
                Ok(k) => write(&mut err_ok, &err_s.push(&buf[..k]), true),
            }
        }
    }
    // Pipes still open belong to a process the command left behind: flush what is held and stop reading them.
    if cout.take().is_some() {
        write(&mut out_ok, &out_s.finish(), false);
    }
    if cerr.take().is_some() {
        write(&mut err_ok, &err_s.finish(), true);
    }
    let status = match exited {
        Some((st, _)) => st,
        None => child.wait()?,
    };
    quiet(&mut forwarder);
    zeroize::Zeroize::zeroize(&mut buf[..]);
    Ok(match (status.code(), status.signal()) {
        (Some(c), _) => u8::try_from(c & 0xff).unwrap_or(1),
        (None, Some(sig)) => u8::try_from(128 + (sig & 0x7f)).unwrap_or(1),
        _ => 1,
    })
}

/// One secret as `rootnod secret list` and `rootnod admin secret list` show it (names and numbers, never a value).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListRow {
    pub group: String,
    pub name: String,
    pub policy: String,
    pub description: String,
    /// The usage fields (P7-05), absent from an older approver.
    pub usage: Option<Usage>,
}

/// A secret's usage as the approver sends it (`rootnod_approver::server::usage_fields`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Usage {
    pub last_release: Option<u64>,
    pub releases_7d: u32,
    pub asked_7d: u32,
    pub first_seen: Option<u64>,
    pub rotate_by: Option<String>,
    pub hints: Vec<String>,
}

impl Usage {
    /// Parses the six usage fields; `None` when they are not that.
    pub fn parse(f: &[&str]) -> Option<Self> {
        let [last, rel, asked, first, rotate, hints] = f else { return None };
        let t = |s: &str| if s == "-" { Some(None) } else { s.parse().ok().map(Some) };
        let word = |s: &str| s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
        Some(Usage {
            last_release: t(last)?,
            releases_7d: rel.parse().ok()?,
            asked_7d: asked.parse().ok()?,
            first_seen: t(first)?,
            rotate_by: match *rotate {
                "-" => None,
                r if r.len() == 10 && word(r) => Some(r.to_string()),
                _ => return None,
            },
            hints: match *hints {
                "-" => Vec::new(),
                h if h.split(',').all(word) => h.split(',').map(str::to_string).collect(),
                _ => return None,
            },
        })
    }

    /// One line: `released 3× in 7 days, last 2026-11-19 10:00 · first seen 2026-10-01 · rotate by 2027-01-01`, then
    /// the hints in words.
    pub fn words(&self) -> String {
        let mut parts = Vec::new();
        parts.push(match self.last_release {
            Some(t) => format!("released {}× in 7 days, last {} UTC", self.releases_7d, crate::recovery::utc(t)),
            None => "never released".to_string(),
        });
        if let Some(f) = self.first_seen {
            parts.push(format!("first seen {}", &crate::recovery::utc(f)[..10]));
        }
        if let Some(r) = &self.rotate_by {
            parts.push(format!("rotate by {r}"));
        }
        for h in &self.hints {
            parts.push(
                match h.as_str() {
                    "unused" => "unused for 30 days".to_string(),
                    "asked-often" => {
                        format!("asked {} times in 7 days, consider ask+grant (at the root terminal)", self.asked_7d)
                    }
                    "rotate-due" => "rotation due".to_string(),
                    other => other.to_string(),
                }
                .to_string(),
            );
        }
        parts.join(" · ")
    }
}

/// Parses `SECRET <name>\t<policy>\t<description>[\t<usage fields>]` lines up to `END`.
pub fn parse_list(text: &str) -> Result<Vec<ListRow>, String> {
    let mut rows = Vec::new();
    for line in text.lines() {
        if line == "END" {
            return Ok(rows);
        }
        let Some(row) = line.strip_prefix("SECRET ") else { return Err("bad reply from the approver".into()) };
        let f: Vec<&str> = row.split('\t').collect();
        let (Some(name), Some(policy)) = (f.first(), f.get(1)) else {
            return Err("bad reply from the approver".into());
        };
        let group = name.split_once('/').map_or("", |(g, _)| g).to_string();
        rows.push(ListRow {
            group,
            name: name.to_string(),
            policy: policy.to_string(),
            description: f.get(2).copied().unwrap_or("").to_string(),
            usage: f.get(3..).and_then(Usage::parse),
        });
    }
    Err("the approver's list was cut off".into())
}

/// `rootnod secret list`: the secrets this user may ask for, by group, with how each is released and its recent use.
/// Never a value.
pub fn list() -> Result<(), String> {
    let path = socket();
    let mut s =
        UnixStream::connect(&path).map_err(|e| format!("{}: {e} (is rootnod-approver running?)", path.display()))?;
    s.set_read_timeout(Some(Duration::from_secs(30))).map_err(|e| e.to_string())?;
    s.write_all(format!("{PROTOCOL} list\n").as_bytes()).map_err(|e| e.to_string())?;
    let mut text = String::new();
    s.read_to_string(&mut text).map_err(|e| format!("no answer from the approver: {e}"))?;
    if let Some(why) = text.strip_prefix("DENY") {
        return Err(why.trim().to_string());
    }
    print!("{}", format_list(&parse_list(&text)?));
    Ok(())
}

/// How a policy reads for an agent.
pub fn policy_words(policy: &str) -> String {
    if let Some(p) = policy.strip_suffix("+helper") {
        return format!("{}, also to helpers", policy_words(p));
    }
    match policy {
        "allow" => "no approval".into(),
        "ask" => "phone approval each time".into(),
        "deny" => "never released".into(),
        p => match p.strip_prefix("ask+grant:") {
            Some(m) => format!("phone approval, then {m} min for this session"),
            None => p.into(),
        },
    }
}

/// The list as printed: one block per group (ungrouped names last), `name  release  description`, and below each
/// secret its recent use.
pub fn format_list(rows: &[ListRow]) -> String {
    use std::fmt::Write as _;
    if rows.is_empty() {
        return "No secrets.\n".into();
    }
    let mut groups: Vec<&str> = rows.iter().map(|r| r.group.as_str()).collect();
    groups.sort_by_key(|g| (g.is_empty(), *g));
    groups.dedup();
    let width = rows.iter().map(|r| r.name.len()).max().unwrap_or(0);
    let pw = rows.iter().map(|r| policy_words(&r.policy).len()).max().unwrap_or(0);
    let mut out = String::new();
    for g in groups {
        let _ = writeln!(out, "{}", if g.is_empty() { "(no group)" } else { g });
        for r in rows.iter().filter(|r| r.group == g) {
            let line = format!("  {:width$}  {:pw$}  {}", r.name, policy_words(&r.policy), r.description);
            let _ = writeln!(out, "{}", line.trim_end());
            if let Some(u) = &r.usage {
                let _ = writeln!(out, "  {:width$}  {}", "", u.words());
            }
        }
    }
    out.push_str(
        "\nUse: rootnod run --secret ENV=<name> -- <command>   (the value goes only into the command's environment;\n",
    );
    out.push_str("     its output is scrubbed of the value. Never print or save the value.)\n");
    out
}

/// `rootnod secret get`: prints the value (with a newline only at a terminal).
/// Whether this process's stdout is a pipe or a socket (another program reads it), as `rootnod helper` requires. The
/// approver checks the same on its own; this is only the clearer message.
pub fn stdout_is_pipe() -> bool {
    use nix::sys::stat::{SFlag, fstat};
    fstat(std::io::stdout()).is_ok_and(|st| {
        let t = SFlag::from_bits_truncate(st.st_mode & SFlag::S_IFMT.bits());
        t == SFlag::S_IFIFO || t == SFlag::S_IFSOCK
    })
}

/// `rootnod helper git-credential <name> get` and `rootnod helper headers <name> …` (see
/// [`rootnod_core::secret_args`]): the value in the format the reading program expects, into a pipe only.
pub fn helper(call: &rootnod_core::secret_args::SecretCall) -> Result<(), String> {
    use rootnod_core::secret_args::CallKind;
    if !stdout_is_pipe() {
        return Err("rootnod helper writes only into a pipe a program reads (git, an MCP client), \
                    not a terminal or a file; to use a secret yourself: rootnod run --secret ENV=<name> -- <command>"
            .into());
    }
    let u = call.uses.first().ok_or("no secret")?;
    let mut out: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
    match &call.kind {
        CallKind::GitCredential => {
            // git sends what it wants on stdin (protocol, host, ...); read it so git never sees a broken pipe.
            let mut sink = Vec::new();
            let _ = std::io::Read::read_to_end(&mut std::io::Read::take(std::io::stdin(), 64 * 1024), &mut sink);
            let v = ask(u)?;
            if v.iter().any(|b| matches!(b, b'\n' | b'\r' | 0)) {
                return Err(format!("secret {} holds a line break and cannot be a git password", u.name));
            }
            out.extend_from_slice(b"username=x-access-token\npassword=");
            out.extend_from_slice(&v);
            out.extend_from_slice(b"\n");
        }
        CallKind::Headers { header, scheme } => {
            let v = ask(u)?;
            let v = std::str::from_utf8(&v).map_err(|_| format!("secret {} is not text", u.name))?;
            if v.chars().any(char::is_control) {
                return Err(format!("secret {} holds control characters and cannot be a header", u.name));
            }
            let mut field = Zeroizing::new(String::new());
            if let Some(s) = scheme {
                field.push_str(s);
                field.push(' ');
            }
            field.push_str(v);
            let mut m = serde_json::Map::new();
            m.insert(header.clone(), serde_json::Value::String(field.to_string()));
            let json = Zeroizing::new(serde_json::Value::Object(m).to_string());
            out.extend_from_slice(json.as_bytes());
            out.extend_from_slice(b"\n");
        }
        _ => return Err("not a helper".into()),
    }
    let mut o = std::io::stdout().lock();
    o.write_all(&out).and_then(|()| o.flush()).map_err(|e| e.to_string())
}

pub fn get(u: &SecretUse) -> Result<(), String> {
    use std::io::IsTerminal;
    let v = ask(u)?;
    let mut out = std::io::stdout().lock();
    out.write_all(&v).map_err(|e| e.to_string())?;
    if out.is_terminal() {
        out.write_all(b"\n").map_err(|e| e.to_string())?;
    }
    out.flush().map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn the_list_with_usage_and_hints() {
        let text = "SECRET gh/token\task\tGitHub push\t1800000000\t12\t11\t1790000000\t2027-01-31\tasked-often\n\
                    SECRET old\tallow\t\t-\t0\t0\t1700000000\t-\tunused,rotate-due\n\
                    SECRET legacy\task\tfrom an older approver\nEND\n";
        let rows = parse_list(text).unwrap();
        assert_eq!(rows.len(), 3);
        let u = rows[0].usage.as_ref().unwrap();
        assert_eq!((u.releases_7d, u.asked_7d, u.rotate_by.as_deref()), (12, 11, Some("2027-01-31")));
        assert!(rows[2].usage.is_none() && rows[2].description == "from an older approver");
        let out = format_list(&rows);
        assert!(out.contains("released 12× in 7 days, last 2027-01-15 08:00 UTC"), "{out}");
        assert!(out.contains("asked 11 times in 7 days, consider ask+grant (at the root terminal)"), "{out}");
        assert!(out.contains("never released · first seen 2023-11-14 · unused for 30 days · rotation due"), "{out}");
        assert!(parse_list("SECRET a\task\t\n").is_err(), "cut off");
        // Garbled usage fields are dropped, not shown.
        assert!(parse_list("SECRET a\task\td\tx\t1\t1\t-\t-\t-\nEND\n").unwrap()[0].usage.is_none());
    }

    #[test]
    fn a_background_process_holding_the_pipes_does_not_keep_run_waiting() {
        let none = || crate::scrub::Scrubber::new(std::iter::empty());
        let mut cmd = std::process::Command::new("/bin/sh");
        // The background sleep inherits stdout and stderr and keeps both open for 8 s.
        cmd.args(["-c", "sleep 8 & echo started; echo on-stderr >&2; exit 7"]);
        let t = std::time::Instant::now();
        let code = run_scrubbed(cmd, none(), none()).unwrap();
        assert_eq!(code, 7);
        assert!(t.elapsed() < AFTER_EXIT + std::time::Duration::from_secs(2), "{:?}", t.elapsed());
        // One that keeps writing after the command ended is cut off after AFTER_EXIT.
        let mut cmd = std::process::Command::new("/bin/sh");
        cmd.args(["-c", "(while :; do echo tick; sleep 0.05; done) & exit 0"]);
        let t = std::time::Instant::now();
        assert_eq!(run_scrubbed(cmd, none(), none()).unwrap(), 0);
        assert!(t.elapsed() < AFTER_EXIT + std::time::Duration::from_secs(2), "{:?}", t.elapsed());
    }
}
