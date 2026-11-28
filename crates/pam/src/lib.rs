//! pam_rootnod: the PAM module sudo-rs loads (M0-02 spike, grows into P1-06).
//!
//! It runs inside setuid sudo, so it is deliberately small:
//! - no stdout, no environment, no network: only a Unix socket to the approver;
//! - the socket peer must be uid 0;
//! - a hard deadline on the whole exchange;
//! - every deny, error, timeout or panic is `PAM_PERM_DENIED` (fail closed).
//!
//! sudo-rs 0.2.13 behaviour this module is built around (verified in tests/container/m0-02.sh and in its source):
//! - `PAM_AUTH_ERR` is retried up to `passwd_tries` (3) times, which would mean three approval requests per deny.
//!   `PAM_PERM_DENIED` ends authentication at once.
//! - A conversation call that cannot open a terminal is stored and fails `pam_authenticate` even when every module
//!   returned success. So the conversation is used only when `PAM_TTY` is set, and otherwise the status line goes to
//!   stderr (only when fd 2 is a pipe, socket or character device, or a regular file of the calling user open for
//!   writing, which is how agent tools capture output).
//! - SIGINT and SIGQUIT are blocked during `pam_authenticate`. The module polls `sigpending()` while waiting so
//!   Ctrl-C abandons the request promptly; the pending signal then terminates sudo after authentication returns.
//!
//! Wire protocol `rootnod-pam/2` (see `rootnod_approver::server`): the module writes
//! `rootnod-pam/2 service=<service> ruser=<user>\n`. The approver may answer one `NOTE <text>\n` (printable ASCII, 1 to
//! 200 characters: why the request was not approved automatically, ADR-0016), only before `PENDING`; then
//! `PENDING <id> <code> <secs>\n` once, then exactly `ALLOW\n` or `DENY <reason>\n`. Anything else, including EOF,
//! garbage, a second NOTE or PENDING, a NOTE after PENDING or an over-long reply, denies. The approver takes the
//! requester's identity from the kernel, not from this line; `ruser` is only cross-checked. Allowed-by-policy commands
//! get `ALLOW` at once, so the module prints nothing for them.
//!
//! An approver from before protocol 2 refuses the line with exactly `DENY bad request\n` as its first and only line
//! (no other refusal of a request uses those words: policy denials say `denied by rule <id>`). Then, and only then, the
//! module connects once more within the same deadline and asks with `rootnod-pam/1`, where a NOTE is a bad reply.

use std::ffi::{CStr, c_char, c_int, c_void};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub const PAM_SUCCESS: c_int = 0;
pub const PAM_PERM_DENIED: c_int = 6;
const PAM_SERVICE: c_int = 1;
const PAM_TTY: c_int = 3;
const PAM_RUSER: c_int = 8;
const PAM_TEXT_INFO: c_int = 4;
const PAM_ERROR_MSG: c_int = 3;

pub const DEFAULT_SOCKET: &str = "/run/rootnod/approver.sock";
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_TIMEOUT_SECS: u64 = 600;
const MAX_REPLY: usize = 512;
/// Slack on top of the approver's own expiry, so the approver decides and the module never cuts it short.
const EXPIRY_SLACK: Duration = Duration::from_secs(5);
const POLL: Duration = Duration::from_millis(200);
/// The longest note the module shows.
pub const MAX_NOTE: usize = 200;
/// What an approver from before protocol 2 answers to a `rootnod-pam/2` line.
const OLD_APPROVER_REFUSAL: &str = "bad request";

#[repr(C)]
#[derive(Debug)]
pub struct PamHandle {
    _opaque: [u8; 0],
}

// Linked verbatim against the runtime library, so building needs no libpam development package.
#[link(name = "libpam.so.0", kind = "dylib", modifiers = "+verbatim")]
unsafe extern "C" {
    fn pam_get_item(pamh: *const PamHandle, item_type: c_int, item: *mut *const c_void) -> c_int;
    fn pam_prompt(pamh: *mut PamHandle, style: c_int, response: *mut *mut c_char, fmt: *const c_char, ...) -> c_int;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Deny,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub socket: PathBuf,
    pub timeout: Duration,
    pub test_panic: bool,
}

/// Parses the module arguments from the PAM stack line. Unknown or malformed arguments are an error, which denies.
pub fn parse_args<'a>(args: impl IntoIterator<Item = &'a str>) -> Result<Config, String> {
    let mut cfg = Config { socket: PathBuf::from(DEFAULT_SOCKET), timeout: DEFAULT_TIMEOUT, test_panic: false };
    for arg in args {
        if let Some(path) = arg.strip_prefix("socket=") {
            let path = Path::new(path);
            if !path.is_absolute() {
                return Err(format!("socket path must be absolute: {arg}"));
            }
            cfg.socket = path.to_path_buf();
        } else if let Some(secs) = arg.strip_prefix("timeout=") {
            let secs: u64 = secs.parse().map_err(|_| format!("bad timeout: {arg}"))?;
            if secs == 0 || secs > MAX_TIMEOUT_SECS {
                return Err(format!("timeout out of range 1..={MAX_TIMEOUT_SECS}: {arg}"));
            }
            cfg.timeout = Duration::from_secs(secs);
        } else if arg == "test_panic" && cfg!(feature = "test-panic") {
            cfg.test_panic = true;
        } else {
            return Err(format!("unknown argument: {arg}"));
        }
    }
    Ok(cfg)
}

/// One line from the approver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    Pending { id: String, code: String, secs: u64 },
    Allow,
    Deny(String),
    Note(String),
    Bad,
}

fn printable(s: &str, max: usize) -> bool {
    s.len() <= max && s.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
}

/// Parses one line (with its newline). Only an exact `ALLOW\n` allows.
pub fn parse_line(line: &[u8]) -> Reply {
    let Some(text) = line.strip_suffix(b"\n").and_then(|l| std::str::from_utf8(l).ok()) else { return Reply::Bad };
    if text == "ALLOW" {
        return Reply::Allow;
    }
    if text == "DENY" {
        return Reply::Deny(String::new());
    }
    if let Some(reason) = text.strip_prefix("DENY ") {
        return if printable(reason, 200) { Reply::Deny(reason.to_string()) } else { Reply::Deny(String::new()) };
    }
    if let Some(note) = text.strip_prefix("NOTE ") {
        return if !note.is_empty() && printable(note, MAX_NOTE) { Reply::Note(note.to_string()) } else { Reply::Bad };
    }
    if let Some(rest) = text.strip_prefix("PENDING ") {
        let f: Vec<&str> = rest.split(' ').collect();
        if let [id, code, secs] = f.as_slice() {
            let id_ok = id.len() == 16 && id.bytes().all(|b| b.is_ascii_hexdigit());
            let code_ok =
                !code.is_empty() && code.len() <= 16 && code.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-');
            if let (true, true, Ok(secs)) = (id_ok, code_ok, secs.parse::<u64>())
                && secs <= MAX_TIMEOUT_SECS
            {
                return Reply::Pending { id: id.to_string(), code: code.to_string(), secs };
            }
        }
    }
    Reply::Bad
}

/// The request line (protocol 2). `service` and `ruser` come from PAM items, which sudo sets. Anything outside
/// printable ASCII is rejected rather than escaped.
pub fn request_line(service: &str, ruser: &str) -> Result<String, String> {
    request_line_v(2, service, ruser)
}

fn request_line_v(version: u8, service: &str, ruser: &str) -> Result<String, String> {
    let ok = |s: &str| !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_graphic());
    if !ok(service) {
        return Err("PAM_SERVICE is empty or not printable ASCII".into());
    }
    if !ok(ruser) {
        return Err("PAM_RUSER is empty or not printable ASCII".into());
    }
    Ok(format!("rootnod-pam/{version} service={service} ruser={ruser}\n"))
}

/// The uid of the process on the other end of the socket, from the kernel.
pub fn peer_uid(stream: &UnixStream) -> std::io::Result<u32> {
    let mut cred = libc::ucred { pid: 0, uid: u32::MAX, gid: u32::MAX };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: `cred` and `len` are valid for writes and sized for SO_PEERCRED; the fd is owned by `stream`.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut cred).cast::<c_void>(),
            &raw mut len,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    if len as usize != std::mem::size_of::<libc::ucred>() {
        return Err(std::io::Error::other("short SO_PEERCRED"));
    }
    Ok(cred.uid)
}

/// Asks the approver. `Ok(())` allows; `Err(reason)` denies. `cancelled` is polled about every 200 ms while waiting;
/// when it returns true the request is abandoned. `on_note` is called at most once, before `on_pending`, with the
/// approver's note; `on_pending` is called once if the owner is being asked.
pub fn ask(
    cfg: &Config,
    service: &str,
    ruser: &str,
    expected_peer_uid: u32,
    cancelled: &dyn Fn() -> bool,
    on_pending: &mut dyn FnMut(&str, &str, u64),
    on_note: &mut dyn FnMut(&str),
) -> Result<(), String> {
    let deadline = Instant::now() + cfg.timeout;
    let line = request_line_v(2, service, ruser)?;
    match exchange(cfg, &line, true, deadline, expected_peer_uid, cancelled, on_pending, on_note) {
        Exchange::Done(r) => r,
        // Once, with protocol 1; its own refusal is final.
        Exchange::OldApprover => {
            let line = request_line_v(1, service, ruser)?;
            match exchange(cfg, &line, false, deadline, expected_peer_uid, cancelled, on_pending, on_note) {
                Exchange::Done(r) => r,
                Exchange::OldApprover => Err(OLD_APPROVER_REFUSAL.into()),
            }
        }
    }
}

enum Exchange {
    Done(Result<(), String>),
    /// The first and only line was an old approver's refusal of a protocol 2 request line.
    OldApprover,
}

/// One connection: send `line`, read the replies. A note is accepted only when `notes` (protocol 2).
#[allow(clippy::too_many_arguments)]
fn exchange(
    cfg: &Config,
    line: &str,
    notes: bool,
    deadline: Instant,
    expected_peer_uid: u32,
    cancelled: &dyn Fn() -> bool,
    on_pending: &mut dyn FnMut(&str, &str, u64),
    on_note: &mut dyn FnMut(&str),
) -> Exchange {
    let done = |r: Result<(), String>| Exchange::Done(r);
    let mut deadline = deadline;
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return done(Err("timed out waiting for approval".into()));
    }
    let mut stream = match UnixStream::connect(&cfg.socket) {
        Ok(s) => s,
        Err(e) => return done(Err(format!("approver unavailable: {e}"))),
    };
    match peer_uid(&stream) {
        Ok(uid) if uid == expected_peer_uid => {}
        Ok(uid) => return done(Err(format!("approver socket is owned by uid {uid}, expected {expected_peer_uid}"))),
        Err(e) => return done(Err(format!("peer credentials: {e}"))),
    }
    if let Err(e) = stream.set_write_timeout(Some(left)) {
        return done(Err(e.to_string()));
    }
    if let Err(e) = stream.write_all(line.as_bytes()) {
        return done(Err(format!("send: {e}")));
    }

    let mut buf = Vec::with_capacity(128);
    let mut chunk = [0u8; 128];
    let mut seen_pending = false;
    let mut seen_note = false;
    let mut first = true;
    loop {
        // Handle every complete line already buffered.
        while let Some(nl) = buf.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = buf.drain(..=nl).collect();
            let was_first = std::mem::replace(&mut first, false);
            match parse_line(&line) {
                Reply::Allow => {
                    return done(if buf.is_empty() { Ok(()) } else { Err("trailing data after ALLOW".into()) });
                }
                Reply::Deny(reason) if notes && was_first && buf.is_empty() && reason == OLD_APPROVER_REFUSAL => {
                    return Exchange::OldApprover;
                }
                Reply::Deny(reason) => return done(Err(if reason.is_empty() { "denied".into() } else { reason })),
                Reply::Note(text) if notes && !seen_note && !seen_pending => {
                    seen_note = true;
                    on_note(&text);
                }
                Reply::Pending { id, code, secs } if !seen_pending => {
                    seen_pending = true;
                    deadline = deadline.min(Instant::now() + Duration::from_secs(secs) + EXPIRY_SLACK);
                    on_pending(&id, &code, secs);
                }
                Reply::Pending { .. } | Reply::Note(_) | Reply::Bad => {
                    return done(Err("bad reply from the approver".into()));
                }
            }
        }
        if buf.len() > MAX_REPLY {
            return done(Err("over-long reply".into()));
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return done(Err("timed out waiting for approval".into()));
        }
        if cancelled() {
            return done(Err("interrupted".into()));
        }
        if let Err(e) = stream.set_read_timeout(Some(left.min(POLL))) {
            return done(Err(e.to_string()));
        }
        match stream.read(&mut chunk) {
            Ok(0) => return done(Err("the approver closed the connection".into())),
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => continue,
            Err(e) => return done(Err(format!("receive: {e}"))),
        }
    }
}

/// True when SIGINT or SIGQUIT is pending (sudo-rs blocks both during `pam_authenticate`).
pub fn interrupt_pending() -> bool {
    // SAFETY: `set` is a valid sigset_t for sigpending to fill; sigismember only reads it.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        if libc::sigpending(&raw mut set) != 0 {
            return false;
        }
        libc::sigismember(&raw const set, libc::SIGINT) == 1 || libc::sigismember(&raw const set, libc::SIGQUIT) == 1
    }
}

/// Writes a status line to stderr when there is no terminal. Pipes, sockets and character devices qualify, and a
/// regular file only when it belongs to the (non-root) user who ran sudo and fd 2 is open for writing: agent tools often
/// capture output in such a file. If the caller closed fd 2 before running sudo, fd 2 may be a file root opened, and
/// that must never be written to; root's own files belong to root, and a file of the user root opened (such as a
/// `~/.pam_environment` read by another module) is open read-only.
fn say_stderr(msg: &str) {
    // SAFETY: fstat writes into a valid stat buffer; fcntl(F_GETFL) only reads flags; getuid cannot fail. fd 2 may be
    // closed, which both report as an error.
    let ok = unsafe {
        let mut st: libc::stat = std::mem::zeroed();
        if libc::fstat(2, &raw mut st) != 0 {
            false
        } else {
            match st.st_mode & libc::S_IFMT {
                libc::S_IFIFO | libc::S_IFSOCK | libc::S_IFCHR => true,
                libc::S_IFREG => {
                    let ruid = libc::getuid();
                    let flags = libc::fcntl(2, libc::F_GETFL);
                    ruid != 0
                        && st.st_uid == ruid
                        && flags >= 0
                        && matches!(flags & libc::O_ACCMODE, libc::O_WRONLY | libc::O_RDWR)
                }
                _ => false,
            }
        }
    };
    if ok {
        let line = format!("sudo: {msg}\n");
        // SAFETY: writes a valid buffer to fd 2; a short or failed write is ignored.
        unsafe { libc::write(2, line.as_ptr().cast::<c_void>(), line.len()) };
    }
}

/// Shows one line to the user: through the PAM conversation when sudo has a terminal, else on stderr. Failures are
/// ignored; the decision never depends on them.
///
/// # Safety
/// `pamh` must be the handle PAM passed to this module.
unsafe fn say(pamh: *mut PamHandle, style: c_int, msg: &str) {
    // SAFETY: forwarded from the caller.
    let has_tty = unsafe { get_str_item(pamh, PAM_TTY) }.is_some_and(|t| !t.is_empty());
    if !has_tty {
        say_stderr(msg);
        return;
    }
    let Ok(msg) = std::ffi::CString::new(msg.replace('\0', "")) else { return };
    // SAFETY: the caller guarantees `pamh`; "%s" consumes exactly one C string argument; a null response is allowed
    // for informational styles.
    unsafe {
        pam_prompt(pamh, style, std::ptr::null_mut(), c"%s".as_ptr(), msg.as_ptr());
    }
}

/// # Safety
/// `pamh` must be the handle PAM passed to this module.
unsafe fn get_str_item(pamh: *mut PamHandle, item: c_int) -> Option<String> {
    let mut ptr: *const c_void = std::ptr::null();
    // SAFETY: `ptr` is valid for writes; PAM owns the returned string, which we copy at once.
    let rc = unsafe { pam_get_item(pamh, item, &raw mut ptr) };
    if rc != PAM_SUCCESS || ptr.is_null() {
        return None;
    }
    // SAFETY: string items are NUL-terminated C strings owned by PAM.
    Some(unsafe { CStr::from_ptr(ptr.cast::<c_char>()) }.to_string_lossy().into_owned())
}

/// # Safety
/// `argv` must point to `argc` valid C strings, as PAM guarantees.
unsafe fn module_args(argc: c_int, argv: *const *const c_char) -> Result<Vec<String>, String> {
    let n = usize::try_from(argc).map_err(|_| "negative argc")?;
    if n > 0 && argv.is_null() {
        return Err("null argv".into());
    }
    (0..n)
        .map(|i| {
            // SAFETY: i < argc, and PAM passes valid NUL-terminated strings.
            let p = unsafe { *argv.add(i) };
            if p.is_null() {
                return Err("null argument".to_string());
            }
            // SAFETY: as above.
            unsafe { CStr::from_ptr(p) }.to_str().map(str::to_owned).map_err(|_| "non-UTF-8 argument".to_string())
        })
        .collect()
}

/// # Safety
/// Arguments as passed by PAM to `pam_sm_authenticate`.
unsafe fn authenticate(pamh: *mut PamHandle, argc: c_int, argv: *const *const c_char) -> Decision {
    let result = (|| {
        // SAFETY: forwarded from PAM.
        let args = unsafe { module_args(argc, argv) }?;
        let cfg = parse_args(args.iter().map(String::as_str))?;
        if cfg.test_panic {
            #[allow(clippy::panic)]
            {
                panic!("test_panic requested");
            }
        }
        // SAFETY: forwarded from PAM.
        let service = unsafe { get_str_item(pamh, PAM_SERVICE) }.ok_or("PAM_SERVICE missing")?;
        // SAFETY: forwarded from PAM.
        let ruser = unsafe { get_str_item(pamh, PAM_RUSER) }.ok_or("PAM_RUSER missing")?;
        let mut on_pending = |_id: &str, code: &str, secs: u64| {
            let msg = format!("rootnod: waiting for approval on your phone, code {code} (up to {secs}s)");
            // SAFETY: forwarded from PAM.
            unsafe { say(pamh, PAM_TEXT_INFO, &msg) };
        };
        let mut on_note = |text: &str| {
            // SAFETY: forwarded from PAM.
            unsafe { say(pamh, PAM_TEXT_INFO, &format!("rootnod: {text}")) };
        };
        ask(&cfg, &service, &ruser, 0, &interrupt_pending, &mut on_pending, &mut on_note)
    })();
    match result {
        Ok(()) => Decision::Allow,
        Err(why) => {
            // SAFETY: forwarded from PAM.
            unsafe { say(pamh, PAM_ERROR_MSG, &format!("rootnod: denied ({why})")) };
            Decision::Deny
        }
    }
}

/// Entry point for the `auth` stack. Any panic is caught here and denies with `PAM_PERM_DENIED`.
///
/// # Safety
/// Called by libpam with a valid handle and argument vector.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pam_sm_authenticate(
    pamh: *mut PamHandle,
    _flags: c_int,
    argc: c_int,
    argv: *const *const c_char,
) -> c_int {
    // SAFETY: forwarded from libpam.
    match catch_unwind(AssertUnwindSafe(|| unsafe { authenticate(pamh, argc, argv) })) {
        Ok(Decision::Allow) => PAM_SUCCESS,
        Ok(Decision::Deny) | Err(_) => PAM_PERM_DENIED,
    }
}

/// rootnod grants no credentials; `pam_setcred` is a no-op success so the stack does not fail after an allow.
///
/// # Safety
/// Called by libpam.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pam_sm_setcred(
    _pamh: *mut PamHandle,
    _flags: c_int,
    _argc: c_int,
    _argv: *const *const c_char,
) -> c_int {
    PAM_SUCCESS
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use std::os::unix::net::UnixListener;
    use std::thread;

    #[test]
    fn args_default_and_valid() {
        let cfg = parse_args([]).unwrap();
        assert_eq!(cfg.socket, PathBuf::from(DEFAULT_SOCKET));
        assert_eq!(cfg.timeout, DEFAULT_TIMEOUT);
        let cfg = parse_args(["socket=/tmp/x.sock", "timeout=5"]).unwrap();
        assert_eq!(cfg.socket, PathBuf::from("/tmp/x.sock"));
        assert_eq!(cfg.timeout, Duration::from_secs(5));
    }

    #[test]
    fn args_malformed_are_errors() {
        for bad in ["socket=rel.sock", "timeout=0", "timeout=601", "timeout=-1", "timeout=x", "bogus", "socket"] {
            assert!(parse_args([bad]).is_err(), "{bad}");
        }
    }

    #[cfg(not(feature = "test-panic"))]
    #[test]
    fn test_panic_is_rejected_without_feature() {
        assert!(parse_args(["test_panic"]).is_err());
    }

    #[test]
    fn replies() {
        assert_eq!(parse_line(b"ALLOW\n"), Reply::Allow);
        for bad in [&b""[..], b"ALLOW", b"allow\n", b" ALLOW\n", b"ALLOWX\n", b"ALLOW\r\n", b"PENDING x\n", b"\xff\n"] {
            assert!(!matches!(parse_line(bad), Reply::Allow), "{bad:?}");
        }
        assert_eq!(parse_line(b"DENY expired\n"), Reply::Deny("expired".into()));
        assert_eq!(parse_line(b"DENY\n"), Reply::Deny(String::new()));
        assert_eq!(parse_line(b"DENY \x1b[2J\n"), Reply::Deny(String::new()));
        assert_eq!(
            parse_line(b"PENDING 0123456789abcdef 125F-7908-F2 120\n"),
            Reply::Pending { id: "0123456789abcdef".into(), code: "125F-7908-F2".into(), secs: 120 }
        );
        for bad in [&b"PENDING 0123 X 1\n"[..], b"PENDING 0123456789abcdef C 601\n", b"PENDING 0123456789abcdef C\n"] {
            assert_eq!(parse_line(bad), Reply::Bad, "{bad:?}");
        }
    }

    #[test]
    fn request_line_rejects_control_chars() {
        assert_eq!(request_line("sudo", "alice").unwrap(), "rootnod-pam/2 service=sudo ruser=alice\n");
        for bad in ["", "su do", "sudo\n", "sudo\0", "s\u{e9}"] {
            assert!(request_line(bad, "alice").is_err(), "{bad:?}");
            assert!(request_line("sudo", bad).is_err(), "{bad:?}");
        }
    }

    fn me() -> u32 {
        // SAFETY: getuid has no preconditions.
        unsafe { libc::getuid() }
    }

    fn serve(reply: &'static [u8], delay: Duration) -> (tempfile_dir::Dir, Config) {
        let dir = tempfile_dir::Dir::new();
        let path = dir.0.join("a.sock");
        let listener = UnixListener::bind(&path).unwrap();
        thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                let mut buf = [0u8; 128];
                let _ = s.read(&mut buf);
                thread::sleep(delay);
                let _ = s.write_all(reply);
            }
        });
        (dir, Config { socket: path, timeout: Duration::from_secs(2), test_panic: false })
    }

    #[test]
    fn ask_allow_and_deny() {
        let ask0 = |cfg: &Config| ask(cfg, "sudo", "alice", me(), &|| false, &mut |_, _, _| {}, &mut |_| {});
        let (_d, cfg) = serve(b"ALLOW\n", Duration::ZERO);
        assert_eq!(ask0(&cfg), Ok(()));
        let (_d, cfg) = serve(b"DENY policy\n", Duration::ZERO);
        assert_eq!(ask0(&cfg), Err("policy".into()));
        let (_d, cfg) = serve(b"", Duration::ZERO);
        assert!(ask0(&cfg).is_err());
        let (_d, cfg) = serve(b"ALLOW\nALLOW\n", Duration::ZERO);
        assert!(ask0(&cfg).is_err());
    }

    #[test]
    fn pending_then_decision() {
        let mut seen = Vec::new();
        let (_d, cfg) = serve(b"PENDING 0123456789abcdef 1234-5678-9A 30\nALLOW\n", Duration::ZERO);
        let r = ask(
            &cfg,
            "sudo",
            "alice",
            me(),
            &|| false,
            &mut |id, code, secs| seen.push((id.to_string(), code.to_string(), secs)),
            &mut |_| {},
        );
        assert_eq!(r, Ok(()));
        assert_eq!(seen, vec![("0123456789abcdef".to_string(), "1234-5678-9A".to_string(), 30)]);
        // Two PENDING lines, or PENDING then garbage: deny.
        let (_d, cfg) = serve(b"PENDING 0123456789abcdef C 30\nPENDING 0123456789abcdef C 30\nALLOW\n", Duration::ZERO);
        assert!(ask(&cfg, "sudo", "alice", me(), &|| false, &mut |_, _, _| {}, &mut |_| {}).is_err());
        let (_d, cfg) = serve(b"PENDING 0123456789abcdef C 30\nALLOW maybe\n", Duration::ZERO);
        assert!(ask(&cfg, "sudo", "alice", me(), &|| false, &mut |_, _, _| {}, &mut |_| {}).is_err());
    }

    /// The approver's expiry shortens the module's own timeout.
    #[test]
    fn pending_expiry_bounds_the_wait() {
        let dir = tempfile_dir::Dir::new();
        let path = dir.0.join("hold.sock");
        let listener = UnixListener::bind(&path).unwrap();
        thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                let _ = s.write_all(b"PENDING 0123456789abcdef C 0\n");
                thread::sleep(Duration::from_secs(15));
            }
        });
        let cfg = Config { socket: path, timeout: Duration::from_secs(60), test_panic: false };
        let t = Instant::now();
        assert!(ask(&cfg, "sudo", "alice", me(), &|| false, &mut |_, _, _| {}, &mut |_| {}).is_err());
        let el = t.elapsed();
        assert!(el >= EXPIRY_SLACK && el < EXPIRY_SLACK + Duration::from_secs(2), "{el:?}");
    }

    #[test]
    fn ask_wrong_peer_uid_is_error() {
        let (_d, cfg) = serve(b"ALLOW\n", Duration::ZERO);
        assert!(ask(&cfg, "sudo", "alice", me().wrapping_add(1), &|| false, &mut |_, _, _| {}, &mut |_| {}).is_err());
    }

    #[test]
    fn ask_missing_socket_is_error() {
        let cfg =
            Config { socket: "/nonexistent/rootnod.sock".into(), timeout: Duration::from_secs(1), test_panic: false };
        assert!(ask(&cfg, "sudo", "alice", me(), &|| false, &mut |_, _, _| {}, &mut |_| {}).is_err());
    }

    #[test]
    fn ask_times_out() {
        let (_d, mut cfg) = serve(b"ALLOW\n", Duration::from_secs(3));
        cfg.timeout = Duration::from_secs(1);
        let t = Instant::now();
        assert!(ask(&cfg, "sudo", "alice", me(), &|| false, &mut |_, _, _| {}, &mut |_| {}).is_err());
        assert!(t.elapsed() < Duration::from_millis(2500));
    }

    #[test]
    fn ask_cancel_abandons_promptly() {
        let (_d, mut cfg) = serve(b"ALLOW\n", Duration::from_secs(3));
        cfg.timeout = Duration::from_secs(10);
        let start = Instant::now();
        let cancel = move || start.elapsed() > Duration::from_millis(500);
        assert_eq!(
            ask(&cfg, "sudo", "alice", me(), &cancel, &mut |_, _, _| {}, &mut |_| {}),
            Err("interrupted".to_string())
        );
        assert!(start.elapsed() < Duration::from_millis(1500));
    }

    #[test]
    fn ask_over_long_reply_is_error() {
        static LONG: [u8; 200] = [b'A'; 200];
        let (_d, cfg) = serve(&LONG, Duration::ZERO);
        assert!(ask(&cfg, "sudo", "alice", me(), &|| false, &mut |_, _, _| {}, &mut |_| {}).is_err());
    }

    /// An approver that serves one connection per reply, in order, and records each request line.
    fn serve_seq(
        replies: Vec<&'static [u8]>,
    ) -> (tempfile_dir::Dir, Config, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        let dir = tempfile_dir::Dir::new();
        let path = dir.0.join("seq.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let lines = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = lines.clone();
        thread::spawn(move || {
            for reply in replies {
                let Ok((mut s, _)) = listener.accept() else { return };
                let mut buf = [0u8; 256];
                let n = s.read(&mut buf).unwrap_or(0);
                seen.lock().unwrap().push(String::from_utf8_lossy(&buf[..n]).into_owned());
                let _ = s.write_all(reply);
            }
        });
        (dir, Config { socket: path, timeout: Duration::from_secs(2), test_panic: false }, lines)
    }

    /// What `ask` reported, in order: `note:<text>` and `pending:<code>`.
    fn ask_seen(cfg: &Config) -> (Result<(), String>, Vec<String>) {
        let seen = std::cell::RefCell::new(Vec::new());
        let r = ask(
            cfg,
            "sudo",
            "alice",
            me(),
            &|| false,
            &mut |_, code, _| seen.borrow_mut().push(format!("pending:{code}")),
            &mut |text| seen.borrow_mut().push(format!("note:{text}")),
        );
        (r, seen.into_inner())
    }

    #[test]
    fn notes_parse() {
        assert_eq!(parse_line(b"NOTE not a plain sudo command\n"), Reply::Note("not a plain sudo command".into()));
        let max = format!("NOTE {}\n", "a".repeat(200));
        assert_eq!(parse_line(max.as_bytes()), Reply::Note("a".repeat(200)));
        let long = format!("NOTE {}\n", "a".repeat(201));
        for bad in [
            long.as_bytes(),
            b"NOTE \n",
            b"NOTE\n",
            b"NOTE caf\xc3\xa9\n",
            b"NOTE \x1b[2J\n",
            b"NOTE a\tb\n",
            b"NOTE a",
        ] {
            assert_eq!(parse_line(bad), Reply::Bad, "{bad:?}");
        }
    }

    #[test]
    fn a_note_before_pending_is_shown() {
        let (_d, cfg, lines) =
            serve_seq(vec![b"NOTE a file changed after it was checked\nPENDING 0123456789abcdef C 30\nALLOW\n"]);
        let (r, seen) = ask_seen(&cfg);
        assert_eq!(r, Ok(()));
        assert_eq!(seen, ["note:a file changed after it was checked", "pending:C"]);
        assert_eq!(lines.lock().unwrap().as_slice(), ["rootnod-pam/2 service=sudo ruser=alice\n"]);
    }

    #[test]
    fn a_note_after_pending_or_a_second_note_denies() {
        for reply in [
            &b"PENDING 0123456789abcdef C 30\nNOTE late\nALLOW\n"[..],
            b"NOTE one\nNOTE two\nPENDING 0123456789abcdef C 30\nALLOW\n",
            b"NOTE one\nNOTE two\nALLOW\n",
        ] {
            let (_d, cfg, _) = serve_seq(vec![reply]);
            assert!(ask_seen(&cfg).0.is_err(), "{reply:?}");
        }
    }

    #[test]
    fn an_over_long_or_non_ascii_note_denies() {
        static LONG: std::sync::LazyLock<Vec<u8>> = std::sync::LazyLock::new(|| {
            format!("NOTE {}\nPENDING 0123456789abcdef C 30\nALLOW\n", "a".repeat(201)).into_bytes()
        });
        for reply in [
            &LONG[..],
            b"NOTE caf\xc3\xa9\nPENDING 0123456789abcdef C 30\nALLOW\n",
            b"NOTE \x1b]0;x\x07\nPENDING 0123456789abcdef C 30\nALLOW\n",
            b"NOTE \nALLOW\n",
        ] {
            let (_d, cfg, _) = serve_seq(vec![reply]);
            let (r, seen) = ask_seen(&cfg);
            assert!(r.is_err() && seen.is_empty(), "{reply:?}: {r:?} {seen:?}");
        }
    }

    /// An approver from before protocol 2 refuses its request line as `DENY bad request`: the module asks once more
    /// with protocol 1, and never a third time.
    #[test]
    fn an_old_approver_refusal_retries_once_with_v1() {
        let (_d, cfg, lines) = serve_seq(vec![b"DENY bad request\n", b"PENDING 0123456789abcdef C 30\nALLOW\n"]);
        let (r, seen) = ask_seen(&cfg);
        assert_eq!(r, Ok(()));
        assert_eq!(seen, ["pending:C"]);
        assert_eq!(
            lines.lock().unwrap().as_slice(),
            ["rootnod-pam/2 service=sudo ruser=alice\n", "rootnod-pam/1 service=sudo ruser=alice\n"]
        );
        // Refused again: denied, after exactly two connections.
        let (_d, cfg, lines) = serve_seq(vec![b"DENY bad request\n", b"DENY bad request\n", b"DENY bad request\n"]);
        assert_eq!(ask_seen(&cfg).0, Err("bad request".into()));
        thread::sleep(Duration::from_millis(100));
        assert_eq!(lines.lock().unwrap().len(), 2);
        // Protocol 1 has no note: an approver that sends one there is a bad reply.
        let (_d, cfg, _) = serve_seq(vec![b"DENY bad request\n", b"NOTE x\nPENDING 0123456789abcdef C 30\nALLOW\n"]);
        assert!(ask_seen(&cfg).0.is_err());
    }

    /// Only that exact refusal, before anything else was said, means an old approver.
    #[test]
    fn other_denials_never_retry() {
        for reply in [
            &b"DENY denied by rule default\n"[..],
            b"DENY bad request now\n",
            b"DENY\n",
            b"PENDING 0123456789abcdef C 30\nDENY bad request\n",
            b"NOTE x\nDENY bad request\n",
        ] {
            let (_d, cfg, lines) = serve_seq(vec![reply, b"ALLOW\n"]);
            assert!(ask_seen(&cfg).0.is_err(), "{reply:?}");
            thread::sleep(Duration::from_millis(100));
            assert_eq!(lines.lock().unwrap().len(), 1, "{reply:?}");
        }
    }

    /// A tiny temp dir helper, so the module crate needs no dev-dependency.
    mod tempfile_dir {
        use std::path::PathBuf;
        pub struct Dir(pub PathBuf);
        impl Dir {
            pub fn new() -> Self {
                static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
                let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let p = std::env::temp_dir().join(format!("pam-rootnod-test-{}-{n}", std::process::id()));
                std::fs::create_dir_all(&p).unwrap();
                Dir(p)
            }
        }
        impl Drop for Dir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
    }
}
