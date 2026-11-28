//! Client for the approver's root-only admin socket (a line protocol: one command line, answer lines up to `OK`,
//! `END` or `ERR <why>`).

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

pub const DEFAULT_ADMIN_SOCKET: &str = "/run/rootnod/admin.sock";

/// Sends one command and returns every answer line, the final `OK`/`END`/`ERR ...` included.
pub fn call(socket: &Path, line: &str) -> Result<Vec<String>, String> {
    let mut s = UnixStream::connect(socket).map_err(|e| format!("{}: {e}", socket.display()))?;
    s.set_read_timeout(Some(Duration::from_secs(10))).map_err(|e| e.to_string())?;
    // Two writes, no formatted copy: a `secret-set` line carries a value.
    s.write_all(line.as_bytes()).and_then(|()| s.write_all(b"\n")).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for l in BufReader::new(s).lines() {
        let l = l.map_err(|e| format!("no answer (is this root?): {e}"))?;
        let last = l == "END" || l == "OK" || l.starts_with("ERR");
        out.push(l);
        if last {
            return Ok(out);
        }
    }
    Err("the approver closed the connection without an answer (admin needs root)".into())
}

/// Like [`call`], but `ERR <why>` becomes `Err(why)` and the final `OK`/`END` is dropped.
pub fn call_ok(socket: &Path, line: &str) -> Result<Vec<String>, String> {
    let mut lines = call(socket, line)?;
    match lines.pop() {
        Some(l) if l == "OK" || l == "END" => Ok(lines),
        Some(l) => Err(l.strip_prefix("ERR ").unwrap_or(&l).to_string()),
        None => Err("no answer".into()),
    }
}

/// Like [`call`] for an answer that carries key material (`vault-recovery-export`): read whole into a buffer that is
/// allocated once and wiped when dropped. The approver closes the connection after answering.
pub fn call_secret(socket: &Path, line: &str) -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
    use std::io::Read;
    const MAX: usize = 64 * 1024;
    let mut s = UnixStream::connect(socket).map_err(|e| format!("{}: {e}", socket.display()))?;
    s.set_read_timeout(Some(Duration::from_secs(10))).map_err(|e| e.to_string())?;
    s.write_all(line.as_bytes()).and_then(|()| s.write_all(b"\n")).map_err(|e| e.to_string())?;
    let mut out = zeroize::Zeroizing::new(Vec::with_capacity(MAX + 1));
    s.take(MAX as u64).read_to_end(&mut out).map_err(|e| format!("no answer (is this root?): {e}"))?;
    if out.is_empty() {
        return Err("the approver closed the connection without an answer (admin needs root)".into());
    }
    Ok(out)
}
