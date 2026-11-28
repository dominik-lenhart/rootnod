//! Client for the approver's `hub.sock` (length-prefixed JSON, ADR-0004; the server is
//! `rootnod_approver::hub`). One connection per call.

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

pub const MAX_FRAME: usize = 64 * 1024;
/// Replies may be larger (`rootnod_approver::hub::MAX_REPLY`).
pub const MAX_REPLY: usize = 16 * 1024 * 1024;
const TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone)]
pub struct ApproverClient {
    socket: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientError {
    /// The approver is not reachable or broke the protocol.
    Unavailable(String),
    /// The approver answered with an error.
    Refused(String),
}

impl std::fmt::Display for ClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ClientError::Unavailable(e) => write!(f, "approver unavailable: {e}"),
            ClientError::Refused(e) => f.write_str(e),
        }
    }
}

impl ApproverClient {
    pub fn new(socket: impl AsRef<Path>) -> Self {
        ApproverClient { socket: socket.as_ref().to_path_buf() }
    }

    /// Sends one request and returns the reply if it says `"ok": true`.
    pub async fn call(&self, request: &Value) -> Result<Value, ClientError> {
        let reply = tokio::time::timeout(TIMEOUT, self.exchange(request))
            .await
            .map_err(|_| ClientError::Unavailable("timeout".into()))?
            .map_err(|e| ClientError::Unavailable(e.to_string()))?;
        if reply.get("v") != Some(&Value::from(1)) {
            return Err(ClientError::Unavailable("unexpected protocol version".into()));
        }
        match reply.get("ok") {
            Some(Value::Bool(true)) => Ok(reply),
            _ => Err(ClientError::Refused(
                reply.get("error").and_then(Value::as_str).unwrap_or("refused").chars().take(200).collect(),
            )),
        }
    }

    async fn exchange(&self, request: &Value) -> std::io::Result<Value> {
        let body = serde_json::to_vec(request)?;
        if body.len() > MAX_FRAME {
            return Err(std::io::Error::other("request too large"));
        }
        let mut s = UnixStream::connect(&self.socket).await?;
        let len = u32::try_from(body.len()).map_err(|_| std::io::Error::other("request too large"))?;
        s.write_all(&len.to_be_bytes()).await?;
        s.write_all(&body).await?;
        let mut len = [0u8; 4];
        s.read_exact(&mut len).await?;
        let len = u32::from_be_bytes(len) as usize;
        if len == 0 || len > MAX_REPLY {
            return Err(std::io::Error::other("bad reply length"));
        }
        let mut buf = vec![0u8; len];
        s.read_exact(&mut buf).await?;
        Ok(serde_json::from_slice(&buf)?)
    }
}
