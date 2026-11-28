//! `/etc/rootnod/hub.toml`.

use std::net::SocketAddr;
use std::path::PathBuf;

use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Loopback only; Tailscale Serve publishes it (ADR-0006).
    #[serde(default = "default_listen")]
    pub listen: SocketAddr,
    #[serde(default = "default_socket")]
    pub approver_socket: PathBuf,
    /// The exact origin the PWA is served from, e.g. `https://host.tailnet.ts.net`. State-changing requests must carry
    /// it in `Origin`.
    pub origin: String,
    /// Tailscale logins allowed to use the hub (`Tailscale-User-Login`, set by Tailscale Serve). Defense in depth, not
    /// the security boundary.
    pub owner_logins: Vec<String>,
    /// The hub's own state (VAPID key, database), owned by the hub user. Created if missing, never group/other-readable.
    #[serde(default = "default_state_dir")]
    pub state_dir: PathBuf,
    /// Push services subscriptions may point at (host or parent domain). Defaults to the browsers' services.
    #[serde(default = "crate::push::default_services")]
    pub push_services: Vec<String>,
    /// The explainer's socket (ADR-0013). Unset: no explanations, and nothing about a request leaves the hub.
    #[serde(default)]
    pub explain_socket: Option<PathBuf>,
    /// The language explanations are written in, e.g. `en` or `de`.
    #[serde(default = "default_language")]
    pub explain_language: String,
    /// P8-01: a request still pending this many seconds after its push gets one more (once). 0 turns it off.
    #[serde(default = "default_remind_after")]
    pub remind_after_secs: u64,
    /// ADR-0016: `"HH:MM"` in the host's local time. Once a day at that minute, if the approver's mode is `low` or
    /// `medium` and something ran automatically in the last 24 hours, one push with the two counts. Unset: no digest.
    #[serde(default)]
    pub digest_at: Option<String>,
}

/// `"HH:MM"` (24 h, two digits each) as hour and minute.
pub fn parse_clock(s: &str) -> Option<(u32, u32)> {
    let (h, m) = s.split_once(':')?;
    let two =
        |t: &str| (t.len() == 2 && t.bytes().all(|b| b.is_ascii_digit())).then(|| t.parse::<u32>().ok()).flatten();
    let (h, m) = (two(h)?, two(m)?);
    (h < 24 && m < 60).then_some((h, m))
}

/// Long enough that an owner who saw the first push has usually decided, short enough to beat the 5-minute expiry.
pub const DEFAULT_REMIND_AFTER_SECS: u64 = 90;
const MAX_REMIND_AFTER_SECS: u64 = 3600;

fn default_remind_after() -> u64 {
    DEFAULT_REMIND_AFTER_SECS
}

fn default_language() -> String {
    "en".into()
}

fn default_listen() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 8433))
}

fn default_state_dir() -> PathBuf {
    PathBuf::from("/var/lib/rootnod-hub")
}

fn default_socket() -> PathBuf {
    PathBuf::from("/run/rootnod/hub.sock")
}

impl Config {
    /// The reminder delay, or `None` when off.
    pub fn remind_after(&self) -> Option<std::time::Duration> {
        (self.remind_after_secs > 0).then(|| std::time::Duration::from_secs(self.remind_after_secs))
    }

    /// The digest's time of day, or `None` when there is no digest.
    pub fn digest_time(&self) -> Option<(u32, u32)> {
        self.digest_at.as_deref().and_then(parse_clock)
    }

    pub fn parse(text: &str) -> Result<Self, String> {
        let c: Config = toml::from_str(text).map_err(|e| e.to_string())?;
        c.validate()?;
        Ok(c)
    }

    pub fn validate(&self) -> Result<(), String> {
        if !self.listen.ip().is_loopback() {
            return Err(format!("listen {} is not a loopback address", self.listen));
        }
        if !self.origin.starts_with("https://")
            || self.origin.ends_with('/')
            || self.origin.contains(char::is_whitespace)
        {
            return Err("origin must be https://host[:port] without a trailing slash".into());
        }
        if self.owner_logins.is_empty() || self.owner_logins.iter().any(|l| l.trim().is_empty()) {
            return Err("owner_logins must list at least one login".into());
        }
        if self.explain_language.is_empty()
            || self.explain_language.len() > 16
            || !self.explain_language.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err("explain_language must be a language tag such as en or de".into());
        }
        if self.remind_after_secs > MAX_REMIND_AFTER_SECS {
            return Err(format!("remind_after_secs must be 0 (off) to {MAX_REMIND_AFTER_SECS}"));
        }
        if self.digest_at.as_deref().is_some_and(|t| parse_clock(t).is_none()) {
            return Err("digest_at must be a time of day such as \"20:00\" (HH:MM, host local time)".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn validation() {
        let ok = "origin = \"https://h.t.ts.net\"\nowner_logins = [\"me@example.com\"]\n";
        assert!(Config::parse(ok).is_ok());
        assert!(Config::parse(&format!("{ok}listen = \"0.0.0.0:8433\"\n")).is_err());
        assert!(Config::parse("origin = \"http://h\"\nowner_logins = [\"a\"]\n").is_err());
        assert!(Config::parse("origin = \"https://h/\"\nowner_logins = [\"a\"]\n").is_err());
        assert!(Config::parse("origin = \"https://h\"\nowner_logins = []\n").is_err());
        assert!(Config::parse(&format!("{ok}extra = 1\n")).is_err());
        assert!(Config::parse(ok).is_ok_and(|c| c.explain_socket.is_none()));
        assert!(
            Config::parse(&format!("{ok}explain_socket = \"/run/rootnod/explain.sock\"\nexplain_language = \"de\"\n"))
                .is_ok()
        );
        assert!(Config::parse(&format!("{ok}explain_language = \"de; rm\"\n")).is_err());
        // P8-01: an old hub.toml without the key gets the default; 0 is off; too long is refused.
        let c = Config::parse(ok).unwrap();
        assert_eq!((c.remind_after_secs, c.remind_after()), (90, Some(std::time::Duration::from_secs(90))));
        assert_eq!(Config::parse(&format!("{ok}remind_after_secs = 0\n")).unwrap().remind_after(), None);
        assert!(Config::parse(&format!("{ok}remind_after_secs = 3601\n")).is_err());
        // ADR-0016: no digest unless a valid time of day is given.
        assert_eq!(c.digest_time(), None);
        assert_eq!(Config::parse(&format!("{ok}digest_at = \"20:05\"\n")).unwrap().digest_time(), Some((20, 5)));
        for bad in ["24:00", "8:00", "20:60", "20.00", "", "20:0x", "2000"] {
            assert!(Config::parse(&format!("{ok}digest_at = \"{bad}\"\n")).is_err(), "{bad}");
        }
    }
}
