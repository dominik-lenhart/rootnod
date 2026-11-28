//! Known token formats (P7-04), for `rootnod doctor --scan` and `rootnod hook pre-commit`. A match yields the
//! format's name only: never the offset, the token or any part of it, so a report cannot leak what it found.
//!
//! The formats are the ones with a fixed prefix (GitHub, GitLab, Slack, Stripe, AWS key ids, Anthropic, OpenAI, npm,
//! Google, Linear, PostHog, DigitalOcean) plus PEM private keys. A match needs a word boundary before the prefix, the
//! format's alphabet and length after it, and a body that looks random (letters and digits, not one repeated
//! character), so documentation placeholders such as `ghp_xxxx…` do not count.

use std::io::Read;

struct Format {
    prefix: &'static [u8],
    name: &'static str,
    /// The body's alphabet beyond ASCII letters and digits.
    extra: &'static [u8],
    min: usize,
    /// `Some(n)`: exactly `n` body characters, and the next byte must not continue the body.
    exact: Option<usize>,
    upper_only: bool,
}

const fn f(prefix: &'static [u8], name: &'static str, extra: &'static [u8], min: usize, exact: bool) -> Format {
    Format { prefix, name, extra, min, exact: if exact { Some(min) } else { None }, upper_only: false }
}

const FORMATS: &[Format] = &[
    f(b"ghp_", "GitHub token", b"", 36, false),
    f(b"gho_", "GitHub token", b"", 36, false),
    f(b"ghu_", "GitHub token", b"", 36, false),
    f(b"ghs_", "GitHub token", b"", 36, false),
    f(b"ghr_", "GitHub token", b"", 36, false),
    f(b"github_pat_", "GitHub token", b"_", 60, false),
    f(b"glpat-", "GitLab token", b"_-", 20, false),
    f(b"xoxb-", "Slack token", b"-", 20, false),
    f(b"xoxp-", "Slack token", b"-", 20, false),
    f(b"xoxa-", "Slack token", b"-", 20, false),
    f(b"xoxr-", "Slack token", b"-", 20, false),
    f(b"xoxe-", "Slack token", b"-", 20, false),
    f(b"sk_live_", "Stripe key", b"", 20, false),
    f(b"rk_live_", "Stripe key", b"", 20, false),
    f(b"sk_test_", "Stripe key", b"", 20, false),
    f(b"sk-ant-", "Anthropic API key", b"_-", 40, false),
    f(b"sk-proj-", "OpenAI API key", b"_-", 40, false),
    f(b"npm_", "npm token", b"", 36, true),
    f(b"AIza", "Google API key", b"_-", 35, true),
    f(b"lin_api_", "Linear API key", b"", 40, false),
    f(b"phx_", "PostHog API key", b"", 40, false),
    f(b"dop_v1_", "DigitalOcean token", b"", 64, true),
    Format { prefix: b"AKIA", name: "AWS access key id", extra: b"", min: 16, exact: Some(16), upper_only: true },
    Format { prefix: b"ASIA", name: "AWS access key id", extra: b"", min: 16, exact: Some(16), upper_only: true },
];

const PEM: &[u8] = b"-----BEGIN ";
const PEM_END: &[u8] = b"PRIVATE KEY-----";
/// The longest match the scanner must see whole; chunks overlap by this much.
const OVERLAP: usize = 256;

fn word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn in_body(fmt: &Format, b: u8) -> bool {
    if fmt.upper_only {
        b.is_ascii_uppercase() || b.is_ascii_digit()
    } else {
        b.is_ascii_alphanumeric() || fmt.extra.contains(&b)
    }
}

/// Letters and digits, and at least 8 different characters: what a random token has and a placeholder lacks.
fn random_looking(body: &[u8]) -> bool {
    let mut seen = [false; 256];
    let mut distinct = 0;
    for &b in body {
        if !seen[b as usize] {
            seen[b as usize] = true;
            distinct += 1;
        }
    }
    distinct >= 8 && body.iter().any(u8::is_ascii_digit) && body.iter().any(u8::is_ascii_alphabetic)
}

fn match_at(buf: &[u8], i: usize) -> Option<&'static str> {
    if i > 0 && word(buf[i - 1]) {
        return None;
    }
    let rest = &buf[i..];
    if rest.starts_with(PEM) {
        let window = &rest[PEM.len()..rest.len().min(PEM.len() + 40)];
        let line_end = window.iter().position(|&b| b == b'\n').unwrap_or(window.len());
        return window[..line_end].windows(PEM_END.len()).any(|w| w == PEM_END).then_some("private key");
    }
    for fmt in FORMATS {
        let Some(body) = rest.strip_prefix(fmt.prefix) else { continue };
        let len = body.iter().take_while(|&&b| in_body(fmt, b)).count();
        let ok = match fmt.exact {
            Some(n) => len == n,
            None => len >= fmt.min,
        };
        if ok && random_looking(&body[..len]) {
            return Some(fmt.name);
        }
    }
    None
}

/// The formats found in `buf`, sorted, without duplicates.
pub fn find(buf: &[u8]) -> Vec<&'static str> {
    let mut out = Vec::new();
    for i in 0..buf.len() {
        if matches!(buf[i], b'g' | b'x' | b's' | b'r' | b'n' | b'A' | b'l' | b'p' | b'd' | b'-')
            && let Some(name) = match_at(buf, i)
            && !out.contains(&name)
        {
            out.push(name);
        }
    }
    out.sort_unstable();
    out
}

/// Reads up to `limit` bytes from `r` in chunks (overlapping, so a token across a chunk border is found) and returns
/// how many bytes were read and the formats found. Memory stays at one chunk.
pub fn scan<R: Read>(mut r: R, limit: u64) -> std::io::Result<(u64, Vec<&'static str>)> {
    const CHUNK: usize = 1 << 20;
    let mut buf = zeroize::Zeroizing::new(vec![0u8; OVERLAP + CHUNK]);
    let mut carry = 0;
    let mut total = 0u64;
    let mut found: Vec<&'static str> = Vec::new();
    loop {
        let room = (CHUNK as u64).min(limit.saturating_sub(total)) as usize;
        if room == 0 {
            break;
        }
        let n = match r.read(&mut buf[carry..carry + room]) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        total += n as u64;
        let end = carry + n;
        for name in find(&buf[..end]) {
            if !found.contains(&name) {
                found.push(name);
            }
        }
        let keep = end.min(OVERLAP);
        buf.copy_within(end - keep..end, 0);
        carry = keep;
    }
    found.sort_unstable();
    Ok((total, found))
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// A token of `prefix` and a random-looking body, built at run time so this source holds none.
    pub fn planted(prefix: &str, len: usize) -> String {
        let alphabet = b"q7Zk2mX9pL4vR8nT1wB6yH3cF5dJ0sGa";
        let body: String = (0..len).map(|i| alphabet[(i * 7 + 3) % alphabet.len()] as char).collect();
        format!("{prefix}{body}")
    }

    #[test]
    fn finds_known_formats_by_name_only() {
        let gh = planted("gh", 0) + "p_" + &planted("", 36);
        assert_eq!(find(format!("token = \"{gh}\"\n").as_bytes()), ["GitHub token"]);
        assert_eq!(find(format!("x {}", planted("sk-ant-api03-", 60)).as_bytes()), ["Anthropic API key"]);
        assert_eq!(find(format!("{}\n", planted("glpat-", 20)).as_bytes()), ["GitLab token"]);
        assert_eq!(find(format!("key={}", planted("lin_api_", 40)).as_bytes()), ["Linear API key"]);
        let aws = format!("id=AKIA{}", "Q7ZK2MX9PL4VR8NT");
        assert_eq!(find(aws.as_bytes()), ["AWS access key id"]);
        // Built from parts, so this source holds no PEM header itself.
        let pem =
            format!("{}OPENSSH {}\nb3BlbnNzaC1rZXk\n", String::from_utf8_lossy(PEM), ["PRIVATE", " KEY-----"].concat());
        assert_eq!(find(pem.as_bytes()), ["private key"]);
        let both = format!("{gh} {}", planted("npm_", 36));
        assert_eq!(find(both.as_bytes()), ["GitHub token", "npm token"]);
    }

    #[test]
    fn placeholders_and_near_misses_do_not_count() {
        for s in [
            format!("ghp_{}", "x".repeat(36)),
            format!("ghp_{}", "abcdefghijklmnopqrstuvwxyzabcdefghij"),
            planted("ghp_", 20),
            planted("xghp_", 36),
            planted("_ghp_", 36),
            format!("AKIA{}", "Q7ZK2MX9PL4VR8NT9"),
            format!("AKIA{}", "q7zk2mx9pl4vr8nt"),
            format!("{}RSA PUBLIC KEY-----", "-----BEGIN "),
            planted("npm_", 37),
        ] {
            assert!(find(s.as_bytes()).is_empty(), "{s}");
        }
    }

    #[test]
    fn a_token_across_a_chunk_border_is_found() {
        let token = planted("ghs_", 36);
        let mut data = vec![b' '; (1 << 20) - 10];
        data.extend_from_slice(token.as_bytes());
        data.extend_from_slice(b"\n");
        let (n, found) = scan(&data[..], u64::MAX).unwrap();
        assert_eq!((n, found), (data.len() as u64, vec!["GitHub token"]));
        // Past the limit nothing is read.
        assert!(scan(&data[..], 1000).unwrap().1.is_empty());
    }
}
