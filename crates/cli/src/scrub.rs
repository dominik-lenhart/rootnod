//! Output scrubbing for `rootnod run` (ADR-0012 amendment 2026-11-19): the command's stdout and stderr pass through
//! here, and every occurrence of an injected value, or of a common encoding of it, is replaced by `[redacted:<name>]`.
//!
//! This is a net for accidents (`curl -v` printing an `Authorization` header, a tool echoing its config), **not a
//! security boundary**: the command runs as the agent's user and can write the value to a file, split it, encode it in
//! a way not listed here, or hand it to another process. What is caught:
//! - the value itself, and each line of a multi-line value (keys, JSON) that is at least [`MIN_LINE`] bytes;
//! - base64 (standard and URL-safe alphabet, at every alignment, so it is also found inside a longer encoding such as
//!   HTTP Basic `user:token`);
//! - hex (lower and upper case), percent-encoding (both hex cases) and JSON string escaping.
//!
//! Values shorter than [`MIN_PATTERN`] bytes are not scrubbed: replacing short strings would mangle normal output.

/// Shorter patterns are left alone.
pub const MIN_PATTERN: usize = 8;
/// Lines of a multi-line value shorter than this are not patterns of their own.
pub const MIN_LINE: usize = 16;
/// Held-back bytes up to this many are written out after a pause in the output, so a prompt that happens to end
/// like the start of a value is not held forever. At most this many bytes of a value can leak that way.
pub const IDLE_FLUSH_MAX: usize = 4;

const B64_STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64_URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn b64(alphabet: &[u8; 64], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        let chars = chunk.len() + 1;
        for i in 0..chars {
            out.push(alphabet[((n >> (18 - 6 * i)) & 63) as usize]);
        }
    }
    out
}

/// The base64 characters that depend only on `v`, when `v` starts `k` bytes into the encoded data (k = 0, 1, 2) and
/// unknown bytes may follow it.
fn b64_stable(alphabet: &[u8; 64], v: &[u8], k: usize) -> Vec<u8> {
    let mut data = vec![0u8; k];
    data.extend_from_slice(v);
    let enc = b64(alphabet, &data);
    let start = (8 * k).div_ceil(6);
    let end = (8 * (k + v.len())) / 6;
    enc.get(start..end.min(enc.len())).map(<[u8]>::to_vec).unwrap_or_default()
}

fn hex(v: &[u8], upper: bool) -> Vec<u8> {
    let digits: &[u8; 16] = if upper { b"0123456789ABCDEF" } else { b"0123456789abcdef" };
    v.iter().flat_map(|b| [digits[usize::from(b >> 4)], digits[usize::from(b & 15)]]).collect()
}

fn percent(v: &[u8], upper: bool) -> Vec<u8> {
    let mut out = Vec::new();
    for &b in v {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(b);
        } else {
            out.push(b'%');
            out.extend(hex(&[b], upper));
        }
    }
    out
}

fn json_escaped(v: &[u8], slash: bool) -> Vec<u8> {
    let mut out = Vec::new();
    for &b in v {
        match b {
            b'"' => out.extend_from_slice(b"\\\""),
            b'\\' => out.extend_from_slice(b"\\\\"),
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'\t' => out.extend_from_slice(b"\\t"),
            b'/' if slash => out.extend_from_slice(b"\\/"),
            _ => out.push(b),
        }
    }
    out
}

/// The patterns that stand for one value. Empty when the value is too short to scrub.
pub fn patterns(value: &[u8]) -> Vec<Vec<u8>> {
    // The length of the value decides, not of its (longer) encodings: a 4-digit PIN in hex is still a PIN.
    if value.len() < MIN_PATTERN {
        return Vec::new();
    }
    let mut forms: Vec<Vec<u8>> = vec![value.to_vec()];
    // Each long line of a multi-line value, trimmed: a PEM body or a JSON key file is rarely printed whole.
    if value.contains(&b'\n') {
        for line in value.split(|b| *b == b'\n') {
            let t = line.trim_ascii();
            if t.len() >= MIN_LINE {
                forms.push(t.to_vec());
            }
        }
    }
    let mut out = Vec::new();
    for f in &forms {
        out.push(f.clone());
        for alphabet in [B64_STD, B64_URL] {
            for k in 0..3 {
                out.push(b64_stable(alphabet, f, k));
            }
        }
        for upper in [false, true] {
            out.push(hex(f, upper));
            out.push(percent(f, upper));
        }
        out.push(json_escaped(f, false));
        out.push(json_escaped(f, true));
    }
    out.retain(|p| p.len() >= MIN_PATTERN);
    out.sort();
    out.dedup();
    out
}

/// A streaming replacer for one output stream.
pub struct Scrubber {
    /// (pattern, replacement), longest pattern first.
    patterns: Vec<(Vec<u8>, Vec<u8>)>,
    /// Pattern indices by first byte.
    by_first: Vec<Vec<usize>>,
    held: Vec<u8>,
    /// What [`Self::idle`] released last, still matched against.
    written: Vec<u8>,
}

impl std::fmt::Debug for Scrubber {
    /// Never the patterns: they are the values.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Scrubber").field("patterns", &self.patterns.len()).field("held", &self.held.len()).finish()
    }
}

impl Drop for Scrubber {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        for (p, _) in &mut self.patterns {
            p.zeroize();
        }
        self.held.zeroize();
        self.written.zeroize();
    }
}

impl Scrubber {
    /// `secrets` are (name, value) pairs.
    pub fn new<'a>(secrets: impl IntoIterator<Item = (&'a str, &'a [u8])>) -> Self {
        let mut patterns: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        for (name, value) in secrets {
            let replacement = format!("[redacted:{name}]").into_bytes();
            for p in self::patterns(value) {
                patterns.push((p, replacement.clone()));
            }
        }
        patterns.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(&b.0)));
        patterns.dedup_by(|a, b| a.0 == b.0);
        let mut by_first = vec![Vec::new(); 256];
        for (i, (p, _)) in patterns.iter().enumerate() {
            by_first[usize::from(p[0])].push(i);
        }
        Self { patterns, by_first, held: Vec::new(), written: Vec::new() }
    }

    pub fn is_empty(&self) -> bool {
        self.patterns.is_empty()
    }

    /// Takes more output and returns what can be written now. A tail that could still become a match is held back
    /// until more output arrives or [`Self::finish`]. Bytes an [`Self::idle`] released are still looked at: a value
    /// that started in them is replaced from where the output continues.
    pub fn push(&mut self, data: &[u8]) -> Vec<u8> {
        let written = std::mem::take(&mut self.written);
        let base = written.len();
        let mut buf = written;
        buf.append(&mut self.held);
        buf.extend_from_slice(data);
        let mut out = Vec::with_capacity(buf.len());
        let mut i = 0;
        'scan: while i < buf.len() {
            let rest = &buf[i..];
            for &pi in &self.by_first[usize::from(buf[i])] {
                let (p, r) = &self.patterns[pi];
                if rest.len() >= p.len() {
                    if rest.starts_with(p) && i + p.len() > base {
                        // Longest first, so the first full match is the longest.
                        out.extend_from_slice(r);
                        i += p.len();
                        continue 'scan;
                    }
                } else if p.starts_with(rest) {
                    // Could still become this pattern: hold everything from here (what was written stays written).
                    if i < base {
                        self.written = buf[i..base].to_vec();
                        self.held = buf[base..].to_vec();
                    } else {
                        self.held = rest.to_vec();
                    }
                    zeroize::Zeroize::zeroize(&mut buf);
                    return out;
                }
            }
            if i >= base {
                out.push(buf[i]);
            }
            i += 1;
        }
        zeroize::Zeroize::zeroize(&mut buf);
        out
    }

    /// How many bytes are held back.
    pub fn held(&self) -> usize {
        self.held.len()
    }

    /// After a pause: releases a short held tail (at most [`IDLE_FLUSH_MAX`] bytes), so a prompt is not held forever.
    pub fn idle(&mut self) -> Vec<u8> {
        if self.held.is_empty() || self.held.len() > IDLE_FLUSH_MAX || !self.written.is_empty() {
            return Vec::new();
        }
        let out = std::mem::take(&mut self.held);
        self.written = out.clone();
        out
    }

    /// At the end of the stream: what is held cannot become a match any more.
    pub fn finish(&mut self) -> Vec<u8> {
        self.written.clear();
        std::mem::take(&mut self.held)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    const V: &[u8] = b"ghp_Abc123/DEF+xyz=45";

    fn scrub_all(s: &mut Scrubber, chunks: &[&[u8]]) -> String {
        let mut out = Vec::new();
        for c in chunks {
            out.extend(s.push(c));
        }
        out.extend(s.finish());
        String::from_utf8(out).unwrap()
    }

    fn one(input: &[u8]) -> String {
        scrub_all(&mut Scrubber::new([("gh", V)]), &[input])
    }

    #[test]
    fn the_value_and_its_encodings_are_replaced() {
        assert_eq!(one(b"token=ghp_Abc123/DEF+xyz=45 ok"), "token=[redacted:gh] ok");
        for enc in [
            b64(B64_STD, V),
            b64(B64_URL, V),
            hex(V, false),
            hex(V, true),
            percent(V, false),
            percent(V, true),
            json_escaped(V, true),
        ] {
            let mut input = b"< ".to_vec();
            input.extend(&enc);
            input.extend(b" >");
            let out = one(&input);
            assert!(!out.contains(std::str::from_utf8(&enc).unwrap()), "{out}");
            assert!(out.contains("[redacted:gh]"), "{out}");
        }
        // HTTP Basic: the token sits inside a longer base64 string, at any alignment.
        for user in ["x", "xy", "xyz", "user"] {
            let mut basic = user.as_bytes().to_vec();
            basic.push(b':');
            basic.extend(V);
            let enc = b64(B64_STD, &basic);
            let out = one(&[b"Authorization: Basic ".as_slice(), &enc].concat());
            assert!(out.contains("[redacted:gh]"), "{user}: {out}");
            // What is left of the encoding is only the user part and a few boundary characters.
            assert!(out.len() < "Authorization: Basic ".len() + "[redacted:gh]".len() + 12, "{out}");
        }
    }

    #[test]
    fn values_split_across_writes_are_still_caught() {
        for cut in 1..V.len() {
            let mut s = Scrubber::new([("gh", V)]);
            let input = [b"a ".as_slice(), V, b" b"].concat();
            let (x, y) = input.split_at(2 + cut);
            assert_eq!(scrub_all(&mut s, &[x, y]), "a [redacted:gh] b", "cut {cut}");
        }
        // Byte by byte.
        let mut s = Scrubber::new([("gh", V)]);
        let input = [b"Bearer ".as_slice(), V, b"\n"].concat();
        let chunks: Vec<&[u8]> = input.chunks(1).collect();
        assert_eq!(scrub_all(&mut s, &chunks), "Bearer [redacted:gh]\n");
    }

    #[test]
    fn nothing_else_changes_and_holding_is_minimal() {
        let mut s = Scrubber::new([("gh", V)]);
        let plain = b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\r\n{\"ok\":true}\n";
        assert_eq!(s.push(plain), plain.to_vec());
        assert_eq!(s.held(), 0);
        // A tail that looks like the start of the value is held, then released at the end.
        assert_eq!(s.push(b"see ghp_"), b"see ".to_vec());
        assert_eq!(s.held(), 4);
        assert_eq!(s.finish(), b"ghp_".to_vec());
        // A short held tail is released after a pause; a longer one is not.
        assert_eq!(s.push(b"> ghp_"), b"> ".to_vec());
        assert_eq!(s.idle(), b"ghp_".to_vec());
        // The rest of the value after a pause is still caught: at most the released bytes got out.
        assert_eq!(s.push(b"Abc123/DEF+xyz=45 ok"), b"[redacted:gh] ok".to_vec());
        assert_eq!(s.push(b"> ghp_"), b"> ".to_vec());
        assert_eq!(s.idle(), b"ghp_".to_vec());
        // ... in pieces, too; and output that does not continue the value is untouched.
        assert_eq!(s.push(b"Abc1"), Vec::<u8>::new());
        assert_eq!(s.push(b"23/DEF+xyz=45"), b"[redacted:gh]".to_vec());
        assert_eq!(s.push(b"ghp"), Vec::<u8>::new());
        assert_eq!(s.idle(), b"ghp".to_vec());
        assert_eq!([s.push(b" plain"), s.finish()].concat(), b" plain".to_vec());
        assert_eq!(s.push(b"> ghp_Abc12"), b"> ".to_vec());
        assert!(s.idle().is_empty());
        assert_eq!(s.push(b"3/DEF+xyz=45!"), b"[redacted:gh]!".to_vec());
    }

    #[test]
    fn multi_line_values_and_short_values() {
        let pem = b"-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\nBKcwggSjAgEAAoIBAQC7\n-----END PRIVATE KEY-----\n";
        let mut s = Scrubber::new([("key", pem.as_slice())]);
        let out = scrub_all(&mut s, &[b"line: MIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n"]);
        assert_eq!(out, "line: [redacted:key]\n");
        // Short values are not patterns at all.
        assert!(Scrubber::new([("pin", b"1234".as_slice())]).is_empty());
        assert_eq!(scrub_all(&mut Scrubber::new([("pin", b"1234".as_slice())]), &[b"1234"]), "1234");
    }

    #[test]
    fn several_secrets_each_get_their_name() {
        let mut s = Scrubber::new([("a", b"first-secret-1".as_slice()), ("b", b"second-secret-2".as_slice())]);
        assert_eq!(scrub_all(&mut s, &[b"first-secret-1 second-secret-2"]), "[redacted:a] [redacted:b]");
    }

    #[test]
    fn base64_matches_a_reference_encoder() {
        // RFC 4648 test vectors (padding is not produced here).
        for (i, o) in [("f", "Zg"), ("fo", "Zm8"), ("foo", "Zm9v"), ("foob", "Zm9vYg"), ("fooba", "Zm9vYmE")] {
            assert_eq!(b64(B64_STD, i.as_bytes()), o.as_bytes());
        }
    }
}
