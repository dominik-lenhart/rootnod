//! Best-effort removal of credentials from text the explainer sends to a hosted model (ADR-0013): command lines from
//! the hub ([`redact`]) and file contents from the explainer's read tool ([`redact_file`]). What looks like none of
//! the patterns here is sent as it is, so this narrows a leak and never makes sending safe.

/// Words that mark the value after `=` (or the next argument) as a credential.
const SECRET_WORDS: &[&str] = &["token", "secret", "password", "passwd", "pass", "apikey", "api_key", "key", "auth"];
/// Prefixes of well-known credential formats.
const SECRET_PREFIXES: &[&str] =
    &["ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "glpat-", "sk-", "xoxb-", "xoxp-", "xapp-", "AKIA", "eyJ"];
/// Headers whose value is a credential.
const SECRET_HEADERS: &[&str] = &["authorization:", "proxy-authorization:", "cookie:", "x-api-key:", "x-auth-token:"];
/// The mark [`redact`] and [`redact_file`] write in place of a value. Written by the requester itself it is not a
/// value the judge saw either: [`shown_as_written`] is false for text that holds it.
pub const REDACTED: &str = "[redacted]";

/// A character the read tool shows as U+FFFD ([`tame`]): a control character other than tab, LF and CR, or a
/// bidirectional formatting character. In a path it could forge a header line or the name the phone shows; in content
/// it would bloat the event stream.
pub fn odd_char(c: char) -> bool {
    (c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
        || matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// The text with every [`odd_char`] replaced by U+FFFD: what the read tool shows of a file.
pub fn tame(s: &str) -> String {
    s.chars().map(|c| if odd_char(c) { '\u{fffd}' } else { c }).collect()
}

/// Whether these bytes reach the model unchanged as text: valid UTF-8 (no byte replaced by U+FFFD) and no
/// [`odd_char`] (none replaced by [`tame`]).
pub fn showable(bytes: &[u8]) -> bool {
    std::str::from_utf8(bytes).is_ok_and(|s| !s.chars().any(odd_char))
}

/// Whether the judge saw a file's bytes exactly as written (ADR-0016 §3): [`showable`], no [`REDACTED`] mark in them
/// (one the requester wrote is no value the judge saw either), and [`redact_file`] hides nothing in them. The read tool says `shown: all` only when this holds, and the approver checks it again on the bytes
/// it re-hashed, so neither depends on the other's version.
pub fn shown_as_written(bytes: &[u8]) -> bool {
    showable(bytes) && std::str::from_utf8(bytes).is_ok_and(|s| !s.contains(REDACTED) && redact_file(s) == s)
}

/// The bytes behind a `display_arg` string: outer quotes off, `\xNN` back to bytes, read as UTF-8.
pub fn undisplay(a: &str) -> String {
    let s = if a.len() >= 2 && a.starts_with('\'') && a.ends_with('\'') { &a[1..a.len() - 1] } else { a };
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\'
            && b.get(i + 1) == Some(&b'x')
            && let Some(v) = s.get(i + 2..i + 4).and_then(|h| u8::from_str_radix(h, 16).ok())
        {
            out.push(v);
            i += 4;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn is_name_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')
}

fn named(name: &str) -> bool {
    let n = name.trim_start_matches('-').to_ascii_lowercase();
    SECRET_WORDS.iter().any(|w| n == *w || n.ends_with(&format!("_{w}")) || n.ends_with(&format!("-{w}")))
        || n.contains("token")
        || n.contains("secret")
        || n.contains("password")
        || n.contains("passwd")
        || n.contains("passphrase")
        || n.contains("credential")
        || n.contains("privatekey")
        || n.contains("accesskey")
        || n.contains("key-data")
        || n.contains("key_data")
        || n.ends_with("apikey")
        || n.ends_with("pass")
        || n.ends_with("pwd")
}

fn looks_like_credential(word: &str) -> bool {
    if SECRET_PREFIXES.iter().any(|p| word.starts_with(p) && word.len() >= p.len() + 12) {
        return true;
    }
    let digit = word.bytes().any(|b| b.is_ascii_digit());
    let lower = word.bytes().any(|b| b.is_ascii_lowercase());
    let upper = word.bytes().any(|b| b.is_ascii_uppercase());
    // Long hex (tokens, keys; also hashes, which cost the explainer nothing).
    if word.len() >= 32 && word.bytes().all(|b| b.is_ascii_hexdigit()) && digit && (lower || upper) {
        return true;
    }
    // A long run mixing upper and lower case and digits: base64 or similar. With `/` only when it cannot be a path.
    let slash_ok = !word.contains('/') || (word.len() >= 40 && !word.starts_with('/') && !word.contains("//"));
    word.len() >= 32
        && slash_ok
        && digit
        && lower
        && upper
        && word.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '+' | '/' | '=' | '.'))
}

/// Where a value starting at `i` ends: a quoted value up to its closing quote (exclusive), else the next space or
/// shell separator. Returns (start, end) of the part to hide.
fn value_span(t: &[char], i: usize) -> (usize, usize) {
    if let Some(&q) = t.get(i)
        && (q == '\'' || q == '"')
    {
        let end = t[i + 1..].iter().position(|&c| c == q).map_or(t.len(), |p| i + 1 + p);
        return (i + 1, end);
    }
    let end = t[i..]
        .iter()
        .position(|&c| c.is_whitespace() || matches!(c, ';' | '&' | '|' | ')' | '`' | '\'' | '"'))
        .map_or(t.len(), |p| i + p);
    (i, end)
}

fn word_start(t: &[char], i: usize) -> bool {
    i == 0 || t[i - 1].is_whitespace() || matches!(t[i - 1], ';' | '&' | '|' | '(' | '`' | '\'' | '"' | '$')
}

fn starts_with_ci(t: &[char], i: usize, pat: &str) -> bool {
    let p: Vec<char> = pat.chars().collect();
    t.len() >= i + p.len() && t[i..i + p.len()].iter().zip(&p).all(|(a, b)| a.eq_ignore_ascii_case(b))
}

/// The spans of one text to hide.
fn secret_spans(t: &[char]) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    let text: String = t.iter().collect();
    let mysql = ["mysql", "mariadb", "mysqldump", "mysqladmin"].iter().any(|m| text.contains(m));
    let mut i = 0;
    while i < t.len() {
        if !word_start(t, i) || t[i].is_whitespace() {
            i += 1;
            continue;
        }
        // NAME=value, --name=value
        let name_end = t[i..].iter().position(|&c| !is_name_char(c)).map_or(t.len(), |p| i + p);
        let name: String = t[i..name_end].iter().collect();
        if name_end > i && t.get(name_end) == Some(&'=') && named(&name) {
            let (a, b) = value_span(t, name_end + 1);
            if b > a {
                spans.push((a, b));
            }
            i = b.max(name_end + 1);
            continue;
        }
        // --name value, -u user:pass, --user user:pass
        if name_end > i && t.get(name_end).is_some_and(|c| c.is_whitespace()) {
            let next = t[name_end..].iter().position(|c| !c.is_whitespace()).map_or(t.len(), |p| name_end + p);
            if name.starts_with("--") && named(&name) {
                let (a, b) = value_span(t, next);
                if b > a {
                    spans.push((a, b));
                }
            } else if name == "-u" || name == "--user" {
                let (a, b) = value_span(t, next);
                if let Some(c) = t[a..b].iter().position(|&c| c == ':') {
                    spans.push((a + c + 1, b));
                }
            }
        }
        // mysql -pSECRET
        if mysql && name.starts_with("-p") && name.len() > 2 && !name.starts_with("--") {
            spans.push((i + 2, name_end));
        }
        // Authorization: Bearer …, Cookie: …
        if let Some(h) = SECRET_HEADERS.iter().find(|h| starts_with_ci(t, i, h)) {
            let a = i + h.chars().count();
            let b = t[a..].iter().position(|&c| matches!(c, '\'' | '"' | '\n')).map_or(t.len(), |p| a + p);
            spans.push((a, b));
            i = b;
            continue;
        }
        // A bare word: scheme://user:pass@host, or a credential-looking run.
        let (a, b) = value_span(t, i);
        let word: String = t[a..b].iter().collect();
        if let Some(scheme) = word.find("://") {
            let rest = &word[scheme + 3..];
            if let Some(at) = rest.find('@')
                && let Some(colon) = rest[..at].find(':')
                && !rest[..at].contains('/')
            {
                let from = a + word[..scheme + 3 + colon + 1].chars().count();
                spans.push((from, from + rest[colon + 1..at].chars().count()));
            }
        } else if looks_like_credential(&word) {
            spans.push((a, b));
        } else {
            // Inside a word, after `:` or `=` (Bearer:xyz, key=…): the parts on their own.
            let mut k = a;
            for part in word.split([':', '=', ',']) {
                let n = part.chars().count();
                if looks_like_credential(part) {
                    spans.push((k, k + n));
                }
                k += n + 1;
            }
        }
        i = b.max(i + 1);
    }
    spans
}

/// Replaces what looks like a credential with `[redacted]`: the value of `NAME=value` (quoted or not), `--name value`
/// and `--name=value` when the name says token, secret, password or key; `-u user:pass`, `scheme://user:pass@`,
/// `mysql -pX`, authorization and cookie headers, known token formats and long random-looking runs. Works on the
/// decoded text ([`undisplay`]), so a script in one argument is covered too. Best-effort: a credential that looks like
/// none of these is sent as it is.
pub fn redact_text(s: &str) -> String {
    let t: Vec<char> = s.chars().collect();
    let mut spans = secret_spans(&t);
    spans.sort_unstable();
    let mut out = String::with_capacity(s.len());
    let mut at = 0;
    for (a, b) in spans {
        if a < at || b <= a {
            continue;
        }
        out.extend(&t[at..a]);
        out.push_str(REDACTED);
        at = b;
    }
    out.extend(&t[at..]);
    out
}

/// Each argument decoded and redacted; a named `--option` hides the next argument too.
pub fn redact(argv: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(argv.len());
    let mut hide_next = false;
    for a in argv {
        let a = undisplay(a);
        if hide_next {
            hide_next = false;
            out.push(REDACTED.into());
            continue;
        }
        if a.starts_with("--") && !a.contains('=') && named(&a) {
            hide_next = true;
        }
        out.push(redact_text(&a));
    }
    // `-u user:pass` as two arguments.
    for i in 1..out.len() {
        if (out[i - 1] == "-u" || out[i - 1] == "--user")
            && let Some(c) = out[i].find(':')
        {
            out[i] = format!("{}:{REDACTED}", &out[i][..c]);
        }
    }
    out
}

/// Words in front of an assignment's name: shell, JavaScript, PHP.
const DECLARATIONS: &[&str] = &["export ", "const ", "let ", "var ", "local ", "readonly ", "declare ", "set ", "$"];

/// A line `name: value`, `"name": "value"`, `name = value` (YAML, JSON, TOML, ini, shell, JavaScript, PHP, also after
/// `export`, `const`, `$` and the like): the byte range of the value when the name says token, secret, password or key,
/// and whether the value is a YAML block (`|` or `>`) that continues on the following, deeper indented lines.
fn assignment(line: &str) -> Option<(usize, usize, bool)> {
    assignment_at(line, 0, 0)
}

fn assignment_at(line: &str, from: usize, depth: u8) -> Option<(usize, usize, bool)> {
    let b = line.as_bytes();
    let blank = |c: &u8| *c == b' ' || *c == b'\t';
    let mut i = from + b[from..].iter().position(|c| !c.is_ascii_whitespace())?;
    if line[i..].starts_with("- ") {
        i += 2;
    }
    while let Some(d) = DECLARATIONS.iter().find(|d| line[i..].starts_with(**d)) {
        i += d.len();
    }
    let quote = matches!(b.get(i), Some(b'"' | b'\''));
    if quote {
        i += 1;
    }
    let start = i;
    while i < b.len() && is_name_char(b[i] as char) {
        i += 1;
    }
    let name = &line[start..i];
    if name.is_empty() {
        return None;
    }
    if quote {
        if !matches!(b.get(i), Some(b'"' | b'\'')) {
            return None;
        }
        i += 1;
    }
    while b.get(i).is_some_and(blank) {
        i += 1;
    }
    let sep = *b.get(i)?;
    match sep {
        b'=' if b.get(i + 1) != Some(&b'=') => i += 1,
        b':' if quote || b.get(i + 1).is_none_or(u8::is_ascii_whitespace) => i += 1,
        _ => return None,
    }
    while b.get(i).is_some_and(blank) {
        i += 1;
    }
    if !named(name) {
        // `Environment=DB_PASSWORD=x` (systemd) and the like: the value can be an assignment itself.
        return if sep == b'=' && !quote && depth < 2 && i < b.len() {
            assignment_at(line, i, depth + 1)
        } else {
            None
        };
    }
    let mut end = line.trim_end().len();
    if end <= i {
        return None;
    }
    let value = &line[i..end];
    if value == "|" || value == ">" || value.starts_with("|-") || value.starts_with(">-") || value.starts_with("|+") {
        return Some((i, i, true));
    }
    // A nested object, or a reference to a variable that is set elsewhere: nothing to hide, and it helps to see it.
    if matches!(value, "{" | "[") || (value.starts_with("${") && value.ends_with('}') && !value[2..].contains('$')) {
        return None;
    }
    while end > i && matches!(b[end - 1], b';' | b',') {
        end -= 1;
    }
    let v = &b[i..end];
    if v.len() >= 2 && matches!(v[0], b'"' | b'\'') && v[v.len() - 1] == v[0] {
        return Some((i + 1, end - 1, false));
    }
    Some((i, end, false))
}

/// Quoted names followed by `:`, `=>`, `=` or `,` anywhere in a line (JSON, JavaScript objects, PHP arrays and
/// `define('NAME', 'value')`): the byte ranges of their values, for names that say token, secret, password or key.
/// Strings are skipped whole, escapes included, so an escaped quote cannot shift which strings are names. A quote
/// right after a letter or digit (`it's`) does not start a string.
fn quoted_pairs(line: &str) -> Vec<(usize, usize)> {
    let b = line.as_bytes();
    // A string starting at i: (content start, content end, index after the closing quote).
    let string_at = |i: usize| -> Option<(usize, usize, usize)> {
        let q = *b.get(i)?;
        if !matches!(q, b'"' | b'\'') || (i > 0 && b[i - 1].is_ascii_alphanumeric()) {
            return None;
        }
        let mut k = i + 1;
        while k < b.len() && b[k] != q {
            k += if b[k] == b'\\' { 2 } else { 1 };
        }
        let end = k.min(b.len());
        Some((i + 1, end, (end + 1).min(b.len())))
    };
    let skip_blank = |mut j: usize| {
        while b.get(j).is_some_and(|c| *c == b' ' || *c == b'\t') {
            j += 1;
        }
        j
    };
    let mut spans = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let Some((ks, ke, after)) = string_at(i) else {
            i += 1;
            continue;
        };
        i = after.max(i + 1);
        let mut j = skip_blank(after);
        if line[j..].starts_with("=>") {
            j += 2;
        } else if matches!(b.get(j), Some(b':' | b',')) || (b.get(j) == Some(&b'=') && b.get(j + 1) != Some(&b'=')) {
            j += 1;
        } else {
            continue;
        }
        if !named(&line[ks..ke]) {
            continue;
        }
        let j = skip_blank(j);
        if matches!(b.get(j), Some(b'{' | b'[')) {
            continue;
        }
        let (a, e, next) = string_at(j).unwrap_or_else(|| {
            let k = b[j..]
                .iter()
                .position(|&c| matches!(c, b',' | b';' | b')' | b'}' | b']') || c.is_ascii_whitespace())
                .map_or(b.len(), |k| j + k);
            (j, k, k)
        });
        if e > a {
            spans.push((a, e));
        }
        i = next.max(i);
    }
    spans
}

fn indent(line: &str) -> usize {
    line.len() - line.trim_start().len()
}

/// A file's text with what [`redact_text`] hides, and also: PEM blocks (`-----BEGIN … KEY-----` to `-----END`) and the
/// values of `name: value`, `"name": "value"` and `name = value` lines whose name says token, secret, password or key,
/// a YAML block value with all its lines.
pub fn redact_file(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut pem = false;
    let mut block: Option<usize> = None;
    for raw in s.split_inclusive('\n') {
        // Each line on its own and without its line break, so nothing can hide or remove one.
        let (line, nl) = raw.strip_suffix('\n').map_or((raw, ""), |l| (l, "\n"));
        let t = line.trim();
        if pem {
            pem = !t.starts_with("-----END");
            out.push_str(if pem { REDACTED } else { line });
        } else if t.starts_with("-----BEGIN") && t.ends_with("-----") {
            pem = true;
            out.push_str(line);
        } else if block.is_some_and(|at| t.is_empty() || indent(line) > at) {
            out.push_str(if t.is_empty() { line } else { REDACTED });
        } else {
            block = None;
            match assignment(line) {
                Some((_, _, true)) => {
                    block = Some(indent(line));
                    out.push_str(line);
                }
                hit => {
                    let mut spans = quoted_pairs(line);
                    if let Some((a, b, false)) = hit
                        && b > a
                    {
                        spans.push((a, b));
                    }
                    spans.sort_unstable();
                    let mut at = 0;
                    for (a, b) in spans {
                        if a < at || b <= a {
                            continue;
                        }
                        out.push_str(&redact_text(&line[at..a]));
                        out.push_str(REDACTED);
                        at = b;
                    }
                    out.push_str(&redact_text(&line[at..]));
                }
            }
        }
        out.push_str(nl);
    }
    out
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn v(argv: &[&str]) -> Vec<String> {
        argv.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn credentials_are_redacted_and_the_rest_is_kept() {
        let tok = "ghp_abcdefghijklmnopqrstuvwxyz0123456789";
        let r = redact(&v(&[
            "sudo",
            "env",
            "GH_TOKEN=hunter2",
            "DB_PASSWORD=x",
            "PATH=/usr/bin",
            "curl",
            "-H",
            &format!("'Authorization: Bearer {tok}'"),
            "--token",
            "plain",
            "--api-key=abc",
            "/var/lib/app-production/previous-tag",
            "'docker inspect app-website'",
            "Zm9vYmFyQmF6UXV4MTIzNDU2Nzg5MEFCQ0RFRkdISUpL",
            "-u",
            "admin:s3cret",
            "https://bob:pw123@example.com/x",
            "662e324dfc0f",
        ]));
        assert_eq!(r[2], "GH_TOKEN=[redacted]");
        assert_eq!(r[3], "DB_PASSWORD=[redacted]");
        assert_eq!(r[4], "PATH=/usr/bin");
        assert_eq!(r[7], "Authorization:[redacted]");
        assert_eq!((r[8].as_str(), r[9].as_str()), ("--token", "[redacted]"));
        assert_eq!(r[10], "--api-key=[redacted]");
        assert_eq!(r[11], "/var/lib/app-production/previous-tag");
        assert_eq!(r[12], "docker inspect app-website");
        assert_eq!(r[13], "[redacted]");
        assert_eq!(r[15], "admin:[redacted]");
        assert_eq!(r[16], "https://bob:[redacted]@example.com/x");
        assert_eq!(r[17], "662e324dfc0f", "a short tag is not a credential");
        assert!(!r.join(" ").contains("hunter2"));
    }

    #[test]
    fn a_script_is_decoded_and_redacted_inside() {
        let script = "'set -e;\\x0aexport TOKEN=abc123; DB_PASSWORD=\\x22hunter2 x\\x22 PASS=\\x27pw\\x27 run\\x0a\
                      mysql -pS3cr3t db; psql --password pw2 -c x; curl -u u:p2 https://h; \
                      echo ok > /etc/x \\x0aKEY=k1 AWS=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY99 \
                      sha=3f786850e387550fdab836ed7e6dc881de23001b'";
        let r = redact(&v(&["bash", "-c", script]));
        let out = &r[2];
        for gone in ["abc123", "hunter2", "pw'", "S3cr3t", "pw2", "p2 ", "k1", "wJalrXUtnFEMI", "3f786850e"] {
            assert!(!out.contains(gone), "{gone} in {out}");
        }
        assert!(out.starts_with("set -e;\nexport TOKEN=[redacted]; DB_PASSWORD=\"[redacted]\" PASS='[redacted]' run"));
        assert!(out.contains("echo ok > /etc/x"), "{out}");
    }

    #[test]
    fn odd_text_never_panics() {
        let parts = [
            "ä",
            "\"",
            "'",
            ":",
            "=",
            " ",
            "-",
            "|",
            "{",
            "}",
            ",",
            "\\",
            "token",
            "pässword",
            "\n",
            "-----BEGIN X-----",
            "€",
        ];
        // Every sequence of three parts, so quotes, separators and multi-byte characters meet at every offset.
        for a in parts {
            for b in parts {
                for c in parts {
                    let s = format!("{a}{b}{c}{a}{c}{b}");
                    let _ = redact_file(&s);
                    let _ = redact_text(&s);
                }
            }
        }
    }

    #[test]
    fn credentials_in_units_scripts_and_code_are_redacted() {
        let f = "Environment=DB_PASSWORD=hunter1\nEnvironment=\"API_TOKEN=hunter2\" \"MODE=prod\"\n\
                 define('DB_PASSWORD', 'hunter3');\n$db_password = 'hunter4';\nconst password = \"hunter5\";\n\
                 MYSQL_PWD=hunter6 PGPASS=x\nexport PGPASS=hunter7\n  client-key-data: LS0tLS1CRUdJTi//hunter8\n\
                 {\"desc\": \"a \\\" b\", \"password\": \"hunter9\"}\n$cfg = ['secret' => 'hunter10'];\n\
                 it's \"token\": \"hunter11\"\nif [ \"$PASS\" == \"x\" ]; then\nMODE=prod\n";
        let r = redact_file(f);
        for n in 1..=11 {
            assert!(!r.contains(&format!("hunter{n}\"")) && !r.contains(&format!("hunter{n}'")), "hunter{n} in\n{r}");
            assert!(!r.lines().any(|l| l.ends_with(&format!("hunter{n}"))), "hunter{n} in\n{r}");
        }
        assert!(!r.contains("hunter"), "{r}");
        assert!(r.contains("\"MODE=prod\"") && r.contains("\nMODE=prod\n") && r.contains("\"desc\": \"a"), "{r}");
        assert!(r.contains("if [ \"$PASS\" == \"x\" ]"), "a comparison is not an assignment: {r}");
    }

    #[test]
    fn config_files_are_redacted() {
        let f = "services:\n  db:\n    image: postgres:17\n    environment:\n      POSTGRES_PASSWORD: hunter2\n      \
                 - API_TOKEN=tok123\n      DB_PASSWORD: ${DB_PASSWORD}\n    env_file: /etc/app/api.env\n\
                 {\"client_secret\": \"cs-1\", \"name\": \"web\", \"apiKey\": \"k2\",\n\
                 password = 'p3'\nkey: |\n  line-one\n  line-two\nafter: shown\n\
                 -----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----\n\
                 monkey: banana\nsecret_ref: {\n";
        let r = redact_file(f);
        for gone in ["hunter2", "tok123", "cs-1", "k2", "p3", "line-one", "line-two", "b3BlbnNzaC1"] {
            assert!(!r.contains(gone), "{gone} in\n{r}");
        }
        for kept in [
            "image: postgres:17",
            "POSTGRES_PASSWORD: [redacted]",
            "DB_PASSWORD: ${DB_PASSWORD}",
            "env_file: /etc/app/api.env",
            "\"name\": \"web\"",
            "\"client_secret\": \"[redacted]\"",
            "password = '[redacted]'",
            "after: shown",
            "-----END OPENSSH PRIVATE KEY-----",
            "monkey: banana",
            "secret_ref: {",
        ] {
            assert!(r.contains(kept), "{kept} not in\n{r}");
        }
        assert_eq!(r.lines().count(), f.lines().count(), "{r}");
    }

    #[test]
    fn shown_as_written_is_false_for_anything_the_model_would_see_changed() {
        for b in [
            &b"a\xffb\n"[..],
            b"a\x01b\n",
            b"a\x1b[2Kb\n",
            b"a\x7fb\n",
            "a\u{202e}b\n".as_bytes(),
            "a\u{2066}b\n".as_bytes(),
            "a\u{200f}b\n".as_bytes(),
            "a\u{061c}b\n".as_bytes(),
            b"sh /srv/app/[redacted]\n",
            b"export DEPLOY_TOKEN=$(id)\n",
        ] {
            assert!(!shown_as_written(b), "{b:?}");
        }
        for b in [&b"echo hi\n"[..], "Gr\u{fc}\u{df}e\r\n\tx\n".as_bytes(), b"", "\u{fffd} as written\n".as_bytes()] {
            assert!(shown_as_written(b), "{b:?}");
        }
        assert!(showable(b"export DEPLOY_TOKEN=$(id)") && !showable(b"\xff") && !showable(b"a\x01"));
        assert_eq!(tame("a\u{1}b\u{202e}c\td\n"), "a\u{fffd}b\u{fffd}c\td\n");
        assert!(odd_char('\u{061c}'));
    }
}
