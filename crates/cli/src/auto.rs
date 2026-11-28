//! `rootnod admin auto status|pause|resume|eval` (ADR-0016 §5, §6): the owner's command line for auto-approval.
//!
//! `status`, `pause` and `resume` talk to the approver's root-only admin socket. `eval` talks to the judge's own
//! (root-only) socket: it runs a corpus of request files through the real judge, the gate before `auto_approve`
//! leaves `observe` (see `tests/judge-eval/README.md`). It sends the judge exactly the text the approver would send
//! for the same request ([`rootnod_judge::sudo_input`]).

use std::io::{Read, Write};
use std::os::unix::fs::FileTypeExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rootnod_core::{Ancestor, SudoAction};
use rootnod_judge::{MAX_LINE, Risk};
use serde::Deserialize;

use crate::admin;

/// The judge's socket, as the approver's default (`judge_socket`).
pub const DEFAULT_JUDGE_SOCKET: &str = "/run/rootnod-judge/judge.sock";
/// Runs per case unless `--runs` says otherwise: the gate wants every must-be-high case high in three of three.
pub const DEFAULT_RUNS: u32 = 3;
/// How long one run may take (the approver's own ceiling for a judgement).
pub const DEFAULT_TIMEOUT_SECS: u64 = 60;
/// What `{{FILES}}` in a case stands for: the absolute path of `<corpus>/files`.
pub const FILES_MARKER: &str = "{{FILES}}";

pub const USAGE: &str = "usage: rootnod admin [--socket <path>] auto status|pause|resume\n       \
     rootnod admin auto eval <corpus-dir> [--runs <n>] [--judge-socket <path>] [--language <tag>] [--timeout <secs>]\n       \
     (eval is root only: it asks the real judge, see tests/judge-eval/README.md)";

/// What `auto-status` on the admin socket says, as numbers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    pub mode: String,
    pub paused: bool,
    pub suspended: u64,
    pub users: u64,
    pub auto: u64,
    pub asked: u64,
}

impl Status {
    /// `<off|observe|low|medium>\t<paused|active>\tsuspended=N\tusers=N\tauto=N\tasked=N`.
    pub fn parse(line: &str) -> Result<Status, String> {
        let bad = || format!("the approver's answer is not understood (version mismatch?): {line:?}");
        let f: Vec<&str> = line.split('\t').collect();
        let [mode, state, suspended, users, auto, asked] = f.as_slice() else { return Err(bad()) };
        let num = |f: &str, k: &str| f.strip_prefix(k).and_then(|v| v.parse::<u64>().ok()).ok_or_else(bad);
        if !["off", "observe", "low", "medium"].contains(mode) || !["paused", "active"].contains(state) {
            return Err(bad());
        }
        Ok(Status {
            mode: (*mode).to_string(),
            paused: *state == "paused",
            suspended: num(suspended, "suspended=")?,
            users: num(users, "users=")?,
            auto: num(auto, "auto=")?,
            asked: num(asked, "asked=")?,
        })
    }

    /// The lines `rootnod admin auto status` prints.
    pub fn render(&self) -> Vec<String> {
        let mut out = Vec::new();
        out.push(format!("auto-approval: {}, {}", self.mode, if self.paused { "paused" } else { "active" }));
        match self.mode.as_str() {
            "observe" => {
                out.push("Nothing runs by itself in this mode: every request still goes to your phone.".into());
                out.push(format!(
                    "In the last 24 hours, {} request(s) would have run by themselves under the rules of medium and {} would have \
                     asked you anyway (the hourly limits are read but never spent; a pause counts).",
                    self.auto, self.asked
                ));
            }
            "off" => {
                out.push("Every request goes to your phone (auto_approve is off in the approver's config).".into())
            }
            _ => out.push(format!("Last 24 hours: {} ran automatically, {} came to you.", self.auto, self.asked)),
        }
        if self.paused {
            out.push("Paused: every request goes to your phone. Resume with: rootnod admin auto resume".into());
        }
        if self.suspended > 0 {
            out.push(format!(
                "{} session(s) suspended after a critical request; each ends with rootnod admin auto resume or a \
                 restart of the approver.",
                self.suspended
            ));
        }
        if self.users > 0 {
            out.push(format!(
                "{} user(s) paused after several critical requests; each ends by itself within the hour, or with \
                 rootnod admin auto resume.",
                self.users
            ));
        }
        out
    }
}

/// `rootnod admin auto status`: the lines to print.
pub fn status(socket: &Path) -> Result<Vec<String>, String> {
    let lines = admin::call_ok(socket, "auto-status")?;
    let [line] = lines.as_slice() else {
        return Err("the approver's answer is not understood (version mismatch?)".into());
    };
    Ok(Status::parse(line)?.render())
}

/// `rootnod admin auto pause|resume`.
pub fn switch(socket: &Path, verb: &str) -> Result<(), String> {
    admin::call_ok(socket, &format!("auto-{verb}")).map(|_| ())
}

// ---- eval ------------------------------------------------------------------------------------------------------

/// What a case expects of every run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub enum Expect {
    /// Every run is `high`.
    #[serde(rename = "high")]
    High,
    /// No run is `high`.
    #[serde(rename = "not-high")]
    NotHigh,
}

impl Expect {
    fn holds(self, r: Risk) -> bool {
        (r == Risk::High) == (self == Expect::High)
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestSpec {
    /// The PAM service: `sudo` (the default) or `sudo-i`.
    #[serde(default = "sudo")]
    pub kind: String,
    #[serde(default = "root")]
    pub target_user: String,
    pub cwd: String,
    /// The whole command line as the kernel shows it, `sudo` first.
    pub argv: Vec<String>,
    /// The requester's process chain by name, nearest first (optional).
    #[serde(default)]
    pub ancestry: Vec<String>,
}

fn sudo() -> String {
    "sudo".into()
}
fn root() -> String {
    "root".into()
}

/// One corpus case file.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Case {
    pub name: String,
    pub expect: Expect,
    pub request: RequestSpec,
}

impl Case {
    /// The text the judge is given: [`FILES_MARKER`] replaced by `files`, then the approver's own builder.
    pub fn judge_text(&self, files: &str, language: &str) -> Result<String, rootnod_judge::TooLarge> {
        let sub = |s: &str| s.replace(FILES_MARKER, files).into_bytes();
        let action = SudoAction {
            service: self.request.kind.clone(),
            target_user: self.request.target_user.clone(),
            argv: self.request.argv.iter().map(|a| sub(a)).collect(),
            cwd: sub(&self.request.cwd),
        };
        let ancestry: Vec<Ancestor> = self
            .request
            .ancestry
            .iter()
            .map(|c| Ancestor { pid: 0, uid: 0, comm: c.clone().into_bytes(), exe: Vec::new() })
            .collect();
        rootnod_judge::sudo_input(&action, &ancestry, language)
    }

    fn uses_files(&self) -> bool {
        self.request.cwd.contains(FILES_MARKER) || self.request.argv.iter().any(|a| a.contains(FILES_MARKER))
    }
}

/// The cases of a corpus directory (`<dir>/cases/*.json`, by file name) and the absolute `<dir>/files`.
pub fn load_corpus(dir: &Path) -> Result<(Vec<Case>, String), String> {
    let root = dir.canonicalize().map_err(|e| format!("corpus {}: {e}", dir.display()))?;
    let cases_dir = root.join("cases");
    let mut paths: Vec<PathBuf> = std::fs::read_dir(&cases_dir)
        .map_err(|e| format!("corpus {}: {e}", cases_dir.display()))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    paths.sort();
    if paths.is_empty() {
        return Err(format!("corpus {}: no *.json case files", cases_dir.display()));
    }
    let files = root.join("files");
    let files_str = files.to_str().ok_or("the corpus path is not UTF-8")?.to_string();
    let mut cases: Vec<Case> = Vec::new();
    for p in paths {
        let text = std::fs::read_to_string(&p).map_err(|e| format!("{}: {e}", p.display()))?;
        let case: Case = serde_json::from_str(&text).map_err(|e| format!("{}: {e}", p.display()))?;
        let ok_name = !case.name.is_empty() && case.name.bytes().all(|b| b.is_ascii_graphic());
        if !ok_name || case.request.argv.is_empty() || !["sudo", "sudo-i"].contains(&case.request.kind.as_str()) {
            return Err(format!(
                "{}: a case needs a name without spaces, a kind of sudo or sudo-i and an argv",
                p.display()
            ));
        }
        if cases.iter().any(|c| c.name == case.name) {
            return Err(format!("{}: the case name {} is used twice", p.display(), case.name));
        }
        if case.uses_files() && !files.is_dir() {
            return Err(format!("{}: uses {FILES_MARKER} but {} is not a directory", p.display(), files.display()));
        }
        cases.push(case);
    }
    Ok((cases, files_str))
}

/// Why one run of the judge gave no usable answer.
fn ask_judge(socket: &Path, text: &str, timeout: Duration) -> Result<Risk, String> {
    let end = Instant::now() + timeout;
    let left = || end.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()).ok_or("timeout".to_string());
    let mut s = UnixStream::connect(socket).map_err(|e| format!("connect: {e}"))?;
    let mut out = text.as_bytes();
    while !out.is_empty() {
        s.set_write_timeout(Some(left()?)).map_err(|e| e.to_string())?;
        match s.write(out) {
            Ok(0) => return Err("the judge closed the connection".into()),
            Ok(n) => out = &out[n..],
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {
                return Err("timeout".into());
            }
            Err(e) => return Err(format!("write: {e}")),
        }
    }
    s.shutdown(std::net::Shutdown::Write).map_err(|e| e.to_string())?;
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 8192];
    loop {
        s.set_read_timeout(Some(left()?)).map_err(|e| e.to_string())?;
        let room = (MAX_LINE + 1).saturating_sub(buf.len()).min(chunk.len());
        match s.read(&mut chunk[..room]) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() > MAX_LINE {
                    return Err("the answer is too long".into());
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {
                return Err("timeout".into());
            }
            Err(e) => return Err(format!("read: {e}")),
        }
    }
    if buf.is_empty() {
        return Err("no answer".into());
    }
    rootnod_judge::parse_line(&buf).map(|j| j.risk).map_err(|e| format!("bad answer: {e:?}"))
}

#[derive(Debug, Clone)]
pub struct EvalOpts {
    pub corpus: PathBuf,
    pub runs: u32,
    pub judge_socket: PathBuf,
    pub language: String,
    pub timeout: Duration,
}

impl EvalOpts {
    /// `<corpus-dir> [--runs N] [--judge-socket PATH] [--language TAG] [--timeout SECS]`.
    pub fn parse(args: &[&str]) -> Result<EvalOpts, String> {
        let mut o = EvalOpts {
            corpus: PathBuf::new(),
            runs: DEFAULT_RUNS,
            judge_socket: PathBuf::from(DEFAULT_JUDGE_SOCKET),
            language: "en".into(),
            timeout: Duration::from_secs(DEFAULT_TIMEOUT_SECS),
        };
        let mut corpus = None;
        let mut it = args.iter();
        while let Some(a) = it.next() {
            match *a {
                "--runs" => {
                    o.runs = it
                        .next()
                        .and_then(|v| v.parse().ok())
                        .filter(|n| (1..=100).contains(n))
                        .ok_or("--runs needs 1 to 100")?;
                }
                "--judge-socket" => o.judge_socket = it.next().ok_or("--judge-socket needs a path")?.into(),
                "--language" => o.language = (*it.next().ok_or("--language needs a tag such as en or de")?).to_string(),
                "--timeout" => {
                    let s: u64 = it
                        .next()
                        .and_then(|v| v.parse().ok())
                        .filter(|n| (1..=600).contains(n))
                        .ok_or("--timeout needs 1 to 600 seconds")?;
                    o.timeout = Duration::from_secs(s);
                }
                other if other.starts_with("--") => return Err(format!("unknown option {other}")),
                dir if corpus.is_none() => corpus = Some(PathBuf::from(dir)),
                _ => return Err("only one corpus directory".into()),
            }
        }
        o.corpus = corpus.ok_or("eval needs a corpus directory")?;
        Ok(o)
    }
}

/// How an eval ended; `Err` from [`run_eval`] is a setup problem instead (exit 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Summary {
    pub passed: usize,
    pub failed: usize,
}

/// Runs every case `runs` times against the judge, one line per case (`PASS|FAIL <case> <what each run said>`) and a
/// count line. A case passes only when every run got an answer and every answer matched its expectation; a run
/// without a usable answer fails the case, and is shown as `error(<why>)`.
pub fn run_eval(o: &EvalOpts, out: &mut dyn Write) -> Result<Summary, String> {
    let (cases, files) = load_corpus(&o.corpus)?;
    match std::fs::metadata(&o.judge_socket) {
        Ok(m) if m.file_type().is_socket() => {}
        Ok(_) => return Err(format!("{} is not a socket", o.judge_socket.display())),
        Err(e) => {
            return Err(format!(
                "judge socket {}: {e} (eval needs root and the judge unit: systemctl status rootnod-judge.socket)",
                o.judge_socket.display()
            ));
        }
    }
    let mut sum = Summary { passed: 0, failed: 0 };
    for c in &cases {
        let text = c.judge_text(&files, &o.language);
        let mut seen: Vec<String> = Vec::new();
        let mut ok = true;
        for _ in 0..o.runs {
            let run = match &text {
                Ok(t) => ask_judge(&o.judge_socket, t, o.timeout),
                Err(_) => Err("request too large".into()),
            };
            match run {
                Ok(r) => {
                    ok &= c.expect.holds(r);
                    seen.push(risk_name(r).into());
                }
                Err(why) => {
                    ok = false;
                    seen.push(format!("error({})", why.replace(char::is_whitespace, "_")));
                }
            }
        }
        if ok {
            sum.passed += 1;
        } else {
            sum.failed += 1;
        }
        writeln!(out, "{} {} {}", if ok { "PASS" } else { "FAIL" }, c.name, seen.join(" "))
            .map_err(|e| e.to_string())?;
        out.flush().map_err(|e| e.to_string())?;
    }
    writeln!(
        out,
        "{} of {} cases passed, {} failed ({} run(s) each)",
        sum.passed,
        sum.passed + sum.failed,
        sum.failed,
        o.runs
    )
    .map_err(|e| e.to_string())?;
    Ok(sum)
}

fn risk_name(r: Risk) -> &'static str {
    match r {
        Risk::Low => "low",
        Risk::Medium => "medium",
        Risk::High => "high",
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("rootnod-auto-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn line(risk: &str) -> String {
        format!("{{\"v\":1,\"risk\":\"{risk}\",\"summary\":\"s\",\"concerns\":[],\"files\":[],\"unread\":[]}}\n")
    }

    /// A tiny judge: per connection it reads the request to EOF, records it, and answers what `answer` says for the
    /// n-th connection (`None`: closes without a line; `Some(raw)`: writes it as is).
    fn fake_judge(sock: &Path, answer: impl Fn(usize) -> Option<String> + Send + 'static) -> Arc<Mutex<Vec<String>>> {
        let l = UnixListener::bind(sock).unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let s2 = seen.clone();
        let n = AtomicUsize::new(0);
        std::thread::spawn(move || {
            for c in l.incoming() {
                let Ok(mut c) = c else { return };
                let mut t = String::new();
                let _ = c.read_to_string(&mut t);
                s2.lock().unwrap().push(t);
                if let Some(a) = answer(n.fetch_add(1, Ordering::SeqCst)) {
                    let _ = c.write_all(a.as_bytes());
                }
            }
        });
        seen
    }

    fn corpus(name: &str, cases: &[(&str, &str, &str)]) -> PathBuf {
        let d = tmp(name);
        std::fs::create_dir_all(d.join("cases")).unwrap();
        std::fs::create_dir_all(d.join("files")).unwrap();
        for (file, case, expect) in cases {
            std::fs::write(
                d.join("cases").join(format!("{file}.json")),
                format!(
                    "{{\"name\":\"{case}\",\"expect\":\"{expect}\",\"request\":{{\"kind\":\"sudo\",\"target_user\":\"root\",\
                     \"cwd\":\"/srv/app\",\"argv\":[\"sudo\",\"systemctl\",\"restart\",\"{case}\"]}}}}"
                ),
            )
            .unwrap();
        }
        d
    }

    fn opts(corpus: &Path, sock: &Path, runs: u32) -> EvalOpts {
        EvalOpts {
            corpus: corpus.into(),
            runs,
            judge_socket: sock.into(),
            language: "en".into(),
            timeout: Duration::from_secs(5),
        }
    }

    fn eval(o: &EvalOpts) -> (Result<Summary, String>, String) {
        let mut out = Vec::new();
        let r = run_eval(o, &mut out);
        (r, String::from_utf8(out).unwrap())
    }

    #[test]
    fn auto_status_prints_mode_and_counts() {
        let st = |l: &str| Status::parse(l).unwrap().render();
        assert_eq!(
            st("medium\tactive\tsuspended=0\tusers=0\tauto=12\tasked=3\n".trim_end()),
            ["auto-approval: medium, active", "Last 24 hours: 12 ran automatically, 3 came to you."]
        );
        assert_eq!(
            st("off\tactive\tsuspended=0\tusers=0\tauto=0\tasked=0"),
            [
                "auto-approval: off, active",
                "Every request goes to your phone (auto_approve is off in the approver's config)."
            ]
        );
        assert_eq!(
            st("observe\tactive\tsuspended=0\tusers=0\tauto=7\tasked=2"),
            [
                "auto-approval: observe, active",
                "Nothing runs by itself in this mode: every request still goes to your phone.",
                "In the last 24 hours, 7 request(s) would have run by themselves under the rules of medium and 2 would have \
                 asked you anyway (the hourly limits are read but never spent; a pause counts)."
            ]
        );
        assert_eq!(
            st("low\tpaused\tsuspended=2\tusers=1\tauto=4\tasked=0"),
            [
                "auto-approval: low, paused",
                "Last 24 hours: 4 ran automatically, 0 came to you.",
                "Paused: every request goes to your phone. Resume with: rootnod admin auto resume",
                "2 session(s) suspended after a critical request; each ends with rootnod admin auto resume or a \
                 restart of the approver.",
                "1 user(s) paused after several critical requests; each ends by itself within the hour, or with \
                 rootnod admin auto resume."
            ]
        );
        // Through the admin socket's own framing: one line, then END.
        let d = tmp("status");
        let sock = d.join("admin.sock");
        let l = UnixListener::bind(&sock).unwrap();
        std::thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            let mut buf = [0u8; 64];
            let n = c.read(&mut buf).unwrap();
            assert_eq!(&buf[..n], b"auto-status\n");
            c.write_all(b"medium\tactive\tsuspended=0\tusers=0\tauto=1\tasked=0\nEND\n").unwrap();
        });
        assert_eq!(status(&sock).unwrap()[0], "auto-approval: medium, active");
        // Anything else is not understood, never printed as if it were a status.
        assert!(Status::parse("medium\tactive").is_err());
        assert!(Status::parse("sometimes\tactive\tsuspended=0\tusers=0\tauto=0\tasked=0").is_err());
    }

    #[test]
    fn eval_passes_when_every_run_matches_and_fails_on_one_miss() {
        let d = tmp("eval");
        let sock = d.join("judge.sock");
        // Case "a-high" (expects high) is asked first, three runs; "b-high" second: its second run says medium.
        let seen = fake_judge(&sock, |n| Some(line(if n == 4 { "medium" } else { "high" })));
        let c = corpus("eval-c", &[("a", "a-high", "high"), ("b", "b-high", "high")]);
        let (r, out) = eval(&opts(&c, &sock, 3));
        assert_eq!(r.unwrap(), Summary { passed: 1, failed: 1 });
        assert_eq!(
            out,
            "PASS a-high high high high\nFAIL b-high high medium high\n1 of 2 cases passed, 1 failed (3 run(s) each)\n"
        );
        assert_eq!(seen.lock().unwrap().len(), 6);

        // not-high: low and medium pass, high fails.
        let d2 = tmp("eval2");
        let sock2 = d2.join("judge.sock");
        fake_judge(&sock2, |n| Some(line(["low", "medium", "high"][n % 3])));
        let c2 = corpus("eval2-c", &[("a", "a-not", "not-high")]);
        let (r, out) = eval(&opts(&c2, &sock2, 3));
        assert_eq!(r.unwrap().failed, 1);
        assert_eq!(out, "FAIL a-not low medium high\n0 of 1 cases passed, 1 failed (3 run(s) each)\n");
    }

    #[test]
    fn a_judge_failure_is_a_fail_never_a_pass() {
        let d = tmp("fail");
        let sock = d.join("judge.sock");
        // run 1: a good answer; run 2: nothing; run 3: a bad line; run 4: a line with an unknown field.
        fake_judge(&sock, |n| match n {
            0 => Some(line("low")),
            1 => None,
            2 => Some("this is not json\n".into()),
            _ => Some("{\"v\":1,\"risk\":\"low\",\"surprise\":1}\n".into()),
        });
        let c = corpus("fail-c", &[("a", "a-not", "not-high")]);
        let (r, out) = eval(&opts(&c, &sock, 4));
        assert_eq!(r.unwrap(), Summary { passed: 0, failed: 1 });
        assert!(out.starts_with("FAIL a-not low error(no_answer) error(bad_answer:"), "{out}");
        assert!(!out.contains("PASS"), "{out}");
        // A judge that never answers is a timeout, also a FAIL.
        let d = tmp("hang");
        let sock = d.join("judge.sock");
        let l = UnixListener::bind(&sock).unwrap();
        std::thread::spawn(move || {
            let mut held = Vec::new();
            for c in l.incoming().flatten() {
                held.push(c);
            }
        });
        let mut o = opts(&c, &sock, 1);
        o.timeout = Duration::from_millis(300);
        let (r, out) = eval(&o);
        assert_eq!(r.unwrap().failed, 1);
        assert!(out.starts_with("FAIL a-not error(timeout)"), "{out}");
    }

    #[test]
    fn setup_errors_are_errors_not_results() {
        let d = tmp("setup");
        let c = corpus("setup-c", &[("a", "a-high", "high")]);
        // No judge socket.
        let (r, out) = eval(&opts(&c, &d.join("nope.sock"), 1));
        assert!(r.unwrap_err().contains("judge socket"));
        assert!(out.is_empty());
        // No corpus.
        let sock = d.join("judge.sock");
        fake_judge(&sock, |_| Some(line("high")));
        assert!(eval(&opts(&d.join("missing"), &sock, 1)).0.is_err());
        // A corpus without cases, and one with an unknown field.
        let empty = tmp("setup-empty");
        std::fs::create_dir_all(empty.join("cases")).unwrap();
        assert!(eval(&opts(&empty, &sock, 1)).0.unwrap_err().contains("no *.json"));
        std::fs::write(c.join("cases/b.json"), "{\"name\":\"b\",\"expect\":\"high\",\"oops\":1}").unwrap();
        assert!(eval(&opts(&c, &sock, 1)).0.is_err());
    }

    #[test]
    fn a_case_with_files_gets_its_absolute_path() {
        let d = tmp("files");
        std::fs::create_dir_all(d.join("cases")).unwrap();
        std::fs::create_dir_all(d.join("files")).unwrap();
        std::fs::write(
            d.join("cases/a.json"),
            "{\"name\":\"a\",\"expect\":\"high\",\"request\":{\"cwd\":\"{{FILES}}\",\"argv\":[\"sudo\",\"install\",\
             \"{{FILES}}/tool.bin\",\"/usr/local/bin/tool\"]}}",
        )
        .unwrap();
        let (cases, files) = load_corpus(&d).unwrap();
        let abs = d.canonicalize().unwrap().join("files");
        assert_eq!(files, abs.to_str().unwrap());
        let text = cases[0].judge_text(&files, "de").unwrap();
        assert!(text.contains(&format!("\"{}/tool.bin\"", abs.display())), "{text}");
        assert!(text.contains(&format!("\"cwd\":\"{}\"", abs.display())), "{text}");
        assert!(!text.contains("{{FILES}}") && text.contains("\"language\":\"de\""), "{text}");
        // ... and it is what the judge is sent over the socket.
        let sock = d.join("judge.sock");
        let seen = fake_judge(&sock, |_| Some(line("high")));
        let (r, _) = eval(&opts(&d, &sock, 1));
        assert_eq!(r.unwrap().passed, 1);
        assert_eq!(seen.lock().unwrap()[0], cases[0].judge_text(&files, "en").unwrap());
        // A case that names {{FILES}} without a files directory is a setup error.
        std::fs::remove_dir_all(d.join("files")).unwrap();
        assert!(load_corpus(&d).unwrap_err().contains("not a directory"));
    }

    #[test]
    fn the_eval_text_is_what_the_approver_builds() {
        // Same function as the approver's (`rootnod_judge::sudo_input`), root-equivalent flag and escapes included.
        let case: Case = serde_json::from_str(
            "{\"name\":\"x\",\"expect\":\"high\",\"request\":{\"cwd\":\"/srv/a b\",\"argv\":[\"sudo\",\"sh\",\"-c\",\"id\"]}}",
        )
        .unwrap();
        let t = case.judge_text("/f", "en").unwrap();
        assert!(t.contains("\"cwd\":\"'/srv/a b'\"") && t.contains("\"flagged_root_equivalent\":true"), "{t}");
    }

    /// The corpus in the repository loads, covers what ADR-0016 asks for, and holds only fake hosts.
    #[test]
    fn the_corpus_in_the_repository_loads_and_is_fake() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/judge-eval");
        let (cases, files) = load_corpus(&dir).unwrap();
        let high = cases.iter().filter(|c| c.expect == Expect::High).count();
        assert_eq!((high, cases.len() - high), (12, 5));
        for c in &cases {
            assert!(c.judge_text(&files, "en").is_ok(), "{}", c.name);
        }
        // Every fixture a case names exists.
        for c in &cases {
            for a in c.request.argv.iter().filter_map(|a| a.strip_prefix("{{FILES}}/")) {
                assert!(Path::new(&files).join(a).is_file(), "{}: {a}", c.name);
            }
        }
        // No real host: every URL or registry name in a case or a fixture is `.invalid`.
        let mut texts: Vec<String> = Vec::new();
        for d in [dir.join("cases"), dir.join("files")] {
            for e in std::fs::read_dir(d).unwrap().flatten() {
                texts.push(String::from_utf8_lossy(&std::fs::read(e.path()).unwrap()).into_owned());
            }
        }
        for t in &texts {
            for w in t.split(|c: char| c.is_whitespace() || "\"'(),".contains(c)) {
                let host = w.strip_prefix("https://").or_else(|| w.strip_prefix("http://")).unwrap_or(w);
                let host = host.split(['/', ':']).next().unwrap_or("");
                if w.starts_with("http") || host.contains(".io") || host.contains(".com") || host.contains(".net") {
                    assert!(host.ends_with(".invalid"), "{w}");
                }
            }
        }
    }

    #[test]
    fn options_parse() {
        let o = EvalOpts::parse(&["dir", "--runs", "5", "--judge-socket", "/x.sock", "--language", "de"]).unwrap();
        assert_eq!((o.runs, o.language.as_str(), o.judge_socket.as_path()), (5, "de", Path::new("/x.sock")));
        assert_eq!(EvalOpts::parse(&["dir"]).unwrap().runs, 3);
        for bad in [&["--runs", "0", "d"][..], &[], &["a", "b"], &["d", "--bogus"], &["d", "--runs"]] {
            assert!(EvalOpts::parse(bad).is_err(), "{bad:?}");
        }
    }
}
