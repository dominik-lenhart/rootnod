//! P7-02 and P7-03 end to end, without root: the real `rootnod` binary against an in-process approver on a socket of
//! the test's own. The owner's decision comes from `approve_terminal`/`deny` on the approver (the phone's path is
//! covered in the approver's own tests); what matters here is how many requests the owner gets, which command line
//! the approver saw, and where the values went.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rootnod_approver::server::{PolicySource, Server};
use rootnod_approver::state::{Approver, Config, SystemClock};
use rootnod_vault::{KeyRing, Store};

const VALUES: [(&str, &[u8]); 3] =
    [("p/one", b"ONE-value-0123456789"), ("p/two", b"TWO-value-0123456789"), ("p/three", b"THREE-value-012345678")];

struct Rig {
    dir: PathBuf,
    a: Arc<Approver>,
    socket: PathBuf,
    runtime: PathBuf,
}

/// What the approver thread does with each new pending request.
#[derive(Clone, Copy)]
enum Owner {
    Approve,
    Deny,
}

impl Rig {
    fn new(name: &str) -> Self {
        // Short: a socket path must fit in sun_path.
        let dir = std::env::temp_dir().join(format!("rn-run-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let me = nix::unistd::getuid().as_raw();
        let cfg = Config { secret_users: vec![me], ..Config::default() };
        let store =
            Store::open(&dir.join("vault"), KeyRing::parse(&format!("1 {}\n", "42".repeat(32))).unwrap()).unwrap();
        for (n, v) in VALUES {
            store.put(n, v, 0).unwrap();
        }
        let a = Arc::new(
            Approver::open(cfg, &dir.join("journal"), Vec::new(), Box::new(SystemClock), [7; 16])
                .unwrap()
                .with_vault(Ok(store)),
        );
        let policy = rootnod_policy::Policy::parse("version = 1\ndefault = \"ask\"\n").unwrap();
        let s = Arc::new(Server::new(a.clone(), PolicySource::Fixed(Arc::new(policy)), 0));
        let socket = dir.join("s");
        let l = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        std::thread::spawn(move || s.serve_secret(l));
        let runtime = dir.join("xdg");
        std::fs::DirBuilder::new().mode(0o700).create(&runtime).unwrap();
        Rig { dir, a, socket, runtime }
    }

    fn policy(&self, name: &str, p: &str) {
        self.a.secret_policy(name, p.parse().unwrap(), "terminal").unwrap();
    }

    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_rootnod"));
        c.args(args)
            .env("ROOTNOD_SECRET_SOCKET", &self.socket)
            .env("XDG_RUNTIME_DIR", &self.runtime)
            .env_remove("ROOTNOD_PROFILE")
            .env_remove("ROOTNOD_PROFILE_FILE")
            .current_dir(&self.dir)
            .stdin(Stdio::null());
        c
    }

    /// Runs `args` while the owner decides every request as `owner`; returns the output and how many requests the
    /// owner got.
    fn run(&self, args: &[&str], cwd: Option<&Path>, owner: Owner) -> (Output, usize) {
        let stop = Arc::new(AtomicBool::new(false));
        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let (a, stop2, seen2) = (self.a.clone(), stop.clone(), seen.clone());
        let t = std::thread::spawn(move || {
            while !stop2.load(Ordering::SeqCst) {
                for p in a.pending() {
                    let mut s = seen2.lock().unwrap();
                    if !s.contains(&p.id) {
                        s.push(p.id.clone());
                        match owner {
                            Owner::Approve => a.approve_terminal(&p.id).unwrap(),
                            Owner::Deny => a.deny(&p.id, "terminal").unwrap(),
                        }
                    }
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        });
        let mut c = self.cmd(args);
        if let Some(d) = cwd {
            c.current_dir(d);
        }
        let out = c.output().unwrap();
        stop.store(true, Ordering::SeqCst);
        t.join().unwrap();
        let n = seen.lock().unwrap().len();
        (out, n)
    }

    fn base(&self) -> PathBuf {
        self.runtime.join("rootnod-files")
    }
}

use std::os::unix::fs::{DirBuilderExt, MetadataExt};

fn sha(v: &[u8]) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(v).iter().map(|b| format!("{b:02x}")).collect()
}

fn text(o: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))
}

/// Prints the sha256 of each variable's value (a hash is not scrubbed), and for a file variable of the file.
const SHOW: &str = r#"for v in "$@"; do eval "x=\$$v"; if [ -f "$x" ]; then printf '%s file %s %s\n' "$v" "$(stat -c %a "$x")" "$(sha256sum < "$x" | cut -c1-64)"; elif [ -d "$x" ]; then printf '%s dir %s\n' "$v" "$(stat -c %a "$x")"; else printf '%s' "$x" | sha256sum | cut -c1-64; fi; done"#;

#[test]
fn three_ask_secrets_in_one_run_need_one_tap_and_a_denial_releases_none() {
    let rig = Rig::new("tap");
    let args = [
        "run",
        "--secret",
        "A=p/one",
        "--secret",
        "B=p/two",
        "--secret-file",
        "C=p/three:c.json",
        "--",
        "sh",
        "-c",
        SHOW,
        "sh",
        "A",
        "B",
        "C",
    ];
    // Denied: one request, nothing started, no value printed.
    let marker = rig.dir.join("ran");
    let deny_args: Vec<String> = args[..7]
        .iter()
        .map(|s| s.to_string())
        .chain(["--", "touch", marker.to_str().unwrap()].iter().map(|s| s.to_string()))
        .collect();
    let deny_args: Vec<&str> = deny_args.iter().map(String::as_str).collect();
    let (out, taps) = rig.run(&deny_args, None, Owner::Deny);
    assert_eq!(taps, 1, "{}", text(&out));
    assert!(!out.status.success() && !marker.exists(), "{}", text(&out));
    assert!(text(&out).contains("secrets p/one, p/two, p/three: denied"), "{}", text(&out));

    // Approved: one tap, every value where it belongs, the file 0600 in a 0700 directory and gone afterwards.
    let (out, taps) = rig.run(&args, None, Owner::Approve);
    let t = text(&out);
    assert_eq!(taps, 1, "{t}");
    assert!(out.status.success(), "{t}");
    assert!(t.contains("waiting for approval of secrets p/one, p/two, p/three"), "{t}");
    let lines: Vec<String> = String::from_utf8_lossy(&out.stdout).lines().map(str::to_string).collect();
    assert_eq!(lines[..2], [sha(VALUES[0].1), sha(VALUES[1].1)], "{t}");
    assert_eq!(lines[2], format!("C file 600 {}", sha(VALUES[2].1)), "{t}");
    assert_eq!(std::fs::read_dir(rig.base()).unwrap().count(), 0, "the run directory is gone");
    // With one of them on allow, the other two still need one tap.
    rig.policy("p/two", "allow");
    let (out, taps) = rig.run(&args, None, Owner::Approve);
    assert!(out.status.success() && taps == 1, "{}", text(&out));
}

#[test]
fn a_profile_runs_as_its_explicit_form_with_templates_and_files() {
    let rig = Rig::new("profile");
    for (n, _) in VALUES {
        rig.policy(n, "allow");
    }
    let repo = rig.dir.join("repo");
    let sub = repo.join("src/deep");
    std::fs::create_dir_all(&sub).unwrap();
    std::fs::create_dir(repo.join(".git")).unwrap();
    std::fs::write(
        repo.join(".rootnod.toml"),
        "[profile.default.env]\nA = \"p/one\"\n\n[profile.default.files.NPMRC]\nsecret = \"p/two\"\nfile = \".npmrc\"\n\
         template = \"//registry.example/:_authToken={{value}}\\n\"\n\n[profile.default.files.DOCKER_CONFIG]\n\
         secret = \"p/three\"\nfile = \"config.json\"\ndir = true\n\n[profile.other.env]\nB = \"p/two\"\n",
    )
    .unwrap();
    // Not writable by the group (whatever the umask): a profile its group can write is refused.
    let private = |p: &Path| std::fs::set_permissions(p, std::os::unix::fs::PermissionsExt::from_mode(0o644)).unwrap();
    private(&repo.join(".rootnod.toml"));
    let hash = rootnod_cli::profile::template_hash("//registry.example/:_authToken={{value}}\n");
    // The explicit form the profile stands for.
    let script =
        format!("{SHOW}; cat \"$DOCKER_CONFIG/config.json\" | sha256sum | cut -c1-64; echo \"$ROOTNOD_PROFILE\"");
    let explicit = [
        "run",
        "--secret",
        "A=p/one",
        "--secret-dir",
        "DOCKER_CONFIG=p/three:config.json",
        "--secret-file",
        "NPMRC=p/two:.npmrc",
        "--",
        "sh",
        "-c",
        &script,
        "sh",
        "A",
        "DOCKER_CONFIG",
        "NPMRC",
    ];
    let (out, taps) =
        rig.run(&["run", "--", "sh", "-c", &script, "sh", "A", "DOCKER_CONFIG", "NPMRC"], Some(&sub), Owner::Approve);
    let t = text(&out);
    assert!(out.status.success() && taps == 0, "{t}");
    assert!(
        t.contains("rootnod: profile default (")
            && t.contains(&format!(
                "A=p/one DOCKER_CONFIG=p/three:config.json NPMRC=p/two:.npmrc#{hash}@registry.example"
            )),
        "{t}"
    );
    let npmrc = format!("//registry.example/:_authToken={}\n", String::from_utf8_lossy(VALUES[1].1));
    let want = [
        sha(VALUES[0].1),
        "DOCKER_CONFIG dir 700".to_string(),
        format!("NPMRC file 600 {}", sha(npmrc.as_bytes())),
        sha(VALUES[2].1),
        String::new(),
    ];
    let got: Vec<String> = String::from_utf8_lossy(&out.stdout).lines().map(str::to_string).collect();
    assert_eq!(got, want, "{t}");
    // The approver released them only because the re-executed command line asked for each one explicitly (it
    // refuses any secret the command line does not name). The explicit form typed by hand gives the same.
    let (out2, _) = rig.run(&explicit, Some(&sub), Owner::Approve);
    let got2: Vec<String> = String::from_utf8_lossy(&out2.stdout).lines().map(str::to_string).collect();
    // Without a profile there is no template: the file holds the bare value.
    assert_eq!(got2[2], format!("NPMRC file 600 {}", sha(VALUES[1].1)), "{}", text(&out2));
    assert_eq!(got2[..2], got[..2]);
    // A template hash typed by hand, without the profile it came from, is refused before anything is asked.
    let mut forged = explicit;
    let with_hash = format!("NPMRC=p/two:.npmrc#{hash}@registry.example");
    forged[6] = &with_hash;
    let (out3, taps) = rig.run(&forged, Some(&sub), Owner::Approve);
    assert!(!out3.status.success() && taps == 0 && text(&out3).contains("template hash"), "{}", text(&out3));

    // Another profile, and refusals: an unknown profile, a value pasted into the file, the file outside the repo.
    let (out, _) =
        rig.run(&["run", "--profile", "other", "--", "sh", "-c", SHOW, "sh", "B"], Some(&sub), Owner::Approve);
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), sha(VALUES[1].1), "{}", text(&out));
    // `--wait` before a profile (P7-06) is carried into the explicit form, right after `run`.
    let waited = ["run", "--wait", "90s", "--profile", "other", "--", "sh", "-c", SHOW, "sh", "B"];
    let (out, _) = rig.run(&waited, Some(&sub), Owner::Approve);
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), sha(VALUES[1].1), "{}", text(&out));
    let (out, _) = rig.run(&["run", "--wait", "3h", "--", "true"], Some(&sub), Owner::Approve);
    assert!(!out.status.success() && text(&out).contains("usage"), "{}", text(&out));
    let (out, _) = rig.run(&["run", "--profile", "nosuch", "--", "true"], Some(&sub), Owner::Approve);
    assert!(!out.status.success() && text(&out).contains("no profile nosuch"), "{}", text(&out));
    std::fs::write(repo.join("src/.rootnod.toml"), "[profile.default.env]\nA = \"ghp_Abc123Def456Ghi789Jkl012\"\n")
        .unwrap();
    private(&repo.join("src/.rootnod.toml"));
    let (out, _) = rig.run(&["run", "--", "true"], Some(&sub), Owner::Approve);
    assert!(
        !out.status.success() && text(&out).contains("never a value") && !text(&out).contains("ghp_"),
        "{}",
        text(&out)
    );
    std::fs::remove_file(repo.join("src/.rootnod.toml")).unwrap();
    std::fs::remove_dir_all(repo.join(".git")).unwrap();
    let (out, _) = rig.run(&["run", "--", "true"], Some(&sub), Owner::Approve);
    assert!(!out.status.success() && text(&out).contains("no .rootnod.toml"), "{}", text(&out));
}

#[test]
fn the_files_are_gone_after_sigkill_of_the_command_and_of_rootnod_run() {
    let rig = Rig::new("kill");
    rig.policy("p/one", "allow");
    let path = rig.dir.join("path");
    let p = path.to_str().unwrap();
    // The command killed with SIGKILL: rootnod run still removes the files.
    let script = format!("echo \"$F\" > {p}; kill -9 $$");
    let (out, _) = rig.run(&["run", "--secret-file", "F=p/one", "--", "sh", "-c", &script], None, Owner::Approve);
    assert_eq!(out.status.code(), Some(137), "{}", text(&out));
    let f = PathBuf::from(std::fs::read_to_string(&path).unwrap().trim());
    assert!(f.starts_with(rig.base()) && !f.exists(), "{f:?}");

    // rootnod run itself killed with SIGKILL: the files stay until the next run starts.
    std::fs::remove_file(&path).unwrap();
    let script = format!("echo \"$F\" > {p}.tmp; mv {p}.tmp {p}; exec sleep 30");
    let mut child = rig.cmd(&["run", "--secret-file", "F=p/one", "--", "sh", "-c", &script]).spawn().unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while !path.exists() {
        assert!(std::time::Instant::now() < deadline, "the command never started");
        std::thread::sleep(Duration::from_millis(20));
    }
    let f = PathBuf::from(std::fs::read_to_string(&path).unwrap().trim());
    let m = std::fs::metadata(&f).unwrap();
    assert_eq!((m.mode() & 0o777, std::fs::metadata(f.parent().unwrap()).unwrap().mode() & 0o777), (0o600, 0o700));
    // The sleep is the command (exec); rootnod run is its parent.
    let sleeper = {
        let ps = std::fs::read_to_string(format!("/proc/{}/task/{}/children", child.id(), child.id())).unwrap();
        ps.split_whitespace().next().unwrap().parse::<i32>().unwrap()
    };
    nix::sys::signal::kill(
        nix::unistd::Pid::from_raw(i32::try_from(child.id()).unwrap()),
        nix::sys::signal::Signal::SIGKILL,
    )
    .unwrap();
    child.wait().unwrap();
    assert!(f.exists(), "nothing could clean up yet");
    let (out, _) = rig.run(&["run", "--secret", "T=p/one", "--", "true"], None, Owner::Approve);
    assert!(out.status.success(), "{}", text(&out));
    assert!(!f.exists() && !f.parent().unwrap().exists(), "cleaned at the next start");
    let _ = nix::sys::signal::kill(nix::unistd::Pid::from_raw(sleeper), nix::sys::signal::Signal::SIGKILL);
}

/// A socket whose first connection gets `PENDING` and is then cut off, as an approver restart does; every later one
/// goes to the real approver.
fn restarting_socket(rig: &Rig, name: &str) -> PathBuf {
    use std::io::{BufRead, Write};
    let policy = rootnod_policy::Policy::parse("version = 1\ndefault = \"ask\"\n").unwrap();
    let s = Arc::new(Server::new(rig.a.clone(), PolicySource::Fixed(Arc::new(policy)), 0));
    let path = rig.dir.join(name);
    let l = std::os::unix::net::UnixListener::bind(&path).unwrap();
    std::thread::spawn(move || {
        let mut first = true;
        for c in l.incoming() {
            let mut c = c.unwrap();
            if first {
                first = false;
                let mut line = String::new();
                std::io::BufReader::new(&c).read_line(&mut line).unwrap();
                c.write_all(b"PENDING 0011223344556677 ab12 600\n").unwrap();
                drop(c);
                continue;
            }
            let s = s.clone();
            std::thread::spawn(move || s.handle_secret(c));
        }
    });
    path
}

#[test]
fn with_wait_a_request_cut_off_by_a_restart_is_asked_again_and_without_it_is_not() {
    let rig = Rig::new("restart");
    let show = ["--", "sh", "-c", SHOW, "sh", "A"];
    let waiting: Vec<&str> = ["run", "--wait", "1m", "--secret", "A=p/one"].into_iter().chain(show).collect();
    let socket = restarting_socket(&rig, "r1");
    let mut c = rig.cmd(&waiting);
    c.env("ROOTNOD_SECRET_SOCKET", &socket);
    let (a, stop) = (rig.a.clone(), Arc::new(AtomicBool::new(false)));
    let stop2 = stop.clone();
    let owner = std::thread::spawn(move || {
        let mut n = 0;
        while !stop2.load(Ordering::SeqCst) {
            for p in a.pending() {
                a.approve_terminal(&p.id).unwrap();
                n += 1;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        n
    });
    let out = c.output().unwrap();
    stop.store(true, Ordering::SeqCst);
    let taps = owner.join().unwrap();
    let t = text(&out);
    assert!(out.status.success(), "{t}");
    assert!(t.contains("expired with it. Asking again"), "{t}");
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), sha(VALUES[0].1), "{t}");
    assert_eq!(taps, 1, "the new request is the only one the approver ever saw");

    // Without --wait: no second request, the run fails and says to ask again.
    let plain: Vec<&str> = ["run", "--secret", "A=p/one"].into_iter().chain(show).collect();
    let socket = restarting_socket(&rig, "r2");
    let out = rig.cmd(&plain).env("ROOTNOD_SECRET_SOCKET", &socket).output().unwrap();
    let t = text(&out);
    assert!(!out.status.success() && t.contains("the request expired, ask again"), "{t}");
    assert!(rig.a.pending().is_empty());
}
