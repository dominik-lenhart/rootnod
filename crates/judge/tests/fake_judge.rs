//! The test helper `examples/fake_judge.rs`: every control verb answers as documented.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command};
use std::time::{Duration, Instant};

fn example() -> PathBuf {
    // `cargo test --test fake_judge` does not build examples, and the target layout varies: ask cargo (the build lock
    // is free by now, and an up-to-date build is instant).
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let out = Command::new(cargo)
        .args(["build", "-p", "rootnod-judge", "--example", "fake_judge", "--message-format=json"])
        .output()
        .unwrap();
    assert!(out.status.success(), "cannot build the fake judge");
    String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .find_map(|m| m["executable"].as_str().map(PathBuf::from))
        .expect("the fake judge's path")
}

struct Fake {
    child: Child,
    dir: PathBuf,
}

impl Drop for Fake {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Fake {
    fn start() -> Fake {
        let dir = std::env::temp_dir().join(format!("rootnod-fake-judge-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        // A stale socket file from an earlier run is replaced.
        std::fs::write(dir.join("s"), b"stale").unwrap();
        let child = Command::new(example()).arg(dir.join("s")).arg(dir.join("c")).spawn().unwrap();
        let f = Fake { child, dir };
        for _ in 0..200 {
            if UnixStream::connect(f.dir.join("s")).is_ok() {
                return f;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        panic!("no socket");
    }

    /// Sends `request`, half-closes, returns everything the fake wrote until it closed.
    fn ask(&self, control: &str, request: &[u8]) -> (Vec<u8>, Duration) {
        std::fs::write(self.dir.join("c"), control).unwrap();
        let mut s = UnixStream::connect(self.dir.join("s")).unwrap();
        s.write_all(request).unwrap();
        s.shutdown(std::net::Shutdown::Write).unwrap();
        let t = Instant::now();
        let mut out = Vec::new();
        s.read_to_end(&mut out).unwrap();
        (out, t.elapsed())
    }
}

#[test]
fn each_control_verb_answers_as_documented() {
    let f = Fake::start();
    let mode = std::fs::metadata(f.dir.join("s")).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    assert_eq!(f.ask("line {\"v\":1}\n", b"one").0, b"{\"v\":1}\n");
    assert_eq!(f.ask("raw no newline", b"two").0, b"no newline");
    assert_eq!(f.ask("close", b"three").0, b"");
    let (out, took) = f.ask("sleep 1", b"four");
    assert!(out.is_empty() && took >= Duration::from_millis(900));
    let (out, took) = f.ask("after 1 {\"v\":2}", b"late");
    assert_eq!(out, b"{\"v\":2}\n");
    assert!(took >= Duration::from_millis(900));
    let (out, took) = f.ask("drip 2", b"five");
    assert_eq!(out, b"xx");
    assert!(took >= Duration::from_millis(1500));
    // `pipe`: the request goes to the program's stdin, its stdout comes back.
    assert_eq!(f.ask("pipe tr a-z A-Z", b"piped").0, b"PIPED");
    // the control file is re-read per connection, and every request was recorded
    assert_eq!(std::fs::read(f.dir.join("c.seen")).unwrap(), b"onetwothreefourlatefivepiped");
}
