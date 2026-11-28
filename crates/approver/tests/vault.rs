//! P3-01 in the approver: root stores, lists, replaces, deletes and re-wraps secrets over the admin socket; the
//! journal records names only; no value reaches the journal, an admin reply or the vault's files; a missing or bad
//! key leaves the vault off and approvals working. The daemon itself (key from `$CREDENTIALS_DIRECTORY`, its stderr,
//! the CLI) is checked as root in the container suite, `tests/container/p1-08.sh`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::Arc;

use rootnod_approver::journal::{Event, Journal};
use rootnod_approver::server::{PolicySource, Server};
use rootnod_approver::state::{Approver, Config, SystemClock};
use rootnod_vault::{KeyRing, Store};

fn ring(versions: &[(u32, u8)]) -> KeyRing {
    let text: String = versions.iter().map(|(v, b)| format!("{v} {}\n", format!("{b:02x}").repeat(32))).collect();
    KeyRing::parse(&text).unwrap()
}

struct Rig {
    dir: PathBuf,
    sock: PathBuf,
}

impl Rig {
    fn new(name: &str, vault: Result<Store, String>) -> (Self, Arc<Approver>) {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("vault-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let a = Approver::open(Config::default(), &dir.join("journal"), Vec::new(), Box::new(SystemClock), [7; 16])
            .unwrap()
            .with_vault(vault);
        let a = Arc::new(a);
        let sock = dir.join("admin.sock");
        let policy = rootnod_policy::Policy::parse("version = 1\ndefault = \"ask\"\n").unwrap();
        let s = Arc::new(Server::new(a.clone(), PolicySource::Fixed(Arc::new(policy)), nix::unistd::getuid().as_raw()));
        let l = UnixListener::bind(&sock).unwrap();
        std::thread::spawn(move || s.serve_admin(l));
        (Rig { dir, sock }, a)
    }

    fn admin(&self, line: &str) -> Vec<String> {
        let mut c = UnixStream::connect(&self.sock).unwrap();
        c.write_all(format!("{line}\n").as_bytes()).unwrap();
        let mut out = Vec::new();
        for l in BufReader::new(c).lines() {
            let l = l.unwrap();
            let last = l == "OK" || l == "END" || l.starts_with("ERR");
            out.push(l);
            if last {
                break;
            }
        }
        out
    }

    fn events(&self) -> Vec<Event> {
        Journal::open(&self.dir.join("journal")).unwrap().1.into_iter().map(|r| r.event).collect()
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn assert_absent(haystack: &[u8], value: &[u8], what: &str) {
    for needle in [value.to_vec(), hex(value).into_bytes()] {
        assert!(!haystack.windows(needle.len()).any(|w| w == needle.as_slice()), "the value appears in {what}");
    }
}

#[test]
fn root_manages_secrets_and_only_names_are_journaled() {
    let vdir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("vault-store-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&vdir);
    let (rig, a) = Rig::new("manage", Ok(Store::open(&vdir, ring(&[(1, 3)])).unwrap()));
    let value = b"ghp_THIS-IS-THE-SECRET-VALUE";
    let mut replies = Vec::new();
    let mut say = |r: Vec<String>| {
        replies.extend(r.clone());
        r
    };

    assert_eq!(say(rig.admin("secrets")), ["END"]);
    assert_eq!(say(rig.admin(&format!("secret-set github {}", hex(value)))), ["OK"]);
    assert_eq!(say(rig.admin(&format!("secret-set cloudflare {}", hex(b"cf-SECOND-SECRET")))), ["OK"]);
    let listed = say(rig.admin("secrets"));
    assert_eq!(listed.len(), 3);
    assert!(listed[0].starts_with("cloudflare\t1\t") && listed[1].starts_with("github\t1\t"), "{listed:?}");
    assert_eq!(say(rig.admin("vault-status")), ["STATUS 1 1 2", "RECOVERY missing", "OK"]);
    // The approver opens what root stored.
    assert_eq!(&Store::open(&vdir, ring(&[(1, 3)])).unwrap().get("github").unwrap()[..], value);

    // Bad input is refused without storing anything.
    assert!(say(rig.admin("secret-set Bad/Name 00"))[0].starts_with("ERR "));
    assert!(say(rig.admin("secret-set x nothex"))[0].starts_with("ERR the value is not hex"));
    assert!(say(rig.admin("secret-set x "))[0].starts_with("ERR "));
    assert!(
        say(rig.admin(&format!("secret-set big {}", "41".repeat(rootnod_vault::MAX_VALUE + 1))))[0].starts_with("ERR")
    );
    assert!(say(rig.admin("secret-rm nope"))[0].starts_with("ERR no secret named nope"));

    // The largest value fits through the admin line.
    let largest = vec![b'z'; rootnod_vault::MAX_VALUE];
    assert_eq!(say(rig.admin(&format!("secret-set large {}", hex(&largest)))), ["OK"]);
    assert_eq!(say(rig.admin("secret-rm large")), ["OK"]);

    // Rotation through a new approver that holds both key versions.
    drop(a);
    let (rig2, _a2) = Rig::new("manage2", Ok(Store::open(&vdir, ring(&[(1, 3), (2, 4)])).unwrap()));
    assert_eq!(say(rig2.admin("vault-status")), ["STATUS 1,2 1 2", "RECOVERY missing", "OK"]);
    assert_eq!(say(rig2.admin("vault-rotate")), ["ROTATED 2 0", "OK"]);
    assert_eq!(say(rig2.admin("vault-status")), ["STATUS 1,2 2 2", "RECOVERY missing", "OK"]);
    assert_eq!(say(rig2.admin("secret-rm cloudflare")), ["OK"]);
    let (rig3, _a3) = Rig::new("manage3", Ok(Store::open(&vdir, ring(&[(2, 4)])).unwrap()));
    assert_eq!(say(rig3.admin("vault-check")), ["CHECKED 1", "OK"]);
    let (rig4, _a4) = Rig::new("manage4", Ok(Store::open(&vdir, ring(&[(1, 3)])).unwrap()));
    assert!(say(rig4.admin("vault-check"))[0].starts_with("ERR secret github is wrapped by key version 2"));
    assert_eq!(&Store::open(&vdir, ring(&[(2, 4)])).unwrap().get("github").unwrap()[..], value);

    let events = rig.events();
    assert!(events.contains(&Event::SecretStored { name: "github".into(), via: "terminal".into() }));
    // Requests that cannot succeed leave no record; a delete of a missing secret neither.
    assert!(!events.iter().any(|e| matches!(e, Event::SecretStored { name, .. } if name == "big" || name == "x")));
    assert!(!events.iter().any(|e| matches!(e, Event::SecretDeleted { name, .. } if name == "nope")));
    let events2 = rig2.events();
    assert!(events2.contains(&Event::VaultRotated { version: 2, rewrapped: 2 }));
    assert!(events2.contains(&Event::SecretDeleted { name: "cloudflare".into(), via: "terminal".into() }));

    for v in [&value[..], b"cf-SECOND-SECRET"] {
        assert_absent(&std::fs::read(rig.dir.join("journal")).unwrap(), v, "the journal");
        assert_absent(&std::fs::read(rig2.dir.join("journal")).unwrap(), v, "the journal");
        assert_absent(replies.join("\n").as_bytes(), v, "an admin reply");
        for e in std::fs::read_dir(&vdir).unwrap() {
            assert_absent(&std::fs::read(e.unwrap().path()).unwrap(), v, "the vault directory");
        }
    }
}

/// A change is journaled before it happens; one that then fails is followed by `vault_failed` and leaves no value.
#[test]
fn a_failed_change_is_journaled_as_failed() {
    use std::os::unix::fs::PermissionsExt;
    if nix::unistd::geteuid().is_root() {
        return; // root writes into a read-only directory anyway
    }
    let vdir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("vault-ro-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&vdir);
    let (rig, _a) = Rig::new("failed", Ok(Store::open(&vdir, ring(&[(1, 3)])).unwrap()));
    std::fs::set_permissions(&vdir, std::fs::Permissions::from_mode(0o500)).unwrap();
    let r = rig.admin(&format!("secret-set ro {}", hex(b"never-STORED")));
    std::fs::set_permissions(&vdir, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(r[0].starts_with("ERR vault:"), "{r:?}");
    let events = rig.events();
    let at = events.iter().position(|e| *e == Event::SecretStored { name: "ro".into(), via: "terminal".into() });
    assert!(
        matches!(events.get(at.unwrap() + 1), Some(Event::VaultFailed { name, op, .. }) if name == "ro" && op == "store")
    );
    assert_absent(&std::fs::read(rig.dir.join("journal")).unwrap(), b"never-STORED", "the journal");
}

#[test]
fn without_a_key_the_vault_is_off_and_says_why() {
    let (rig, _a) = Rig::new("off", Err("no vault-kek credential".into()));
    for cmd in ["secrets", "vault-status", "vault-rotate", "vault-check", "secret-rm x", "secret-set x 41"] {
        assert_eq!(rig.admin(cmd), ["ERR the vault is off: no vault-kek credential"], "{cmd}");
    }
    // Approvals do not depend on it.
    assert_eq!(rig.admin("pending"), ["END"]);
}
