//! P3-01 acceptance: a ciphertext moved between records fails to decrypt; KEK rotation re-wraps every DEK; no value
//! reaches the store's files in plain text (or hex), errors or `Debug` output.
#![allow(clippy::unwrap_used)]

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use rootnod_vault::{KeyRing, Sealed, Store, VaultError};

fn ring(versions: &[(u32, u8)]) -> KeyRing {
    let text: String = versions.iter().map(|(v, b)| format!("{v} {}\n", format!("{b:02x}").repeat(32))).collect();
    KeyRing::parse(&text).unwrap()
}

fn store(dir: &Path, versions: &[(u32, u8)]) -> Store {
    Store::open(&dir.join("vault"), ring(versions)).unwrap()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Every byte under `dir`, file by file.
fn files(dir: &Path) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        out.push((p.display().to_string(), std::fs::read(&p).unwrap()));
    }
    out
}

fn assert_absent(haystack: &[u8], value: &[u8], what: &str) {
    for needle in [value.to_vec(), hex(value).into_bytes()] {
        assert!(!haystack.windows(needle.len()).any(|w| w == needle.as_slice()), "the value appears in {what}");
    }
}

const VALUES: [(&str, &[u8]); 3] = [
    ("github", b"ghp_0123456789abcdefSECRET"),
    ("cloudflare", b"cf-token-VERYSECRET"),
    ("coolify", b"1|coolifySECRET"),
];

#[test]
fn stores_lists_replaces_and_deletes() {
    let tmp = tempfile::tempdir().unwrap();
    let s = store(tmp.path(), &[(1, 7)]);
    assert_eq!(std::fs::metadata(tmp.path().join("vault")).unwrap().permissions().mode() & 0o777, 0o700);
    for (n, v) in VALUES {
        s.put(n, v, 10).unwrap();
    }
    assert_eq!(s.list().unwrap(), ["cloudflare", "coolify", "github"]);
    assert_eq!(&s.get("github").unwrap()[..], VALUES[0].1);
    for (path, _) in files(&tmp.path().join("vault")) {
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600, "{path}");
    }
    // Replacing keeps the creation time and uses a fresh DEK.
    let before = s.record("github").unwrap();
    s.put("github", b"ghp_rotatedVALUE", 20).unwrap();
    let after = s.record("github").unwrap();
    assert_eq!((after.created_at, after.updated_at), (10, 20));
    assert_ne!(after.dek, before.dek);
    assert_eq!(&s.get("github").unwrap()[..], b"ghp_rotatedVALUE");
    // A policy is set on its own, kept when the value is replaced, and survives rotation.
    assert_eq!(after.policy, rootnod_vault::SecretPolicy::Ask);
    s.set_policy("github", rootnod_vault::SecretPolicy::AskGrant { minutes: 30 }, 25).unwrap();
    s.put("github", b"ghp_rotatedVALUE", 30).unwrap();
    assert_eq!(s.record("github").unwrap().policy, rootnod_vault::SecretPolicy::AskGrant { minutes: 30 });
    assert_eq!(&s.get("github").unwrap()[..], b"ghp_rotatedVALUE");
    assert!(matches!(s.set_policy("nope", rootnod_vault::SecretPolicy::Deny, 0), Err(VaultError::NotFound(_))));
    // The helper mark is off by default and then absent from the file; set, it is stored and survives rotation.
    let path = tmp.path().join("vault/github.sealed");
    assert!(!s.record("github").unwrap().helper && !std::fs::read_to_string(&path).unwrap().contains("helper"));
    s.set_helper("github", true, 31).unwrap();
    s.put("github", b"ghp_rotatedAGAIN", 32).unwrap();
    assert!(s.record("github").unwrap().helper && std::fs::read_to_string(&path).unwrap().contains("\"helper\":true"));
    s.set_helper("github", false, 33).unwrap();
    assert!(!std::fs::read_to_string(&path).unwrap().contains("helper"));
    assert!(matches!(s.set_helper("nope", true, 0), Err(VaultError::NotFound(_))));
    s.delete("github").unwrap();
    assert!(matches!(s.get("github"), Err(VaultError::NotFound(_))));
    assert!(matches!(s.delete("github"), Err(VaultError::NotFound(_))));
    assert!(matches!(s.put("../etc/passwd", b"x", 0), Err(VaultError::BadName)));
    // Stray files (a leftover temporary file, a foreign name) are not secrets.
    std::fs::write(tmp.path().join("vault/.github.tmp"), b"junk").unwrap();
    std::fs::write(tmp.path().join("vault/README"), b"junk").unwrap();
    assert_eq!(s.list().unwrap(), ["cloudflare", "coolify"]);
}

#[test]
fn a_record_moved_to_another_name_does_not_decrypt() {
    let tmp = tempfile::tempdir().unwrap();
    let s = store(tmp.path(), &[(1, 7)]);
    s.put("alpha", b"alpha-value", 0).unwrap();
    s.put("beta", b"beta-value", 0).unwrap();
    let dir = tmp.path().join("vault");
    // The whole file copied over another secret's.
    std::fs::copy(dir.join("alpha.sealed"), dir.join("beta.sealed")).unwrap();
    assert!(matches!(s.get("beta"), Err(VaultError::Decrypt(_))));
    // The same, with the name inside the record changed to match.
    let a = s.record("alpha").unwrap();
    let forged = Sealed { name: "beta".into(), ..a.clone() };
    std::fs::write(dir.join("beta.sealed"), serde_json::to_vec(&forged).unwrap()).unwrap();
    assert!(matches!(s.get("beta"), Err(VaultError::Decrypt(_))));
    // Only the value ciphertext moved into another record.
    s.put("beta", b"beta-value", 0).unwrap();
    let b = s.record("beta").unwrap();
    std::fs::write(dir.join("beta.sealed"), serde_json::to_vec(&Sealed { value: a.value, ..b }).unwrap()).unwrap();
    assert!(matches!(s.get("beta"), Err(VaultError::Decrypt(_))));
    // A damaged file is reported, not opened.
    std::fs::write(dir.join("beta.sealed"), b"{not json").unwrap();
    assert!(matches!(s.get("beta"), Err(VaultError::Corrupt(_))));
    assert_eq!(&s.get("alpha").unwrap()[..], b"alpha-value");
}

#[test]
fn kek_rotation_rewraps_every_dek() {
    let tmp = tempfile::tempdir().unwrap();
    let old = store(tmp.path(), &[(1, 7)]);
    for (n, v) in VALUES {
        old.put(n, v, 0).unwrap();
    }
    let before: Vec<Sealed> = VALUES.iter().map(|(n, _)| old.record(n).unwrap()).collect();
    assert_eq!(old.versions_in_use().unwrap(), [1]);

    // The key file gains version 2; the old version stays until every DEK is re-wrapped.
    let both = store(tmp.path(), &[(1, 7), (2, 9)]);
    let (r, res) = both.rotate(50);
    res.unwrap();
    assert_eq!((r.rewrapped, r.current), (3, 0));
    assert_eq!(both.versions_in_use().unwrap(), [2]);
    for ((n, v), b) in VALUES.iter().zip(&before) {
        let a = both.record(n).unwrap();
        assert_eq!(a.kek, 2);
        assert_ne!(a.dek, b.dek, "{n}: the DEK is re-wrapped");
        assert_eq!(a.value, b.value, "{n}: the value ciphertext is untouched");
        assert_eq!((a.created_at, a.updated_at), (0, 50));
        assert_eq!(&both.get(n).unwrap()[..], *v);
        // Version 1 alone no longer opens it.
        assert!(matches!(old.get(n), Err(VaultError::KekMissing { version: 2, .. })));
    }
    // A second run has nothing to do, and version 1 can now be dropped.
    assert_eq!(both.rotate(60), (rootnod_vault::Rotation { rewrapped: 0, current: 3 }, Ok(())));
    let new_only = store(tmp.path(), &[(2, 9)]);
    assert_eq!(new_only.check().unwrap(), 3);
    assert!(matches!(old.check(), Err(VaultError::KekMissing { .. })));
    for (n, v) in VALUES {
        assert_eq!(&new_only.get(n).unwrap()[..], v);
    }
    // New secrets use the current version.
    new_only.put("later", b"later-value", 70).unwrap();
    assert_eq!(new_only.record("later").unwrap().kek, 2);
}

#[test]
fn rotation_without_the_old_key_stops_and_skips_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let one = store(tmp.path(), &[(1, 7)]);
    for n in ["a", "b", "c"] {
        one.put(n, b"some-value", 0).unwrap();
    }
    // "b" was written under a key the new ring lacks: "a" is re-wrapped, the run stops at "b" and says so.
    store(tmp.path(), &[(5, 1)]).put("b", b"some-value", 0).unwrap();
    let both = store(tmp.path(), &[(1, 7), (2, 9)]);
    let (r, res) = both.rotate(1);
    assert_eq!(r, rootnod_vault::Rotation { rewrapped: 1, current: 0 });
    assert!(matches!(res, Err(VaultError::KekMissing { version: 5, .. })));
    assert_eq!(both.versions_in_use().unwrap(), [1, 2, 5]);
}

#[test]
fn no_value_reaches_the_files_errors_or_debug_output() {
    let tmp = tempfile::tempdir().unwrap();
    let s = store(tmp.path(), &[(1, 7)]);
    for (n, v) in VALUES {
        s.put(n, v, 0).unwrap();
    }
    s.rotate(1).1.unwrap();
    let rotated = store(tmp.path(), &[(1, 7), (2, 9)]);
    rotated.rotate(2).1.unwrap();
    let mut said = format!("{s:?}{rotated:?}");
    for (n, _) in VALUES {
        said.push_str(&format!("{:?}", rotated.record(n).unwrap()));
    }
    said.push_str(&s.get("nope").unwrap_err().to_string());
    said.push_str(&store(tmp.path(), &[(5, 1)]).get("github").unwrap_err().to_string());
    for (_, v) in VALUES {
        for (path, bytes) in files(&tmp.path().join("vault")) {
            assert_absent(&bytes, v, &path);
        }
        assert_absent(said.as_bytes(), v, "errors or Debug output");
    }
    // Nor does any key: Debug shows versions only.
    assert_absent(said.as_bytes(), &[0x07; 32], "Debug output");
}

#[test]
fn the_directory_must_be_private() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("vault");
    std::fs::create_dir(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o750)).unwrap();
    assert!(matches!(Store::open(&dir, ring(&[(1, 1)])), Err(VaultError::Unsafe(_))));
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    Store::open(&dir, ring(&[(1, 1)])).unwrap();
    let link = tmp.path().join("link");
    std::os::unix::fs::symlink(&dir, &link).unwrap();
    assert!(matches!(Store::open(&link, ring(&[(1, 1)])), Err(VaultError::Unsafe(_))));
    // A record that is a symlink is not followed.
    let s = Store::open(&dir, ring(&[(1, 1)])).unwrap();
    std::fs::write(tmp.path().join("elsewhere"), b"{}").unwrap();
    std::os::unix::fs::symlink(tmp.path().join("elsewhere"), dir.join("x.sealed")).unwrap();
    assert!(s.get("x").is_err());
    // Nor does a FIFO hang the open.
    nix::unistd::mkfifo(&dir.join("y.sealed"), nix::sys::stat::Mode::from_bits_truncate(0o600)).unwrap();
    assert!(matches!(s.get("y"), Err(VaultError::Corrupt(_))));
}

#[test]
fn proxy_routes_apps_and_expiring_values_are_stored_and_absent_when_unset() {
    use rootnod_vault::{GithubApp, ProxyRoute, SecretPolicy};
    let tmp = tempfile::tempdir().unwrap();
    let s = store(tmp.path(), &[(1, 7)]);
    s.put("cf", b"cf-token-VERYSECRET", 1).unwrap();
    let path = tmp.path().join("vault/cf.sealed");
    let text = || std::fs::read_to_string(&path).unwrap();
    for field in ["proxy", "github_app", "expires_at"] {
        assert!(!text().contains(field), "{field} is left out when unset");
    }
    let route = ProxyRoute {
        upstream: "https://api.cloudflare.com/client/v4".into(),
        header: "Authorization".into(),
        scheme: Some("Bearer".into()),
    };
    s.set_proxy("cf", Some(route.clone()), 2).unwrap();
    s.put("cf", b"cf-token-ROTATED", 3).unwrap();
    assert_eq!(s.record("cf").unwrap().proxy, Some(route), "a route survives a new value");
    s.set_proxy("cf", None, 4).unwrap();
    assert!(!text().contains("proxy"));
    assert!(matches!(s.set_proxy("nope", None, 0), Err(VaultError::NotFound(_))));

    let app = GithubApp {
        app_id: 7,
        installation_id: 8,
        token: "gh-token".into(),
        api: "https://api.github.com".into(),
        repositories: vec![],
        permissions: Default::default(),
    };
    s.set_github_app("cf", Some(app.clone()), 5).unwrap();
    assert_eq!(s.record("cf").unwrap().github_app, Some(app));
    s.set_github_app("cf", None, 6).unwrap();
    assert!(!text().contains("github_app"));

    // A new expiring value gets the given policy; a replaced one keeps its record and takes the new expiry. A plain
    // `put` clears the expiry.
    s.put_expiring("gh-token", b"ghs_FIRSTminted", 100, SecretPolicy::Allow, 10).unwrap();
    let r = s.record("gh-token").unwrap();
    assert_eq!((r.policy, r.expires_at), (SecretPolicy::Allow, Some(100)));
    s.set_helper("gh-token", true, 11).unwrap();
    s.set_policy("gh-token", SecretPolicy::Ask, 11).unwrap();
    s.put_expiring("gh-token", b"ghs_SECONDminted", 200, SecretPolicy::Allow, 12).unwrap();
    let r = s.record("gh-token").unwrap();
    assert_eq!((r.policy, r.helper, r.expires_at, r.created_at), (SecretPolicy::Ask, true, Some(200), 10));
    assert_eq!(&s.get("gh-token").unwrap()[..], b"ghs_SECONDminted");
    s.put("gh-token", b"ghs_set-by-hand", 13).unwrap();
    assert_eq!(s.record("gh-token").unwrap().expires_at, None);
    for (_, bytes) in files(&tmp.path().join("vault")) {
        for v in [&b"ghs_FIRSTminted"[..], b"ghs_SECONDminted", b"cf-token-ROTATED"] {
            assert_absent(&bytes, v, "a record file");
        }
    }
    // A record with a field this version does not know (a newer approver's) is refused, closed.
    std::fs::write(&path, text().replacen('{', "{\"from_the_future\":1,", 1)).unwrap();
    assert!(matches!(s.record("cf"), Err(VaultError::Corrupt(_))));
}

/// P8-02: a rename keeps the value and everything in the record, re-seals the value under the new name, and refuses an
/// existing target, an unknown source and a bad name without changing anything.
#[test]
fn rename_keeps_the_record_and_refuses_an_existing_target() {
    let tmp = tempfile::tempdir().unwrap();
    let s = store(tmp.path(), &[(1, 7)]);
    s.put_new_described("infra/old", VALUES[0].1, "allow".parse().unwrap(), "the deploy token", 10).unwrap();
    s.set_helper("infra/old", true, 11).unwrap();
    s.put("other", VALUES[1].1, 12).unwrap();
    let before = s.record("infra/old").unwrap();

    s.rename("infra/old", "infra/new", 30).unwrap();
    assert_eq!(s.list().unwrap(), ["infra/new", "other"]);
    assert!(matches!(s.record("infra/old"), Err(VaultError::NotFound(_))));
    assert_eq!(&s.get("infra/new").unwrap()[..], VALUES[0].1);
    let after = s.record("infra/new").unwrap();
    assert_eq!(
        (after.created_at, after.policy, after.description.as_str(), after.helper, after.updated_at),
        (before.created_at, before.policy, "the deploy token", true, 30)
    );
    assert_ne!(after.value, before.value, "sealed again under the new name");

    // Refused: an existing target (both untouched), an unknown source, the same name, a bad name.
    let other = s.record("other").unwrap();
    assert!(matches!(s.rename("infra/new", "other", 40), Err(VaultError::Exists(_))));
    assert_eq!((s.record("infra/new").unwrap(), s.record("other").unwrap()), (after.clone(), other));
    assert!(matches!(s.rename("missing", "fresh", 40), Err(VaultError::NotFound(_))));
    assert!(matches!(s.rename("other", "other", 40), Err(VaultError::BadName)));
    assert!(matches!(s.rename("other", "a/b/c", 40), Err(VaultError::BadName)));
    assert_eq!(s.list().unwrap(), ["infra/new", "other"]);
    for (path, bytes) in files(&tmp.path().join("vault")) {
        assert_absent(&bytes, VALUES[0].1, &path);
    }
}
