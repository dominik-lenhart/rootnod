//! P1-03: the canonical encoding is injective, decoding is strict, and the golden vectors do not drift.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use proptest::prelude::*;
use rootnod_core::*;
use sha2::Digest;

fn bytes(max: usize) -> impl Strategy<Value = Vec<u8>> {
    proptest::collection::vec(any::<u8>(), 0..max)
}

fn text(max: usize) -> impl Strategy<Value = String> {
    proptest::collection::vec(any::<char>(), 0..max).prop_map(|c| c.into_iter().collect())
}

fn argv() -> impl Strategy<Value = Vec<Vec<u8>>> {
    proptest::collection::vec(bytes(12), 0..6)
}

fn action() -> impl Strategy<Value = Action> {
    prop_oneof![
        (text(8), text(8), argv(), bytes(16)).prop_map(|(service, target_user, argv, cwd)| Action::Sudo(SudoAction {
            service,
            target_user,
            argv,
            cwd
        })),
        (text(8), proptest::option::of(text(8)), argv(), bytes(16))
            .prop_map(|(name, env, argv, cwd)| Action::Secret(SecretAction { name, env, argv, cwd })),
    ]
}

prop_compose! {
    fn request()(
        host_id in text(10),
        uid in any::<u32>(), pid in any::<u32>(), start_time in any::<u64>(), boot_id in any::<[u8; 16]>(),
        ancestry in proptest::collection::vec((any::<u32>(), any::<u32>(), bytes(8), bytes(8)), 0..4),
        action in action(),
        rule_id in text(8), policy_hash in any::<[u8; 32]>(),
        nonce in any::<[u8; 32]>(),
        created_at in 0u64..u64::MAX, ttl in 1u64..1_000_000,
    ) -> Request {
        Request {
            host_id,
            requester: Requester { uid, pid, start_time, boot_id },
            ancestry: ancestry.into_iter().map(|(pid, uid, comm, exe)| Ancestor { pid, uid, comm, exe }).collect(),
            action,
            rule: RuleRef { id: rule_id, policy_hash },
            nonce,
            created_at,
            expires_at: created_at.saturating_add(ttl).max(created_at + 1),
        }
    }
}

/// Small edits that keep a request valid, so pairs differ in exactly one place.
fn tweak(r: &Request, which: u8) -> Request {
    let mut t = r.clone();
    match which % 10 {
        0 => t.host_id.push('x'),
        1 => t.requester.start_time ^= 1,
        2 => t.ancestry.push(Ancestor { pid: 1, uid: 0, comm: b"init".to_vec(), exe: vec![] }),
        3 => t.nonce[31] ^= 1,
        4 => t.expires_at += 1,
        5 => t.rule.id.push('y'),
        6 => match &mut t.action {
            Action::Sudo(SudoAction { argv, .. }) | Action::Secret(SecretAction { argv, .. }) => argv.push(vec![]),
        },
        // Moving a byte between adjacent argv elements: ["ab","c"] vs ["a","bc"].
        7 => match &mut t.action {
            Action::Sudo(SudoAction { argv, .. }) | Action::Secret(SecretAction { argv, .. }) => {
                argv.push(b"ab".to_vec());
                argv.push(b"c".to_vec());
            }
        },
        8 => match &mut t.action {
            Action::Secret(s) => s.env = if s.env.is_some() { None } else { Some(String::new()) },
            Action::Sudo(s) => s.cwd.push(b'/'),
        },
        _ => t.rule.policy_hash[0] ^= 0x80,
    }
    t
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(3000))]

    /// decode(encode(r)) == r, which makes encode injective.
    #[test]
    fn round_trip(r in request()) {
        let c = r.encode().unwrap();
        prop_assert_eq!(Request::decode(&c).unwrap(), r);
    }

    /// Two different requests never share an encoding or a digest.
    #[test]
    fn distinct_requests_distinct_encodings(a in request(), b in request(), which in any::<u8>()) {
        if a != b {
            prop_assert_ne!(a.encode().unwrap(), b.encode().unwrap());
        }
        let t = tweak(&a, which);
        prop_assert_ne!(&t, &a);
        prop_assert_ne!(t.digest().unwrap(), a.digest().unwrap());
    }

    /// Any strict prefix, and any trailing byte, is refused.
    #[test]
    fn truncation_and_trailing_bytes_refused(r in request(), cut in any::<prop::sample::Index>(), extra in any::<u8>()) {
        let c = r.encode().unwrap();
        let n = cut.index(c.len());
        prop_assert!(Request::decode(&c[..n]).is_err());
        let mut longer = c.clone();
        longer.push(extra);
        prop_assert!(Request::decode(&longer).is_err());
    }

    /// Decoding arbitrary bytes never panics, and flipping any bit of a valid encoding either fails to decode or decodes
    /// to a different request (never silently to the same one).
    #[test]
    fn bit_flips_never_alias(r in request(), bit in any::<prop::sample::Index>()) {
        let mut c = r.encode().unwrap();
        let b = bit.index(c.len() * 8);
        c[b / 8] ^= 1 << (b % 8);
        if let Ok(d) = Request::decode(&c) {
            prop_assert_ne!(d, r);
        }
    }

    #[test]
    fn decode_arbitrary_never_panics(c in bytes(512)) {
        let _ = Request::decode(&c);
    }

    /// The approval challenge binds D and the scope.
    #[test]
    fn approval_challenge_binds_scope(d in any::<[u8; 32]>(), secs in 1u32..86_400) {
        let scopes = [Scope::Once, Scope::GrantCommand { secs }, Scope::GrantRule { secs }, Scope::GrantCommand { secs: secs + 1 }];
        let cs: Vec<_> = scopes.iter().map(|s| approval_challenge(&d, *s)).collect();
        for i in 0..cs.len() {
            for j in i + 1..cs.len() {
                prop_assert_ne!(cs[i], cs[j]);
            }
        }
        let mut d2 = d;
        d2[0] ^= 1;
        prop_assert_ne!(approval_challenge(&d, Scope::Once), approval_challenge(&d2, Scope::Once));
        prop_assert_ne!(approval_challenge(&d, Scope::Once), d);
    }
}

#[test]
fn limits_are_enforced_not_truncated() {
    let base = golden_request();
    let with_argv = |argv: Vec<Vec<u8>>| {
        let mut r = base.clone();
        let Action::Sudo(s) = &mut r.action else { unreachable!() };
        s.argv = argv;
        r
    };
    assert_eq!(with_argv(vec![vec![]; MAX_ARGS + 1]).encode(), Err(EncodeError::TooManyArgs));
    assert_eq!(with_argv(vec![vec![b'a'; MAX_ARGV_BYTES + 1]]).encode(), Err(EncodeError::ArgvTooLong));
    assert!(with_argv(vec![vec![b'a'; MAX_ARGV_BYTES]]).encode().is_ok());
    let mut r = base.clone();
    r.host_id = "h".repeat(MAX_FIELD + 1);
    assert_eq!(r.encode(), Err(EncodeError::FieldTooLong));
    let mut r = base.clone();
    r.expires_at = r.created_at;
    assert_eq!(r.encode(), Err(EncodeError::Expiry));
}

#[test]
fn wrong_domain_refused() {
    let mut c = golden_request().encode().unwrap();
    // The domain value starts after the 6-byte TLV header.
    c[6 + 8] = b'2'; // rootnod/v1 -> rootnod/v2... at the version digit
    assert_eq!(Request::decode(&c), Err(DecodeError::Malformed));
}

fn golden_request() -> Request {
    Request {
        host_id: "host-1".into(),
        requester: Requester { uid: 1000, pid: 4242, start_time: 123_456_789, boot_id: [0x11; 16] },
        ancestry: vec![
            Ancestor { pid: 4241, uid: 1000, comm: b"bash".to_vec(), exe: b"/usr/bin/bash".to_vec() },
            Ancestor { pid: 4000, uid: 1000, comm: b"claude".to_vec(), exe: b"/usr/bin/node".to_vec() },
        ],
        action: Action::Sudo(SudoAction {
            service: "sudo".into(),
            target_user: "root".into(),
            argv: vec![b"sudo".to_vec(), b"systemctl".to_vec(), b"restart".to_vec(), b"nginx".to_vec()],
            cwd: b"/home/agent".to_vec(),
        }),
        rule: RuleRef { id: "default-ask".into(), policy_hash: [0x22; 32] },
        nonce: [0x33; 32],
        created_at: 1_800_000_000,
        expires_at: 1_800_000_120,
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// A fixed stand-in device key for the vectors: `04`, then 64 bytes counting up (not a point on the curve; the
/// challenge does not care).
fn golden_device_key() -> Vec<u8> {
    std::iter::once(4u8).chain(1..=64).collect()
}

/// Golden vectors: a change here changes every D, so it needs a version bump of the domain, not a vector update.
#[test]
fn golden_vectors() {
    let r = golden_request();
    let c = r.encode().unwrap();
    let d = r.digest().unwrap();
    let abc: [u8; 32] = sha2::Sha256::digest(b"abc").into();
    let got = format!(
        "C = {}\nD = {}\nA(once) = {}\nA(command 3600) = {}\nA(rule 900) = {}\ncode = {}\nL(5a..) = {}\nE(a5..,5a..) = {}\nK(5a..,abc) = {}\nS(add) = {}\nS(rotate) = {}\nS(delete) = {}\nS(policy) = {}\nU(5a..,key,1800) = {}\nM(D) = {}\nA(group 600) = {}\n",
        hex(&c),
        hex(&d),
        hex(&approval_challenge(&d, Scope::Once)),
        hex(&approval_challenge(&d, Scope::GrantCommand { secs: 3600 })),
        hex(&approval_challenge(&d, Scope::GrantRule { secs: 900 })),
        short_code(&d),
        hex(&login_challenge(&[0x5a; 32])),
        hex(&enroll_challenge(&[0xa5; 16], &[0x5a; 32])),
        hex(&enroll_confirm_challenge(&[0x5a; 32], b"abc")),
        hex(&secret_admin_challenge(
            &[0x5a; 32],
            &SecretAdminOp::Add { name: "gh-token", policy: "ask+grant:60", value_digest: &abc }
        )),
        hex(&secret_admin_challenge(&[0x5a; 32], &SecretAdminOp::Rotate { name: "gh-token", value_digest: &abc })),
        hex(&secret_admin_challenge(&[0x5a; 32], &SecretAdminOp::Delete { name: "gh-token" })),
        hex(&secret_admin_challenge(&[0x5a; 32], &SecretAdminOp::Policy { name: "gh-token", policy: "allow" })),
        hex(&unlock_challenge(&[0x5a; 32], &golden_device_key(), 1800)),
        hex(&device_approval_message(&d)),
        hex(&approval_challenge(&d, Scope::GrantGroup { secs: 600 })),
    );
    let want = include_str!("golden.txt");
    if std::env::var_os("ROOTNOD_BLESS").is_some() {
        std::fs::write(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/golden.txt"), &got).unwrap();
        return;
    }
    assert_eq!(got, want);
}

/// Every field of a vault change is bound: changing any one, or the nonce, gives another challenge, and none equals
/// a sign-in over the same nonce.
#[test]
fn secret_admin_challenges_bind_every_field() {
    let n = [7u8; 32];
    let (h1, h2) = ([1u8; 32], [2u8; 32]);
    let ops = [
        SecretAdminOp::Add { name: "a", policy: "ask", value_digest: &h1 },
        SecretAdminOp::Add { name: "b", policy: "ask", value_digest: &h1 },
        SecretAdminOp::Add { name: "a", policy: "allow", value_digest: &h1 },
        SecretAdminOp::Add { name: "a", policy: "ask", value_digest: &h2 },
        SecretAdminOp::Rotate { name: "a", value_digest: &h1 },
        SecretAdminOp::Rotate { name: "a", value_digest: &h2 },
        SecretAdminOp::Delete { name: "a" },
        SecretAdminOp::Delete { name: "b" },
        SecretAdminOp::Policy { name: "a", policy: "ask" },
        SecretAdminOp::Policy { name: "a", policy: "deny" },
    ];
    let mut seen: Vec<Digest32> = ops.iter().map(|o| secret_admin_challenge(&n, o)).collect();
    seen.push(secret_admin_challenge(&[8u8; 32], &ops[0]));
    seen.push(login_challenge(&n));
    seen.push(unlock_challenge(&n, &golden_device_key(), 1800));
    seen.push(unlock_challenge(&n, &golden_device_key(), 1801));
    seen.push(unlock_challenge(&n, &[4u8; 65], 1800));
    let mut uniq = seen.clone();
    uniq.sort();
    uniq.dedup();
    assert_eq!(uniq.len(), seen.len());
}
