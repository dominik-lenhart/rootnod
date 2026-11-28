//! The policy file parser. Oracle: a parsed policy never defaults to allow.
#![no_main]
use libfuzzer_sys::fuzz_target;
use rootnod_policy::{Policy, Verdict};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else { return };
    if let Ok(p) = Policy::parse(text) {
        assert_ne!(p.default, Verdict::Allow);
        let _ = p.evaluate_sudo(&[b"sudo".to_vec(), b"id".to_vec()]);
    }
});
