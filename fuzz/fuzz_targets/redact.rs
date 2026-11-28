//! Redaction of command lines and of files the explainer reads (ADR-0013). Oracles: never panics; a planted
//! credential after a secret name is gone; the line count of a file is kept.
#![no_main]
use libfuzzer_sys::fuzz_target;
use rootnod_redact::{redact, redact_file, redact_text};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else { return };
    let _ = redact_text(text);
    let _ = redact(&text.split(' ').map(str::to_owned).collect::<Vec<_>>());
    let out = redact_file(text);
    assert_eq!(out.lines().count(), text.lines().count());
    if text.contains("Zq7planted") {
        return;
    }
    let planted = format!("{text}\nDB_PASSWORD: Zq7plantedSecretValue\n");
    assert!(!redact_file(&planted).contains("Zq7plantedSecretValue"));
});
