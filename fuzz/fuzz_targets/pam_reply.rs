//! The approver's reply as the PAM module parses it. Oracle: only the exact bytes `ALLOW\n` allow; a note is exactly
//! `NOTE <text>\n` with 1 to 200 characters of printable ASCII.
#![no_main]
use libfuzzer_sys::fuzz_target;
use pam_rootnod::{MAX_NOTE, Reply, parse_line};

fuzz_target!(|data: &[u8]| {
    let r = parse_line(data);
    assert_eq!(r == Reply::Allow, data == b"ALLOW\n");
    if let Reply::Pending { id, code, secs } = &r {
        assert_eq!(id.len(), 16);
        assert!(code.len() <= 16);
        assert!(*secs <= 600);
    }
    if let Reply::Note(text) = &r {
        assert!((1..=MAX_NOTE).contains(&text.len()));
        assert!(text.bytes().all(|b| b.is_ascii_graphic() || b == b' '));
        assert_eq!(data, format!("NOTE {text}\n").as_bytes());
    }
    // Every line that starts like a note and is not a valid one is a bad reply, never anything else.
    if data.starts_with(b"NOTE") && !matches!(r, Reply::Note(_)) {
        assert_eq!(r, Reply::Bad);
    }
});
