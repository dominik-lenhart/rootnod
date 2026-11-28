//! The request line the approver reads from the PAM module. Oracle: accepted fields are short printable ASCII and the
//! service is sudo or sudo-i, and the protocol is 1 or 2.
#![no_main]
use libfuzzer_sys::fuzz_target;
use rootnod_approver::server::parse_pam_line;

fuzz_target!(|data: &[u8]| {
    let Ok(line) = std::str::from_utf8(data) else { return };
    if let Some((version, service, ruser)) = parse_pam_line(line) {
        assert!(version == 1 || version == 2);
        assert!(service == "sudo" || service == "sudo-i");
        assert!(!ruser.is_empty() && ruser.len() <= 64 && ruser.bytes().all(|b| b.is_ascii_graphic()));
    }
});
