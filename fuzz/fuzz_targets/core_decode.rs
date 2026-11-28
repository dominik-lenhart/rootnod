//! The canonical request encoding. Oracle: whatever decodes re-encodes to the same bytes (one encoding per request),
//! so two different C can never describe the same request.
#![no_main]
use libfuzzer_sys::fuzz_target;
use rootnod_core::Request;

fuzz_target!(|data: &[u8]| {
    if let Ok(r) = Request::decode(data) {
        assert_eq!(r.encode().as_deref().ok(), Some(data), "decode accepted a non-canonical encoding");
    }
});
