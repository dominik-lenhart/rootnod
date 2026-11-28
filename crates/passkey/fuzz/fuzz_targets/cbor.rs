#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = rootnod_passkey::cbor::decode(data);
    let _ = rootnod_passkey::cbor::decode_prefix(data);
});
