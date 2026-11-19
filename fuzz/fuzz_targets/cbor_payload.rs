#![no_main]
//! Target A: raw bytes into the CBOR decoder and check #2 (ADR-0050).
//! Pass criteria: no panic, no out-of-memory, no stack overflow, same result on a second call.

use atago_core::cbor::decode_deterministic;
use atago_core::payload_shape::decode_payload;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let first = decode_deterministic(data);
    let second = decode_deterministic(data);
    assert_eq!(first, second, "decode_deterministic is not deterministic");

    let payload = decode_payload(data);
    let payload_again = decode_payload(data);
    assert_eq!(payload.is_ok(), payload_again.is_ok());
    if let (Err(a), Err(b)) = (&payload, &payload_again) {
        assert_eq!(format!("{a:?}"), format!("{b:?}"));
    }
    if first.is_err() {
        assert!(
            payload.is_err(),
            "decode_payload accepted bytes the decoder rejected"
        );
    }
    if payload.is_ok() {
        assert!(
            first.is_ok(),
            "decode_payload Ok but decode_deterministic Err"
        );
    }
});
