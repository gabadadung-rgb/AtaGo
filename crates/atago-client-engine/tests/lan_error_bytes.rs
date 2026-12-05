//! `LanError` wire bytes carry only closed codes and an optional event id (ADR-0144).
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented,
    clippy::indexing_slicing,
    clippy::float_arithmetic,
    clippy::fallible_impl_from
)]

use atago_client_engine::lan_frames::{encode_error, LanError, LanErrorCode};
use atago_core::cbor::{decode_deterministic, CborValue};
use atago_core::ids::EventId;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const ALLOWED_KEYS: [&str; 3] = ["schema", "code", "event_id"];

#[test]
fn error_bytes_have_only_closed_keys_and_no_text_values() -> TestResult {
    let id = EventId::from_bytes([0x42; 16]);
    for code in LanErrorCode::ALL {
        for event_id in [None, Some(id)] {
            let wire = encode_error(&LanError { code, event_id })?;
            let decoded = decode_deterministic(&wire)?;
            let CborValue::Map(entries) = decoded else {
                return Err("error frame is not a map".into());
            };
            for (key, value) in entries {
                assert!(ALLOWED_KEYS.contains(&key), "unexpected key {key}");
                assert!(
                    matches!(value, CborValue::Uint(_) | CborValue::Bytes(_)),
                    "unexpected value kind for {key}"
                );
            }
        }
    }
    Ok(())
}
