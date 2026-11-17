//! Golden vector 002, device head part (ADR-0004). IMMUTABLE: if a test here fails,
//! fix the implementation, never the vector (CLAUDE.md section 4).

use atago_core::constants::{DEVICE_HEAD_PREFIX, DEVICE_PREIMAGE_FIXED_LEN, GENESIS_DEVICE_HEAD};
use atago_core::device_head::next_device_head;
use atago_core::error::DomainError;
use std::error::Error;

type TestResult = Result<(), Box<dyn Error>>;

const PREFIX_LEN: usize = 21;
const HASH_BYTES: usize = 32;

/// Signed device preimage of event 001 (123 bytes).
const DEVICE_PREIMAGE_001_HEX: &str = "019a11010000700080000000000000d1019a11010000700080000000000000e1000000000000000000000000000000000000000000000000000000000000000000065f2bb5e24000a364626f6479a1686163746f725f696450019a11010000700080000000000000a164747970656473616c6566736368656d6101";
/// device_prev_hash of event 002 = BLAKE3(prefix || preimage 001).
const DEVICE_HEAD_002_HEX: &str =
    "2608bf2bc37e22a69c164d0a769a2cc10ac02fdf94f2d85361cd739b232f4853";

fn hex_to_bytes(s: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    if !s.len().is_multiple_of(2) {
        return Err("odd hex length".into());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| Ok(u8::from_str_radix(&s[i..i + 2], 16)?))
        .collect()
}

#[test]
fn head_of_event_001_matches_vector_002() -> TestResult {
    let preimage = hex_to_bytes(DEVICE_PREIMAGE_001_HEX)?;
    let expected = hex_to_bytes(DEVICE_HEAD_002_HEX)?;
    let head = next_device_head(&preimage)?;
    assert_eq!(&head.as_bytes()[..], &expected[..]);
    Ok(())
}

#[test]
fn prefix_is_21_bytes_and_exact() {
    assert_eq!(DEVICE_HEAD_PREFIX.len(), PREFIX_LEN);
    assert_eq!(DEVICE_HEAD_PREFIX, b"ATAGO_DEVICE_HEAD_V1:");
}

#[test]
fn head_differs_from_unprefixed_hash() -> TestResult {
    let preimage = hex_to_bytes(DEVICE_PREIMAGE_001_HEX)?;
    let head = next_device_head(&preimage)?;
    let plain = blake3::hash(&preimage);
    assert_ne!(&head.as_bytes()[..], &plain.as_bytes()[..]);
    Ok(())
}

#[test]
fn genesis_head_is_32_zero_bytes() {
    assert_eq!(GENESIS_DEVICE_HEAD.len(), HASH_BYTES);
    assert!(GENESIS_DEVICE_HEAD.iter().all(|b| *b == 0));
}

#[test]
fn input_shorter_than_header_is_rejected() {
    let short = vec![0u8; DEVICE_PREIMAGE_FIXED_LEN - 1];
    assert_eq!(
        next_device_head(&short),
        Err(DomainError::InvalidLength {
            field: "device_preimage",
            expected: DEVICE_PREIMAGE_FIXED_LEN,
            actual: DEVICE_PREIMAGE_FIXED_LEN - 1,
        })
    );
}

#[test]
fn header_only_input_is_accepted() {
    let header_only = vec![0u8; DEVICE_PREIMAGE_FIXED_LEN];
    assert!(next_device_head(&header_only).is_ok());
}
