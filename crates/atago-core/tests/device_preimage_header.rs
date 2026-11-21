//! Irisan 4E-2a (Red): reader of the fixed part of the device preimage (SAD 4.2, 4.6, ADR-0004).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use atago_core::constants::{DEVICE_PREIMAGE_FIXED_LEN, HASH_LEN, UUID_LEN};
use atago_core::device_head::next_device_head;
use atago_core::device_preimage::{parse_device_preimage_header, DevicePreimageHeader};
use atago_core::error::DomainError;
use atago_core::ids::{ActorId, DeviceId, EventId, Hash32};
use atago_core::payload::encode_payload;
use atago_core::preimage::device_preimage;

const DEVICE_BYTE: u8 = 0x10;
const EVENT_BYTE_A: u8 = 0x20;
const EVENT_BYTE_B: u8 = 0x21;
const ACTOR_BYTE: u8 = 0x30;
const OCCURRED_AT_MICROS: i64 = 1_700_000_000_000_000;
const SCHEMA: u64 = 1;
const EVENT_TYPE: &str = "sale";

fn device() -> DeviceId {
    DeviceId::from_bytes([DEVICE_BYTE; UUID_LEN])
}

fn event(byte: u8) -> EventId {
    EventId::from_bytes([byte; UUID_LEN])
}

fn payload() -> Result<Vec<u8>, DomainError> {
    encode_payload(
        SCHEMA,
        EVENT_TYPE,
        &ActorId::from_bytes([ACTOR_BYTE; UUID_LEN]),
    )
}

fn preimage_of(event_id: &EventId, prev: &Hash32) -> Result<Vec<u8>, DomainError> {
    Ok(device_preimage(
        &device(),
        event_id,
        prev,
        OCCURRED_AT_MICROS,
        &payload()?,
    ))
}

// Genesis (SAD 4.2): device_prev_hash is 32 zero bytes.
#[test]
fn genesis_header_carries_event_id_and_zero_head() -> Result<(), DomainError> {
    let id = event(EVENT_BYTE_A);
    let preimage = preimage_of(&id, &Hash32::ZERO)?;

    let header = parse_device_preimage_header(&preimage)?;

    assert_eq!(
        header,
        DevicePreimageHeader {
            event_id: id,
            device_prev_hash: Hash32::ZERO
        }
    );
    Ok(())
}

// Second event (SAD 4.6): device_prev_hash is the ADR-0004 head of the first preimage.
#[test]
fn second_event_header_carries_head_of_first_preimage() -> Result<(), DomainError> {
    let first = preimage_of(&event(EVENT_BYTE_A), &Hash32::ZERO)?;
    let head = next_device_head(&first)?;
    let second_id = event(EVENT_BYTE_B);
    let second = preimage_of(&second_id, &head)?;

    let header = parse_device_preimage_header(&second)?;

    assert_eq!(header.event_id, second_id);
    assert_eq!(header.device_prev_hash, head);
    assert_ne!(header.device_prev_hash, Hash32::ZERO);
    Ok(())
}

// Mismatch: the reader reports what the preimage says. A stale head (genesis again) is not
// equal to the expected head. Comparing is the caller's job (4E-2c).
#[test]
fn header_reports_a_stale_head_that_differs_from_the_expected_one() -> Result<(), DomainError> {
    let first = preimage_of(&event(EVENT_BYTE_A), &Hash32::ZERO)?;
    let expected_head = next_device_head(&first)?;
    let stale = preimage_of(&event(EVENT_BYTE_B), &Hash32::ZERO)?;

    let header = parse_device_preimage_header(&stale)?;

    assert_eq!(header.device_prev_hash, Hash32::ZERO);
    assert_ne!(header.device_prev_hash, expected_head);
    Ok(())
}

// One flipped bit in the head must show up in the parsed header (no masking or truncation).
#[test]
fn header_reports_a_single_flipped_bit_in_the_head() -> Result<(), DomainError> {
    let first = preimage_of(&event(EVENT_BYTE_A), &Hash32::ZERO)?;
    let head = next_device_head(&first)?;
    let mut flipped_bytes = *head.as_bytes();
    flipped_bytes[HASH_LEN - 1] ^= 0x01;
    let flipped = Hash32::from_bytes(flipped_bytes);
    let preimage = preimage_of(&event(EVENT_BYTE_B), &flipped)?;

    let header = parse_device_preimage_header(&preimage)?;

    assert_eq!(header.device_prev_hash, flipped);
    assert_ne!(header.device_prev_hash, head);
    Ok(())
}

// Too short: any length below the fixed part is refused with exact field, expected and actual.
#[test]
fn short_preimages_are_refused_with_exact_lengths() {
    for len in [0, 1, UUID_LEN, DEVICE_PREIMAGE_FIXED_LEN - 1] {
        let bytes = vec![0x42u8; len];
        assert_eq!(
            parse_device_preimage_header(&bytes),
            Err(DomainError::InvalidLength {
                field: "device_preimage",
                expected: DEVICE_PREIMAGE_FIXED_LEN,
                actual: len
            }),
            "len = {len}"
        );
    }
}

// Boundary: exactly the fixed part (empty payload) is accepted. The reader never judges the
// payload, so this also holds for bytes that are not CBOR.
#[test]
fn preimage_of_exactly_the_fixed_length_is_accepted() -> Result<(), DomainError> {
    let id = event(EVENT_BYTE_A);
    let preimage = device_preimage(&device(), &id, &Hash32::ZERO, OCCURRED_AT_MICROS, &[]);
    assert_eq!(preimage.len(), DEVICE_PREIMAGE_FIXED_LEN);

    let header = parse_device_preimage_header(&preimage)?;

    assert_eq!(header.event_id, id);
    assert_eq!(header.device_prev_hash, Hash32::ZERO);
    Ok(())
}

// The payload does not influence the header.
#[test]
fn payload_bytes_do_not_change_the_header() -> Result<(), DomainError> {
    let id = event(EVENT_BYTE_A);
    let first = preimage_of(&id, &Hash32::ZERO)?;
    let head = next_device_head(&first)?;
    let with_cbor = preimage_of(&id, &head)?;
    let with_junk = device_preimage(&device(), &id, &head, OCCURRED_AT_MICROS, &[0xFFu8; 40]);

    assert_eq!(
        parse_device_preimage_header(&with_cbor)?,
        parse_device_preimage_header(&with_junk)?
    );
    Ok(())
}

// Offsets: event_id is read after device_id, not instead of it (0x10 vs 0x20 never swap).
#[test]
fn event_id_is_not_confused_with_device_id() -> Result<(), DomainError> {
    let id = event(EVENT_BYTE_A);
    let preimage = preimage_of(&id, &Hash32::ZERO)?;

    let header = parse_device_preimage_header(&preimage)?;

    assert_ne!(header.event_id.as_bytes(), device().as_bytes());
    assert_eq!(header.event_id.as_bytes(), id.as_bytes());
    Ok(())
}
