//! admit() check #8, device chain continuity (SAD 4.2, 4.6, section 5; ADR-0017).
//! The caller supplies the device head: zero for a device with no accepted event,
//! otherwise the K14 value of its last accepted event (SAD 4.6). Every rejection is paired
//! with an accepted control, so an always-reject or always-accept stub fails.

use atago_core::constants::HASH_LEN;
use atago_core::decision::RejectCode;
use atago_core::device_chain_check::check_device_chain;
use atago_core::device_head::next_device_head;
use atago_core::ids::{DeviceId, EventId, Hash32};
use atago_core::preimage::device_preimage;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const DEVICE_ID: [u8; 16] = [
    0x01, 0x9a, 0x11, 0x01, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xd1,
];
const EVENT_ID: [u8; 16] = [
    0x01, 0x9a, 0x11, 0x01, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xe1,
];
const OCCURRED_AT_MICROS: i64 = 1_793_491_200_000_000;

/// Payload of Vektor Emas 001, 51 bytes.
const GOLDEN_PAYLOAD: [u8; 51] = [
    0xa3, 0x64, 0x62, 0x6f, 0x64, 0x79, 0xa1, 0x68, 0x61, 0x63, 0x74, 0x6f, 0x72, 0x5f, 0x69, 0x64,
    0x50, 0x01, 0x9a, 0x11, 0x01, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xa1, 0x64, 0x74, 0x79, 0x70, 0x65, 0x64, 0x73, 0x61, 0x6c, 0x65, 0x66, 0x73, 0x63, 0x68, 0x65,
    0x6d, 0x61, 0x01,
];

/// Head after the genesis event of Vektor Emas 001 (K14 formula applied by the real function).
fn head_after_genesis() -> Result<Hash32, Box<dyn std::error::Error>> {
    let preimage = device_preimage(
        &DeviceId::from_bytes(DEVICE_ID),
        &EventId::from_bytes(EVENT_ID),
        &Hash32::ZERO,
        OCCURRED_AT_MICROS,
        &GOLDEN_PAYLOAD,
    );
    Ok(next_device_head(&preimage)?)
}

#[test]
fn genesis_event_on_a_device_without_history_passes() {
    assert_eq!(check_device_chain(&Hash32::ZERO, &Hash32::ZERO), Ok(()));
}

#[test]
fn second_event_with_the_correct_head_passes() -> TestResult {
    let head = head_after_genesis()?;
    assert_eq!(check_device_chain(&head, &head), Ok(()));
    Ok(())
}

#[test]
fn non_zero_genesis_is_a_gap() {
    let claimed = Hash32::from_bytes([0x01; HASH_LEN]);
    assert_eq!(
        check_device_chain(&claimed, &Hash32::ZERO),
        Err(RejectCode::DeviceChainGap)
    );
}

#[test]
fn skipping_an_event_is_a_gap() -> TestResult {
    let head = head_after_genesis()?;
    assert_eq!(
        check_device_chain(&Hash32::ZERO, &head),
        Err(RejectCode::DeviceChainGap)
    );
    Ok(())
}

#[test]
fn claiming_history_the_server_does_not_have_is_a_gap() -> TestResult {
    let claimed = head_after_genesis()?;
    assert_eq!(
        check_device_chain(&claimed, &Hash32::ZERO),
        Err(RejectCode::DeviceChainGap)
    );
    Ok(())
}

#[test]
fn every_single_flipped_bit_of_the_head_is_a_gap() -> TestResult {
    let head = head_after_genesis()?;
    for index in 0..HASH_LEN {
        for bit in 0..8u8 {
            let mut raw = *head.as_bytes();
            if let Some(byte) = raw.get_mut(index) {
                *byte ^= 1 << bit;
            }
            assert_eq!(
                check_device_chain(&Hash32::from_bytes(raw), &head),
                Err(RejectCode::DeviceChainGap),
                "byte {index} bit {bit}"
            );
        }
    }
    Ok(())
}

#[test]
fn every_single_flipped_bit_of_the_zero_head_is_a_gap() {
    for index in 0..HASH_LEN {
        let mut raw = [0u8; HASH_LEN];
        if let Some(byte) = raw.get_mut(index) {
            *byte = 1;
        }
        assert_eq!(
            check_device_chain(&Hash32::from_bytes(raw), &Hash32::ZERO),
            Err(RejectCode::DeviceChainGap),
            "byte {index}"
        );
    }
}
