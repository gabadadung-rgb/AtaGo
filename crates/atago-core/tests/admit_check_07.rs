//! admit() check #7, device registered in the tenant (SAD section 5; ADR-0016).
//! Status (ACTIVE, STALE, REVOKED) is not decided here: STALE and REVOKED pass #7 and
//! are handled by check #14. Every rejection is paired with an accepted control, so an
//! always-reject or always-accept stub fails.

use atago_core::constants::ED25519_PUBKEY_LEN;
use atago_core::decision::RejectCode;
use atago_core::device_known_check::check_device_registered;
use atago_core::device_record::{DeviceRecord, DeviceStatus};
use atago_core::ids::DeviceId;

const DEVICE_RAW: [u8; 16] = [
    0x01, 0x9a, 0x11, 0x01, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xd1,
];

fn device() -> DeviceId {
    DeviceId::from_bytes(DEVICE_RAW)
}

fn record(raw: [u8; 16], status: DeviceStatus) -> DeviceRecord {
    DeviceRecord {
        mldsa65_pub: [0u8; atago_core::constants::MLDSA65_PUBKEY_LEN],
        device_id: DeviceId::from_bytes(raw),
        status,
        ed25519_pub: [0u8; ED25519_PUBKEY_LEN],
    }
}

#[test]
fn matching_active_record_passes() {
    let found = record(DEVICE_RAW, DeviceStatus::Active);
    assert_eq!(check_device_registered(&device(), Some(&found)), Ok(()));
}

#[test]
fn stale_and_revoked_records_also_pass_check_7() {
    for status in [DeviceStatus::Stale, DeviceStatus::Revoked] {
        let found = record(DEVICE_RAW, status);
        assert_eq!(
            check_device_registered(&device(), Some(&found)),
            Ok(()),
            "{status:?}"
        );
    }
}

#[test]
fn missing_record_is_unknown_device() {
    assert_eq!(
        check_device_registered(&device(), None),
        Err(RejectCode::UnknownDevice)
    );
}

#[test]
fn record_of_another_device_is_unknown_device() {
    let mut other = DEVICE_RAW;
    other[15] = 0xd2;
    let found = record(other, DeviceStatus::Active);
    assert_eq!(
        check_device_registered(&device(), Some(&found)),
        Err(RejectCode::UnknownDevice)
    );
}

#[test]
fn single_flipped_bit_in_device_id_is_unknown_device() {
    for index in 0..DEVICE_RAW.len() {
        let mut other = DEVICE_RAW;
        if let Some(byte) = other.get_mut(index) {
            *byte ^= 1;
        }
        let found = record(other, DeviceStatus::Active);
        assert_eq!(
            check_device_registered(&device(), Some(&found)),
            Err(RejectCode::UnknownDevice),
            "byte {index}"
        );
    }
}

#[test]
fn another_devices_record_is_rejected_whatever_its_status() {
    let mut other = DEVICE_RAW;
    other[0] ^= 1;
    for status in [
        DeviceStatus::Active,
        DeviceStatus::Stale,
        DeviceStatus::Revoked,
    ] {
        let found = record(other, status);
        assert_eq!(
            check_device_registered(&device(), Some(&found)),
            Err(RejectCode::UnknownDevice),
            "{status:?}"
        );
    }
}
