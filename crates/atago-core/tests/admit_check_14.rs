//! admit() check #14, device standing (SAD section 5 row 14, 8.1, section 9; ADR-0025).
//! ACTIVE is the accepted control, STALE and REVOKED are the quarantined cases, so an
//! always-quarantine or always-clear stub fails. The result must not depend on the device id.

use atago_core::constants::ED25519_PUBKEY_LEN;
use atago_core::device_record::{DeviceRecord, DeviceStatus};
use atago_core::device_status_check::{check_device_status, DeviceStanding};
use atago_core::ids::DeviceId;

const fn device_raw(last: u8) -> [u8; 16] {
    [
        0x01, 0x9a, 0x11, 0x01, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        last,
    ]
}

fn record(last: u8, status: DeviceStatus) -> DeviceRecord {
    DeviceRecord {
        mldsa65_pub: [0u8; atago_core::constants::MLDSA65_PUBKEY_LEN],
        device_id: DeviceId::from_bytes(device_raw(last)),
        status,
        ed25519_pub: [0u8; ED25519_PUBKEY_LEN],
    }
}

#[test]
fn an_active_device_is_clear() {
    assert_eq!(
        check_device_status(&record(0xd1, DeviceStatus::Active)),
        DeviceStanding::Clear
    );
}

#[test]
fn a_stale_device_is_quarantined() {
    assert_eq!(
        check_device_status(&record(0xd1, DeviceStatus::Stale)),
        DeviceStanding::Quarantine
    );
}

#[test]
fn a_revoked_device_is_quarantined() {
    assert_eq!(
        check_device_status(&record(0xd1, DeviceStatus::Revoked)),
        DeviceStanding::Quarantine
    );
}

#[test]
fn the_result_does_not_depend_on_the_device_id() {
    for status in [
        DeviceStatus::Active,
        DeviceStatus::Stale,
        DeviceStatus::Revoked,
    ] {
        let first = check_device_status(&record(0x00, status));
        for last in [0x01, 0x7f, 0x80, 0xd1, 0xff] {
            assert_eq!(
                check_device_status(&record(last, status)),
                first,
                "{status:?} with id ending {last:#04x}"
            );
        }
    }
}

#[test]
fn both_outcomes_occur_in_the_table() {
    let outcomes: Vec<DeviceStanding> = [
        DeviceStatus::Active,
        DeviceStatus::Stale,
        DeviceStatus::Revoked,
    ]
    .into_iter()
    .map(|status| check_device_status(&record(0xd1, status)))
    .collect();
    assert!(outcomes.contains(&DeviceStanding::Clear));
    assert!(outcomes.contains(&DeviceStanding::Quarantine));
}
