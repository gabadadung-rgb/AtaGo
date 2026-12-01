//! Pure tests for the database readers of Step 6D-1 (ADR-0082). No database: they cover the
//! mapping of raw column values to `admit()` inputs. The SQL itself is in `db_lookup.rs`.

use atago_admit::error::WorkerError;
use atago_admit::lookup_actor::{actor_from_columns, parse_actor_status};
use atago_admit::lookup_cert::cert_from_columns;
use atago_admit::lookup_device::{device_from_columns, parse_device_kind, parse_device_status};
use atago_admit::lookup_parent::lookup_from_exists;
use atago_core::actor_record::ActorStatus;
use atago_core::constants::MLDSA65_PUBKEY_LEN;
use atago_core::device_record::{DeviceKind, DeviceStatus};
use atago_core::ids::{ActorId, DeviceId, Hash32};
use atago_core::reversal_check::ParentLookup;

const DEVICE: [u8; 16] = [0x0D; 16];
const ACTOR: [u8; 16] = [0x0A; 16];

fn device_id() -> DeviceId {
    DeviceId::from_bytes(DEVICE)
}

// ---------- device status ----------

#[test]
fn each_device_status_text_maps_to_its_own_variant() {
    assert_eq!(parse_device_status("ACTIVE"), Ok(DeviceStatus::Active));
    assert_eq!(parse_device_status("STALE"), Ok(DeviceStatus::Stale));
    assert_eq!(parse_device_status("REVOKED"), Ok(DeviceStatus::Revoked));
}

#[test]
fn unknown_or_differently_cased_status_is_a_corrupt_value() {
    for text in ["", "active", "Active", "ACTIVE ", "DELETED"] {
        assert_eq!(
            parse_device_status(text),
            Err(WorkerError::InvalidDatabaseValue),
            "status text {text:?}"
        );
    }
}

// ---------- device row ----------

#[test]
fn a_complete_device_row_keeps_every_field() -> Result<(), WorkerError> {
    let ed = [0x11_u8; 32];
    let mldsa = vec![0x22_u8; MLDSA65_PUBKEY_LEN];
    let head = [0x33_u8; 32];
    let found = device_from_columns(
        device_id(),
        "STALE",
        &ed,
        Some(&mldsa),
        &head,
        Some(123_456),
    )?;
    assert_eq!(found.record.device_id, device_id());
    assert_eq!(found.record.status, DeviceStatus::Stale);
    assert_eq!(found.record.ed25519_pub, ed);
    assert_eq!(found.record.mldsa65_pub.to_vec(), mldsa);
    assert_eq!(found.head, Hash32::from_bytes(head));
    assert_eq!(found.last_accepted_occurred_at, Some(123_456));
    Ok(())
}

#[test]
fn a_genesis_head_of_zero_bytes_is_read_as_zero() -> Result<(), WorkerError> {
    let mldsa = vec![0x22_u8; MLDSA65_PUBKEY_LEN];
    let found = device_from_columns(
        device_id(),
        "ACTIVE",
        &[0x11; 32],
        Some(&mldsa),
        &[0; 32],
        None,
    )?;
    assert_eq!(found.head, Hash32::ZERO);
    Ok(())
}

#[test]
fn a_missing_mldsa_key_is_an_error_not_a_zero_key() {
    let result = device_from_columns(device_id(), "ACTIVE", &[0x11; 32], None, &[0; 32], None);
    assert_eq!(result, Err(WorkerError::InvalidDatabaseValue));
}

#[test]
fn wrong_lengths_in_a_device_row_are_corrupt_values() {
    let mldsa = vec![0x22_u8; MLDSA65_PUBKEY_LEN];
    let short_mldsa = vec![0x22_u8; MLDSA65_PUBKEY_LEN - 1];
    let cases = [
        device_from_columns(
            device_id(),
            "ACTIVE",
            &[0x11; 31],
            Some(&mldsa),
            &[0; 32],
            None,
        ),
        device_from_columns(
            device_id(),
            "ACTIVE",
            &[0x11; 33],
            Some(&mldsa),
            &[0; 32],
            None,
        ),
        device_from_columns(
            device_id(),
            "ACTIVE",
            &[0x11; 32],
            Some(&short_mldsa),
            &[0; 32],
            None,
        ),
        device_from_columns(
            device_id(),
            "ACTIVE",
            &[0x11; 32],
            Some(&mldsa),
            &[0; 31],
            None,
        ),
        device_from_columns(
            device_id(),
            "ACTIVE",
            &[0x11; 32],
            Some(&mldsa),
            &[0; 33],
            None,
        ),
    ];
    for case in cases {
        assert_eq!(case, Err(WorkerError::InvalidDatabaseValue));
    }
}

#[test]
fn negative_last_accepted_occurred_at_is_corrupt() {
    let mldsa = vec![0x22_u8; MLDSA65_PUBKEY_LEN];
    let result = device_from_columns(
        device_id(),
        "ACTIVE",
        &[0x11; 32],
        Some(&mldsa),
        &[0; 32],
        Some(-1),
    );
    assert_eq!(result, Err(WorkerError::InvalidDatabaseValue));
}

// ---------- actor row ----------

#[test]
fn an_actor_row_keeps_id_and_key() -> Result<(), WorkerError> {
    let record = actor_from_columns(ActorId::from_bytes(ACTOR), &[0x44; 32], "ACTIVE")?;
    assert_eq!(record.actor_id, ActorId::from_bytes(ACTOR));
    assert_eq!(record.ed25519_pub, [0x44; 32]);
    assert_eq!(record.status, ActorStatus::Active);
    Ok(())
}

#[test]
fn an_actor_key_of_the_wrong_length_is_a_corrupt_value() {
    for len in [0_usize, 31, 33] {
        let key = vec![0x44_u8; len];
        assert_eq!(
            actor_from_columns(ActorId::from_bytes(ACTOR), &key, "ACTIVE"),
            Err(WorkerError::InvalidDatabaseValue),
            "key length {len}"
        );
    }
}

// ---------- certificate row ----------

#[test]
fn certificate_material_lends_the_stored_bytes_to_admit() -> Result<(), WorkerError> {
    let material = cert_from_columns(vec![1, 2, 3], &[0x55; 64], false)?;
    let input = material.as_input();
    assert_eq!(input.bytes, &[1, 2, 3]);
    assert_eq!(input.owner_sig, &[0x55; 64]);
    assert!(!input.revoked);
    Ok(())
}

#[test]
fn empty_certificate_bytes_and_wrong_signature_length_are_corrupt_values() {
    assert_eq!(
        cert_from_columns(Vec::new(), &[0x55; 64], false),
        Err(WorkerError::InvalidDatabaseValue)
    );
    for len in [0_usize, 63, 65] {
        let sig = vec![0x55_u8; len];
        assert_eq!(
            cert_from_columns(vec![1], &sig, false),
            Err(WorkerError::InvalidDatabaseValue),
            "signature length {len}"
        );
    }
}

// ---------- parent evidence ----------

#[test]
fn parent_existence_maps_to_found_and_not_found() {
    assert_eq!(lookup_from_exists(true), ParentLookup::Found);
    assert_eq!(lookup_from_exists(false), ParentLookup::NotFound);
}

#[test]
fn actor_status_mapping_and_revoked_cert_flag() -> Result<(), WorkerError> {
    let suspended = actor_from_columns(ActorId::from_bytes(ACTOR), &[0x44; 32], "SUSPENDED")?;
    assert_eq!(suspended.status, ActorStatus::Suspended);
    let revoked = actor_from_columns(ActorId::from_bytes(ACTOR), &[0x44; 32], "REVOKED")?;
    assert_eq!(revoked.status, ActorStatus::Revoked);
    let revoked_cert = cert_from_columns(vec![1, 2, 3], &[0x55; 64], true)?;
    assert!(revoked_cert.as_input().revoked);
    Ok(())
}

#[test]
fn unknown_actor_status_is_a_corrupt_value() {
    for raw in ["", "active", "DELETED", "PENDING"] {
        assert_eq!(
            parse_actor_status(raw),
            Err(WorkerError::InvalidDatabaseValue)
        );
        assert_eq!(
            actor_from_columns(ActorId::from_bytes(ACTOR), &[0x44; 32], raw),
            Err(WorkerError::InvalidDatabaseValue)
        );
    }
}

// ---------- device kind ----------

#[test]
fn each_device_kind_text_maps_to_its_own_variant() {
    assert_eq!(DeviceKind::default(), DeviceKind::OfflineVault);
    assert_eq!(DeviceKind::OfflineVault.as_str(), "OFFLINE_VAULT");
    assert_eq!(
        DeviceKind::WebVirtualTerminal.as_str(),
        "WEB_VIRTUAL_TERMINAL"
    );
    assert_eq!(
        parse_device_kind("OFFLINE_VAULT"),
        Ok(DeviceKind::OfflineVault)
    );
    assert_eq!(
        parse_device_kind("WEB_VIRTUAL_TERMINAL"),
        Ok(DeviceKind::WebVirtualTerminal)
    );
}

#[test]
fn unknown_or_differently_cased_device_kind_is_a_corrupt_value() {
    for text in [
        "",
        "offline_vault",
        "web_virtual_terminal",
        "OFFLINE_VAULT ",
        "VIRTUAL_TERMINAL",
    ] {
        assert_eq!(
            parse_device_kind(text),
            Err(WorkerError::InvalidDatabaseValue),
            "device_kind text {text:?}"
        );
    }
}
