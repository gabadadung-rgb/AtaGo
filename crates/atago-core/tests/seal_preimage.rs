//! Process seal preimage (SAD 4.4, ADR-0075). Vektor Emas 006 pins the bytes.

mod vector_seal_006;

use atago_core::constants::{ADMIT_SEAL_PREFIX, SEAL_PREIMAGE_FIXED_LEN, UUID_LEN};
use atago_core::decision::{Decision, RejectCode};
use atago_core::ids::{DeviceId, EventId, Hash32};
use atago_core::seal::seal_preimage;
use vector_seal_006::{SealVector, VECTORS};

const TENANT: [u8; UUID_LEN] = [0x11; UUID_LEN];
const DEVICE: [u8; UUID_LEN] = [0x22; UUID_LEN];
const EVENT: [u8; UUID_LEN] = [0x33; UUID_LEN];
const PREV: [u8; 32] = [0x44; 32];
const HASH: [u8; 32] = [0x55; 32];

fn unhex(text: &str) -> Vec<u8> {
    hex::decode(text).unwrap_or_default()
}

fn fixed<const N: usize>(text: &str) -> [u8; N] {
    let bytes = unhex(text);
    assert_eq!(bytes.len(), N, "a vector field has the wrong length");
    let mut out = [0u8; N];
    out.copy_from_slice(&bytes);
    out
}

fn decision_of(label: &str) -> Option<Decision> {
    match label {
        "ADMIT_LEDGER" => Some(Decision::AdmitLedger),
        "PENDING_CAUSAL" => Some(Decision::PendingCausal),
        "QUARANTINE" => Some(Decision::Quarantine),
        _ => None,
    }
}

fn build_vector(vector: &SealVector) -> Option<Vec<u8>> {
    seal_preimage(
        decision_of(vector.decision)?,
        &fixed::<UUID_LEN>(vector.tenant_id_hex),
        &DeviceId::from_bytes(fixed::<UUID_LEN>(vector.device_id_hex)),
        &EventId::from_bytes(fixed::<UUID_LEN>(vector.event_id_hex)),
        &Hash32::from_bytes(fixed::<32>(vector.prev_event_hash_hex)),
        &Hash32::from_bytes(fixed::<32>(vector.event_hash_hex)),
    )
}

fn build(decision: Decision, tenant: [u8; UUID_LEN], device: [u8; UUID_LEN]) -> Option<Vec<u8>> {
    seal_preimage(
        decision,
        &tenant,
        &DeviceId::from_bytes(device),
        &EventId::from_bytes(EVENT),
        &Hash32::from_bytes(PREV),
        &Hash32::from_bytes(HASH),
    )
}

#[test]
fn matches_every_golden_vector() {
    for vector in &VECTORS {
        assert_eq!(
            build_vector(vector),
            Some(unhex(vector.expected_hex)),
            "{}",
            vector.name
        );
    }
}

#[test]
fn vector_decisions_are_the_seal_labels_of_decision() {
    for vector in &VECTORS {
        let label = decision_of(vector.decision).and_then(Decision::seal_label);
        assert_eq!(label, Some(vector.decision), "{}", vector.name);
    }
}

#[test]
fn length_is_the_fixed_part_plus_the_label() {
    for vector in &VECTORS {
        let length = build_vector(vector).map(|bytes| bytes.len());
        assert_eq!(
            length,
            Some(SEAL_PREIMAGE_FIXED_LEN + vector.decision.len()),
            "{}",
            vector.name
        );
    }
}

#[test]
fn starts_with_the_frozen_prefix() {
    for vector in &VECTORS {
        let starts = build_vector(vector).map(|bytes| bytes.starts_with(ADMIT_SEAL_PREFIX));
        assert_eq!(starts, Some(true), "{}", vector.name);
    }
}

#[test]
fn reject_is_never_sealed() {
    for code in RejectCode::ALL {
        assert_eq!(build(Decision::Reject(code), TENANT, DEVICE), None);
    }
}

#[test]
fn every_input_changes_the_preimage() {
    let base = build(Decision::AdmitLedger, TENANT, DEVICE);
    assert!(base.is_some());
    let other_tenant = build(Decision::AdmitLedger, [0x12; UUID_LEN], DEVICE);
    let other_device = build(Decision::AdmitLedger, TENANT, [0x23; UUID_LEN]);
    let other_decision = build(Decision::Quarantine, TENANT, DEVICE);
    assert_ne!(base, other_tenant);
    assert_ne!(base, other_device);
    assert_ne!(base, other_decision);
    assert_ne!(other_tenant, other_device);
}

#[test]
fn the_two_hashes_are_not_interchangeable() {
    let forward = seal_preimage(
        Decision::AdmitLedger,
        &TENANT,
        &DeviceId::from_bytes(DEVICE),
        &EventId::from_bytes(EVENT),
        &Hash32::from_bytes(PREV),
        &Hash32::from_bytes(HASH),
    );
    let swapped = seal_preimage(
        Decision::AdmitLedger,
        &TENANT,
        &DeviceId::from_bytes(DEVICE),
        &EventId::from_bytes(EVENT),
        &Hash32::from_bytes(HASH),
        &Hash32::from_bytes(PREV),
    );
    assert!(forward.is_some());
    assert_ne!(forward, swapped);
}
