//! Reversal through the public admit(): check #13 and its order against #14 (ADR-0024, ADR-0027,
//! ADR-0031). Fixtures come from `hitung_vektor_tahap_d.py`. Sale events with the sale
//! certificate of Vektor Emas 003; devices and actors use the public RFC 8032 test keys.
#![cfg(feature = "foundation-ed25519")]

mod common;
mod vector_004;
mod vector_tahap_d;

use atago_core::actor_record::{ActorRecord, ActorStatus};
use atago_core::admit::{admit, AdmitInput};
use atago_core::admit_stages::{DeviceStageInput, ShapeInput};
use atago_core::admit_stages_authorize::{AuthorizeInput, CertificateInput};
use atago_core::admit_stages_decide::{DecideInput, ParentEvidence};
use atago_core::clock_drift_check::{AdmissionMode, OfflinePolicy};
use atago_core::constants::{
    ED25519_PUBKEY_LEN, ED25519_SIG_LEN, HASH_LEN, MLDSA65_SIG_LEN, UUID_LEN,
};
use atago_core::decision::{Decision, RejectCode};
use atago_core::device_record::{DeviceRecord, DeviceStatus};
use atago_core::envelope::RawEnvelope;
use atago_core::ids::{ActorId, DeviceId, EventId, Hash32};
use atago_core::reversal_check::ParentLookup;
use atago_core::type_registry::TypeRegistry;
use vector_tahap_d::{CASES, DEVICE_ID_HEX, OCCURRED_AT_US, PARENT_ID_HEX};

type Boxed = Box<dyn std::error::Error>;

fn hex_array<const N: usize>(text: &str) -> Result<[u8; N], Boxed> {
    Ok(<[u8; N]>::try_from(hex::decode(text)?.as_slice())?)
}

fn evidence_for(id_hex: &str, lookup: ParentLookup) -> Result<ParentEvidence, Boxed> {
    Ok(ParentEvidence {
        parent: EventId::from_bytes(hex_array(id_hex)?),
        lookup,
    })
}

/// Runs one fixture case through admit() with the given device status and parent evidence.
fn run(
    name: &str,
    status: DeviceStatus,
    evidence: Option<&ParentEvidence>,
) -> Result<Decision, Boxed> {
    let case = CASES.iter().find(|c| c.0 == name).ok_or("unknown case")?;
    let event_id: [u8; UUID_LEN] = hex_array(case.1)?;
    let payload = hex::decode(case.2)?;
    let sig_device: [u8; ED25519_SIG_LEN] = hex_array(case.3)?;
    let sig_actor: [u8; ED25519_SIG_LEN] = hex_array(case.4)?;
    let device_id: [u8; UUID_LEN] = hex_array(DEVICE_ID_HEX)?;
    let prev = [0u8; HASH_LEN];
    let mldsa = vec![0u8; MLDSA65_SIG_LEN];
    let mut registry = TypeRegistry::new();
    registry.register("sale", &[1]).map_err(|_| "registry")?;
    let device = DeviceRecord {
        mldsa65_pub: [0u8; atago_core::constants::MLDSA65_PUBKEY_LEN],
        device_id: DeviceId::from_bytes(device_id),
        status,
        ed25519_pub: hex_array(vector_004::DEVICE_PUB_HEX)?,
    };
    let actor = ActorRecord {
        actor_id: ActorId::from_bytes(hex_array(vector_004::ACTOR_ID_HEX)?),
        ed25519_pub: hex_array(vector_004::ACTOR_PUB_HEX)?,
        status: ActorStatus::Active,
    };
    let head = Hash32::from_bytes(prev);
    let tenant: [u8; UUID_LEN] = hex_array(common::TENANT_ID_HEX)?;
    let owner: [u8; ED25519_PUBKEY_LEN] = hex_array(common::OWNER_PUB_HEX)?;
    let cert = hex::decode(common::CERT_HEX)?;
    let cert_sig: [u8; ED25519_SIG_LEN] = hex_array(common::SIG_HEX)?;
    let input = AdmitInput {
        profile: atago_core::admit_profile::AdmitProfile::Foundation,
        shape: ShapeInput {
            envelope: RawEnvelope {
                event_id: &event_id,
                device_id: &device_id,
                device_prev_hash: &prev,
                sig_ed25519: &sig_device,
                sig_mldsa65: &mldsa,
                sig_actor_ed25519: &sig_actor,
                sig_approver_ed25519: None,
                approver_actor_id: None,
            },
            payload: &payload,
            occurred_at_micros: OCCURRED_AT_US,
            registry: &registry,
        },
        device: DeviceStageInput {
            device_record: Some(&device),
            actor_record: Some(&actor),
            device_head: &head,
        },
        authorize: AuthorizeInput {
            tenant_id: &tenant,
            owner_pub: &owner,
            clock_now_micros: OCCURRED_AT_US,
            offline_policy: OfflinePolicy::default(),
            admission_mode: AdmissionMode::Initial {
                prev_device_occurred_at: None,
            },
            actor_cert: Some(CertificateInput {
                bytes: &cert,
                owner_sig: &cert_sig,
                revoked: false,
            }),
            approver: None,
        },
        decide: DecideInput {
            parent_evidence: evidence,
        },
    };
    Ok(admit(&input))
}

const ACTIVE: DeviceStatus = DeviceStatus::Active;

#[test]
fn a_reversal_without_evidence_is_pending() -> Result<(), Boxed> {
    assert_eq!(
        run("reversal_valid", ACTIVE, None)?,
        Decision::PendingCausal
    );
    Ok(())
}

#[test]
fn a_reversal_is_pending_then_admitted_when_the_parent_appears() -> Result<(), Boxed> {
    let missing = evidence_for(PARENT_ID_HEX, ParentLookup::NotFound)?;
    let found = evidence_for(PARENT_ID_HEX, ParentLookup::Found)?;
    assert_eq!(
        run("reversal_valid", ACTIVE, Some(&missing))?,
        Decision::PendingCausal
    );
    assert_eq!(
        run("reversal_valid", ACTIVE, Some(&found))?,
        Decision::AdmitLedger
    );
    Ok(())
}

#[test]
fn evidence_for_another_parent_does_not_admit() -> Result<(), Boxed> {
    let other = evidence_for("019a11010000700080000000000000ff", ParentLookup::Found)?;
    assert_eq!(
        run("reversal_valid", ACTIVE, Some(&other))?,
        Decision::PendingCausal
    );
    Ok(())
}

#[test]
fn a_malformed_reversal_of_is_rejected_for_an_active_device() -> Result<(), Boxed> {
    for name in ["reversal_of_text", "reversal_of_15_bytes"] {
        let found = evidence_for(PARENT_ID_HEX, ParentLookup::Found)?;
        assert_eq!(
            run(name, ACTIVE, Some(&found))?,
            Decision::Reject(RejectCode::Malformed),
            "case: {name}"
        );
    }
    Ok(())
}

#[test]
fn a_self_reversal_with_parent_evidence_is_still_malformed() -> Result<(), Boxed> {
    // The self check runs before the parent lookup (ADR-0041 item 3), so parent evidence
    // cannot change the result. This test pins that order.
    let found = evidence_for(PARENT_ID_HEX, ParentLookup::Found)?;
    assert_eq!(
        run("reversal_of_self", ACTIVE, Some(&found))?,
        Decision::Reject(RejectCode::Malformed)
    );
    Ok(())
}

#[test]
fn quarantine_wins_over_a_missing_parent_and_over_a_malformed_reversal_of() -> Result<(), Boxed> {
    for status in [DeviceStatus::Stale, DeviceStatus::Revoked] {
        for name in ["reversal_valid", "reversal_of_text", "reversal_of_self"] {
            assert_eq!(
                run(name, status, None)?,
                Decision::Quarantine,
                "case: {name}"
            );
        }
    }
    Ok(())
}

#[test]
fn a_reversal_of_its_own_event_id_is_malformed() -> Result<(), Boxed> {
    // ADR-0041 item 3: `Shaped` now carries `event_id`, so the self-reversal is caught
    // after check #14 and before check #13. This replaces ADR-0024 item 5 (pending forever).
    assert_eq!(
        run("reversal_of_self", ACTIVE, None)?,
        Decision::Reject(RejectCode::Malformed)
    );
    Ok(())
}
