//! admit() decide stage: check #14, then #13, then ADMIT_LEDGER (ADR-0027, ADR-0031).
//! Base: the Vektor Emas 004 "void" event through the shape, device and authorize stages.
//! Reversal cases need a signed payload with `reversal_of`; they come with the fixture script.
#![cfg(feature = "foundation-ed25519")]

mod vector_004;

use atago_core::actor_record::{ActorRecord, ActorStatus};
use atago_core::admit_stages::{check_device_stage, check_shape, DeviceStageInput, ShapeInput};
use atago_core::admit_stages_authorize::{
    check_authorize_stage, ApproverMaterial, AuthorizeInput, CertificateInput,
};
use atago_core::admit_stages_decide::{check_decide_stage, DecideInput, ParentEvidence};
use atago_core::clock_drift_check::{AdmissionMode, OfflinePolicy};
use atago_core::constants::{ED25519_SIG_LEN, HASH_LEN, MLDSA65_SIG_LEN, UUID_LEN};
use atago_core::decision::Decision;
use atago_core::device_record::{DeviceRecord, DeviceStatus};
use atago_core::envelope::RawEnvelope;
use atago_core::ids::{ActorId, DeviceId, EventId, Hash32};
use atago_core::reversal_check::ParentLookup;
use atago_core::type_registry::{StepUpPolicy, TypeRegistry};
use vector_004::*;

type Boxed = Box<dyn std::error::Error>;

fn hex_array<const N: usize>(text: &str) -> Result<[u8; N], Boxed> {
    Ok(<[u8; N]>::try_from(hex::decode(text)?.as_slice())?)
}

fn actor(id_hex: &str, pub_hex: &str) -> Result<ActorRecord, Boxed> {
    Ok(ActorRecord {
        actor_id: ActorId::from_bytes(hex_array(id_hex)?),
        ed25519_pub: hex_array(pub_hex)?,
        status: ActorStatus::Active,
    })
}

/// Runs the four stages on the base event with the given device status and parent evidence.
fn decide(status: DeviceStatus, evidence: Option<&ParentEvidence>) -> Result<Decision, Boxed> {
    let device_id: [u8; UUID_LEN] = hex_array(DEVICE_ID_HEX)?;
    let event_id: [u8; UUID_LEN] = hex_array(EVENT_ID_HEX)?;
    let prev: [u8; HASH_LEN] = hex_array(DEVICE_PREV_HASH_HEX)?;
    let sig_device: [u8; ED25519_SIG_LEN] = hex_array(SIG_DEVICE_HEX)?;
    let sig_actor: [u8; ED25519_SIG_LEN] = hex_array(SIG_ACTOR_HEX)?;
    let sig_approver: [u8; ED25519_SIG_LEN] = hex_array(SIG_APPROVER_HEX)?;
    let approver_id: [u8; UUID_LEN] = hex_array(APPROVER_ID_HEX)?;
    let payload = hex::decode(PAYLOAD_HEX)?;
    let mldsa = vec![0u8; MLDSA65_SIG_LEN];
    let mut registry = TypeRegistry::new();
    registry
        .register_with_policy("void", &[1], StepUpPolicy::Required)
        .map_err(|_| "registry")?;
    let envelope = RawEnvelope {
        event_id: &event_id,
        device_id: &device_id,
        device_prev_hash: &prev,
        sig_ed25519: &sig_device,
        sig_mldsa65: &mldsa,
        sig_actor_ed25519: &sig_actor,
        sig_approver_ed25519: Some(&sig_approver),
        approver_actor_id: Some(&approver_id),
    };
    let shape_input = ShapeInput {
        envelope,
        payload: &payload,
        occurred_at_micros: OCCURRED_AT_US,
        registry: &registry,
    };
    let shaped = check_shape(&shape_input).map_err(|c| format!("shape {c:?}"))?;
    let device = DeviceRecord {
        mldsa65_pub: [0u8; atago_core::constants::MLDSA65_PUBKEY_LEN],
        device_id: DeviceId::from_bytes(device_id),
        status,
        ed25519_pub: hex_array(DEVICE_PUB_HEX)?,
    };
    let actor_rec = actor(ACTOR_ID_HEX, ACTOR_PUB_HEX)?;
    let head = Hash32::from_bytes(prev);
    let device_input = DeviceStageInput {
        device_record: Some(&device),
        actor_record: Some(&actor_rec),
        device_head: &head,
    };
    let authenticated = check_device_stage(
        &shaped,
        &device_input,
        atago_core::admit_profile::AdmitProfile::Foundation,
    )
    .map_err(|c| format!("device {c:?}"))?;
    let tenant: [u8; UUID_LEN] = hex_array(TENANT_ID_HEX)?;
    let owner: [u8; 32] = hex_array(OWNER_PUB_HEX)?;
    let actor_cert = hex::decode(ACTOR_CERT_HEX)?;
    let actor_sig: [u8; ED25519_SIG_LEN] = hex_array(ACTOR_CERT_SIG_HEX)?;
    let approver_cert = hex::decode(APPROVER_CERT_HEX)?;
    let approver_cert_sig: [u8; ED25519_SIG_LEN] = hex_array(APPROVER_CERT_SIG_HEX)?;
    let approver_rec = actor(APPROVER_ID_HEX, APPROVER_PUB_HEX)?;
    let input = AuthorizeInput {
        tenant_id: &tenant,
        owner_pub: &owner,
        clock_now_micros: OCCURRED_AT_US,
        offline_policy: OfflinePolicy::default(),
        admission_mode: AdmissionMode::Initial {
            prev_device_occurred_at: None,
        },
        actor_cert: Some(CertificateInput {
            bytes: &actor_cert,
            owner_sig: &actor_sig,
            revoked: false,
        }),
        approver: Some(ApproverMaterial {
            record: &approver_rec,
            cert: CertificateInput {
                bytes: &approver_cert,
                owner_sig: &approver_cert_sig,
                revoked: false,
            },
        }),
    };
    let authorized =
        check_authorize_stage(authenticated, &input).map_err(|c| format!("authorize {c:?}"))?;
    Ok(check_decide_stage(
        authorized,
        &DecideInput {
            parent_evidence: evidence,
        },
    ))
}

fn evidence(lookup: ParentLookup) -> Result<ParentEvidence, Boxed> {
    Ok(ParentEvidence {
        parent: EventId::from_bytes(hex_array("019a11010000700080000000000000f1")?),
        lookup,
    })
}

#[test]
fn an_active_device_with_a_non_reversal_event_is_admitted() -> Result<(), Boxed> {
    assert_eq!(decide(DeviceStatus::Active, None)?, Decision::AdmitLedger);
    Ok(())
}

#[test]
fn a_stale_device_is_quarantined() -> Result<(), Boxed> {
    assert_eq!(decide(DeviceStatus::Stale, None)?, Decision::Quarantine);
    Ok(())
}

#[test]
fn a_revoked_device_with_valid_crypto_is_quarantined() -> Result<(), Boxed> {
    assert_eq!(decide(DeviceStatus::Revoked, None)?, Decision::Quarantine);
    Ok(())
}

#[test]
fn parent_evidence_is_ignored_for_a_non_reversal_event() -> Result<(), Boxed> {
    for lookup in [ParentLookup::Found, ParentLookup::NotFound] {
        let given = evidence(lookup)?;
        assert_eq!(
            decide(DeviceStatus::Active, Some(&given))?,
            Decision::AdmitLedger
        );
    }
    Ok(())
}

#[test]
fn quarantine_wins_over_parent_evidence() -> Result<(), Boxed> {
    let given = evidence(ParentLookup::NotFound)?;
    assert_eq!(
        decide(DeviceStatus::Revoked, Some(&given))?,
        Decision::Quarantine
    );
    Ok(())
}
