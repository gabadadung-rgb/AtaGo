//! Public admit(): all stages through one function (ADR-0026 item 5, ADR-0031).
//! Base: the Vektor Emas 004 "void" event. Each case changes one thing from the base.
#![cfg(feature = "foundation-ed25519")]

mod vector_004;

use atago_core::actor_record::{ActorRecord, ActorStatus};
use atago_core::admit::{admit, AdmitInput};
use atago_core::admit_stages::{DeviceStageInput, ShapeInput};
use atago_core::admit_stages_authorize::{ApproverMaterial, AuthorizeInput, CertificateInput};
use atago_core::admit_stages_decide::DecideInput;
use atago_core::clock_drift_check::{AdmissionMode, OfflinePolicy};
use atago_core::constants::{ED25519_SIG_LEN, HASH_LEN, MLDSA65_SIG_LEN, UUID_LEN};
use atago_core::decision::{Decision, RejectCode};
use atago_core::device_record::{DeviceRecord, DeviceStatus};
use atago_core::envelope::RawEnvelope;
use atago_core::ids::{ActorId, DeviceId, Hash32};
use atago_core::type_registry::{StepUpPolicy, TypeRegistry};
use vector_004::*;

type Boxed = Box<dyn std::error::Error>;

fn hex_array<const N: usize>(text: &str) -> Result<[u8; N], Boxed> {
    Ok(<[u8; N]>::try_from(hex::decode(text)?.as_slice())?)
}

/// Every byte the event needs, owned, so a case can change one field before the run.
struct Owned {
    device_id: [u8; UUID_LEN],
    event_id: [u8; UUID_LEN],
    prev: [u8; HASH_LEN],
    sig_device: [u8; ED25519_SIG_LEN],
    sig_actor: [u8; ED25519_SIG_LEN],
    sig_approver: [u8; ED25519_SIG_LEN],
    approver_id: [u8; UUID_LEN],
    payload: Vec<u8>,
    mldsa: Vec<u8>,
    tenant: [u8; UUID_LEN],
    owner: [u8; 32],
    actor_cert: Vec<u8>,
    actor_cert_sig: [u8; ED25519_SIG_LEN],
    approver_cert: Vec<u8>,
    approver_cert_sig: [u8; ED25519_SIG_LEN],
    device_pub: [u8; 32],
    actor_pub: [u8; 32],
    approver_pub: [u8; 32],
    registry: TypeRegistry,
}

fn owned() -> Result<Owned, Boxed> {
    let mut registry = TypeRegistry::new();
    registry
        .register_with_policy("void", &[1], StepUpPolicy::Required)
        .map_err(|_| "registry")?;
    Ok(Owned {
        device_id: hex_array(DEVICE_ID_HEX)?,
        event_id: hex_array(EVENT_ID_HEX)?,
        prev: hex_array(DEVICE_PREV_HASH_HEX)?,
        sig_device: hex_array(SIG_DEVICE_HEX)?,
        sig_actor: hex_array(SIG_ACTOR_HEX)?,
        sig_approver: hex_array(SIG_APPROVER_HEX)?,
        approver_id: hex_array(APPROVER_ID_HEX)?,
        payload: hex::decode(PAYLOAD_HEX)?,
        mldsa: vec![0u8; MLDSA65_SIG_LEN],
        tenant: hex_array(TENANT_ID_HEX)?,
        owner: hex_array(OWNER_PUB_HEX)?,
        actor_cert: hex::decode(ACTOR_CERT_HEX)?,
        actor_cert_sig: hex_array(ACTOR_CERT_SIG_HEX)?,
        approver_cert: hex::decode(APPROVER_CERT_HEX)?,
        approver_cert_sig: hex_array(APPROVER_CERT_SIG_HEX)?,
        device_pub: hex_array(DEVICE_PUB_HEX)?,
        actor_pub: hex_array(ACTOR_PUB_HEX)?,
        approver_pub: hex_array(APPROVER_PUB_HEX)?,
        registry,
    })
}

/// What a case may change besides the bytes in `Owned`.
#[derive(Clone, Copy)]
struct Knobs {
    status: DeviceStatus,
    known_device: bool,
    has_actor_cert: bool,
}

const BASE: Knobs = Knobs {
    status: DeviceStatus::Active,
    known_device: true,
    has_actor_cert: true,
};

fn run(o: &Owned, knobs: Knobs) -> Decision {
    let device = DeviceRecord {
        mldsa65_pub: [0u8; atago_core::constants::MLDSA65_PUBKEY_LEN],
        device_id: DeviceId::from_bytes(o.device_id),
        status: knobs.status,
        ed25519_pub: o.device_pub,
    };
    let actor = ActorRecord {
        actor_id: ActorId::from_bytes(actor_id_bytes(o)),
        ed25519_pub: o.actor_pub,
        status: ActorStatus::Active,
    };
    let approver = ActorRecord {
        actor_id: ActorId::from_bytes(o.approver_id),
        ed25519_pub: o.approver_pub,
        status: ActorStatus::Active,
    };
    let head = Hash32::from_bytes(o.prev);
    let input = AdmitInput {
        profile: atago_core::admit_profile::AdmitProfile::Foundation,
        shape: ShapeInput {
            envelope: RawEnvelope {
                event_id: &o.event_id,
                device_id: &o.device_id,
                device_prev_hash: &o.prev,
                sig_ed25519: &o.sig_device,
                sig_mldsa65: &o.mldsa,
                sig_actor_ed25519: &o.sig_actor,
                sig_approver_ed25519: Some(&o.sig_approver),
                approver_actor_id: Some(&o.approver_id),
            },
            payload: &o.payload,
            occurred_at_micros: OCCURRED_AT_US,
            registry: &o.registry,
        },
        device: DeviceStageInput {
            device_record: knobs.known_device.then_some(&device),
            actor_record: Some(&actor),
            device_head: &head,
        },
        authorize: AuthorizeInput {
            tenant_id: &o.tenant,
            owner_pub: &o.owner,
            clock_now_micros: OCCURRED_AT_US,
            offline_policy: OfflinePolicy::default(),
            admission_mode: AdmissionMode::Initial {
                prev_device_occurred_at: None,
            },
            actor_cert: knobs.has_actor_cert.then_some(CertificateInput {
                bytes: &o.actor_cert,
                owner_sig: &o.actor_cert_sig,
                revoked: false,
            }),
            approver: Some(ApproverMaterial {
                record: &approver,
                cert: CertificateInput {
                    bytes: &o.approver_cert,
                    owner_sig: &o.approver_cert_sig,
                    revoked: false,
                },
            }),
        },
        decide: DecideInput {
            parent_evidence: None,
        },
    };
    admit(&input)
}

fn actor_id_bytes(o: &Owned) -> [u8; UUID_LEN] {
    // The actor id is the 16-byte value of body.actor_id in the signed payload (SAD 4.1).
    let mut id = [0u8; UUID_LEN];
    let start = 17;
    if let Some(slice) = o.payload.get(start..start + UUID_LEN) {
        id.copy_from_slice(slice);
    }
    id
}

fn flip_payload_bit(o: &mut Owned, index: usize) {
    if let Some(byte) = o.payload.get_mut(index) {
        *byte ^= 1;
    }
}

#[test]
fn the_base_event_is_admitted() -> Result<(), Boxed> {
    assert_eq!(run(&owned()?, BASE), Decision::AdmitLedger);
    Ok(())
}

#[test]
fn a_stale_device_is_quarantined() -> Result<(), Boxed> {
    let knobs = Knobs {
        status: DeviceStatus::Stale,
        ..BASE
    };
    assert_eq!(run(&owned()?, knobs), Decision::Quarantine);
    Ok(())
}

#[test]
fn an_unknown_device_is_rejected() -> Result<(), Boxed> {
    let knobs = Knobs {
        known_device: false,
        ..BASE
    };
    assert_eq!(
        run(&owned()?, knobs),
        Decision::Reject(RejectCode::UnknownDevice)
    );
    Ok(())
}

#[test]
fn a_missing_actor_certificate_is_forbidden() -> Result<(), Boxed> {
    let knobs = Knobs {
        has_actor_cert: false,
        ..BASE
    };
    assert_eq!(
        run(&owned()?, knobs),
        Decision::Reject(RejectCode::ForbiddenCapability)
    );
    Ok(())
}

#[test]
fn one_flipped_payload_bit_is_a_bad_device_signature() -> Result<(), Boxed> {
    let mut o = owned()?;
    flip_payload_bit(&mut o, 20);
    assert_eq!(run(&o, BASE), Decision::Reject(RejectCode::BadDeviceSig));
    Ok(())
}

#[test]
fn a_revoked_device_with_broken_crypto_is_rejected_not_quarantined() -> Result<(), Boxed> {
    let mut o = owned()?;
    flip_payload_bit(&mut o, 20);
    let knobs = Knobs {
        status: DeviceStatus::Revoked,
        ..BASE
    };
    assert_eq!(run(&o, knobs), Decision::Reject(RejectCode::BadDeviceSig));
    Ok(())
}
