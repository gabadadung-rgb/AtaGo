//! ADR-0117 Red->Green tests for `actors.status` and `capability_cert_revocations` in `admit()`.
#![cfg(feature = "foundation-ed25519")]

mod vector_004;

use atago_core::actor_record::{ActorRecord, ActorStatus};
use atago_core::admit::{admit, AdmitInput};
use atago_core::admit_profile::AdmitProfile;
use atago_core::admit_stages::{DeviceStageInput, ShapeInput};
use atago_core::admit_stages_authorize::{ApproverMaterial, AuthorizeInput, CertificateInput};
use atago_core::admit_stages_decide::DecideInput;
use atago_core::clock_drift_check::{AdmissionMode, OfflinePolicy};
use atago_core::constants::{
    ED25519_SIG_LEN, HASH_LEN, MLDSA65_PUBKEY_LEN, MLDSA65_SIG_LEN, UUID_LEN,
};
use atago_core::decision::{Decision, RejectCode};
use atago_core::device_record::{DeviceRecord, DeviceStatus};
use atago_core::envelope::RawEnvelope;
use atago_core::ids::{ActorId, DeviceId, Hash32};
use atago_core::type_registry::{StepUpPolicy, TypeRegistry};
use vector_004::*;

type Boxed = Box<dyn std::error::Error>;

const ACTOR_ID_START: usize = 17;
const FLIP_MASK: u8 = 0xff;

fn hex_array<const N: usize>(text: &str) -> Result<[u8; N], Boxed> {
    Ok(<[u8; N]>::try_from(hex::decode(text)?.as_slice())?)
}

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
}

fn owned() -> Result<Owned, Boxed> {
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
    })
}

fn actor_id_bytes(o: &Owned) -> [u8; UUID_LEN] {
    let mut id = [0u8; UUID_LEN];
    if let Some(slice) = o.payload.get(ACTOR_ID_START..ACTOR_ID_START + UUID_LEN) {
        id.copy_from_slice(slice);
    }
    id
}

#[derive(Clone, Copy)]
struct Knobs {
    device_status: DeviceStatus,
    actor_status: ActorStatus,
    approver_status: ActorStatus,
    actor_cert_revoked: bool,
    approver_cert_revoked: bool,
    require_step_up: bool,
    bad_device_sig: bool,
    bad_actor_sig: bool,
}

const BASE: Knobs = Knobs {
    device_status: DeviceStatus::Active,
    actor_status: ActorStatus::Active,
    approver_status: ActorStatus::Active,
    actor_cert_revoked: false,
    approver_cert_revoked: false,
    require_step_up: true,
    bad_device_sig: false,
    bad_actor_sig: false,
};

fn build_registry(require_step_up: bool) -> Result<TypeRegistry, Boxed> {
    let mut registry = TypeRegistry::new();
    let policy = if require_step_up {
        StepUpPolicy::Required
    } else {
        StepUpPolicy::NotRequired
    };
    registry
        .register_with_policy("void", &[1], policy)
        .map_err(|_| "registry")?;
    Ok(registry)
}

fn run(o: &Owned, knobs: Knobs) -> Result<Decision, Boxed> {
    let registry = build_registry(knobs.require_step_up)?;
    let device = DeviceRecord {
        mldsa65_pub: [0u8; MLDSA65_PUBKEY_LEN],
        device_id: DeviceId::from_bytes(o.device_id),
        status: knobs.device_status,
        ed25519_pub: o.device_pub,
    };
    let actor = ActorRecord {
        actor_id: ActorId::from_bytes(actor_id_bytes(o)),
        ed25519_pub: o.actor_pub,
        status: knobs.actor_status,
    };
    let approver = ActorRecord {
        actor_id: ActorId::from_bytes(o.approver_id),
        ed25519_pub: o.approver_pub,
        status: knobs.approver_status,
    };
    let mut sig_device = o.sig_device;
    if knobs.bad_device_sig {
        if let Some(first) = sig_device.get_mut(0) {
            *first ^= FLIP_MASK;
        }
    }
    let mut sig_actor = o.sig_actor;
    if knobs.bad_actor_sig {
        if let Some(first) = sig_actor.get_mut(0) {
            *first ^= FLIP_MASK;
        }
    }
    let head = Hash32::from_bytes(o.prev);
    let input = AdmitInput {
        profile: AdmitProfile::Foundation,
        shape: ShapeInput {
            envelope: RawEnvelope {
                event_id: &o.event_id,
                device_id: &o.device_id,
                device_prev_hash: &o.prev,
                sig_ed25519: &sig_device,
                sig_mldsa65: &o.mldsa,
                sig_actor_ed25519: &sig_actor,
                sig_approver_ed25519: Some(&o.sig_approver),
                approver_actor_id: Some(&o.approver_id),
            },
            payload: &o.payload,
            occurred_at_micros: OCCURRED_AT_US,
            registry: &registry,
        },
        device: DeviceStageInput {
            device_record: Some(&device),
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
            actor_cert: Some(CertificateInput {
                bytes: &o.actor_cert,
                owner_sig: &o.actor_cert_sig,
                revoked: knobs.actor_cert_revoked,
            }),
            approver: Some(ApproverMaterial {
                record: &approver,
                cert: CertificateInput {
                    bytes: &o.approver_cert,
                    owner_sig: &o.approver_cert_sig,
                    revoked: knobs.approver_cert_revoked,
                },
            }),
        },
        decide: DecideInput {
            parent_evidence: None,
        },
    };
    Ok(admit(&input))
}

#[test]
fn active_actors_and_non_revoked_certs_are_admitted() -> Result<(), Boxed> {
    let o = owned()?;
    assert_eq!(run(&o, BASE)?, Decision::AdmitLedger);
    Ok(())
}

#[test]
fn suspended_and_revoked_actors_are_rejected_at_check_11() -> Result<(), Boxed> {
    let o = owned()?;
    for status in [ActorStatus::Suspended, ActorStatus::Revoked] {
        let decision = run(
            &o,
            Knobs {
                actor_status: status,
                ..BASE
            },
        )?;
        assert_eq!(decision, Decision::Reject(RejectCode::ForbiddenCapability));
    }
    Ok(())
}

#[test]
fn actor_status_rejection_follows_device_and_actor_signatures_before_quarantine(
) -> Result<(), Boxed> {
    let o = owned()?;
    for status in [ActorStatus::Suspended, ActorStatus::Revoked] {
        assert_eq!(
            run(
                &o,
                Knobs {
                    actor_status: status,
                    bad_device_sig: true,
                    ..BASE
                }
            )?,
            Decision::Reject(RejectCode::BadDeviceSig)
        );
        assert_eq!(
            run(
                &o,
                Knobs {
                    actor_status: status,
                    bad_actor_sig: true,
                    ..BASE
                }
            )?,
            Decision::Reject(RejectCode::BadActorSig)
        );
        for dev_status in [DeviceStatus::Revoked, DeviceStatus::Stale] {
            assert_eq!(
                run(
                    &o,
                    Knobs {
                        actor_status: status,
                        device_status: dev_status,
                        ..BASE
                    }
                )?,
                Decision::Reject(RejectCode::ForbiddenCapability)
            );
        }
    }
    Ok(())
}

#[test]
fn suspended_and_revoked_approver_rejected_at_check_12() -> Result<(), Boxed> {
    let o = owned()?;
    for status in [ActorStatus::Suspended, ActorStatus::Revoked] {
        assert_eq!(
            run(
                &o,
                Knobs {
                    approver_status: status,
                    ..BASE
                }
            )?,
            Decision::Reject(RejectCode::StepUpRequired)
        );
    }
    Ok(())
}

#[test]
fn non_step_up_event_ignores_suspended_approver_and_revoked_approver_cert() -> Result<(), Boxed> {
    let o = owned()?;
    assert_eq!(
        run(
            &o,
            Knobs {
                approver_status: ActorStatus::Revoked,
                approver_cert_revoked: true,
                require_step_up: false,
                ..BASE
            }
        )?,
        Decision::AdmitLedger
    );
    Ok(())
}

#[test]
fn revoked_actor_cert_is_rejected_at_check_11_before_quarantine_and_after_sigs() -> Result<(), Boxed>
{
    let o = owned()?;
    assert_eq!(
        run(
            &o,
            Knobs {
                actor_cert_revoked: true,
                ..BASE
            }
        )?,
        Decision::Reject(RejectCode::ForbiddenCapability)
    );
    assert_eq!(
        run(
            &o,
            Knobs {
                actor_cert_revoked: true,
                device_status: DeviceStatus::Revoked,
                ..BASE
            }
        )?,
        Decision::Reject(RejectCode::ForbiddenCapability)
    );
    assert_eq!(
        run(
            &o,
            Knobs {
                actor_cert_revoked: true,
                bad_actor_sig: true,
                ..BASE
            }
        )?,
        Decision::Reject(RejectCode::BadActorSig)
    );
    Ok(())
}

#[test]
fn revoked_approver_cert_is_rejected_at_check_12() -> Result<(), Boxed> {
    let o = owned()?;
    assert_eq!(
        run(
            &o,
            Knobs {
                approver_cert_revoked: true,
                ..BASE
            }
        )?,
        Decision::Reject(RejectCode::StepUpRequired)
    );
    Ok(())
}
