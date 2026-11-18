//! admit() assembly stages (SAD section 5; ADR-0026, ADR-0027, ADR-0028).
//!
//! Each stage runs a block of checks in SAD order and stops at the first failure. There is no
//! partial `admit()`: a function that returned `ADMIT_LEDGER` before every check exists would
//! admit unchecked events. A later stage takes the proof value of the earlier one, so running
//! stages out of order does not compile.
//!
//! The proof values carry the event itself, typed once after check #1. A later stage reads the
//! event from the proof and never from a second input, so a proof cannot be paired with the
//! fields of another event.

use crate::actor_record::ActorRecord;
use crate::actor_sig_check::check_actor_signature;
use crate::admit_profile::AdmitProfile;
use crate::cbor::CborValue;
use crate::constants::{ED25519_SIG_LEN, MLDSA65_SIG_LEN};
use crate::decision::RejectCode;
use crate::device_chain_check::check_device_chain;
use crate::device_known_check::check_device_registered;
use crate::device_mldsa_sig_check::check_device_mldsa_signature;
use crate::device_record::DeviceRecord;
use crate::device_sig_check::check_device_signature;
use crate::envelope::{check_fixed_lengths, RawEnvelope};
use crate::ids::{ActorId, DeviceId, EventId, Hash32};
use crate::payload_shape::{decode_payload, PayloadView};
use crate::type_registry::{check_known_type, TypeRegistry};

/// Input of the shape stage: what checks #1, #2 and #3 need.
#[derive(Debug, Clone, Copy)]
pub struct ShapeInput<'a> {
    pub envelope: RawEnvelope<'a>,
    pub payload: &'a [u8],
    /// Signed with the event (SAD 4.2). Not checked here: a negative value is check #9.
    pub occurred_at_micros: i64,
    pub registry: &'a TypeRegistry,
}

/// Envelope fields converted to typed values. Built only after check #1 passed, so every
/// conversion succeeds. A failure is mapped to MALFORMED and is unreachable in practice.
#[derive(Debug)]
struct TypedEnvelope {
    event_id: EventId,
    device_id: DeviceId,
    device_prev_hash: Hash32,
    sig_ed25519: [u8; ED25519_SIG_LEN],
    sig_mldsa65: [u8; MLDSA65_SIG_LEN],
    sig_actor_ed25519: [u8; ED25519_SIG_LEN],
    sig_approver_ed25519: Option<[u8; ED25519_SIG_LEN]>,
    approver_actor_id: Option<ActorId>,
}

fn signature_array(bytes: &[u8]) -> Result<[u8; ED25519_SIG_LEN], RejectCode> {
    <[u8; ED25519_SIG_LEN]>::try_from(bytes).map_err(|_| RejectCode::Malformed)
}

fn mldsa_signature_array(bytes: &[u8]) -> Result<[u8; MLDSA65_SIG_LEN], RejectCode> {
    <[u8; MLDSA65_SIG_LEN]>::try_from(bytes).map_err(|_| RejectCode::Malformed)
}

impl TypedEnvelope {
    fn parse(envelope: &RawEnvelope<'_>) -> Result<Self, RejectCode> {
        let malformed = |_| RejectCode::Malformed;
        Ok(Self {
            event_id: EventId::try_from_slice(envelope.event_id).map_err(malformed)?,
            device_id: DeviceId::try_from_slice(envelope.device_id).map_err(malformed)?,
            device_prev_hash: Hash32::try_from_slice(envelope.device_prev_hash)
                .map_err(malformed)?,
            sig_ed25519: signature_array(envelope.sig_ed25519)?,
            sig_mldsa65: mldsa_signature_array(envelope.sig_mldsa65)?,
            sig_actor_ed25519: signature_array(envelope.sig_actor_ed25519)?,
            sig_approver_ed25519: envelope
                .sig_approver_ed25519
                .map(signature_array)
                .transpose()?,
            approver_actor_id: envelope
                .approver_actor_id
                .map(ActorId::try_from_slice)
                .transpose()
                .map_err(malformed)?,
        })
    }
}

/// Proof that checks #1 to #3 passed. Only `check_shape` can build it. It keeps the payload
/// bytes, the decoded payload tree (so #10 and #13 do not decode again) and the typed envelope
/// fields (so #7, #4, #6, #8, #11 and #12 do not convert again).
#[derive(Debug)]
pub struct Shaped<'a> {
    root: CborValue<'a>,
    view: PayloadView<'a>,
    payload: &'a [u8],
    occurred_at_micros: i64,
    registry: &'a TypeRegistry,
    fields: TypedEnvelope,
}

impl<'a> Shaped<'a> {
    /// The registry used by check #3. Check #12 reads it from here, so #3 and #12 cannot
    /// use two different registries (ADR-0030).
    pub fn registry(&self) -> &'a TypeRegistry {
        self.registry
    }

    pub fn root(&self) -> &CborValue<'a> {
        &self.root
    }

    pub fn view(&self) -> &PayloadView<'a> {
        &self.view
    }

    pub fn payload(&self) -> &'a [u8] {
        self.payload
    }

    pub fn occurred_at_micros(&self) -> i64 {
        self.occurred_at_micros
    }

    pub fn event_id(&self) -> &EventId {
        &self.fields.event_id
    }

    pub fn device_id(&self) -> &DeviceId {
        &self.fields.device_id
    }

    pub fn device_prev_hash(&self) -> &Hash32 {
        &self.fields.device_prev_hash
    }

    pub fn sig_ed25519(&self) -> &[u8; ED25519_SIG_LEN] {
        &self.fields.sig_ed25519
    }

    pub fn sig_mldsa65(&self) -> &[u8; MLDSA65_SIG_LEN] {
        &self.fields.sig_mldsa65
    }

    pub fn sig_actor_ed25519(&self) -> &[u8; ED25519_SIG_LEN] {
        &self.fields.sig_actor_ed25519
    }

    /// Present only for step-up events (SAD 4.5). Read from the envelope, never from `body`.
    pub fn sig_approver_ed25519(&self) -> Option<&[u8; ED25519_SIG_LEN]> {
        self.fields.sig_approver_ed25519.as_ref()
    }

    /// Present only for step-up events (SAD 4.5). Read from the envelope, never from `body`.
    pub fn approver_actor_id(&self) -> Option<&ActorId> {
        self.fields.approver_actor_id.as_ref()
    }
}

/// Checks #1 (fixed lengths), #2 (deterministic CBOR and required keys) and #3 (known type),
/// in that order. The first failure wins.
pub fn check_shape<'a>(input: &ShapeInput<'a>) -> Result<Shaped<'a>, RejectCode> {
    check_fixed_lengths(&input.envelope)?;
    let (root, view) = decode_payload(input.payload)?;
    check_known_type(&view, input.registry)?;
    let fields = TypedEnvelope::parse(&input.envelope)?;
    Ok(Shaped {
        root,
        view,
        payload: input.payload,
        occurred_at_micros: input.occurred_at_micros,
        registry: input.registry,
        fields,
    })
}

/// What checks #7, #4, #6 and #8 need besides the event. The caller supplies the device record,
/// the actor record and the device head (SAD section 5 inputs); `admit()` computes none of
/// them. The signed time comes from `Shaped`, not from here.
#[derive(Debug, Clone, Copy)]
pub struct DeviceStageInput<'a> {
    pub device_record: Option<&'a DeviceRecord>,
    pub actor_record: Option<&'a ActorRecord>,
    pub device_head: &'a Hash32,
}

/// Proof that #7, #4, #6 and #8 passed. Only `check_device_stage` can build it. It borrows the
/// `Shaped` proof of the same event, so the next stage reads the event and the registry
/// record from one place.
#[derive(Debug)]
pub struct Authenticated<'s, 'a> {
    shaped: &'s Shaped<'a>,
    device_record: &'a DeviceRecord,
    actor_record: &'a ActorRecord,
}

impl<'s, 'a> Authenticated<'s, 'a> {
    pub fn shaped(&self) -> &'s Shaped<'a> {
        self.shaped
    }

    pub fn device_record(&self) -> &'a DeviceRecord {
        self.device_record
    }

    pub fn actor_record(&self) -> &'a ActorRecord {
        self.actor_record
    }
}

/// The actor record must exist and belong to the `actor_id` of the payload. Otherwise no
/// registered key can have signed for that actor: fail closed as `BAD_ACTOR_SIG` (ADR-0029).
fn resolve_actor<'a>(
    shaped: &Shaped<'_>,
    record: Option<&'a ActorRecord>,
) -> Result<&'a ActorRecord, RejectCode> {
    match record {
        Some(found) if found.actor_id == shaped.view().actor_id => Ok(found),
        _ => Err(RejectCode::BadActorSig),
    }
}

/// Check #5. Skipped only by a profile that does not verify ML-DSA-65 (`Foundation`).
fn check_device_mldsa(
    shaped: &Shaped<'_>,
    device: &DeviceRecord,
    profile: AdmitProfile,
) -> Result<(), RejectCode> {
    if !profile.verifies_mldsa65() {
        return Ok(());
    }
    check_device_mldsa_signature(
        &device.mldsa65_pub,
        shaped.device_id(),
        shaped.event_id(),
        shaped.device_prev_hash(),
        shaped.occurred_at_micros(),
        shaped.payload(),
        shaped.sig_mldsa65(),
    )
}

/// Checks #7, #4, #5, #6 and #8 in ADR-0027 order. Runs after `check_shape`. The first failure
/// wins. A REVOKED or STALE device with valid crypto passes: its status is check #14.
/// Check #5 (ML-DSA-65) runs between #4 and #6 when the profile verifies it (ADR-0036).
pub fn check_device_stage<'s, 'a>(
    shaped: &'s Shaped<'a>,
    input: &DeviceStageInput<'a>,
    profile: AdmitProfile,
) -> Result<Authenticated<'s, 'a>, RejectCode> {
    check_device_registered(shaped.device_id(), input.device_record)?;
    let device = input.device_record.ok_or(RejectCode::UnknownDevice)?;
    check_device_signature(
        &device.ed25519_pub,
        shaped.device_id(),
        shaped.event_id(),
        shaped.device_prev_hash(),
        shaped.occurred_at_micros(),
        shaped.payload(),
        shaped.sig_ed25519(),
    )?;
    check_device_mldsa(shaped, device, profile)?;
    let actor = resolve_actor(shaped, input.actor_record)?;
    check_actor_signature(
        &actor.ed25519_pub,
        shaped.device_id(),
        shaped.event_id(),
        shaped.device_prev_hash(),
        shaped.occurred_at_micros(),
        shaped.payload(),
        shaped.sig_actor_ed25519(),
    )?;
    check_device_chain(shaped.device_prev_hash(), input.device_head)?;
    Ok(Authenticated {
        shaped,
        device_record: device,
        actor_record: actor,
    })
}
