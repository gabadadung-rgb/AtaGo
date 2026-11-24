//! Gathers everything `admit()` reads for one inbox row (SAD 5.5, ADR-0084).
//!
//! The readers of Step 6D-1 do the SQL; this module decides which of them to call and keeps
//! their answers apart. `None` always means "looked up and not found". `parent: None` is the one
//! exception: it means "not looked up", because the payload names no reversal parent (SAD 5.5
//! item 5). Every `Err` of a reader or port stops the gathering, so `admit()` is never called
//! with a lookup that failed (SAD 5.5 item 4).
// TODO(spec): the production source of the owner public key is not decided (SAD 14). A tenant
// without a key stays unprocessed and is claimed again once its claim is stale, with no bound or
// alarm, as with the ML-DSA NULL case of ADR-0082 (ADR-0084 D1).

use atago_core::actor_record::ActorRecord;
use atago_core::admit_stages_decide::ParentEvidence;
use atago_core::ids::{ActorId, DeviceId, EventId, Hash32};
use atago_core::payload_shape::decode_payload;
use atago_core::reversal_check::extract_reversal_parent;

use crate::error::WorkerError;
use crate::inbox::InboxRow;
use crate::lookup_actor::read_actor;
use crate::lookup_cert::{read_latest_cert, CertMaterial};
use crate::lookup_device::{read_device, DeviceLookup};
use crate::lookup_parent::read_parent_evidence;
use crate::owner_keys::TrustedOwnerKeys;
use crate::session::VerifiedTx;

/// What the worker needs from the payload before `admit()` runs, to know what to look up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PayloadHints {
    pub actor_id: ActorId,
    /// `None` when the payload is no reversal, or when `reversal_of` is not 16 bytes. In the
    /// second case `admit()` decides (MALFORMED), not this function.
    pub reversal_parent: Option<EventId>,
}

/// Early read of the payload through the functions of `atago-core`; no rule is copied here.
///
/// `None` means `admit()` will reject the event as MALFORMED at check #2, before any lookup
/// result could matter (ADR-0084 D3).
pub fn payload_hints(payload: &[u8]) -> Option<PayloadHints> {
    let (root, view) = decode_payload(payload).ok()?;
    let reversal_parent = extract_reversal_parent(&root).ok().flatten();
    Some(PayloadHints {
        actor_id: view.actor_id,
        reversal_parent,
    })
}

/// The lookups for one event, owned so `admit()` can borrow them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmitMaterial {
    /// From the verified transaction, never from the payload or the inbox (SAD 5.5 item 2).
    pub tenant_id: [u8; 16],
    pub owner_pub: [u8; 32],
    pub device: Option<DeviceLookup>,
    pub actor: Option<ActorRecord>,
    pub actor_cert: Option<CertMaterial>,
    /// `Some` only when the envelope names an approver and both its record and its certificate
    /// were found.
    pub approver: Option<(ActorRecord, CertMaterial)>,
    /// `None` only when no parent was looked up.
    pub parent: Option<ParentEvidence>,
}

/// Actor record and, only when the record exists, its latest certificate. Without a record,
/// check #6 fails before the certificate could matter.
fn read_actor_and_cert(
    tx: &mut VerifiedTx<'_>,
    actor_id: &ActorId,
) -> Result<(Option<ActorRecord>, Option<CertMaterial>), WorkerError> {
    let Some(actor) = read_actor(tx, actor_id)? else {
        return Ok((None, None));
    };
    let cert = read_latest_cert(tx, actor_id)?;
    Ok((Some(actor), cert))
}

/// The approver named by the envelope, when it is complete. A missing record or certificate
/// gives `None`, which check #12 turns into STEP_UP_REQUIRED for a step-up type.
fn read_approver(
    tx: &mut VerifiedTx<'_>,
    approver_actor_id: Option<[u8; 16]>,
) -> Result<Option<(ActorRecord, CertMaterial)>, WorkerError> {
    let Some(raw_id) = approver_actor_id else {
        return Ok(None);
    };
    let (record, cert) = read_actor_and_cert(tx, &ActorId::from_bytes(raw_id))?;
    Ok(record.zip(cert))
}

/// Reads everything `admit()` needs for `inbox`. Read-only.
pub fn gather_material(
    tx: &mut VerifiedTx<'_>,
    inbox: &InboxRow,
    owner_keys: &dyn TrustedOwnerKeys,
) -> Result<AdmitMaterial, WorkerError> {
    let tenant_id = tx.tenant_id();
    let owner_pub = owner_keys
        .owner_pub(&tenant_id)?
        .ok_or(WorkerError::OwnerKeyUnavailable)?;
    let device = read_device(tx, &DeviceId::from_bytes(inbox.device_id))?;
    let hints = payload_hints(&inbox.payload);
    let (actor, actor_cert) = match hints.as_ref() {
        Some(found) => read_actor_and_cert(tx, &found.actor_id)?,
        None => (None, None),
    };
    let approver = read_approver(tx, inbox.approver_actor_id)?;
    let parent = match hints.and_then(|found| found.reversal_parent) {
        Some(parent_id) => Some(read_parent_evidence(tx, &parent_id)?),
        None => None,
    };
    Ok(AdmitMaterial {
        tenant_id,
        owner_pub,
        device,
        actor,
        actor_cert,
        approver,
        parent,
    })
}

/// Rule K1 (ADR-0078): a pending event passed check #8 when it was parked, and the stored device
/// head has moved past it since (ADR-0083). Reprocessing must therefore give `admit()` the
/// event's own `device_prev_hash` as the head, or #8 would reject a sound event for good.
/// Only call this for an event listed in `pending_causal_events`.
pub fn for_pending_reprocess(mut material: AdmitMaterial, inbox: &InboxRow) -> AdmitMaterial {
    if let Some(found) = material.device.as_mut() {
        found.head = Hash32::from_bytes(inbox.prev_hash);
    }
    material
}
