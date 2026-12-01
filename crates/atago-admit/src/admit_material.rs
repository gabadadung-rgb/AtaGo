//! Gathers everything `admit()` reads for one inbox row (SAD 5.5, ADR-0082, ADR-0084, ADR-0099, ADR-0133).
//!
//! The readers of Step 6D-1 do the SQL; this module decides which of them to call and keeps
//! their answers apart. `None` always means "looked up and not found". `parent: None` is the one
//! exception: it means "not looked up", because the payload names no reversal parent (SAD 5.5
//! item 5). Every `Err` of a reader or port stops the gathering, so `admit()` is never called
//! with a lookup that failed (SAD 5.5 item 4).

use atago_core::actor_record::ActorRecord;
use atago_core::admit_stages_decide::ParentEvidence;
use atago_core::capability_check::{check_certificate, required_action};
use atago_core::constants::{APPROVE_ACTION, ED25519_PUBKEY_LEN};
use atago_core::ids::{ActorId, DeviceId, EventId, Hash32};
use atago_core::payload_shape::decode_payload;
use atago_core::reversal_check::extract_reversal_parent;

use crate::error::WorkerError;
use crate::inbox::InboxRow;
use crate::lookup_actor::read_actor;
use crate::lookup_cert::{read_all_certs, CertMaterial};
use crate::lookup_device::{read_device, DeviceLookup};
use crate::lookup_parent::read_parent_evidence;
use crate::owner_keys::{resolve_trusted_owner_pubs_in_tx, TrustedOwnerKeys};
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

fn payload_hints_with_action(payload: &[u8]) -> Option<(PayloadHints, String)> {
    let (root, view) = decode_payload(payload).ok()?;
    let reversal_parent = extract_reversal_parent(&root).ok().flatten();
    Some((
        PayloadHints {
            actor_id: view.actor_id,
            reversal_parent,
        },
        required_action(view.event_type).to_owned(),
    ))
}

/// Pure deterministic certificate selector for `ADR-0082` + `ADR-0099`.
///
/// Scans `owner_pubs` (`ACTIVE` then `GRACE`) and `certs` (newest first from `read_all_certs`)
/// using `atago_core::capability_check::check_certificate`. When none matches, returns the
/// primary owner key with the newest certificate so `admit()` remains sole arbiter of #11/#12.
pub fn select_cert_for_action(
    certs: &[CertMaterial],
    owner_pubs: &[[u8; ED25519_PUBKEY_LEN]],
    tenant_id: &[u8; 16],
    actor_id: &[u8; 16],
    action: &str,
    occurred_at_us: i64,
) -> Option<([u8; ED25519_PUBKEY_LEN], CertMaterial)> {
    let primary_owner = owner_pubs.first().copied()?;
    let newest_cert = certs.first()?.clone();

    for owner_pub in owner_pubs {
        for cert in certs {
            if check_certificate(
                cert.as_input(),
                owner_pub,
                tenant_id,
                actor_id,
                action,
                occurred_at_us,
            )
            .is_ok()
            {
                return Some((*owner_pub, cert.clone()));
            }
        }
    }

    Some((primary_owner, newest_cert))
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

/// Actor record and, only when the record exists, all of its certificates ordered newest first.
/// Without a record, check #6 fails before any certificate could matter.
fn read_actor_and_certs(
    tx: &mut VerifiedTx<'_>,
    actor_id: &ActorId,
) -> Result<(Option<ActorRecord>, Vec<CertMaterial>), WorkerError> {
    let Some(actor) = read_actor(tx, actor_id)? else {
        return Ok((None, Vec::new()));
    };
    let certs = read_all_certs(tx, actor_id)?;
    Ok((Some(actor), certs))
}

/// The approver named by the envelope, when it is complete. A missing record or certificate
/// gives `None`, which check #12 turns into STEP_UP_REQUIRED for a step-up type.
fn read_approver_candidates(
    tx: &mut VerifiedTx<'_>,
    approver_actor_id: Option<[u8; 16]>,
) -> Result<Option<(ActorRecord, Vec<CertMaterial>)>, WorkerError> {
    let Some(raw_id) = approver_actor_id else {
        return Ok(None);
    };
    let (record, certs) = read_actor_and_certs(tx, &ActorId::from_bytes(raw_id))?;
    let Some(actor_record) = record else {
        return Ok(None);
    };
    if certs.is_empty() {
        return Ok(None);
    }
    Ok(Some((actor_record, certs)))
}

/// Reads everything `admit()` needs for `inbox`. Read-only.
pub fn gather_material(
    tx: &mut VerifiedTx<'_>,
    inbox: &InboxRow,
    owner_keys: &dyn TrustedOwnerKeys,
) -> Result<AdmitMaterial, WorkerError> {
    let tenant_id = tx.tenant_id();
    let owner_pubs = resolve_trusted_owner_pubs_in_tx(tx, owner_keys)?;
    let Some(primary_owner_pub) = owner_pubs.first().copied() else {
        return Err(WorkerError::OwnerKeyUnavailable);
    };

    let device = read_device(tx, &DeviceId::from_bytes(inbox.device_id))?;
    let hints_with_action = payload_hints_with_action(&inbox.payload);
    let (actor, actor_certs) = match hints_with_action.as_ref() {
        Some((found, _)) => read_actor_and_certs(tx, &found.actor_id)?,
        None => (None, Vec::new()),
    };

    let mut chosen_owner_pub = primary_owner_pub;
    let mut actor_cert = None;
    let mut actor_matched_valid_cert = false;
    if let Some((found, action)) = hints_with_action.as_ref() {
        if let Some((selected_pub, selected_cert)) = select_cert_for_action(
            &actor_certs,
            &owner_pubs,
            &tenant_id,
            found.actor_id.as_bytes(),
            action,
            inbox.occurred_at_us,
        ) {
            actor_matched_valid_cert = check_certificate(
                selected_cert.as_input(),
                &selected_pub,
                &tenant_id,
                found.actor_id.as_bytes(),
                action,
                inbox.occurred_at_us,
            )
            .is_ok();
            chosen_owner_pub = selected_pub;
            actor_cert = Some(selected_cert);
        }
    }

    let approver_candidates = read_approver_candidates(tx, inbox.approver_actor_id)?;
    let approver = match approver_candidates {
        None => None,
        Some((approver_record, approver_certs)) => {
            let approver_id = approver_record.actor_id.as_bytes();
            let scoped_owner_pubs = if actor_matched_valid_cert {
                vec![chosen_owner_pub]
            } else {
                owner_pubs.clone()
            };
            match select_cert_for_action(
                &approver_certs,
                &scoped_owner_pubs,
                &tenant_id,
                approver_id,
                APPROVE_ACTION,
                inbox.occurred_at_us,
            ) {
                Some((selected_pub, selected_cert)) => {
                    if !actor_matched_valid_cert {
                        chosen_owner_pub = selected_pub;
                    }
                    Some((approver_record, selected_cert))
                }
                None => None,
            }
        }
    };

    let parent = match hints_with_action.and_then(|(found, _)| found.reversal_parent) {
        Some(parent_id) => Some(read_parent_evidence(tx, &parent_id)?),
        None => None,
    };
    Ok(AdmitMaterial {
        tenant_id,
        owner_pub: chosen_owner_pub,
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
