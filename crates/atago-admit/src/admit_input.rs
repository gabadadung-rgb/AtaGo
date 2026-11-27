//! Builds the `AdmitInput` of `admit()` from an inbox row and its material (SAD 5, 5.5, 5.4,
//! ADR-0084). Pure: no SQL, no clock (the time comes in `AdmitContext`), no rule.
//!
//! Every value is borrowed from the row or the material, so the input cannot carry a field of
//! another event. The profile is always `Production`: the worker never runs `Foundation`
//! (SAD 5.4).

use atago_core::admit::AdmitInput;
use atago_core::admit_profile::AdmitProfile;
use atago_core::admit_stages::{DeviceStageInput, ShapeInput};
use atago_core::admit_stages_authorize::{ApproverMaterial, AuthorizeInput};
use atago_core::admit_stages_decide::DecideInput;
use atago_core::clock_drift_check::{AdmissionMode, OfflinePolicy};
use atago_core::envelope::RawEnvelope;
use atago_core::ids::Hash32;
use atago_core::type_registry::TypeRegistry;

use crate::admit_material::AdmitMaterial;
use crate::inbox::InboxRow;

/// Device head given to `admit()` when the device is not registered. Check #7 rejects an
/// unknown device before any later check reads the head, so the value is never used (SAD 4.6).
static UNREAD_DEVICE_HEAD: Hash32 = Hash32::ZERO;

/// What the caller supplies besides the row and the lookups.
// TODO(spec): the production source of the type registry is open: no type is registered yet
// (SAD 12, the first module comes after Step 7). `clock_now_micros` must come from server time
// only (SAD 5).
#[derive(Debug, Clone, Copy)]
pub struct AdmitContext<'a> {
    pub registry: &'a TypeRegistry,
    pub clock_now_micros: i64,
}

/// Envelope fields of the row. `prev_hash` is the device chain position (`device_prev_hash`).
fn raw_envelope(inbox: &InboxRow) -> RawEnvelope<'_> {
    RawEnvelope {
        event_id: &inbox.event_id,
        device_id: &inbox.device_id,
        device_prev_hash: &inbox.prev_hash,
        sig_ed25519: &inbox.sig_ed25519,
        sig_mldsa65: &inbox.sig_mldsa65,
        sig_actor_ed25519: &inbox.sig_actor_ed25519,
        sig_approver_ed25519: inbox
            .sig_approver_ed25519
            .as_ref()
            .map(|sig| sig.as_slice()),
        approver_actor_id: inbox.approver_actor_id.as_ref().map(|id| id.as_slice()),
    }
}

fn shape_input<'a>(inbox: &'a InboxRow, registry: &'a TypeRegistry) -> ShapeInput<'a> {
    ShapeInput {
        envelope: raw_envelope(inbox),
        payload: &inbox.payload,
        occurred_at_micros: inbox.occurred_at_us,
        registry,
    }
}

fn device_input(material: &AdmitMaterial) -> DeviceStageInput<'_> {
    DeviceStageInput {
        device_record: material.device.as_ref().map(|found| &found.record),
        actor_record: material.actor.as_ref(),
        device_head: material
            .device
            .as_ref()
            .map_or(&UNREAD_DEVICE_HEAD, |found| &found.head),
    }
}

fn authorize_input(material: &AdmitMaterial, clock_now_micros: i64) -> AuthorizeInput<'_> {
    AuthorizeInput {
        tenant_id: &material.tenant_id,
        owner_pub: &material.owner_pub,
        clock_now_micros,
        offline_policy: OfflinePolicy::default(),
        admission_mode: AdmissionMode::Initial {
            prev_device_occurred_at: None,
        },
        actor_cert: material.actor_cert.as_ref().map(|cert| cert.as_input()),
        approver: material
            .approver
            .as_ref()
            .map(|(record, cert)| ApproverMaterial {
                record,
                cert: cert.as_input(),
            }),
    }
}

/// Assembles the input of `admit()` for one event. Never fails: a malformed row is `admit()`'s
/// to reject, not the worker's to refuse.
pub fn build_admit_input<'a>(
    inbox: &'a InboxRow,
    material: &'a AdmitMaterial,
    ctx: &AdmitContext<'a>,
) -> AdmitInput<'a> {
    AdmitInput {
        profile: AdmitProfile::Production,
        shape: shape_input(inbox, ctx.registry),
        device: device_input(material),
        authorize: authorize_input(material, ctx.clock_now_micros),
        decide: DecideInput {
            parent_evidence: material.parent.as_ref(),
        },
    }
}
