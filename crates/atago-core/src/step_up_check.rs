//! admit() check #12, step-up approver (SAD 4.5, 4.8, 5.2, section 5 row 12; ADR-0007, ADR-0023).
//!
//! A type registered as risky needs a second signature. The approver signs UTF-8
//! `ATAGO_APPROVE_V1:` || device preimage, and holds a certificate granting `approve`.
//! The approver id comes from the envelope, never from `body` (ADR-0011). Pure function.
//! Every failure is STEP_UP_REQUIRED (ADR-0023 item 5).

use crate::capability_check::check_certificate;
use crate::constants::{
    APPROVE_ACTION, APPROVE_SIGNATURE_PREFIX, ED25519_PUBKEY_LEN, ED25519_SIG_LEN, UUID_LEN,
};
use crate::decision::RejectCode;
use crate::ids::{DeviceId, EventId, Hash32};
use crate::payload_shape::PayloadView;
use crate::preimage::device_preimage;
use crate::signature::verify_ed25519;
use crate::type_registry::TypeRegistry;

const REQUIRED: RejectCode = RejectCode::StepUpRequired;

/// Event facts shared by the whole check. `tenant_id` comes from the session (ADR-0021 item 2).
#[derive(Debug, Clone, Copy)]
pub struct StepUpContext<'a> {
    pub owner_pub: &'a [u8; ED25519_PUBKEY_LEN],
    pub tenant_id: &'a [u8; UUID_LEN],
    pub device_id: &'a DeviceId,
    pub event_id: &'a EventId,
    pub device_prev_hash: &'a Hash32,
    pub occurred_at_micros: i64,
    pub payload: &'a [u8],
}

/// Approver material from the envelope (SAD 4.5) plus the resolved key and certificate.
#[derive(Debug, Clone, Copy)]
pub struct ApproverInput<'a> {
    pub approver_actor_id: &'a [u8; UUID_LEN],
    pub public_key: &'a [u8; ED25519_PUBKEY_LEN],
    pub cert_bytes: &'a [u8],
    pub cert_sig: &'a [u8; ED25519_SIG_LEN],
    pub signature: &'a [u8; ED25519_SIG_LEN],
}

fn check_approver_certificate(
    context: &StepUpContext<'_>,
    input: &ApproverInput<'_>,
) -> Result<(), RejectCode> {
    check_certificate(
        input.cert_bytes,
        input.cert_sig,
        context.owner_pub,
        context.tenant_id,
        input.approver_actor_id,
        APPROVE_ACTION,
        context.occurred_at_micros,
    )
    .map_err(|_| REQUIRED)
}

/// Strict Ed25519 over prefix || device preimage (ADR-0007 item 1, ADR-0008).
fn check_approver_signature(
    context: &StepUpContext<'_>,
    input: &ApproverInput<'_>,
) -> Result<(), RejectCode> {
    let preimage = device_preimage(
        context.device_id,
        context.event_id,
        context.device_prev_hash,
        context.occurred_at_micros,
        context.payload,
    );
    let message = [APPROVE_SIGNATURE_PREFIX, preimage.as_slice()].concat();
    verify_ed25519(input.public_key, &message, input.signature).map_err(|_| REQUIRED)
}

/// admit() check #12. Call after checks #1 to #11 have passed.
// TODO(spec): a non-risky type that carries approver fields is ignored (ADR-0023).
pub fn check_step_up(
    registry: &TypeRegistry,
    view: &PayloadView<'_>,
    context: &StepUpContext<'_>,
    approver: Option<&ApproverInput<'_>>,
) -> Result<(), RejectCode> {
    if !registry.requires_step_up(view.event_type) {
        return Ok(());
    }
    let input = approver.ok_or(REQUIRED)?;
    if input.approver_actor_id == view.actor_id.as_bytes() {
        return Err(REQUIRED);
    }
    check_approver_certificate(context, input)?;
    check_approver_signature(context, input)
}
