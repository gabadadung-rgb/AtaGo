//! 3-phase `GATEWAY_SETTLER` bridge orchestrator for `ppob_settled` (RFC 12B-4 §5; ADR-0170 §15).
//!
//! Signs `ppob_settled` via `VirtualTerminalSigner` strictly outside any PostgreSQL transaction,
//! enforces non-empty `serial_or_token` -> non-nil `sn_hash`, and enqueues into `atago.sync_inbox`.

use atago_core::constants::{HASH_LEN, UUID_LEN};
use atago_core::device_head::next_device_head;
use atago_core::ids::{DeviceId, EventId, Hash32};
use atago_core::ppob_common::compute_ppob_sn_hash;
use atago_core::ppob_settled::{encode_ppob_settled, PpobSettled};
use atago_core::preimage::device_preimage;

use crate::api_error::ServerError;
use crate::digital_payment_wire::{
    DELIVERY_STATUS_ALREADY_PROCESSED, DELIVERY_STATUS_APPLIED, DELIVERY_STATUS_HELD,
    DELIVERY_STATUS_NOOP,
};
use crate::lane_b_protocol::generate_csprng_uuid_v4;
use crate::lane_b_session::AuthDbConnector;
use crate::payment_gateway_types::WebhookSourceKind;
use crate::ppob_biller_error::PpobBillerError;
use crate::ppob_biller_types::{require_valid_serial_or_token, PpobBillerStatus};
use crate::ppob_db_reconcile::{
    commit_ppob_settler_event, evaluate_ppob_biller_delivery, CommitPpobSettlerEventInput,
    EvaluatePpobDeliveryInput, PpobDeliveryEvaluation, PpobDeliverySummary, PpobSettlerSigningPlan,
};
use crate::ppob_wire::PpobWebhookAckReply;
use crate::vt_signer::{VirtualTerminalSigner, VtSigningRequest};

const MAX_SETTLER_COMMIT_RETRIES: usize = 3;

/// Inputs shared by PPOB Webhook, Active Pull, and synchronous execute reconciliation paths.
pub struct ReconcilePpobDeliveryInput<'a> {
    pub tenant_id: [u8; UUID_LEN],
    pub intent_id: [u8; UUID_LEN],
    pub biller_provider_code: &'a str,
    pub delivery_key: &'a str,
    pub payload_sha256: [u8; HASH_LEN],
    pub source_kind: WebhookSourceKind,
    pub reported_status: PpobBillerStatus,
    pub observed_at_us: i64,
    pub biller_cost_minor: Option<u64>,
    pub serial_or_token: Option<&'a str>,
}

struct SignedPpobSettlerEnvelope {
    event_id: [u8; UUID_LEN],
    payload: Vec<u8>,
    sig_ed25519: [u8; 64],
    sig_mldsa65: Vec<u8>,
    sig_actor_ed25519: [u8; 64],
    new_queued_head_hash: [u8; HASH_LEN],
}

/// Evaluates and reconciles a verified PPOB webhook or Active Pull report via `GATEWAY_SETTLER`.
pub fn reconcile_ppob_delivery(
    auth: &dyn AuthDbConnector,
    settler_signer: Option<&dyn VirtualTerminalSigner>,
    input: &ReconcilePpobDeliveryInput<'_>,
) -> Result<PpobWebhookAckReply, ServerError> {
    if input.reported_status == PpobBillerStatus::Success {
        require_valid_serial_or_token(input.serial_or_token).map_err(ServerError::PpobBiller)?;
    }
    let eval_in = EvaluatePpobDeliveryInput {
        tenant_id: input.tenant_id,
        intent_id: input.intent_id,
        biller_provider_code: input.biller_provider_code,
        delivery_key: input.delivery_key,
        payload_sha256: input.payload_sha256,
        source_kind: input.source_kind,
        reported_status: input.reported_status,
        observed_at_us: input.observed_at_us,
        biller_cost_minor: input.biller_cost_minor,
        serial_or_token: input.serial_or_token,
    };
    for attempt in 0..MAX_SETTLER_COMMIT_RETRIES {
        match evaluate_ppob_biller_delivery(auth, &eval_in)? {
            PpobDeliveryEvaluation::AlreadyProcessed(s) => {
                return Ok(summary_to_ack(DELIVERY_STATUS_ALREADY_PROCESSED, s));
            }
            PpobDeliveryEvaluation::Noop(s) => {
                return Ok(summary_to_ack(DELIVERY_STATUS_NOOP, s));
            }
            PpobDeliveryEvaluation::StatusUpdated(s) => {
                return Ok(summary_to_ack(DELIVERY_STATUS_APPLIED, s));
            }
            PpobDeliveryEvaluation::Held(s) => {
                return Ok(summary_to_ack(DELIVERY_STATUS_HELD, s));
            }
            PpobDeliveryEvaluation::ReadyToSettle(plan) => {
                let signer = settler_signer.ok_or(ServerError::GatewaySettlerSignerUnavailable)?;
                let cost = input.biller_cost_minor.ok_or(ServerError::PpobBiller(
                    PpobBillerError::InvalidField {
                        field: "biller_cost_minor",
                    },
                ))?;
                let sn = require_valid_serial_or_token(input.serial_or_token)
                    .map_err(ServerError::PpobBiller)?;
                let signed =
                    build_and_sign_ppob_settled(signer, &plan, cost, sn, input.delivery_key)?;
                match commit_signed_ppob_settled(auth, input, &plan, &signed) {
                    Ok(reply) => return Ok(reply),
                    Err(ServerError::Conflict) if attempt + 1 < MAX_SETTLER_COMMIT_RETRIES => {
                        continue;
                    }
                    Err(err) => return Err(err),
                }
            }
        }
    }
    Err(ServerError::Conflict)
}

fn summary_to_ack(delivery_status: &str, s: PpobDeliverySummary) -> PpobWebhookAckReply {
    PpobWebhookAckReply {
        delivery_status: delivery_status.to_owned(),
        biller_status: s.biller_status,
        settled_event_id: s.settled_event_id,
        needs_review: s.needs_review,
        hold_reason: s.hold_reason,
        server_now_micros: s.server_now_us,
    }
}

fn build_and_sign_ppob_settled(
    signer: &dyn VirtualTerminalSigner,
    plan: &PpobSettlerSigningPlan,
    biller_cost_minor: u64,
    serial_or_token: &str,
    biller_ref: &str,
) -> Result<SignedPpobSettlerEnvelope, ServerError> {
    let sn_hash = compute_ppob_sn_hash(&plan.tenant_id, &plan.intent_id, serial_or_token)
        .map_err(|_| ServerError::PpobBiller(PpobBillerError::MissingSerialOrToken))?;
    let spec = PpobSettled {
        location_id: plan.location_id,
        intent_id: plan.intent_id,
        sale_event_id: plan.sale_event_id,
        product_code: plan.product_code.clone(),
        biller_cost_minor,
        sn_hash,
        biller_ref: biller_ref.to_owned(),
    };
    let debit_entry_id = generate_csprng_uuid_v4()?;
    let credit_entry_id = generate_csprng_uuid_v4()?;
    let event_id = generate_csprng_uuid_v4()?;
    let payload = encode_ppob_settled(
        plan.settler_actor_id,
        &spec,
        debit_entry_id,
        credit_entry_id,
    )
    .map_err(|_| ServerError::DomainRuleRejected)?;
    let dev_preimage = device_preimage(
        &DeviceId::from_bytes(plan.settler_device_id),
        &EventId::from_bytes(event_id),
        &Hash32::from_bytes(plan.device_prev_hash),
        plan.server_now_us,
        &payload,
    );
    let sigs = signer.sign_vt_envelope(&VtSigningRequest {
        tenant_id: plan.tenant_id,
        device_id: plan.settler_device_id,
        actor_id: plan.settler_actor_id,
        approver_actor_id: None,
        device_preimage: &dev_preimage,
        approve_preimage: None,
    })?;
    let new_head = next_device_head(&dev_preimage).map_err(|_| ServerError::InternalServerError)?;
    Ok(SignedPpobSettlerEnvelope {
        event_id,
        payload,
        sig_ed25519: sigs.sig_ed25519,
        sig_mldsa65: sigs.sig_mldsa65,
        sig_actor_ed25519: sigs.sig_actor_ed25519,
        new_queued_head_hash: *new_head.as_bytes(),
    })
}

fn commit_signed_ppob_settled(
    auth: &dyn AuthDbConnector,
    input: &ReconcilePpobDeliveryInput<'_>,
    plan: &PpobSettlerSigningPlan,
    signed: &SignedPpobSettlerEnvelope,
) -> Result<PpobWebhookAckReply, ServerError> {
    let committed = commit_ppob_settler_event(
        auth,
        &CommitPpobSettlerEventInput {
            tenant_id: plan.tenant_id,
            intent_id: plan.intent_id,
            biller_provider_code: input.biller_provider_code,
            delivery_key: input.delivery_key,
            event_id: signed.event_id,
            device_id: plan.settler_device_id,
            actor_id: plan.settler_actor_id,
            expected_prev_hash: plan.device_prev_hash,
            new_queued_head_hash: signed.new_queued_head_hash,
            occurred_at_us: plan.server_now_us,
            payload: &signed.payload,
            sig_ed25519: &signed.sig_ed25519,
            sig_mldsa65: &signed.sig_mldsa65,
            sig_actor_ed25519: &signed.sig_actor_ed25519,
            serial_or_token: input.serial_or_token,
        },
    )?;
    let delivery_status = if committed.already_settled {
        DELIVERY_STATUS_ALREADY_PROCESSED
    } else {
        DELIVERY_STATUS_APPLIED
    };
    Ok(PpobWebhookAckReply {
        delivery_status: delivery_status.to_owned(),
        biller_status: committed.biller_status,
        settled_event_id: Some(committed.settled_event_id),
        needs_review: committed.needs_review || plan.needs_review,
        hold_reason: plan.hold_reason.clone(),
        server_now_micros: committed.received_at_us,
    })
}
