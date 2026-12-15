//! 3-phase `GATEWAY_SETTLER` bridge orchestrator (`E-253`..`E-256`, `D1`–`D3`).
//!
//! Signs `digital_payment_settled` via `VirtualTerminalSigner` strictly outside any
//! PostgreSQL transaction, then enqueues the signed envelope into `atago.sync_inbox`
//! (never writing directly to `atago.append_only_ledger`).

use atago_core::constants::{HASH_LEN, UUID_LEN};
use atago_core::device_head::next_device_head;
use atago_core::digital_payment::DigitalPaymentSettled;
use atago_core::digital_payment_common::MAX_NOTE_BYTES;
use atago_core::digital_payment_journal_match::{
    encode_digital_payment_settled, expected_digital_payment_journal_row_count,
};
use atago_core::ids::{DeviceId, EventId, Hash32};
use atago_core::preimage::device_preimage;

use crate::api_error::ServerError;
use crate::digital_payment_db::{
    commit_settler_event, evaluate_gateway_delivery, CommitSettlerEventInput, DeliveryEvaluation,
    DeliverySummary, EvaluateDeliveryInput, SettlerSigningPlan,
};
use crate::digital_payment_wire::{
    DpWebhookAckReply, DELIVERY_STATUS_ALREADY_PROCESSED, DELIVERY_STATUS_APPLIED,
    DELIVERY_STATUS_HELD, DELIVERY_STATUS_NOOP,
};
use crate::lane_b_protocol::generate_csprng_uuid_v4;
use crate::lane_b_session::AuthDbConnector;
use crate::payment_gateway_types::{
    GatewaySettlementDetail, PaymentIntentStatus, WebhookSourceKind,
};
use crate::vt_signer::{VirtualTerminalSigner, VtSigningRequest};

const MAX_SETTLER_COMMIT_RETRIES: usize = 3;

/// Inputs shared by both Webhook and Active Pull reconciliation paths.
pub struct ReconcileDeliveryInput<'a> {
    pub tenant_id: [u8; UUID_LEN],
    pub intent_id: [u8; UUID_LEN],
    pub provider_code: &'a str,
    pub delivery_key: &'a str,
    pub payload_sha256: [u8; HASH_LEN],
    pub source_kind: WebhookSourceKind,
    pub reported_status: PaymentIntentStatus,
    pub observed_at_us: i64,
    pub settlement: Option<&'a GatewaySettlementDetail>,
}

struct SignedSettlerEnvelope {
    event_id: [u8; UUID_LEN],
    payload: Vec<u8>,
    sig_ed25519: [u8; 64],
    sig_mldsa65: Vec<u8>,
    sig_actor_ed25519: [u8; 64],
    new_queued_head_hash: [u8; HASH_LEN],
}

/// Evaluates and reconciles a verified webhook or Active Pull report via `GATEWAY_SETTLER`.
pub fn reconcile_gateway_delivery(
    auth: &dyn AuthDbConnector,
    settler_signer: Option<&dyn VirtualTerminalSigner>,
    input: &ReconcileDeliveryInput<'_>,
) -> Result<DpWebhookAckReply, ServerError> {
    let eval_in = EvaluateDeliveryInput {
        tenant_id: input.tenant_id,
        intent_id: input.intent_id,
        provider_code: input.provider_code,
        delivery_key: input.delivery_key,
        payload_sha256: input.payload_sha256,
        source_kind: input.source_kind,
        reported_status: input.reported_status,
        observed_at_us: input.observed_at_us,
        settlement: input.settlement,
    };
    for attempt in 0..MAX_SETTLER_COMMIT_RETRIES {
        match evaluate_gateway_delivery(auth, &eval_in)? {
            DeliveryEvaluation::AlreadyProcessed(s) => {
                return Ok(summary_to_ack(DELIVERY_STATUS_ALREADY_PROCESSED, s));
            }
            DeliveryEvaluation::Noop(s) => {
                return Ok(summary_to_ack(DELIVERY_STATUS_NOOP, s));
            }
            DeliveryEvaluation::StatusUpdated(s) => {
                return Ok(summary_to_ack(DELIVERY_STATUS_APPLIED, s));
            }
            DeliveryEvaluation::Held(s) => {
                return Ok(summary_to_ack(DELIVERY_STATUS_HELD, s));
            }
            DeliveryEvaluation::ReadyToSettle(plan) => {
                let signer = settler_signer.ok_or(ServerError::GatewaySettlerSignerUnavailable)?;
                let detail = input.settlement.ok_or(ServerError::DomainRuleRejected)?;
                let signed = build_and_sign_settlement(signer, &plan, input.provider_code, detail)?;
                match commit_signed_settlement(auth, input, &plan, detail, &signed) {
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

fn summary_to_ack(delivery_status: &str, summary: DeliverySummary) -> DpWebhookAckReply {
    DpWebhookAckReply {
        delivery_status: delivery_status.to_owned(),
        intent_status: summary.intent_status,
        settled_event_id: summary.settled_event_id,
        needs_review: summary.needs_review,
        hold_reason: summary.hold_reason,
        server_now_micros: summary.server_now_us,
    }
}

fn build_settlement_note(provider_code: &str, settlement_ref: &str) -> String {
    let raw = format!("gateway:{provider_code}:{settlement_ref}");
    if raw.len() <= MAX_NOTE_BYTES {
        raw
    } else {
        raw.chars().take(MAX_NOTE_BYTES).collect()
    }
}

fn build_and_sign_settlement(
    signer: &dyn VirtualTerminalSigner,
    plan: &SettlerSigningPlan,
    provider_code: &str,
    detail: &GatewaySettlementDetail,
) -> Result<SignedSettlerEnvelope, ServerError> {
    let spec = DigitalPaymentSettled {
        location_id: plan.location_id,
        clearing_channel: plan.clearing_channel,
        settlement_bank_account: plan.settlement_bank_account,
        settlement_mode: plan.settlement_mode,
        external_ref: plan.external_ref.clone(),
        gross_minor: detail.gross_minor,
        mdr_fee_minor: detail.mdr_fee_minor,
        net_settled_minor: detail.net_settled_minor,
        intent_id: Some(plan.intent_id),
        note: build_settlement_note(provider_code, &detail.settlement_ref),
    };
    let row_count = expected_digital_payment_journal_row_count(&spec)
        .map_err(|_| ServerError::DomainRuleRejected)?;
    let mut entry_ids = Vec::with_capacity(row_count);
    for _ in 0..row_count {
        entry_ids.push(generate_csprng_uuid_v4()?);
    }
    let event_id = generate_csprng_uuid_v4()?;
    let payload = encode_digital_payment_settled(plan.settler_actor_id, &spec, &entry_ids)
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
    Ok(SignedSettlerEnvelope {
        event_id,
        payload,
        sig_ed25519: sigs.sig_ed25519,
        sig_mldsa65: sigs.sig_mldsa65,
        sig_actor_ed25519: sigs.sig_actor_ed25519,
        new_queued_head_hash: *new_head.as_bytes(),
    })
}

fn commit_signed_settlement(
    auth: &dyn AuthDbConnector,
    input: &ReconcileDeliveryInput<'_>,
    plan: &SettlerSigningPlan,
    detail: &GatewaySettlementDetail,
    signed: &SignedSettlerEnvelope,
) -> Result<DpWebhookAckReply, ServerError> {
    let committed = commit_settler_event(
        auth,
        &CommitSettlerEventInput {
            tenant_id: plan.tenant_id,
            intent_id: plan.intent_id,
            provider_code: input.provider_code,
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
            settlement_mode: plan.settlement_mode,
            gross_minor: detail.gross_minor,
            observed_at_us: input.observed_at_us,
        },
    )?;
    let delivery_status = if committed.already_settled {
        DELIVERY_STATUS_ALREADY_PROCESSED
    } else {
        DELIVERY_STATUS_APPLIED
    };
    Ok(DpWebhookAckReply {
        delivery_status: delivery_status.to_owned(),
        intent_status: committed.final_status,
        settled_event_id: Some(committed.settled_event_id),
        needs_review: committed.needs_review,
        hold_reason: None,
        server_now_micros: committed.received_at_us,
    })
}
