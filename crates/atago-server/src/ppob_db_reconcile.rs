//! PostgreSQL RPC wrappers for PPOB webhook resolution, delivery evaluation, and
//! `GATEWAY_SETTLER` commit (`0052` RPCs 6–8) (RFC 12B-4 §5; ADR-0170 §15; E-267).

use atago_core::constants::{HASH_LEN, UUID_LEN};

use crate::api_error::ServerError;
use crate::digital_payment_db::{col, hash32_col, opt_uuid_col, to_i64_minor, uuid_col};
use crate::lane_b_session::AuthDbConnector;
use crate::payment_gateway_types::WebhookSourceKind;
use crate::ppob_biller_error::map_ppob_pg_error;
use crate::ppob_biller_types::PpobBillerStatus;

/// Coordinates resolved by `ppob_resolve_intent_by_external_ref` (RPC 6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedPpobWebhookIntent {
    pub tenant_id: [u8; UUID_LEN],
    pub intent_id: [u8; UUID_LEN],
    pub location_id: [u8; UUID_LEN],
}

/// Input parameters for `ppob_evaluate_biller_delivery` (RPC 7).
pub struct EvaluatePpobDeliveryInput<'a> {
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

/// Summary returned for non-settling PPOB delivery branches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PpobDeliverySummary {
    pub biller_status: PpobBillerStatus,
    pub settled_event_id: Option<[u8; UUID_LEN]>,
    pub needs_review: bool,
    pub hold_reason: Option<String>,
    pub server_now_us: i64,
}

/// Signing material prepared by `ppob_evaluate_biller_delivery` for `GATEWAY_SETTLER`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PpobSettlerSigningPlan {
    pub tenant_id: [u8; UUID_LEN],
    pub intent_id: [u8; UUID_LEN],
    pub sale_event_id: [u8; UUID_LEN],
    pub location_id: [u8; UUID_LEN],
    pub product_code: String,
    pub settler_device_id: [u8; UUID_LEN],
    pub settler_actor_id: [u8; UUID_LEN],
    pub device_prev_hash: [u8; HASH_LEN],
    pub needs_review: bool,
    pub hold_reason: Option<String>,
    pub server_now_us: i64,
}

/// Decision returned by `ppob_evaluate_biller_delivery`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PpobDeliveryEvaluation {
    AlreadyProcessed(PpobDeliverySummary),
    Noop(PpobDeliverySummary),
    StatusUpdated(PpobDeliverySummary),
    Held(PpobDeliverySummary),
    ReadyToSettle(PpobSettlerSigningPlan),
}

/// Parameters for `ppob_settler_commit_event` (RPC 8).
pub struct CommitPpobSettlerEventInput<'a> {
    pub tenant_id: [u8; UUID_LEN],
    pub intent_id: [u8; UUID_LEN],
    pub biller_provider_code: &'a str,
    pub delivery_key: &'a str,
    pub event_id: [u8; UUID_LEN],
    pub device_id: [u8; UUID_LEN],
    pub actor_id: [u8; UUID_LEN],
    pub expected_prev_hash: [u8; HASH_LEN],
    pub new_queued_head_hash: [u8; HASH_LEN],
    pub occurred_at_us: i64,
    pub payload: &'a [u8],
    pub sig_ed25519: &'a [u8; 64],
    pub sig_mldsa65: &'a [u8],
    pub sig_actor_ed25519: &'a [u8; 64],
    pub serial_or_token: Option<&'a str>,
}

/// Result returned by `ppob_settler_commit_event`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommittedPpobSettlerEvent {
    pub already_settled: bool,
    pub biller_status: PpobBillerStatus,
    pub settled_event_id: [u8; UUID_LEN],
    pub needs_review: bool,
    pub received_at_us: i64,
}

/// Resolves `(biller_provider_code, external_ref, provider_sub_agent_id)` via RPC 6.
pub fn resolve_ppob_intent_by_external_ref(
    auth: &dyn AuthDbConnector,
    biller_provider_code: &str,
    external_ref: &str,
    provider_sub_agent_id: Option<&str>,
) -> Result<ResolvedPpobWebhookIntent, ServerError> {
    auth.run_lane_b_auth_tx(|tx| {
        let row = tx
            .query_one(
                "SELECT uuid_send(tenant_id), uuid_send(intent_id), uuid_send(location_id) \
                 FROM atago.ppob_resolve_intent_by_external_ref($1, $2, $3)",
                &[&biller_provider_code, &external_ref, &provider_sub_agent_id],
            )
            .map_err(|e| map_ppob_pg_error(&e))?;
        Ok(ResolvedPpobWebhookIntent {
            tenant_id: uuid_col(&row, 0)?,
            intent_id: uuid_col(&row, 1)?,
            location_id: uuid_col(&row, 2)?,
        })
    })
}

/// Evaluates a verified PPOB webhook or Active Pull report via RPC 7.
pub fn evaluate_ppob_biller_delivery(
    auth: &dyn AuthDbConnector,
    input: &EvaluatePpobDeliveryInput<'_>,
) -> Result<PpobDeliveryEvaluation, ServerError> {
    let cost = input.biller_cost_minor.map(to_i64_minor).transpose()?;
    auth.run_lane_b_auth_tx(|tx| {
        let tenant_b: &[u8] = &input.tenant_id;
        let intent_b: &[u8] = &input.intent_id;
        let sha_b: &[u8] = &input.payload_sha256;
        let row = tx
            .query_one(
                "SELECT action, biller_status, uuid_send(settled_event_id), needs_review, \
                        hold_reason, uuid_send(settler_device_id), uuid_send(settler_actor_id), \
                        device_prev_hash, uuid_send(sale_event_id), uuid_send(location_id), \
                        product_code, server_now_us \
                 FROM atago.ppob_evaluate_biller_delivery(\
                     encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, \
                     $3, $4, $5, $6, $7, $8, $9, $10)",
                &[
                    &tenant_b,
                    &intent_b,
                    &input.biller_provider_code,
                    &input.delivery_key,
                    &sha_b,
                    &input.source_kind.as_code(),
                    &input.reported_status.as_code(),
                    &input.observed_at_us,
                    &cost,
                    &input.serial_or_token,
                ],
            )
            .map_err(|e| map_ppob_pg_error(&e))?;
        let action: String = col(&row, 0)?;
        let biller_status = PpobBillerStatus::parse_code(&col::<String>(&row, 1)?)
            .map_err(|_| ServerError::InvalidDatabaseValue)?;
        let settled_event_id = opt_uuid_col(&row, 2)?;
        let needs_review: bool = col(&row, 3)?;
        let hold_reason: Option<String> = col(&row, 4)?;
        let server_now_us: i64 = col(&row, 11)?;
        let summary = PpobDeliverySummary {
            biller_status,
            settled_event_id,
            needs_review,
            hold_reason: hold_reason.clone(),
            server_now_us,
        };
        match action.as_str() {
            "ALREADY_PROCESSED" => Ok(PpobDeliveryEvaluation::AlreadyProcessed(summary)),
            "NOOP" => Ok(PpobDeliveryEvaluation::Noop(summary)),
            "STATUS_UPDATED" => Ok(PpobDeliveryEvaluation::StatusUpdated(summary)),
            "HELD_PENDING_SALE" => Ok(PpobDeliveryEvaluation::Held(summary)),
            "READY_TO_SETTLE" => Ok(PpobDeliveryEvaluation::ReadyToSettle(
                PpobSettlerSigningPlan {
                    tenant_id: input.tenant_id,
                    intent_id: input.intent_id,
                    sale_event_id: opt_uuid_col(&row, 8)?
                        .ok_or(ServerError::InvalidDatabaseValue)?,
                    location_id: uuid_col(&row, 9)?,
                    product_code: col(&row, 10)?,
                    settler_device_id: opt_uuid_col(&row, 5)?
                        .ok_or(ServerError::InvalidDatabaseValue)?,
                    settler_actor_id: opt_uuid_col(&row, 6)?
                        .ok_or(ServerError::InvalidDatabaseValue)?,
                    device_prev_hash: hash32_col(&row, 7)?,
                    needs_review,
                    hold_reason,
                    server_now_us,
                },
            )),
            _ => Err(ServerError::InvalidDatabaseValue),
        }
    })
}

/// Enqueues a signed `ppob_settled` event into `atago.sync_inbox` via RPC 8.
pub fn commit_ppob_settler_event(
    auth: &dyn AuthDbConnector,
    input: &CommitPpobSettlerEventInput<'_>,
) -> Result<CommittedPpobSettlerEvent, ServerError> {
    auth.run_lane_b_auth_tx(|tx| {
        let tenant_b: &[u8] = &input.tenant_id;
        let intent_b: &[u8] = &input.intent_id;
        let event_b: &[u8] = &input.event_id;
        let dev_b: &[u8] = &input.device_id;
        let actor_b: &[u8] = &input.actor_id;
        let prev_b: &[u8] = &input.expected_prev_hash;
        let head_b: &[u8] = &input.new_queued_head_hash;
        let sig_ed_b: &[u8] = input.sig_ed25519;
        let sig_actor_b: &[u8] = input.sig_actor_ed25519;
        let row = tx
            .query_one(
                "SELECT already_settled, biller_status, uuid_send(settled_event_id), \
                        needs_review, floor(extract(epoch FROM received_at) * 1000000)::bigint \
                 FROM atago.ppob_settler_commit_event(\
                     encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, \
                     $3, $4, encode($5::bytea, 'hex')::uuid, encode($6::bytea, 'hex')::uuid, \
                     encode($7::bytea, 'hex')::uuid, $8, $9, $10, $11, $12, $13, $14, $15)",
                &[
                    &tenant_b,
                    &intent_b,
                    &input.biller_provider_code,
                    &input.delivery_key,
                    &event_b,
                    &dev_b,
                    &actor_b,
                    &prev_b,
                    &head_b,
                    &input.occurred_at_us,
                    &input.payload,
                    &sig_ed_b,
                    &input.sig_mldsa65,
                    &sig_actor_b,
                    &input.serial_or_token,
                ],
            )
            .map_err(|e| map_ppob_pg_error(&e))?;
        Ok(CommittedPpobSettlerEvent {
            already_settled: col(&row, 0)?,
            biller_status: PpobBillerStatus::parse_code(&col::<String>(&row, 1)?)
                .map_err(|_| ServerError::InvalidDatabaseValue)?,
            settled_event_id: uuid_col(&row, 2)?,
            needs_review: col(&row, 3)?,
            received_at_us: col(&row, 4)?,
        })
    })
}
