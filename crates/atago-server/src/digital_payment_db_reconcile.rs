//! PostgreSQL RPC wrappers for payment intent lifecycle, webhook evaluation, and
//! `GATEWAY_SETTLER` commit (Fase 12B-4 gamma 3, migration `0051`).

use atago_core::constants::UUID_LEN;
use atago_core::digital_payment_common::{ClearingChannel, SettlementBankAccount, SettlementMode};
use postgres::Row;

use crate::api_error::{map_dp_pg_error, ServerError};
use crate::digital_payment_db::{
    col, hash32_col, opt_uuid_col, to_i64_minor, u64_col, uuid_col, CommitSettlerEventInput,
    CommittedSettlerEvent, DeliveryEvaluation, DeliverySummary, EvaluateDeliveryInput,
    LoadedIntentWithProfile, PersistIntentInput, PreparedIntent, SettlerSigningPlan,
};
use crate::digital_payment_wire::{DpCreateIntentRequest, DpIntentReply};
use crate::lane_b_session::AuthDbConnector;
use crate::payment_gateway_types::{
    PaymentIntentChannel, PaymentIntentStatus, ProfileLifecycleStatus, ProviderRoutingMode,
    TenantPaymentProfileSpec,
};
use crate::session::VerifiedApiTx;

/// Prepares intent creation or returns an existing idempotent intent via `dp_api_prepare_intent`.
pub fn prepare_payment_intent(
    tx: &mut VerifiedApiTx<'_>,
    req: &DpCreateIntentRequest,
) -> Result<PreparedIntent, ServerError> {
    let tenant = tx.tenant_id();
    let tenant_b: &[u8] = &tenant;
    let intent_b: &[u8] = &req.intent_id;
    let profile_b: &[u8] = &req.profile_id;
    let loc_b: &[u8] = &req.location_id;
    let gross = to_i64_minor(req.gross_minor)?;
    let row = tx
        .transaction()
        .query_one(
            "SELECT already_exists, provider_code, provider_sub_account_id, masked_payout_account, \
                    uuid_send(profile_location_id), profile_lifecycle, method_code, external_ref, \
                    payment_instruction, status, expires_at_us, paid_at_us, \
                    uuid_send(settled_event_id), needs_review, hold_reason, server_now_us \
             FROM atago.dp_api_prepare_intent(\
                 encode($1::bytea, 'hex')::uuid, \
                 encode($2::bytea, 'hex')::uuid, \
                 encode($3::bytea, 'hex')::uuid, \
                 encode($4::bytea, 'hex')::uuid, \
                 $5, $6)",
            &[
                &tenant_b,
                &intent_b,
                &profile_b,
                &loc_b,
                &req.channel.as_code(),
                &gross,
            ],
        )
        .map_err(|e| map_dp_pg_error(&e))?;
    parse_prepare_intent_row(tenant, req, &row)
}

fn parse_prepare_intent_row(
    tenant_id: [u8; UUID_LEN],
    req: &DpCreateIntentRequest,
    row: &Row,
) -> Result<PreparedIntent, ServerError> {
    let already_exists: bool = col(row, 0)?;
    let provider_code: String = col(row, 1)?;
    let sub_opt: Option<String> = col(row, 2)?;
    let masked_opt: Option<String> = col(row, 3)?;
    let profile_loc = opt_uuid_col(row, 4)?;
    let lifecycle_raw: String = col(row, 5)?;
    let method_code: String = col(row, 6)?;
    let server_now_us: i64 = col(row, 15)?;
    if already_exists {
        let status_raw: String =
            col::<Option<String>>(row, 9)?.ok_or(ServerError::InvalidDatabaseValue)?;
        return Ok(PreparedIntent::Existing(DpIntentReply {
            intent_id: req.intent_id,
            profile_id: req.profile_id,
            location_id: req.location_id,
            provider_code,
            external_ref: col::<Option<String>>(row, 7)?
                .ok_or(ServerError::InvalidDatabaseValue)?,
            channel: req.channel,
            method_code,
            gross_minor: req.gross_minor,
            provider_sub_account_id: sub_opt,
            payment_instruction: col::<Option<String>>(row, 8)?
                .ok_or(ServerError::InvalidDatabaseValue)?,
            status: PaymentIntentStatus::parse_code(&status_raw)
                .map_err(|_| ServerError::InvalidDatabaseValue)?,
            expires_at_us: col::<Option<i64>>(row, 10)?.ok_or(ServerError::InvalidDatabaseValue)?,
            paid_at_us: col(row, 11)?,
            settled_event_id: opt_uuid_col(row, 12)?,
            needs_review: col(row, 13)?,
            hold_reason: col(row, 14)?,
            server_now_micros: server_now_us,
        }));
    }
    let profile = TenantPaymentProfileSpec {
        tenant_id,
        profile_id: req.profile_id,
        location_id: profile_loc,
        routing_mode: ProviderRoutingMode::PlatformSubAccount,
        provider_code,
        provider_sub_account_id: sub_opt.ok_or(ServerError::DomainRuleRejected)?,
        masked_payout_account: masked_opt.ok_or(ServerError::DomainRuleRejected)?,
        lifecycle_status: ProfileLifecycleStatus::parse_code(&lifecycle_raw)
            .map_err(|_| ServerError::InvalidDatabaseValue)?,
        encrypted_credentials_blob: None,
    };
    Ok(PreparedIntent::Ready {
        profile,
        method_code,
        server_now_us,
    })
}

/// Persists a newly created vendor intent via `dp_api_persist_intent`.
pub fn persist_payment_intent(
    tx: &mut VerifiedApiTx<'_>,
    input: &PersistIntentInput<'_>,
) -> Result<DpIntentReply, ServerError> {
    let tenant = tx.tenant_id();
    let tenant_b: &[u8] = &tenant;
    let intent_b: &[u8] = &input.intent_id;
    let profile_b: &[u8] = &input.profile_id;
    let loc_b: &[u8] = &input.location_id;
    let gross = to_i64_minor(input.gross_minor)?;
    let row = tx
        .transaction()
        .query_one(
            "SELECT uuid_send(intent_id), uuid_send(profile_id), uuid_send(location_id), \
                    provider_code, external_ref, channel_kind, method_code, gross_minor, \
                    provider_sub_account_id, payment_instruction, status, expires_at_us, \
                    paid_at_us, uuid_send(settled_event_id), needs_review, hold_reason, \
                    floor(extract(epoch FROM clock_timestamp()) * 1000000)::bigint \
             FROM atago.dp_api_persist_intent(\
                 encode($1::bytea, 'hex')::uuid, \
                 encode($2::bytea, 'hex')::uuid, \
                 encode($3::bytea, 'hex')::uuid, \
                 encode($4::bytea, 'hex')::uuid, \
                 $5, $6, $7, $8, $9, $10, $11, $12)",
            &[
                &tenant_b,
                &intent_b,
                &profile_b,
                &loc_b,
                &input.provider_code,
                &input.external_ref,
                &input.channel.as_code(),
                &input.method_code,
                &gross,
                &input.provider_sub_account_id,
                &input.payment_instruction,
                &input.expires_at_us,
            ],
        )
        .map_err(|e| map_dp_pg_error(&e))?;
    parse_persisted_intent_row(&row)
}

fn parse_persisted_intent_row(row: &Row) -> Result<DpIntentReply, ServerError> {
    let channel_raw: String = col(row, 5)?;
    let status_raw: String = col(row, 10)?;
    Ok(DpIntentReply {
        intent_id: uuid_col(row, 0)?,
        profile_id: uuid_col(row, 1)?,
        location_id: uuid_col(row, 2)?,
        provider_code: col(row, 3)?,
        external_ref: col(row, 4)?,
        channel: PaymentIntentChannel::parse_code(&channel_raw)
            .map_err(|_| ServerError::InvalidDatabaseValue)?,
        method_code: col(row, 6)?,
        gross_minor: u64_col(row, 7)?,
        provider_sub_account_id: col(row, 8)?,
        payment_instruction: col(row, 9)?,
        status: PaymentIntentStatus::parse_code(&status_raw)
            .map_err(|_| ServerError::InvalidDatabaseValue)?,
        expires_at_us: col(row, 11)?,
        paid_at_us: col(row, 12)?,
        settled_event_id: opt_uuid_col(row, 13)?,
        needs_review: col(row, 14)?,
        hold_reason: col(row, 15)?,
        server_now_micros: col(row, 16)?,
    })
}

/// Loads an intent and its bound profile via `dp_api_get_intent`.
pub fn get_payment_intent(
    tx: &mut VerifiedApiTx<'_>,
    intent_id: [u8; UUID_LEN],
) -> Result<LoadedIntentWithProfile, ServerError> {
    let tenant = tx.tenant_id();
    let tenant_b: &[u8] = &tenant;
    let intent_b: &[u8] = &intent_id;
    let row = tx
        .transaction()
        .query_one(
            "SELECT uuid_send(intent_id), uuid_send(profile_id), uuid_send(location_id), \
                    uuid_send(profile_location_id), routing_mode, provider_code, \
                    provider_sub_account_id, masked_payout_account, settlement_bank_account, \
                    profile_lifecycle, external_ref, channel_kind, method_code, gross_minor, \
                    payment_instruction, status, expires_at_us, paid_at_us, \
                    uuid_send(settled_event_id), needs_review, hold_reason, server_now_us \
             FROM atago.dp_api_get_intent(\
                 encode($1::bytea, 'hex')::uuid, \
                 encode($2::bytea, 'hex')::uuid)",
            &[&tenant_b, &intent_b],
        )
        .map_err(|e| map_dp_pg_error(&e))?;
    parse_get_intent_row(tenant, &row)
}

fn parse_get_intent_row(
    tenant_id: [u8; UUID_LEN],
    row: &Row,
) -> Result<LoadedIntentWithProfile, ServerError> {
    let profile_id = uuid_col(row, 1)?;
    let routing_raw: String = col(row, 4)?;
    let provider_code: String = col(row, 5)?;
    let sub_opt: Option<String> = col(row, 6)?;
    let masked_opt: Option<String> = col(row, 7)?;
    let lifecycle_raw: String = col(row, 9)?;
    let channel_raw: String = col(row, 11)?;
    let status_raw: String = col(row, 15)?;
    let profile = TenantPaymentProfileSpec {
        tenant_id,
        profile_id,
        location_id: opt_uuid_col(row, 3)?,
        routing_mode: ProviderRoutingMode::parse_code(&routing_raw)
            .map_err(|_| ServerError::InvalidDatabaseValue)?,
        provider_code: provider_code.clone(),
        provider_sub_account_id: sub_opt.clone().unwrap_or_default(),
        masked_payout_account: masked_opt.unwrap_or_default(),
        lifecycle_status: ProfileLifecycleStatus::parse_code(&lifecycle_raw)
            .map_err(|_| ServerError::InvalidDatabaseValue)?,
        encrypted_credentials_blob: None,
    };
    let reply = DpIntentReply {
        intent_id: uuid_col(row, 0)?,
        profile_id,
        location_id: uuid_col(row, 2)?,
        provider_code,
        external_ref: col(row, 10)?,
        channel: PaymentIntentChannel::parse_code(&channel_raw)
            .map_err(|_| ServerError::InvalidDatabaseValue)?,
        method_code: col(row, 12)?,
        gross_minor: u64_col(row, 13)?,
        provider_sub_account_id: sub_opt,
        payment_instruction: col(row, 14)?,
        status: PaymentIntentStatus::parse_code(&status_raw)
            .map_err(|_| ServerError::InvalidDatabaseValue)?,
        expires_at_us: col(row, 16)?,
        paid_at_us: col(row, 17)?,
        settled_event_id: opt_uuid_col(row, 18)?,
        needs_review: col(row, 19)?,
        hold_reason: col(row, 20)?,
        server_now_micros: col(row, 21)?,
    };
    Ok(LoadedIntentWithProfile { profile, reply })
}

/// Evaluates a webhook or Active Pull delivery under the shared idempotency fence (`0051` RPC 8).
pub fn evaluate_gateway_delivery(
    auth: &dyn AuthDbConnector,
    input: &EvaluateDeliveryInput<'_>,
) -> Result<DeliveryEvaluation, ServerError> {
    let tenant_b: &[u8] = &input.tenant_id;
    let intent_b: &[u8] = &input.intent_id;
    let hash_b: &[u8] = &input.payload_sha256;
    let clearing_ch = input.settlement.map(|s| s.clearing_channel.as_code());
    let bank_acct = input
        .settlement
        .map(|s| s.settlement_bank_account.as_code());
    let gross = input
        .settlement
        .map(|s| to_i64_minor(s.gross_minor))
        .transpose()?;
    let mdr = input
        .settlement
        .map(|s| to_i64_minor(s.mdr_fee_minor))
        .transpose()?;
    let net = input
        .settlement
        .map(|s| to_i64_minor(s.net_settled_minor))
        .transpose()?;
    auth.run_lane_b_auth_tx(|tx| {
        let row = tx
            .query_one(
                "SELECT action, intent_status, uuid_send(settled_event_id), needs_review, \
                        hold_reason, uuid_send(settler_device_id), uuid_send(settler_actor_id), \
                        device_prev_hash, uuid_send(location_id), clearing_channel, \
                        settlement_bank_account, settlement_mode, external_ref, server_now_us \
                 FROM atago.dp_evaluate_gateway_delivery(\
                     encode($1::bytea, 'hex')::uuid, \
                     encode($2::bytea, 'hex')::uuid, \
                     $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)",
                &[
                    &tenant_b,
                    &intent_b,
                    &input.provider_code,
                    &input.delivery_key,
                    &hash_b,
                    &input.source_kind.as_code(),
                    &input.reported_status.as_code(),
                    &input.observed_at_us,
                    &clearing_ch,
                    &bank_acct,
                    &gross,
                    &mdr,
                    &net,
                ],
            )
            .map_err(|e| map_dp_pg_error(&e))?;
        parse_delivery_eval_row(input.tenant_id, input.intent_id, &row)
    })
}

fn parse_delivery_eval_row(
    tenant_id: [u8; UUID_LEN],
    intent_id: [u8; UUID_LEN],
    row: &Row,
) -> Result<DeliveryEvaluation, ServerError> {
    let action: String = col(row, 0)?;
    let status_raw: String = col(row, 1)?;
    let summary = DeliverySummary {
        intent_status: PaymentIntentStatus::parse_code(&status_raw)
            .map_err(|_| ServerError::InvalidDatabaseValue)?,
        settled_event_id: opt_uuid_col(row, 2)?,
        needs_review: col(row, 3)?,
        hold_reason: col(row, 4)?,
        server_now_us: col(row, 13)?,
    };
    match action.as_str() {
        "ALREADY_PROCESSED" => Ok(DeliveryEvaluation::AlreadyProcessed(summary)),
        "NOOP" => Ok(DeliveryEvaluation::Noop(summary)),
        "STATUS_UPDATED" => Ok(DeliveryEvaluation::StatusUpdated(summary)),
        "HELD_AMOUNT_MISMATCH" | "HELD_PENDING_SALE" | "HELD_PROJECTOR_LAG" => {
            Ok(DeliveryEvaluation::Held(summary))
        }
        "READY_TO_SETTLE" => parse_settler_plan_row(tenant_id, intent_id, row),
        _ => Err(ServerError::InvalidDatabaseValue),
    }
}

fn parse_settler_plan_row(
    tenant_id: [u8; UUID_LEN],
    intent_id: [u8; UUID_LEN],
    row: &Row,
) -> Result<DeliveryEvaluation, ServerError> {
    let ch_raw = col::<Option<String>>(row, 9)?.ok_or(ServerError::InvalidDatabaseValue)?;
    let bank_raw = col::<Option<String>>(row, 10)?.ok_or(ServerError::InvalidDatabaseValue)?;
    let mode_raw = col::<Option<String>>(row, 11)?.ok_or(ServerError::InvalidDatabaseValue)?;
    Ok(DeliveryEvaluation::ReadyToSettle(SettlerSigningPlan {
        tenant_id,
        intent_id,
        settler_device_id: opt_uuid_col(row, 5)?.ok_or(ServerError::InvalidDatabaseValue)?,
        settler_actor_id: opt_uuid_col(row, 6)?.ok_or(ServerError::InvalidDatabaseValue)?,
        device_prev_hash: hash32_col(row, 7)?,
        location_id: uuid_col(row, 8)?,
        clearing_channel: ClearingChannel::parse_code(&ch_raw)
            .map_err(|_| ServerError::InvalidDatabaseValue)?,
        settlement_bank_account: SettlementBankAccount::parse_code(&bank_raw)
            .map_err(|_| ServerError::InvalidDatabaseValue)?,
        settlement_mode: SettlementMode::parse_code(&mode_raw)
            .map_err(|_| ServerError::InvalidDatabaseValue)?,
        external_ref: col(row, 12)?,
        server_now_us: col(row, 13)?,
    }))
}

/// Atomically enqueues the signed `digital_payment_settled` event into `sync_inbox` (`0051` RPC 9).
pub fn commit_settler_event(
    auth: &dyn AuthDbConnector,
    input: &CommitSettlerEventInput<'_>,
) -> Result<CommittedSettlerEvent, ServerError> {
    let tenant_b: &[u8] = &input.tenant_id;
    let intent_b: &[u8] = &input.intent_id;
    let ev_b: &[u8] = &input.event_id;
    let dev_b: &[u8] = &input.device_id;
    let act_b: &[u8] = &input.actor_id;
    let prev_b: &[u8] = &input.expected_prev_hash;
    let head_b: &[u8] = &input.new_queued_head_hash;
    let gross = to_i64_minor(input.gross_minor)?;
    auth.run_lane_b_auth_tx(|tx| {
        let row = tx
            .query_one(
                "SELECT already_settled, final_status, uuid_send(settled_event_id), needs_review, \
                        floor(extract(epoch FROM received_at) * 1000000)::bigint \
                 FROM atago.dp_settler_commit_event(\
                     encode($1::bytea, 'hex')::uuid, \
                     encode($2::bytea, 'hex')::uuid, \
                     $3, $4, \
                     encode($5::bytea, 'hex')::uuid, \
                     encode($6::bytea, 'hex')::uuid, \
                     encode($7::bytea, 'hex')::uuid, \
                     $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)",
                &[
                    &tenant_b,
                    &intent_b,
                    &input.provider_code,
                    &input.delivery_key,
                    &ev_b,
                    &dev_b,
                    &act_b,
                    &prev_b,
                    &head_b,
                    &input.occurred_at_us,
                    &input.payload,
                    &input.sig_ed25519,
                    &input.sig_mldsa65,
                    &input.sig_actor_ed25519,
                    &input.settlement_mode.as_code(),
                    &gross,
                    &input.observed_at_us,
                ],
            )
            .map_err(|e| map_dp_pg_error(&e))?;
        let status_raw: String = col(&row, 1)?;
        Ok(CommittedSettlerEvent {
            already_settled: col(&row, 0)?,
            final_status: PaymentIntentStatus::parse_code(&status_raw)
                .map_err(|_| ServerError::InvalidDatabaseValue)?,
            settled_event_id: uuid_col(&row, 2)?,
            needs_review: col(&row, 3)?,
            received_at_us: col(&row, 4)?,
        })
    })
}
