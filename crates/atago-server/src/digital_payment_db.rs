//! PostgreSQL persistence wrappers for migration `0051` digital payment RPCs
//! (RFC 12B-4 §3–§4; errata E-250..E-257; ADR-0170).

use atago_core::constants::{HASH_LEN, UUID_LEN};
use atago_core::digital_payment_common::{ClearingChannel, SettlementBankAccount, SettlementMode};
use openssl::rand::rand_bytes;
use openssl::sha::sha256;
use postgres::Row;

use crate::api_error::{map_dp_pg_error, ServerError};
use crate::digital_payment_wire::{
    DpIntentReply, DpProfileUpsertReply, DpProfileUpsertRequest, DpSettlerConfigureReply,
    DpSettlerConfigureRequest,
};
use crate::lane_b_session::{AuthDbConnector, VerifiedLaneBTx};
use crate::payment_gateway_types::{
    GatewaySettlementDetail, GatewayStatusReport, PaymentIntentChannel, PaymentIntentStatus,
    ProfileLifecycleStatus, ProviderRoutingMode, TenantPaymentProfileSpec, WebhookSourceKind,
};
use crate::session::VerifiedApiTx;

/// Prefix for server-generated cross-vendor unique external references (`D4`, `E-252`).
pub const EXTERNAL_REF_PREFIX: &str = "atg_";
/// Total ASCII byte length of a server-generated `external_ref` (`"atg_"` + 32 hex chars).
pub const EXTERNAL_REF_LEN: usize = 36;

const EXTERNAL_REF_RANDOM_BYTES: usize = 16;
const ACTIVE_PULL_KEY_HASH_BYTES: usize = 16;
const HEX_LOWER: [u8; 16] = *b"0123456789abcdef";

/// Result of `dp_api_prepare_intent`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreparedIntent {
    Existing(DpIntentReply),
    Ready {
        profile: TenantPaymentProfileSpec,
        method_code: String,
        server_now_us: i64,
    },
}

/// Full intent + profile snapshot returned by `dp_api_get_intent`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedIntentWithProfile {
    pub profile: TenantPaymentProfileSpec,
    pub reply: DpIntentReply,
}

/// Minimal intent coordinates resolved by `dp_resolve_intent_by_external_ref`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedWebhookIntent {
    pub tenant_id: [u8; UUID_LEN],
    pub intent_id: [u8; UUID_LEN],
    pub location_id: [u8; UUID_LEN],
    pub gross_minor: u64,
}

/// Input parameters for `dp_api_persist_intent`.
pub struct PersistIntentInput<'a> {
    pub intent_id: [u8; UUID_LEN],
    pub profile_id: [u8; UUID_LEN],
    pub location_id: [u8; UUID_LEN],
    pub provider_code: &'a str,
    pub external_ref: &'a str,
    pub channel: PaymentIntentChannel,
    pub method_code: &'a str,
    pub gross_minor: u64,
    pub provider_sub_account_id: &'a str,
    pub payment_instruction: &'a str,
    pub expires_at_us: i64,
}

/// Input parameters for `dp_evaluate_gateway_delivery`.
pub struct EvaluateDeliveryInput<'a> {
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

/// Summary returned for non-settling delivery evaluation branches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliverySummary {
    pub intent_status: PaymentIntentStatus,
    pub settled_event_id: Option<[u8; UUID_LEN]>,
    pub needs_review: bool,
    pub hold_reason: Option<String>,
    pub server_now_us: i64,
}

/// Signing material prepared by `dp_evaluate_gateway_delivery` for `GATEWAY_SETTLER`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettlerSigningPlan {
    pub tenant_id: [u8; UUID_LEN],
    pub intent_id: [u8; UUID_LEN],
    pub settler_device_id: [u8; UUID_LEN],
    pub settler_actor_id: [u8; UUID_LEN],
    pub device_prev_hash: [u8; HASH_LEN],
    pub location_id: [u8; UUID_LEN],
    pub clearing_channel: ClearingChannel,
    pub settlement_bank_account: SettlementBankAccount,
    pub settlement_mode: SettlementMode,
    pub external_ref: String,
    pub server_now_us: i64,
}

/// Outcome of `dp_evaluate_gateway_delivery`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeliveryEvaluation {
    AlreadyProcessed(DeliverySummary),
    Noop(DeliverySummary),
    StatusUpdated(DeliverySummary),
    Held(DeliverySummary),
    ReadyToSettle(SettlerSigningPlan),
}

/// Input parameters for `dp_settler_commit_event`.
pub struct CommitSettlerEventInput<'a> {
    pub tenant_id: [u8; UUID_LEN],
    pub intent_id: [u8; UUID_LEN],
    pub provider_code: &'a str,
    pub delivery_key: &'a str,
    pub event_id: [u8; UUID_LEN],
    pub device_id: [u8; UUID_LEN],
    pub actor_id: [u8; UUID_LEN],
    pub expected_prev_hash: [u8; HASH_LEN],
    pub new_queued_head_hash: [u8; HASH_LEN],
    pub occurred_at_us: i64,
    pub payload: &'a [u8],
    pub sig_ed25519: &'a [u8],
    pub sig_mldsa65: &'a [u8],
    pub sig_actor_ed25519: &'a [u8],
    pub settlement_mode: SettlementMode,
    pub gross_minor: u64,
    pub observed_at_us: i64,
}

/// Result of `dp_settler_commit_event`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommittedSettlerEvent {
    pub already_settled: bool,
    pub final_status: PaymentIntentStatus,
    pub settled_event_id: [u8; UUID_LEN],
    pub needs_review: bool,
    pub received_at_us: i64,
}

/// Generates a 128-bit CSPRNG server-owned `external_ref` (`atg_<32-lowercase-hex>`, `D4`).
pub fn generate_external_ref() -> Result<String, ServerError> {
    let mut raw = [0u8; EXTERNAL_REF_RANDOM_BYTES];
    rand_bytes(&mut raw).map_err(|_| ServerError::InternalServerError)?;
    let mut out = String::with_capacity(EXTERNAL_REF_LEN);
    out.push_str(EXTERNAL_REF_PREFIX);
    push_hex_lower(&mut out, &raw);
    Ok(out)
}

/// Builds a deterministic `(delivery_key, payload_sha256)` pair for Active Pull reports.
pub fn build_active_pull_delivery_key_and_hash(
    report: &GatewayStatusReport,
) -> (String, [u8; HASH_LEN]) {
    let mut canon = String::new();
    canon.push_str(&report.provider_code);
    canon.push('|');
    canon.push_str(&report.provider_sub_account_id);
    canon.push('|');
    canon.push_str(&report.external_ref);
    canon.push('|');
    canon.push_str(report.status.as_code());
    canon.push('|');
    if let Some(paid_at) = report.paid_at_us {
        canon.push_str(&paid_at.to_string());
    }
    if let Some(ref s) = report.settlement {
        canon.push('|');
        canon.push_str(s.clearing_channel.as_code());
        canon.push('|');
        canon.push_str(s.settlement_bank_account.as_code());
        canon.push('|');
        canon.push_str(&s.gross_minor.to_string());
        canon.push('|');
        canon.push_str(&s.mdr_fee_minor.to_string());
        canon.push('|');
        canon.push_str(&s.net_settled_minor.to_string());
        canon.push('|');
        canon.push_str(&s.settled_at_us.to_string());
        canon.push('|');
        canon.push_str(&s.settlement_ref);
    }
    let digest = sha256(canon.as_bytes());
    let mut key = String::with_capacity(64);
    key.push_str("ap:");
    key.push_str(report.status.as_code());
    key.push(':');
    if let Some(prefix) = digest.get(..ACTIVE_PULL_KEY_HASH_BYTES) {
        push_hex_lower(&mut key, prefix);
    }
    (key, digest)
}

fn push_hex_lower(out: &mut String, bytes: &[u8]) {
    for &b in bytes {
        if let Some(&hi) = HEX_LOWER.get(usize::from(b >> 4)) {
            out.push(char::from(hi));
        }
        if let Some(&lo) = HEX_LOWER.get(usize::from(b & 0x0f)) {
            out.push(char::from(lo));
        }
    }
}

pub(crate) fn col<'a, T: postgres::types::FromSql<'a>>(
    row: &'a Row,
    idx: usize,
) -> Result<T, ServerError> {
    row.try_get(idx)
        .map_err(|_| ServerError::InvalidDatabaseValue)
}

pub(crate) fn uuid_col(row: &Row, idx: usize) -> Result<[u8; UUID_LEN], ServerError> {
    let raw: Vec<u8> = col(row, idx)?;
    <[u8; UUID_LEN]>::try_from(raw).map_err(|_| ServerError::InvalidDatabaseValue)
}

pub(crate) fn opt_uuid_col(row: &Row, idx: usize) -> Result<Option<[u8; UUID_LEN]>, ServerError> {
    let raw: Option<Vec<u8>> = col(row, idx)?;
    raw.map(|v| <[u8; UUID_LEN]>::try_from(v).map_err(|_| ServerError::InvalidDatabaseValue))
        .transpose()
}

pub(crate) fn hash32_col(row: &Row, idx: usize) -> Result<[u8; HASH_LEN], ServerError> {
    let raw: Vec<u8> = col(row, idx)?;
    <[u8; HASH_LEN]>::try_from(raw).map_err(|_| ServerError::InvalidDatabaseValue)
}

pub(crate) fn u64_col(row: &Row, idx: usize) -> Result<u64, ServerError> {
    let signed: i64 = col(row, idx)?;
    u64::try_from(signed).map_err(|_| ServerError::InvalidDatabaseValue)
}

pub(crate) fn to_i64_minor(amount: u64) -> Result<i64, ServerError> {
    i64::try_from(amount).map_err(|_| ServerError::DomainRuleRejected)
}

/// Upserts a tenant payment profile via `atago.dp_lane_b_upsert_profile` (Owner Jalur B).
pub fn upsert_payment_profile(
    tx: &mut VerifiedLaneBTx<'_>,
    req: &DpProfileUpsertRequest,
) -> Result<DpProfileUpsertReply, ServerError> {
    let tenant = tx.tenant_id();
    let tenant_b: &[u8] = &tenant;
    let profile_b: &[u8] = &req.profile_id;
    let loc_b: Option<&[u8]> = req.location_id.as_ref().map(|v| v.as_slice());
    let row = tx
        .transaction()
        .query_one(
            "SELECT uuid_send(tenant_id), uuid_send(profile_id), uuid_send(location_id), \
                    routing_mode, provider_code, provider_sub_account_id, \
                    masked_payout_account, settlement_bank_account, lifecycle_status, \
                    floor(extract(epoch FROM clock_timestamp()) * 1000000)::bigint \
             FROM atago.dp_lane_b_upsert_profile(\
                 encode($1::bytea, 'hex')::uuid, \
                 encode($2::bytea, 'hex')::uuid, \
                 encode($3::bytea, 'hex')::uuid, \
                 $4, $5, $6, $7, $8, $9, NULL)",
            &[
                &tenant_b,
                &profile_b,
                &loc_b,
                &req.routing_mode.as_code(),
                &req.provider_code,
                &req.provider_sub_account_id,
                &req.masked_payout_account,
                &req.settlement_bank_account.as_code(),
                &req.lifecycle_status.as_code(),
            ],
        )
        .map_err(|e| map_dp_pg_error(&e))?;
    parse_profile_upsert_row(&row)
}

fn parse_profile_upsert_row(row: &Row) -> Result<DpProfileUpsertReply, ServerError> {
    let routing_raw: String = col(row, 3)?;
    let bank_raw: String = col(row, 7)?;
    let lifecycle_raw: String = col(row, 8)?;
    let sub: Option<String> = col(row, 5)?;
    let masked: Option<String> = col(row, 6)?;
    Ok(DpProfileUpsertReply {
        tenant_id: uuid_col(row, 0)?,
        profile_id: uuid_col(row, 1)?,
        location_id: opt_uuid_col(row, 2)?,
        routing_mode: ProviderRoutingMode::parse_code(&routing_raw)
            .map_err(|_| ServerError::InvalidDatabaseValue)?,
        provider_code: col(row, 4)?,
        provider_sub_account_id: sub.ok_or(ServerError::InvalidDatabaseValue)?,
        masked_payout_account: masked.ok_or(ServerError::InvalidDatabaseValue)?,
        settlement_bank_account: SettlementBankAccount::parse_code(&bank_raw)
            .map_err(|_| ServerError::InvalidDatabaseValue)?,
        lifecycle_status: ProfileLifecycleStatus::parse_code(&lifecycle_raw)
            .map_err(|_| ServerError::InvalidDatabaseValue)?,
        server_now_micros: col(row, 9)?,
    })
}

/// Configures the tenant `GATEWAY_SETTLER` binding via `dp_lane_b_configure_gateway_settler`.
pub fn configure_gateway_settler(
    tx: &mut VerifiedLaneBTx<'_>,
    req: &DpSettlerConfigureRequest,
) -> Result<DpSettlerConfigureReply, ServerError> {
    let tenant = tx.tenant_id();
    let tenant_b: &[u8] = &tenant;
    let dev_b: &[u8] = &req.device_id;
    let act_b: &[u8] = &req.actor_id;
    let row = tx
        .transaction()
        .query_one(
            "SELECT uuid_send(tenant_id), uuid_send(device_id), uuid_send(actor_id), \
                    status, floor(extract(epoch FROM clock_timestamp()) * 1000000)::bigint \
             FROM atago.dp_lane_b_configure_gateway_settler(\
                 encode($1::bytea, 'hex')::uuid, \
                 encode($2::bytea, 'hex')::uuid, \
                 encode($3::bytea, 'hex')::uuid, \
                 $4)",
            &[&tenant_b, &dev_b, &act_b, &req.status],
        )
        .map_err(|e| map_dp_pg_error(&e))?;
    Ok(DpSettlerConfigureReply {
        tenant_id: uuid_col(&row, 0)?,
        device_id: uuid_col(&row, 1)?,
        actor_id: uuid_col(&row, 2)?,
        status: col(&row, 3)?,
        server_now_micros: col(&row, 4)?,
    })
}

/// Cancels a `PENDING` intent in PostgreSQL via `dp_api_cancel_intent` (`E-252`).
pub fn cancel_payment_intent(
    tx: &mut VerifiedApiTx<'_>,
    intent_id: [u8; UUID_LEN],
    mut base_reply: DpIntentReply,
) -> Result<DpIntentReply, ServerError> {
    let tenant = tx.tenant_id();
    let tenant_b: &[u8] = &tenant;
    let intent_b: &[u8] = &intent_id;
    let row = tx
        .transaction()
        .query_one(
            "SELECT did_cancel, uuid_send(intent_id), external_ref, provider_code, status, \
                    paid_at_us, uuid_send(settled_event_id), needs_review, hold_reason, \
                    floor(extract(epoch FROM clock_timestamp()) * 1000000)::bigint \
             FROM atago.dp_api_cancel_intent(\
                 encode($1::bytea, 'hex')::uuid, \
                 encode($2::bytea, 'hex')::uuid)",
            &[&tenant_b, &intent_b],
        )
        .map_err(|e| map_dp_pg_error(&e))?;
    let status_raw: String = col(&row, 4)?;
    base_reply.status = PaymentIntentStatus::parse_code(&status_raw)
        .map_err(|_| ServerError::InvalidDatabaseValue)?;
    base_reply.paid_at_us = col(&row, 5)?;
    base_reply.settled_event_id = opt_uuid_col(&row, 6)?;
    base_reply.needs_review = col(&row, 7)?;
    base_reply.hold_reason = col(&row, 8)?;
    base_reply.server_now_micros = col(&row, 9)?;
    Ok(base_reply)
}

/// Resolves a verified webhook `(provider_code, external_ref, sub_account)` to tenant/intent.
pub fn resolve_intent_by_external_ref(
    auth: &dyn AuthDbConnector,
    provider_code: &str,
    external_ref: &str,
    provider_sub_account_id: Option<&str>,
) -> Result<ResolvedWebhookIntent, ServerError> {
    auth.run_lane_b_auth_tx(|tx| {
        let row = tx
            .query_one(
                "SELECT uuid_send(tenant_id), uuid_send(intent_id), uuid_send(profile_id), \
                        uuid_send(location_id), channel_kind, method_code, gross_minor, \
                        status, profile_lifecycle, settlement_bank_account \
                 FROM atago.dp_resolve_intent_by_external_ref($1, $2, $3)",
                &[&provider_code, &external_ref, &provider_sub_account_id],
            )
            .map_err(|e| map_dp_pg_error(&e))?;
        Ok(ResolvedWebhookIntent {
            tenant_id: uuid_col(&row, 0)?,
            intent_id: uuid_col(&row, 1)?,
            location_id: uuid_col(&row, 3)?,
            gross_minor: u64_col(&row, 6)?,
        })
    })
}

pub use crate::digital_payment_db_reconcile::{
    commit_settler_event, evaluate_gateway_delivery, get_payment_intent, persist_payment_intent,
    prepare_payment_intent,
};
