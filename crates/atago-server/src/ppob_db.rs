//! PostgreSQL persistence wrappers for migrations `0052` (RPCs 1–5) & `0053`
//! (`ppob_api_verify_intent_target_hash`) (RFC 12B-4 §5; ADR-0170 §15; E-267).

use atago_core::constants::{HASH_LEN, UUID_LEN};
use atago_core::ppob_common::PpobProductKind;
use openssl::sha::sha256;
use postgres::Row;

use crate::api_error::ServerError;
use crate::digital_payment_db::{col, opt_uuid_col, to_i64_minor, u64_col, uuid_col};
use crate::lane_b_session::VerifiedLaneBTx;
use crate::payment_gateway_types::{ProfileLifecycleStatus, ProviderRoutingMode};
use crate::ppob_biller_error::map_ppob_pg_error;
use crate::ppob_biller_types::{PpobBillerStatus, PpobProfileSpec, PpobStatusReport};
use crate::ppob_wire::{
    PpobIntentReply, PpobProfileUpsertReply, PpobProfileUpsertRequest, PpobSkuMapUpsertReply,
    PpobSkuMapUpsertRequest,
};
use crate::session::VerifiedApiTx;

const ACTIVE_PULL_KEY_HASH_BYTES: usize = 16;

/// Result of `ppob_api_prepare_intent`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreparedPpobIntent {
    Existing(PpobIntentReply),
    Ready {
        biller_provider_code: String,
        provider_sub_agent_id: String,
        vendor_sku_code: String,
        bill_amount_minor: Option<u64>,
        customer_admin_minor: u64,
        sell_price_minor: Option<u64>,
        server_now_us: i64,
    },
}

/// Parameters for `ppob_api_persist_intent`.
pub struct PersistPpobIntentInput<'a> {
    pub intent_id: [u8; UUID_LEN],
    pub profile_id: [u8; UUID_LEN],
    pub location_id: [u8; UUID_LEN],
    pub biller_provider_code: &'a str,
    pub provider_sub_agent_id: &'a str,
    pub external_ref: &'a str,
    pub product_code: &'a str,
    pub product_kind: PpobProductKind,
    pub customer_target_masked: &'a str,
    pub target_hash: [u8; HASH_LEN],
    pub bill_amount_minor: u64,
    pub customer_admin_minor: u64,
    pub sell_price_minor: u64,
    pub quoted_biller_cost_minor: Option<u64>,
    pub inquiry_ref: Option<&'a str>,
    pub expires_at_us: i64,
}

/// Full intent snapshot + profile metadata returned by `ppob_api_get_intent` (0% HPP).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedPpobIntent {
    pub profile: PpobProfileSpec,
    pub vendor_sku_code: Option<String>,
    pub below_cost_blocked: bool,
    pub reply: PpobIntentReply,
}

/// Upserts a non-custodial tenant PPOB profile via `ppob_lane_b_upsert_profile`.
pub fn upsert_ppob_profile(
    tx: &mut VerifiedLaneBTx<'_>,
    req: &PpobProfileUpsertRequest,
) -> Result<PpobProfileUpsertReply, ServerError> {
    let tenant = tx.tenant_id();
    let tenant_b: &[u8] = &tenant;
    let profile_b: &[u8] = &req.profile_id;
    let loc_b: Option<&[u8]> = req.location_id.as_ref().map(<[u8; UUID_LEN]>::as_slice);
    let no_blob: Option<&[u8]> = None;
    let row = tx
        .transaction()
        .query_one(
            "SELECT uuid_send(tenant_id), uuid_send(profile_id), uuid_send(location_id), \
                    routing_mode, biller_provider_code, provider_sub_agent_id, \
                    topup_va_display, lifecycle_status \
             FROM atago.ppob_lane_b_upsert_profile(\
                 encode($1::bytea, 'hex')::uuid, \
                 encode($2::bytea, 'hex')::uuid, \
                 CASE WHEN $3::bytea IS NULL THEN NULL ELSE encode($3::bytea, 'hex')::uuid END, \
                 $4, $5, $6, $7, $8, $9)",
            &[
                &tenant_b,
                &profile_b,
                &loc_b,
                &req.routing_mode.as_code(),
                &req.biller_provider_code,
                &req.provider_sub_agent_id,
                &req.topup_va_display,
                &req.lifecycle_status.as_code(),
                &no_blob,
            ],
        )
        .map_err(|e| map_ppob_pg_error(&e))?;
    Ok(PpobProfileUpsertReply {
        tenant_id: uuid_col(&row, 0)?,
        profile_id: uuid_col(&row, 1)?,
        location_id: opt_uuid_col(&row, 2)?,
        routing_mode: ProviderRoutingMode::parse_code(&col::<String>(&row, 3)?)
            .map_err(|_| ServerError::InvalidDatabaseValue)?,
        biller_provider_code: col(&row, 4)?,
        provider_sub_agent_id: col::<Option<String>>(&row, 5)?
            .ok_or(ServerError::InvalidDatabaseValue)?,
        topup_va_display: col::<Option<String>>(&row, 6)?
            .ok_or(ServerError::InvalidDatabaseValue)?,
        lifecycle_status: ProfileLifecycleStatus::parse_code(&col::<String>(&row, 7)?)
            .map_err(|_| ServerError::InvalidDatabaseValue)?,
    })
}

/// Upserts a canonical-to-vendor PPOB SKU mapping via `ppob_lane_b_upsert_sku_map`.
pub fn upsert_ppob_sku_map(
    tx: &mut VerifiedLaneBTx<'_>,
    req: &PpobSkuMapUpsertRequest,
) -> Result<PpobSkuMapUpsertReply, ServerError> {
    let tenant = tx.tenant_id();
    let tenant_b: &[u8] = &tenant;
    let cost = to_i64_minor(req.latest_biller_cost_minor)?;
    let sell = req.sell_price_minor.map(to_i64_minor).transpose()?;
    let admin = to_i64_minor(req.customer_admin_minor)?;
    let row = tx
        .transaction()
        .query_one(
            "SELECT uuid_send(tenant_id), product_code, product_kind, biller_provider_code, \
                    vendor_sku_code, latest_biller_cost_minor, sell_price_minor, \
                    customer_admin_minor, is_active \
             FROM atago.ppob_lane_b_upsert_sku_map(\
                 encode($1::bytea, 'hex')::uuid, $2, $3, $4, $5, $6, $7, $8, $9)",
            &[
                &tenant_b,
                &req.product_code,
                &req.product_kind.as_code(),
                &req.biller_provider_code,
                &req.vendor_sku_code,
                &cost,
                &sell,
                &admin,
                &req.is_active,
            ],
        )
        .map_err(|e| map_ppob_pg_error(&e))?;
    Ok(PpobSkuMapUpsertReply {
        tenant_id: uuid_col(&row, 0)?,
        product_code: col(&row, 1)?,
        product_kind: parse_db_product_kind(&col::<String>(&row, 2)?)?,
        biller_provider_code: col(&row, 3)?,
        vendor_sku_code: col(&row, 4)?,
        latest_biller_cost_minor: u64_col(&row, 5)?,
        sell_price_minor: opt_u64_col(&row, 6)?,
        customer_admin_minor: u64_col(&row, 7)?,
        is_active: col(&row, 8)?,
    })
}

/// Calls `ppob_api_prepare_intent` (RPC 3).
pub fn prepare_ppob_intent(
    tx: &mut VerifiedApiTx<'_>,
    intent_id: [u8; UUID_LEN],
    profile_id: [u8; UUID_LEN],
    location_id: [u8; UUID_LEN],
    product_code: &str,
    product_kind: PpobProductKind,
) -> Result<PreparedPpobIntent, ServerError> {
    let tenant = tx.tenant_id();
    let tenant_b: &[u8] = &tenant;
    let intent_b: &[u8] = &intent_id;
    let profile_b: &[u8] = &profile_id;
    let loc_b: &[u8] = &location_id;
    let row = tx
        .transaction()
        .query_one(
            "SELECT already_exists, biller_provider_code, provider_sub_agent_id, \
                    vendor_sku_code, external_ref, customer_target_masked, bill_amount_minor, \
                    customer_admin_minor, sell_price_minor, inquiry_ref, biller_status, \
                    serial_or_token, expires_at_us, uuid_send(settled_event_id), \
                    needs_review, hold_reason, server_now_us \
             FROM atago.ppob_api_prepare_intent(\
                 encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, \
                 encode($3::bytea, 'hex')::uuid, encode($4::bytea, 'hex')::uuid, $5, $6)",
            &[
                &tenant_b,
                &intent_b,
                &profile_b,
                &loc_b,
                &product_code,
                &product_kind.as_code(),
            ],
        )
        .map_err(|e| map_ppob_pg_error(&e))?;
    parse_prepare_row(
        intent_id,
        profile_id,
        location_id,
        product_code,
        product_kind,
        &row,
    )
}

fn parse_prepare_row(
    intent_id: [u8; UUID_LEN],
    profile_id: [u8; UUID_LEN],
    location_id: [u8; UUID_LEN],
    product_code: &str,
    product_kind: PpobProductKind,
    row: &Row,
) -> Result<PreparedPpobIntent, ServerError> {
    let already_exists: bool = col(row, 0)?;
    let biller_provider_code: String = col(row, 1)?;
    let sub_agent: String =
        col::<Option<String>>(row, 2)?.ok_or(ServerError::InvalidDatabaseValue)?;
    let server_now_us: i64 = col(row, 16)?;
    if already_exists {
        return Ok(PreparedPpobIntent::Existing(PpobIntentReply {
            intent_id,
            profile_id,
            location_id,
            biller_provider_code,
            external_ref: col::<Option<String>>(row, 4)?
                .ok_or(ServerError::InvalidDatabaseValue)?,
            product_code: product_code.to_owned(),
            product_kind,
            customer_target_masked: col::<Option<String>>(row, 5)?
                .ok_or(ServerError::InvalidDatabaseValue)?,
            bill_amount_minor: opt_u64_col(row, 6)?.ok_or(ServerError::InvalidDatabaseValue)?,
            customer_admin_minor: u64_col(row, 7)?,
            sell_price_minor: opt_u64_col(row, 8)?.ok_or(ServerError::InvalidDatabaseValue)?,
            inquiry_ref: col(row, 9)?,
            biller_status: PpobBillerStatus::parse_code(
                &col::<Option<String>>(row, 10)?.ok_or(ServerError::InvalidDatabaseValue)?,
            )
            .map_err(|_| ServerError::InvalidDatabaseValue)?,
            serial_or_token: col(row, 11)?,
            expires_at_us: col::<Option<i64>>(row, 12)?.ok_or(ServerError::InvalidDatabaseValue)?,
            settled_event_id: opt_uuid_col(row, 13)?,
            needs_review: col(row, 14)?,
            hold_reason: col(row, 15)?,
            server_now_micros: server_now_us,
        }));
    }
    Ok(PreparedPpobIntent::Ready {
        biller_provider_code,
        provider_sub_agent_id: sub_agent,
        vendor_sku_code: col::<Option<String>>(row, 3)?.ok_or(ServerError::InvalidDatabaseValue)?,
        bill_amount_minor: opt_u64_col(row, 6)?,
        customer_admin_minor: u64_col(row, 7)?,
        sell_price_minor: opt_u64_col(row, 8)?,
        server_now_us,
    })
}

/// Calls `ppob_api_persist_intent` (RPC 4) and returns Zero-HPP `PpobIntentReply`.
pub fn persist_ppob_intent(
    tx: &mut VerifiedApiTx<'_>,
    input: &PersistPpobIntentInput<'_>,
    server_now_us: i64,
) -> Result<PpobIntentReply, ServerError> {
    let tenant = tx.tenant_id();
    let tenant_b: &[u8] = &tenant;
    let intent_b: &[u8] = &input.intent_id;
    let profile_b: &[u8] = &input.profile_id;
    let loc_b: &[u8] = &input.location_id;
    let hash_b: &[u8] = &input.target_hash;
    let bill = to_i64_minor(input.bill_amount_minor)?;
    let admin = to_i64_minor(input.customer_admin_minor)?;
    let sell = to_i64_minor(input.sell_price_minor)?;
    let cost = input
        .quoted_biller_cost_minor
        .map(to_i64_minor)
        .transpose()?;
    let row = tx
        .transaction()
        .query_one(
            "SELECT uuid_send(intent_id), uuid_send(profile_id), uuid_send(location_id), \
                    biller_provider_code, external_ref, product_code, product_kind, \
                    customer_target_masked, bill_amount_minor, customer_admin_minor, \
                    sell_price_minor, inquiry_ref, biller_status, serial_or_token, \
                    expires_at_us, uuid_send(settled_event_id), needs_review, hold_reason \
             FROM atago.ppob_api_persist_intent(\
                 encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, \
                 encode($3::bytea, 'hex')::uuid, encode($4::bytea, 'hex')::uuid, \
                 $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)",
            &[
                &tenant_b,
                &intent_b,
                &profile_b,
                &loc_b,
                &input.biller_provider_code,
                &input.provider_sub_agent_id,
                &input.external_ref,
                &input.product_code,
                &input.product_kind.as_code(),
                &input.customer_target_masked,
                &hash_b,
                &bill,
                &admin,
                &sell,
                &cost,
                &input.inquiry_ref,
                &input.expires_at_us,
            ],
        )
        .map_err(|e| map_ppob_pg_error(&e))?;
    Ok(PpobIntentReply {
        intent_id: uuid_col(&row, 0)?,
        profile_id: uuid_col(&row, 1)?,
        location_id: uuid_col(&row, 2)?,
        biller_provider_code: col(&row, 3)?,
        external_ref: col(&row, 4)?,
        product_code: col(&row, 5)?,
        product_kind: parse_db_product_kind(&col::<String>(&row, 6)?)?,
        customer_target_masked: col(&row, 7)?,
        bill_amount_minor: u64_col(&row, 8)?,
        customer_admin_minor: u64_col(&row, 9)?,
        sell_price_minor: u64_col(&row, 10)?,
        inquiry_ref: col(&row, 11)?,
        biller_status: PpobBillerStatus::parse_code(&col::<String>(&row, 12)?)
            .map_err(|_| ServerError::InvalidDatabaseValue)?,
        serial_or_token: col(&row, 13)?,
        expires_at_us: col(&row, 14)?,
        settled_event_id: opt_uuid_col(&row, 15)?,
        needs_review: col(&row, 16)?,
        hold_reason: col(&row, 17)?,
        server_now_micros: server_now_us,
    })
}

/// Calls `ppob_api_get_intent` (RPC 5) and returns Zero-HPP `LoadedPpobIntent`.
pub fn get_ppob_intent(
    tx: &mut VerifiedApiTx<'_>,
    intent_id: [u8; UUID_LEN],
) -> Result<LoadedPpobIntent, ServerError> {
    let tenant = tx.tenant_id();
    let tenant_b: &[u8] = &tenant;
    let intent_b: &[u8] = &intent_id;
    let row = tx
        .transaction()
        .query_one(
            "SELECT uuid_send(intent_id), uuid_send(profile_id), uuid_send(location_id), \
                    biller_provider_code, provider_sub_agent_id, profile_lifecycle, external_ref, \
                    product_code, product_kind, vendor_sku_code, customer_target_masked, \
                    bill_amount_minor, customer_admin_minor, sell_price_minor, inquiry_ref, \
                    biller_status, serial_or_token, expires_at_us, uuid_send(settled_event_id), \
                    below_cost_blocked, needs_review, hold_reason, server_now_us \
             FROM atago.ppob_api_get_intent(\
                 encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid)",
            &[&tenant_b, &intent_b],
        )
        .map_err(|e| map_ppob_pg_error(&e))?;
    let profile_id = uuid_col(&row, 1)?;
    let location_id = uuid_col(&row, 2)?;
    let biller_provider_code: String = col(&row, 3)?;
    let sub_agent = col::<Option<String>>(&row, 4)?.ok_or(ServerError::InvalidDatabaseValue)?;
    let lifecycle = ProfileLifecycleStatus::parse_code(&col::<String>(&row, 5)?)
        .map_err(|_| ServerError::InvalidDatabaseValue)?;
    let reply = PpobIntentReply {
        intent_id: uuid_col(&row, 0)?,
        profile_id,
        location_id,
        biller_provider_code: biller_provider_code.clone(),
        external_ref: col(&row, 6)?,
        product_code: col(&row, 7)?,
        product_kind: parse_db_product_kind(&col::<String>(&row, 8)?)?,
        customer_target_masked: col(&row, 10)?,
        bill_amount_minor: u64_col(&row, 11)?,
        customer_admin_minor: u64_col(&row, 12)?,
        sell_price_minor: u64_col(&row, 13)?,
        inquiry_ref: col(&row, 14)?,
        biller_status: PpobBillerStatus::parse_code(&col::<String>(&row, 15)?)
            .map_err(|_| ServerError::InvalidDatabaseValue)?,
        serial_or_token: col(&row, 16)?,
        expires_at_us: col(&row, 17)?,
        settled_event_id: opt_uuid_col(&row, 18)?,
        needs_review: col(&row, 20)?,
        hold_reason: col(&row, 21)?,
        server_now_micros: col(&row, 22)?,
    };
    Ok(LoadedPpobIntent {
        profile: PpobProfileSpec {
            tenant_id: tenant,
            profile_id,
            location_id: Some(location_id),
            routing_mode: ProviderRoutingMode::PlatformSubAccount,
            biller_provider_code,
            provider_sub_agent_id: sub_agent,
            topup_va_display: String::new(),
            lifecycle_status: lifecycle,
        },
        vendor_sku_code: col(&row, 9)?,
        below_cost_blocked: col(&row, 19)?,
        reply,
    })
}

/// Calls `0053` `ppob_api_verify_intent_target_hash` for POSTPAID target verification.
pub fn verify_ppob_intent_target_hash(
    tx: &mut VerifiedApiTx<'_>,
    intent_id: [u8; UUID_LEN],
    target_hash: [u8; HASH_LEN],
) -> Result<bool, ServerError> {
    let tenant = tx.tenant_id();
    let tenant_b: &[u8] = &tenant;
    let intent_b: &[u8] = &intent_id;
    let hash_b: &[u8] = &target_hash;
    let row = tx
        .transaction()
        .query_one(
            "SELECT atago.ppob_api_verify_intent_target_hash(\
                 encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3)",
            &[&tenant_b, &intent_b, &hash_b],
        )
        .map_err(|e| map_ppob_pg_error(&e))?;
    col(&row, 0)
}

/// Builds a deterministic `(delivery_key, payload_sha256)` pair for PPOB Active Pull / sync execute.
pub fn build_ppob_active_pull_key_and_hash(report: &PpobStatusReport) -> (String, [u8; HASH_LEN]) {
    let canonical = format!(
        "ATAGO_PPOB_PULL_V1:{}:{}:{}:{}:{}:{}",
        report.biller_provider_code,
        report.external_ref,
        report.status.as_code(),
        report.biller_cost_minor.unwrap_or(0),
        report.serial_or_token.as_deref().unwrap_or(""),
        report.observed_at_us,
    );
    let digest = sha256(canonical.as_bytes());
    let mut key = String::from("ppob_pull_");
    const HEX: [u8; 16] = *b"0123456789abcdef";
    for &b in digest.iter().take(ACTIVE_PULL_KEY_HASH_BYTES) {
        if let (Some(&hi), Some(&lo)) =
            (HEX.get(usize::from(b >> 4)), HEX.get(usize::from(b & 0x0f)))
        {
            key.push(char::from(hi));
            key.push(char::from(lo));
        }
    }
    (key, digest)
}

fn parse_db_product_kind(raw: &str) -> Result<PpobProductKind, ServerError> {
    match raw {
        "PREPAID" => Ok(PpobProductKind::Prepaid),
        "POSTPAID" => Ok(PpobProductKind::Postpaid),
        _ => Err(ServerError::InvalidDatabaseValue),
    }
}

fn opt_u64_col(row: &Row, idx: usize) -> Result<Option<u64>, ServerError> {
    match col::<Option<i64>>(row, idx)? {
        None => Ok(None),
        Some(v) => u64::try_from(v)
            .map(Some)
            .map_err(|_| ServerError::InvalidDatabaseValue),
    }
}
