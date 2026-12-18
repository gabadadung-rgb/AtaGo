//! PostgreSQL persistence wrappers for migration `0054` (`ai_lane_b_*` RPCs, ADR-0173).

use crate::api_error::ServerError;
use crate::heavy_brain_error::map_heavy_brain_pg_error;
use crate::heavy_brain_types::{
    AiPolicyReply, AiPolicyUpsertRequest, AiUsageStatusReply, AI_WIRE_SCHEMA_V1,
};
use crate::lane_b_session::VerifiedLaneBTx;

const MICROS_PER_DAY: i64 = 86_400_000_000;

/// Converts Unix UTC microseconds into an ISO `YYYY-MM-DD` UTC date string using pure integer math.
pub fn utc_date_string_from_micros(now_us: i64) -> Result<String, ServerError> {
    if now_us < 0 {
        return Err(ServerError::InternalServerError);
    }
    let z = (now_us / MICROS_PER_DAY) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    Ok(format!("{year:04}-{m:02}-{d:02}"))
}

fn u32_col(row: &postgres::Row, idx: usize) -> Result<u32, ServerError> {
    let raw: i32 = row
        .try_get(idx)
        .map_err(|_| ServerError::InvalidDatabaseValue)?;
    u32::try_from(raw).map_err(|_| ServerError::InvalidDatabaseValue)
}

fn u64_col(row: &postgres::Row, idx: usize) -> Result<u64, ServerError> {
    let raw: i64 = row
        .try_get(idx)
        .map_err(|_| ServerError::InvalidDatabaseValue)?;
    u64::try_from(raw).map_err(|_| ServerError::InvalidDatabaseValue)
}

/// Outcome of `atago.ai_lane_b_begin_extract`.
#[derive(Debug, Clone)]
pub struct BeginAiExtractOutcome {
    pub cache_hit: bool,
    pub provider_id: String,
    pub max_output_tokens: u32,
    pub dedup_ttl_secs: u32,
    pub requests_used: u32,
    pub daily_request_quota: u32,
    pub cached_reply_cbor: Option<Vec<u8>>,
    pub cached_output_tokens: u32,
}

/// Upserts tenant AI opt-in policy via `atago.ai_lane_b_upsert_policy`.
pub fn upsert_tenant_ai_policy(
    tx: &mut VerifiedLaneBTx<'_>,
    req: &AiPolicyUpsertRequest,
    now_us: i64,
) -> Result<AiPolicyReply, ServerError> {
    let tid = tx.tenant_id();
    let tid_slice: &[u8] = &tid;
    let quota_i32 =
        i32::try_from(req.daily_request_quota).map_err(|_| ServerError::InvalidDatabaseValue)?;
    let tok_i32 =
        i32::try_from(req.max_output_tokens).map_err(|_| ServerError::InvalidDatabaseValue)?;
    let ttl_i32 =
        i32::try_from(req.dedup_ttl_secs).map_err(|_| ServerError::InvalidDatabaseValue)?;
    let row = tx
        .transaction()
        .query_one(
            "SELECT enabled, provider_code, daily_request_quota, max_output_tokens, dedup_ttl_secs \
             FROM atago.ai_lane_b_upsert_policy(encode($1::bytea, 'hex')::uuid, $2, $3, $4, $5, $6, $7)",
            &[
                &tid_slice,
                &req.enabled,
                &req.provider_code,
                &quota_i32,
                &tok_i32,
                &ttl_i32,
                &now_us,
            ],
        )
        .map_err(|e| map_heavy_brain_pg_error(&e))?;
    Ok(AiPolicyReply {
        enabled: row
            .try_get(0)
            .map_err(|_| ServerError::InvalidDatabaseValue)?,
        provider_code: row
            .try_get(1)
            .map_err(|_| ServerError::InvalidDatabaseValue)?,
        daily_request_quota: u32_col(&row, 2)?,
        max_output_tokens: u32_col(&row, 3)?,
        dedup_ttl_secs: u32_col(&row, 4)?,
        server_now_micros: now_us,
    })
}

/// Reads current tenant AI policy and daily usage via `atago.ai_lane_b_get_usage_status`.
pub fn get_tenant_ai_usage_status(
    tx: &mut VerifiedLaneBTx<'_>,
    now_us: i64,
) -> Result<AiUsageStatusReply, ServerError> {
    let tid = tx.tenant_id();
    let tid_slice: &[u8] = &tid;
    let biz_date = utc_date_string_from_micros(now_us)?;
    let row = tx
        .transaction()
        .query_one(
            "SELECT enabled, provider_code, daily_request_quota, max_output_tokens, \
                    dedup_ttl_secs, requests_used, cache_hits, tokens_used \
             FROM atago.ai_lane_b_get_usage_status(encode($1::bytea, 'hex')::uuid, $2::text::date)",
            &[&tid_slice, &biz_date],
        )
        .map_err(|e| map_heavy_brain_pg_error(&e))?;
    Ok(AiUsageStatusReply {
        enabled: row
            .try_get(0)
            .map_err(|_| ServerError::InvalidDatabaseValue)?,
        provider_code: row
            .try_get(1)
            .map_err(|_| ServerError::InvalidDatabaseValue)?,
        daily_request_quota: u32_col(&row, 2)?,
        max_output_tokens: u32_col(&row, 3)?,
        dedup_ttl_secs: u32_col(&row, 4)?,
        requests_used: u32_col(&row, 5)?,
        cache_hits: u32_col(&row, 6)?,
        tokens_used: u64_col(&row, 7)?,
        server_now_micros: now_us,
    })
}

/// Checks opt-in, active dedup cache hit, or reserves daily quota atomically.
pub fn begin_ai_extract(
    tx: &mut VerifiedLaneBTx<'_>,
    request_blake3: &[u8; 32],
    now_us: i64,
) -> Result<BeginAiExtractOutcome, ServerError> {
    let tid = tx.tenant_id();
    let tid_slice: &[u8] = &tid;
    let hash_slice: &[u8] = request_blake3.as_slice();
    let schema_i32 =
        i32::try_from(AI_WIRE_SCHEMA_V1).map_err(|_| ServerError::InternalServerError)?;
    let biz_date = utc_date_string_from_micros(now_us)?;
    let row = tx
        .transaction()
        .query_one(
            "SELECT cache_hit, provider_id, max_output_tokens, dedup_ttl_secs, \
                    requests_used, daily_request_quota, cached_reply_cbor, cached_output_tokens \
             FROM atago.ai_lane_b_begin_extract(encode($1::bytea, 'hex')::uuid, $2, $3, $4::text::date, $5)",
            &[&tid_slice, &schema_i32, &hash_slice, &biz_date, &now_us],
        )
        .map_err(|e| map_heavy_brain_pg_error(&e))?;
    Ok(BeginAiExtractOutcome {
        cache_hit: row
            .try_get(0)
            .map_err(|_| ServerError::InvalidDatabaseValue)?,
        provider_id: row
            .try_get(1)
            .map_err(|_| ServerError::InvalidDatabaseValue)?,
        max_output_tokens: u32_col(&row, 2)?,
        dedup_ttl_secs: u32_col(&row, 3)?,
        requests_used: u32_col(&row, 4)?,
        daily_request_quota: u32_col(&row, 5)?,
        cached_reply_cbor: row
            .try_get(6)
            .map_err(|_| ServerError::InvalidDatabaseValue)?,
        cached_output_tokens: u32_col(&row, 7)?,
    })
}

/// Commits extracted CBOR lines to dedup cache (`ON CONFLICT DO UPDATE`) and accumulates tokens.
pub fn commit_ai_extract(
    tx: &mut VerifiedLaneBTx<'_>,
    provider_id: &str,
    request_blake3: &[u8; 32],
    reply_cbor: &[u8],
    output_tokens: u32,
    now_us: i64,
) -> Result<(), ServerError> {
    let tid = tx.tenant_id();
    let tid_slice: &[u8] = &tid;
    let hash_slice: &[u8] = request_blake3.as_slice();
    let schema_i32 =
        i32::try_from(AI_WIRE_SCHEMA_V1).map_err(|_| ServerError::InternalServerError)?;
    let tokens_i32 = i32::try_from(output_tokens).map_err(|_| ServerError::InvalidDatabaseValue)?;
    let biz_date = utc_date_string_from_micros(now_us)?;
    let _ = tx
        .transaction()
        .execute(
            "SELECT atago.ai_lane_b_commit_extract(\
                encode($1::bytea, 'hex')::uuid, $2, $3, $4, $5, $6, $7::text::date, $8)",
            &[
                &tid_slice,
                &provider_id,
                &schema_i32,
                &hash_slice,
                &reply_cbor,
                &tokens_i32,
                &biz_date,
                &now_us,
            ],
        )
        .map_err(|e| map_heavy_brain_pg_error(&e))?;
    Ok(())
}
