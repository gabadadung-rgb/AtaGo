//! Client-side deterministic CBOR wire codec for `/v1/b/ai/{policy/upsert,extract-lines,usage/status}`
//! locked 1:1 to `atago-server::heavy_brain_wire` (ADR-0173, 13B-gamma).
//!
//! Accepts strictly human-approved `ConfirmedCloudVlmPayload` (Zero-Catalog Leakage).

use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_neuro_runtime::ConfirmedCloudVlmPayload;

use crate::error::ClientEngineError;

const WIRE_SCHEMA_V1: u64 = 1;
/// Parity byte limit for serialized AI extract-lines CBOR requests (640 KiB).
pub const MAX_CLIENT_AI_CBOR_BYTES: usize = 655_360;
const MAX_CLIENT_AI_LINES: usize = 64;
const MAX_CLIENT_AI_PROVIDER_BYTES: usize = 32;
const MAX_CLIENT_AI_FIELD_BYTES: usize = 128;
const MAX_CLIENT_AI_CONFIDENCE_BPS: u16 = 10_000;

const KEY_SCHEMA: &str = "schema";
const KEY_ENABLED: &str = "enabled";
const KEY_PROVIDER_CODE: &str = "provider_code";
const KEY_DAILY_REQUEST_QUOTA: &str = "daily_request_quota";
const KEY_MAX_OUTPUT_TOKENS: &str = "max_output_tokens";
const KEY_DEDUP_TTL_SECS: &str = "dedup_ttl_secs";
const KEY_REQUESTS_USED: &str = "requests_used";
const KEY_CACHE_HITS: &str = "cache_hits";
const KEY_TOKENS_USED: &str = "tokens_used";
const KEY_REQUEST_BLAKE3: &str = "request_blake3";
const KEY_LINES: &str = "lines";
const KEY_CROPS: &str = "crops";
const KEY_CACHE_HIT: &str = "cache_hit";
const KEY_OUTPUT_TOKENS: &str = "output_tokens";
const KEY_ROW_INDEX: &str = "row_index";
const KEY_ITEM_TEXT: &str = "item_text";
const KEY_QTY_TEXT: &str = "qty_text";
const KEY_UOM_TEXT: &str = "uom_text";
const KEY_PRICE_TEXT: &str = "price_text";
const KEY_CONFIDENCE_BPS: &str = "confidence_bps";
const KEY_HOLE_ID: &str = "hole_id";
const KEY_X: &str = "x";
const KEY_Y: &str = "y";
const KEY_W: &str = "w";
const KEY_H: &str = "h";
const KEY_LUMA_BYTES: &str = "luma_bytes";
const KEY_SERVER_NOW_MICROS: &str = "server_now_micros";

const EXTRACT_REPLY_ALLOWED: [&str; 9] = [
    KEY_SCHEMA,
    KEY_PROVIDER_CODE,
    KEY_REQUEST_BLAKE3,
    KEY_CACHE_HIT,
    KEY_OUTPUT_TOKENS,
    KEY_REQUESTS_USED,
    KEY_DAILY_REQUEST_QUOTA,
    KEY_LINES,
    KEY_SERVER_NOW_MICROS,
];
const USAGE_REPLY_ALLOWED: [&str; 10] = [
    KEY_SCHEMA,
    KEY_ENABLED,
    KEY_PROVIDER_CODE,
    KEY_DAILY_REQUEST_QUOTA,
    KEY_MAX_OUTPUT_TOKENS,
    KEY_DEDUP_TTL_SECS,
    KEY_REQUESTS_USED,
    KEY_CACHE_HITS,
    KEY_TOKENS_USED,
    KEY_SERVER_NOW_MICROS,
];
const LINE_REPLY_ALLOWED: [&str; 6] = [
    KEY_ROW_INDEX,
    KEY_ITEM_TEXT,
    KEY_QTY_TEXT,
    KEY_UOM_TEXT,
    KEY_PRICE_TEXT,
    KEY_CONFIDENCE_BPS,
];

/// Client request for `POST /v1/b/ai/policy/upsert`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientAiPolicyUpsertInput {
    pub enabled: bool,
    pub provider_code: String,
    pub daily_request_quota: u32,
    pub max_output_tokens: u32,
    pub dedup_ttl_secs: u32,
}

/// Decoded line returned by `POST /v1/b/ai/extract-lines` for local Tier-0 SKU matching.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientAiExtractedLine {
    pub row_index: u16,
    pub item_text: String,
    pub qty_text: String,
    pub uom_text: String,
    pub price_text: String,
    pub confidence_bps: u16,
}

/// Decoded reply for `POST /v1/b/ai/extract-lines`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientAiExtractReply {
    pub provider_code: String,
    pub request_blake3: [u8; 32],
    pub cache_hit: bool,
    pub output_tokens: u32,
    pub requests_used: u32,
    pub daily_request_quota: u32,
    pub lines: Vec<ClientAiExtractedLine>,
    pub server_now_micros: i64,
}

/// Decoded reply for `POST /v1/b/ai/usage/status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientAiUsageStatusReply {
    pub enabled: bool,
    pub provider_code: String,
    pub daily_request_quota: u32,
    pub max_output_tokens: u32,
    pub dedup_ttl_secs: u32,
    pub requests_used: u32,
    pub cache_hits: u32,
    pub tokens_used: u64,
    pub server_now_micros: i64,
}

fn sort_entries<'a>(mut entries: Vec<(&'a str, CborValue<'a>)>) -> Vec<(&'a str, CborValue<'a>)> {
    entries.sort_by(|(a, _), (b, _)| {
        a.len()
            .cmp(&b.len())
            .then_with(|| a.as_bytes().cmp(b.as_bytes()))
    });
    entries
}

fn encode_sorted_map(entries: Vec<(&str, CborValue<'_>)>) -> Result<Vec<u8>, ClientEngineError> {
    let encoded =
        encode(&CborValue::Map(sort_entries(entries))).map_err(ClientEngineError::Domain)?;
    if encoded.len() > MAX_CLIENT_AI_CBOR_BYTES {
        return Err(ClientEngineError::PayloadTooLarge);
    }
    Ok(encoded)
}

/// Encodes `POST /v1/b/ai/policy/upsert` CBOR body.
pub fn encode_client_ai_policy_upsert_request(
    input: &ClientAiPolicyUpsertInput,
) -> Result<Vec<u8>, ClientEngineError> {
    if input.provider_code.is_empty() || input.provider_code.len() > MAX_CLIENT_AI_PROVIDER_BYTES {
        return Err(ClientEngineError::InvalidServerResponse);
    }
    encode_sorted_map(vec![
        (KEY_SCHEMA, CborValue::Uint(WIRE_SCHEMA_V1)),
        (KEY_ENABLED, CborValue::Uint(u64::from(input.enabled))),
        (KEY_PROVIDER_CODE, CborValue::Text(&input.provider_code)),
        (
            KEY_DAILY_REQUEST_QUOTA,
            CborValue::Uint(u64::from(input.daily_request_quota)),
        ),
        (
            KEY_MAX_OUTPUT_TOKENS,
            CborValue::Uint(u64::from(input.max_output_tokens)),
        ),
        (
            KEY_DEDUP_TTL_SECS,
            CborValue::Uint(u64::from(input.dedup_ttl_secs)),
        ),
    ])
}

/// Encodes `POST /v1/b/ai/usage/status` CBOR body.
pub fn encode_client_ai_usage_status_request() -> Result<Vec<u8>, ClientEngineError> {
    encode_sorted_map(vec![(KEY_SCHEMA, CborValue::Uint(WIRE_SCHEMA_V1))])
}

/// Encodes `POST /v1/b/ai/extract-lines` strictly from a human-confirmed `ConfirmedCloudVlmPayload`.
pub fn encode_client_ai_extract_request(
    payload: &ConfirmedCloudVlmPayload,
) -> Result<Vec<u8>, ClientEngineError> {
    let line_maps: Vec<Vec<(&str, CborValue<'_>)>> = payload
        .lines()
        .iter()
        .map(|l| {
            sort_entries(vec![
                (KEY_ROW_INDEX, CborValue::Uint(u64::from(l.row_index))),
                (KEY_ITEM_TEXT, CborValue::Text(&l.item_text)),
                (KEY_QTY_TEXT, CborValue::Text(&l.qty_text)),
                (KEY_UOM_TEXT, CborValue::Text(&l.uom_text)),
                (KEY_PRICE_TEXT, CborValue::Text(&l.price_text)),
            ])
        })
        .collect();
    let crop_maps: Vec<Vec<(&str, CborValue<'_>)>> = payload
        .crops()
        .iter()
        .map(|c| {
            sort_entries(vec![
                (KEY_HOLE_ID, CborValue::Uint(u64::from(c.hole_id))),
                (KEY_X, CborValue::Uint(u64::from(c.bbox.x()))),
                (KEY_Y, CborValue::Uint(u64::from(c.bbox.y()))),
                (KEY_W, CborValue::Uint(u64::from(c.bbox.w()))),
                (KEY_H, CborValue::Uint(u64::from(c.bbox.h()))),
                (KEY_LUMA_BYTES, CborValue::Bytes(&c.luma_bytes)),
            ])
        })
        .collect();
    let lines_val = if line_maps.is_empty() {
        CborValue::TextList(Vec::new())
    } else {
        CborValue::MapList(line_maps)
    };
    let crops_val = if crop_maps.is_empty() {
        CborValue::TextList(Vec::new())
    } else {
        CborValue::MapList(crop_maps)
    };
    encode_sorted_map(vec![
        (KEY_SCHEMA, CborValue::Uint(WIRE_SCHEMA_V1)),
        (
            KEY_REQUEST_BLAKE3,
            CborValue::Bytes(payload.request_blake3()),
        ),
        (KEY_LINES, lines_val),
        (KEY_CROPS, crops_val),
    ])
}

fn find_key<'a, 'b>(
    entries: &'b [(&'a str, CborValue<'a>)],
    key: &str,
) -> Option<&'b CborValue<'a>> {
    entries.iter().find(|(k, _)| *k == key).map(|(_, v)| v)
}

fn req_u64(entries: &[(&str, CborValue<'_>)], key: &str) -> Result<u64, ClientEngineError> {
    match find_key(entries, key) {
        Some(CborValue::Uint(v)) => Ok(*v),
        _ => Err(ClientEngineError::InvalidServerResponse),
    }
}

fn req_bool_u64(entries: &[(&str, CborValue<'_>)], key: &str) -> Result<bool, ClientEngineError> {
    match req_u64(entries, key)? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(ClientEngineError::InvalidServerResponse),
    }
}

fn req_text<'a>(
    entries: &[(&'a str, CborValue<'a>)],
    key: &str,
    max_len: usize,
) -> Result<&'a str, ClientEngineError> {
    match find_key(entries, key) {
        Some(CborValue::Text(s)) if s.len() <= max_len => Ok(s),
        _ => Err(ClientEngineError::InvalidServerResponse),
    }
}

fn decode_checked_map<'a>(
    raw: &'a [u8],
    allowed: &[&str],
) -> Result<Vec<(&'a str, CborValue<'a>)>, ClientEngineError> {
    if raw.len() > MAX_CLIENT_AI_CBOR_BYTES {
        return Err(ClientEngineError::PayloadTooLarge);
    }
    let val = decode_deterministic(raw).map_err(|_| ClientEngineError::InvalidServerResponse)?;
    let CborValue::Map(entries) = val else {
        return Err(ClientEngineError::InvalidServerResponse);
    };
    for (k, _) in &entries {
        if !allowed.contains(k) {
            return Err(ClientEngineError::InvalidServerResponse);
        }
    }
    if req_u64(&entries, KEY_SCHEMA)? != WIRE_SCHEMA_V1 {
        return Err(ClientEngineError::InvalidServerResponse);
    }
    Ok(entries)
}

/// Decodes reply from `POST /v1/b/ai/extract-lines` (rejects any unknown key fail-closed).
pub fn decode_client_ai_extract_reply(
    raw: &[u8],
) -> Result<ClientAiExtractReply, ClientEngineError> {
    let entries = decode_checked_map(raw, &EXTRACT_REPLY_ALLOWED)?;
    let provider_code =
        req_text(&entries, KEY_PROVIDER_CODE, MAX_CLIENT_AI_PROVIDER_BYTES)?.to_owned();
    let Some(CborValue::Bytes(hash_slice)) = find_key(&entries, KEY_REQUEST_BLAKE3) else {
        return Err(ClientEngineError::InvalidServerResponse);
    };
    if hash_slice.len() != 32 {
        return Err(ClientEngineError::InvalidServerResponse);
    }
    let mut request_blake3 = [0u8; 32];
    request_blake3.copy_from_slice(hash_slice);
    let cache_hit = req_bool_u64(&entries, KEY_CACHE_HIT)?;
    let output_tokens = u32::try_from(req_u64(&entries, KEY_OUTPUT_TOKENS)?)
        .map_err(|_| ClientEngineError::InvalidServerResponse)?;
    let requests_used = u32::try_from(req_u64(&entries, KEY_REQUESTS_USED)?)
        .map_err(|_| ClientEngineError::InvalidServerResponse)?;
    let daily_request_quota = u32::try_from(req_u64(&entries, KEY_DAILY_REQUEST_QUOTA)?)
        .map_err(|_| ClientEngineError::InvalidServerResponse)?;
    let server_now_micros = i64::try_from(req_u64(&entries, KEY_SERVER_NOW_MICROS)?)
        .map_err(|_| ClientEngineError::InvalidServerResponse)?;

    let raw_rows: &[Vec<(&str, CborValue<'_>)>] = match find_key(&entries, KEY_LINES) {
        Some(CborValue::MapList(rows)) => rows.as_slice(),
        Some(CborValue::TextList(empty)) if empty.is_empty() => &[],
        _ => return Err(ClientEngineError::InvalidServerResponse),
    };
    if raw_rows.len() > MAX_CLIENT_AI_LINES {
        return Err(ClientEngineError::InvalidServerResponse);
    }
    let mut lines = Vec::with_capacity(raw_rows.len());
    for row in raw_rows {
        for (k, _) in row {
            if !LINE_REPLY_ALLOWED.contains(k) {
                return Err(ClientEngineError::InvalidServerResponse);
            }
        }
        let row_index = u16::try_from(req_u64(row, KEY_ROW_INDEX)?)
            .map_err(|_| ClientEngineError::InvalidServerResponse)?;
        let confidence_bps = u16::try_from(req_u64(row, KEY_CONFIDENCE_BPS)?)
            .map_err(|_| ClientEngineError::InvalidServerResponse)?;
        if confidence_bps > MAX_CLIENT_AI_CONFIDENCE_BPS {
            return Err(ClientEngineError::InvalidServerResponse);
        }
        lines.push(ClientAiExtractedLine {
            row_index,
            item_text: req_text(row, KEY_ITEM_TEXT, MAX_CLIENT_AI_FIELD_BYTES)?.to_owned(),
            qty_text: req_text(row, KEY_QTY_TEXT, MAX_CLIENT_AI_FIELD_BYTES)?.to_owned(),
            uom_text: req_text(row, KEY_UOM_TEXT, MAX_CLIENT_AI_FIELD_BYTES)?.to_owned(),
            price_text: req_text(row, KEY_PRICE_TEXT, MAX_CLIENT_AI_FIELD_BYTES)?.to_owned(),
            confidence_bps,
        });
    }
    Ok(ClientAiExtractReply {
        provider_code,
        request_blake3,
        cache_hit,
        output_tokens,
        requests_used,
        daily_request_quota,
        lines,
        server_now_micros,
    })
}

/// Decodes reply from `POST /v1/b/ai/usage/status`.
pub fn decode_client_ai_usage_status_reply(
    raw: &[u8],
) -> Result<ClientAiUsageStatusReply, ClientEngineError> {
    let entries = decode_checked_map(raw, &USAGE_REPLY_ALLOWED)?;
    Ok(ClientAiUsageStatusReply {
        enabled: req_bool_u64(&entries, KEY_ENABLED)?,
        provider_code: req_text(&entries, KEY_PROVIDER_CODE, MAX_CLIENT_AI_PROVIDER_BYTES)?
            .to_owned(),
        daily_request_quota: u32::try_from(req_u64(&entries, KEY_DAILY_REQUEST_QUOTA)?)
            .map_err(|_| ClientEngineError::InvalidServerResponse)?,
        max_output_tokens: u32::try_from(req_u64(&entries, KEY_MAX_OUTPUT_TOKENS)?)
            .map_err(|_| ClientEngineError::InvalidServerResponse)?,
        dedup_ttl_secs: u32::try_from(req_u64(&entries, KEY_DEDUP_TTL_SECS)?)
            .map_err(|_| ClientEngineError::InvalidServerResponse)?,
        requests_used: u32::try_from(req_u64(&entries, KEY_REQUESTS_USED)?)
            .map_err(|_| ClientEngineError::InvalidServerResponse)?,
        cache_hits: u32::try_from(req_u64(&entries, KEY_CACHE_HITS)?)
            .map_err(|_| ClientEngineError::InvalidServerResponse)?,
        tokens_used: req_u64(&entries, KEY_TOKENS_USED)?,
        server_now_micros: i64::try_from(req_u64(&entries, KEY_SERVER_NOW_MICROS)?)
            .map_err(|_| ClientEngineError::InvalidServerResponse)?,
    })
}
