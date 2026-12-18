//! Deterministic CBOR wire codecs for `/v1/b/ai/{policy/upsert,extract-lines,usage/status}`
//! enforcing strict closed-key allowlists (Zero-Catalog Leakage, ADR-0173).

use atago_core::cbor::CborValue;

use crate::api_error::ServerError;
use crate::heavy_brain_error::HeavyBrainError;
use crate::heavy_brain_types::{
    validate_ai_provider_code, validate_ai_text_field, AiBoundedCropInput, AiExtractLinesReply,
    AiExtractLinesRequest, AiExtractedLine, AiPolicyReply, AiPolicyUpsertRequest, AiRawLineInput,
    AiUsageStatusReply, AI_CONFIDENCE_BPS_MAX, AI_COORD_SCALE, AI_WIRE_SCHEMA_V1, MAX_AI_CROPS,
    MAX_AI_DAILY_QUOTA, MAX_AI_DEDUP_TTL_SECS, MAX_AI_LINES, MAX_AI_OUTPUT_TOKENS,
    MAX_SINGLE_CROP_BYTES, MAX_TOTAL_CROP_BYTES, MIN_AI_DAILY_QUOTA, MIN_AI_DEDUP_TTL_SECS,
    MIN_AI_OUTPUT_TOKENS,
};
pub use crate::heavy_brain_wire_codec::compute_ai_request_blake3;
use crate::heavy_brain_wire_codec::{
    decode_map_strict, encode_cbor_map, ensure_nested_allowlist, find_key, req_bool_u64,
    req_bytes32, req_map_list, req_text, req_u64, sort_map_entries, KEY_SCHEMA,
};
use crate::wire_cbor::KEY_SERVER_NOW_MICROS;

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

const POLICY_REQ_ALLOWED: [&str; 6] = [
    KEY_SCHEMA,
    KEY_ENABLED,
    KEY_PROVIDER_CODE,
    KEY_DAILY_REQUEST_QUOTA,
    KEY_MAX_OUTPUT_TOKENS,
    KEY_DEDUP_TTL_SECS,
];
const USAGE_REQ_ALLOWED: [&str; 1] = [KEY_SCHEMA];
const EXTRACT_REQ_ALLOWED: [&str; 4] = [KEY_SCHEMA, KEY_REQUEST_BLAKE3, KEY_LINES, KEY_CROPS];
const RAW_LINE_ALLOWED: [&str; 5] = [
    KEY_ROW_INDEX,
    KEY_ITEM_TEXT,
    KEY_QTY_TEXT,
    KEY_UOM_TEXT,
    KEY_PRICE_TEXT,
];
const CROP_ALLOWED: [&str; 6] = [KEY_HOLE_ID, KEY_X, KEY_Y, KEY_W, KEY_H, KEY_LUMA_BYTES];
const CACHED_LINES_ALLOWED: [&str; 2] = [KEY_SCHEMA, KEY_LINES];
const EXTRACTED_LINE_ALLOWED: [&str; 6] = [
    KEY_ROW_INDEX,
    KEY_ITEM_TEXT,
    KEY_QTY_TEXT,
    KEY_UOM_TEXT,
    KEY_PRICE_TEXT,
    KEY_CONFIDENCE_BPS,
];

/// Decodes `POST /v1/b/ai/policy/upsert` CBOR body.
pub fn decode_ai_policy_upsert_request(raw: &[u8]) -> Result<AiPolicyUpsertRequest, ServerError> {
    let entries = decode_map_strict(raw, &POLICY_REQ_ALLOWED)?;
    let enabled = req_bool_u64(&entries, KEY_ENABLED)?;
    let provider_code = req_text(&entries, KEY_PROVIDER_CODE)?.to_owned();
    validate_ai_provider_code(&provider_code).map_err(ServerError::HeavyBrain)?;
    let daily_request_quota =
        u32::try_from(req_u64(&entries, KEY_DAILY_REQUEST_QUOTA)?).map_err(|_| {
            ServerError::HeavyBrain(HeavyBrainError::InvalidField {
                field: KEY_DAILY_REQUEST_QUOTA,
            })
        })?;
    let max_output_tokens =
        u32::try_from(req_u64(&entries, KEY_MAX_OUTPUT_TOKENS)?).map_err(|_| {
            ServerError::HeavyBrain(HeavyBrainError::InvalidField {
                field: KEY_MAX_OUTPUT_TOKENS,
            })
        })?;
    let dedup_ttl_secs = u32::try_from(req_u64(&entries, KEY_DEDUP_TTL_SECS)?).map_err(|_| {
        ServerError::HeavyBrain(HeavyBrainError::InvalidField {
            field: KEY_DEDUP_TTL_SECS,
        })
    })?;
    if !(MIN_AI_DAILY_QUOTA..=MAX_AI_DAILY_QUOTA).contains(&daily_request_quota) {
        return Err(ServerError::HeavyBrain(HeavyBrainError::InvalidField {
            field: KEY_DAILY_REQUEST_QUOTA,
        }));
    }
    if !(MIN_AI_OUTPUT_TOKENS..=MAX_AI_OUTPUT_TOKENS).contains(&max_output_tokens) {
        return Err(ServerError::HeavyBrain(HeavyBrainError::InvalidField {
            field: KEY_MAX_OUTPUT_TOKENS,
        }));
    }
    if !(MIN_AI_DEDUP_TTL_SECS..=MAX_AI_DEDUP_TTL_SECS).contains(&dedup_ttl_secs) {
        return Err(ServerError::HeavyBrain(HeavyBrainError::InvalidField {
            field: KEY_DEDUP_TTL_SECS,
        }));
    }
    Ok(AiPolicyUpsertRequest {
        enabled,
        provider_code,
        daily_request_quota,
        max_output_tokens,
        dedup_ttl_secs,
    })
}

/// Encodes reply for `POST /v1/b/ai/policy/upsert`.
pub fn encode_ai_policy_reply(reply: &AiPolicyReply) -> Result<Vec<u8>, ServerError> {
    let now_u64 =
        u64::try_from(reply.server_now_micros).map_err(|_| ServerError::InternalServerError)?;
    encode_cbor_map(vec![
        (KEY_SCHEMA, CborValue::Uint(AI_WIRE_SCHEMA_V1)),
        (KEY_ENABLED, CborValue::Uint(u64::from(reply.enabled))),
        (KEY_PROVIDER_CODE, CborValue::Text(&reply.provider_code)),
        (
            KEY_DAILY_REQUEST_QUOTA,
            CborValue::Uint(u64::from(reply.daily_request_quota)),
        ),
        (
            KEY_MAX_OUTPUT_TOKENS,
            CborValue::Uint(u64::from(reply.max_output_tokens)),
        ),
        (
            KEY_DEDUP_TTL_SECS,
            CborValue::Uint(u64::from(reply.dedup_ttl_secs)),
        ),
        (KEY_SERVER_NOW_MICROS, CborValue::Uint(now_u64)),
    ])
}

/// Decodes `POST /v1/b/ai/usage/status` CBOR body.
pub fn decode_ai_usage_status_request(raw: &[u8]) -> Result<(), ServerError> {
    let _ = decode_map_strict(raw, &USAGE_REQ_ALLOWED)?;
    Ok(())
}

/// Encodes reply for `POST /v1/b/ai/usage/status`.
pub fn encode_ai_usage_status_reply(reply: &AiUsageStatusReply) -> Result<Vec<u8>, ServerError> {
    let now_u64 =
        u64::try_from(reply.server_now_micros).map_err(|_| ServerError::InternalServerError)?;
    encode_cbor_map(vec![
        (KEY_SCHEMA, CborValue::Uint(AI_WIRE_SCHEMA_V1)),
        (KEY_ENABLED, CborValue::Uint(u64::from(reply.enabled))),
        (KEY_PROVIDER_CODE, CborValue::Text(&reply.provider_code)),
        (
            KEY_DAILY_REQUEST_QUOTA,
            CborValue::Uint(u64::from(reply.daily_request_quota)),
        ),
        (
            KEY_MAX_OUTPUT_TOKENS,
            CborValue::Uint(u64::from(reply.max_output_tokens)),
        ),
        (
            KEY_DEDUP_TTL_SECS,
            CborValue::Uint(u64::from(reply.dedup_ttl_secs)),
        ),
        (
            KEY_REQUESTS_USED,
            CborValue::Uint(u64::from(reply.requests_used)),
        ),
        (KEY_CACHE_HITS, CborValue::Uint(u64::from(reply.cache_hits))),
        (KEY_TOKENS_USED, CborValue::Uint(reply.tokens_used)),
        (KEY_SERVER_NOW_MICROS, CborValue::Uint(now_u64)),
    ])
}

fn parse_raw_line(entries: &[(&str, CborValue<'_>)]) -> Result<AiRawLineInput, ServerError> {
    ensure_nested_allowlist(entries, &RAW_LINE_ALLOWED)?;
    let row_index = u16::try_from(req_u64(entries, KEY_ROW_INDEX)?).map_err(|_| {
        ServerError::HeavyBrain(HeavyBrainError::InvalidField {
            field: KEY_ROW_INDEX,
        })
    })?;
    let item_text = req_text(entries, KEY_ITEM_TEXT)?.to_owned();
    let qty_text = req_text(entries, KEY_QTY_TEXT)?.to_owned();
    let uom_text = req_text(entries, KEY_UOM_TEXT)?.to_owned();
    let price_text = req_text(entries, KEY_PRICE_TEXT)?.to_owned();
    validate_ai_text_field(&item_text, KEY_ITEM_TEXT).map_err(ServerError::HeavyBrain)?;
    validate_ai_text_field(&qty_text, KEY_QTY_TEXT).map_err(ServerError::HeavyBrain)?;
    validate_ai_text_field(&uom_text, KEY_UOM_TEXT).map_err(ServerError::HeavyBrain)?;
    validate_ai_text_field(&price_text, KEY_PRICE_TEXT).map_err(ServerError::HeavyBrain)?;
    Ok(AiRawLineInput {
        row_index,
        item_text,
        qty_text,
        uom_text,
        price_text,
    })
}

fn parse_crop(entries: &[(&str, CborValue<'_>)]) -> Result<AiBoundedCropInput, ServerError> {
    ensure_nested_allowlist(entries, &CROP_ALLOWED)?;
    let hole_id = u32::try_from(req_u64(entries, KEY_HOLE_ID)?).map_err(|_| {
        ServerError::HeavyBrain(HeavyBrainError::InvalidField { field: KEY_HOLE_ID })
    })?;
    let x = u16::try_from(req_u64(entries, KEY_X)?)
        .map_err(|_| ServerError::HeavyBrain(HeavyBrainError::InvalidField { field: KEY_X }))?;
    let y = u16::try_from(req_u64(entries, KEY_Y)?)
        .map_err(|_| ServerError::HeavyBrain(HeavyBrainError::InvalidField { field: KEY_Y }))?;
    let w = u16::try_from(req_u64(entries, KEY_W)?)
        .map_err(|_| ServerError::HeavyBrain(HeavyBrainError::InvalidField { field: KEY_W }))?;
    let h = u16::try_from(req_u64(entries, KEY_H)?)
        .map_err(|_| ServerError::HeavyBrain(HeavyBrainError::InvalidField { field: KEY_H }))?;
    let x_end = x.saturating_add(w);
    let y_end = y.saturating_add(h);
    if w == 0 || h == 0 || x_end > AI_COORD_SCALE || y_end > AI_COORD_SCALE {
        return Err(ServerError::HeavyBrain(HeavyBrainError::InvalidField {
            field: KEY_CROPS,
        }));
    }
    let Some(CborValue::Bytes(raw_luma)) = find_key(entries, KEY_LUMA_BYTES) else {
        return Err(ServerError::HeavyBrain(HeavyBrainError::InvalidField {
            field: KEY_LUMA_BYTES,
        }));
    };
    if raw_luma.is_empty() || raw_luma.len() > MAX_SINGLE_CROP_BYTES {
        return Err(ServerError::HeavyBrain(HeavyBrainError::InvalidField {
            field: KEY_LUMA_BYTES,
        }));
    }
    Ok(AiBoundedCropInput {
        hole_id,
        x,
        y,
        w,
        h,
        luma_bytes: raw_luma.to_vec(),
    })
}

/// Decodes and integrity-checks `POST /v1/b/ai/extract-lines` CBOR request.
pub fn decode_ai_extract_lines_request(raw: &[u8]) -> Result<AiExtractLinesRequest, ServerError> {
    let entries = decode_map_strict(raw, &EXTRACT_REQ_ALLOWED)?;
    let request_blake3 = req_bytes32(&entries, KEY_REQUEST_BLAKE3)?;
    let line_rows = req_map_list(&entries, KEY_LINES)?;
    if line_rows.len() > MAX_AI_LINES {
        return Err(ServerError::HeavyBrain(HeavyBrainError::InvalidField {
            field: KEY_LINES,
        }));
    }
    let crop_rows = req_map_list(&entries, KEY_CROPS)?;
    if crop_rows.len() > MAX_AI_CROPS {
        return Err(ServerError::HeavyBrain(HeavyBrainError::InvalidField {
            field: KEY_CROPS,
        }));
    }
    if line_rows.is_empty() && crop_rows.is_empty() {
        return Err(ServerError::HeavyBrain(HeavyBrainError::InvalidField {
            field: KEY_LINES,
        }));
    }
    let mut lines = Vec::with_capacity(line_rows.len());
    for row in line_rows {
        lines.push(parse_raw_line(row)?);
    }
    let mut crops = Vec::with_capacity(crop_rows.len());
    let mut total_crop_bytes = 0usize;
    for row in crop_rows {
        let crop = parse_crop(row)?;
        total_crop_bytes = total_crop_bytes.saturating_add(crop.luma_bytes.len());
        if total_crop_bytes > MAX_TOTAL_CROP_BYTES {
            return Err(ServerError::HeavyBrain(HeavyBrainError::InvalidField {
                field: KEY_CROPS,
            }));
        }
        crops.push(crop);
    }
    if compute_ai_request_blake3(&lines, &crops) != request_blake3 {
        return Err(ServerError::HeavyBrain(
            HeavyBrainError::RequestDigestMismatch,
        ));
    }
    Ok(AiExtractLinesRequest {
        request_blake3,
        lines,
        crops,
    })
}

fn encode_extracted_line_maps(lines: &[AiExtractedLine]) -> Vec<Vec<(&str, CborValue<'_>)>> {
    lines
        .iter()
        .map(|l| {
            sort_map_entries(vec![
                (KEY_ROW_INDEX, CborValue::Uint(u64::from(l.row_index))),
                (KEY_ITEM_TEXT, CborValue::Text(&l.item_text)),
                (KEY_QTY_TEXT, CborValue::Text(&l.qty_text)),
                (KEY_UOM_TEXT, CborValue::Text(&l.uom_text)),
                (KEY_PRICE_TEXT, CborValue::Text(&l.price_text)),
                (
                    KEY_CONFIDENCE_BPS,
                    CborValue::Uint(u64::from(l.confidence_bps)),
                ),
            ])
        })
        .collect()
}

/// Encodes compact canonical CBOR for `tenant_ai_dedup_cache.reply_cbor`.
pub fn encode_cached_extracted_lines(lines: &[AiExtractedLine]) -> Result<Vec<u8>, ServerError> {
    let maps = encode_extracted_line_maps(lines);
    let val = if maps.is_empty() {
        CborValue::TextList(Vec::new())
    } else {
        CborValue::MapList(maps)
    };
    encode_cbor_map(vec![
        (KEY_SCHEMA, CborValue::Uint(AI_WIRE_SCHEMA_V1)),
        (KEY_LINES, val),
    ])
}

/// Decodes cached extracted lines from `tenant_ai_dedup_cache.reply_cbor`.
pub fn decode_cached_extracted_lines(raw: &[u8]) -> Result<Vec<AiExtractedLine>, ServerError> {
    let entries = decode_map_strict(raw, &CACHED_LINES_ALLOWED)?;
    let rows = req_map_list(&entries, KEY_LINES)?;
    if rows.len() > MAX_AI_LINES {
        return Err(ServerError::InvalidDatabaseValue);
    }
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        ensure_nested_allowlist(row, &EXTRACTED_LINE_ALLOWED)?;
        let row_index = u16::try_from(req_u64(row, KEY_ROW_INDEX)?)
            .map_err(|_| ServerError::InvalidDatabaseValue)?;
        let confidence_bps = u16::try_from(req_u64(row, KEY_CONFIDENCE_BPS)?)
            .map_err(|_| ServerError::InvalidDatabaseValue)?;
        if confidence_bps > AI_CONFIDENCE_BPS_MAX {
            return Err(ServerError::InvalidDatabaseValue);
        }
        out.push(AiExtractedLine {
            row_index,
            item_text: req_text(row, KEY_ITEM_TEXT)?.to_owned(),
            qty_text: req_text(row, KEY_QTY_TEXT)?.to_owned(),
            uom_text: req_text(row, KEY_UOM_TEXT)?.to_owned(),
            price_text: req_text(row, KEY_PRICE_TEXT)?.to_owned(),
            confidence_bps,
        });
    }
    Ok(out)
}

/// Encodes reply for `POST /v1/b/ai/extract-lines`.
pub fn encode_ai_extract_lines_reply(reply: &AiExtractLinesReply) -> Result<Vec<u8>, ServerError> {
    let now_u64 =
        u64::try_from(reply.server_now_micros).map_err(|_| ServerError::InternalServerError)?;
    let maps = encode_extracted_line_maps(&reply.lines);
    let lines_val = if maps.is_empty() {
        CborValue::TextList(Vec::new())
    } else {
        CborValue::MapList(maps)
    };
    encode_cbor_map(vec![
        (KEY_SCHEMA, CborValue::Uint(AI_WIRE_SCHEMA_V1)),
        (KEY_PROVIDER_CODE, CborValue::Text(&reply.provider_code)),
        (KEY_REQUEST_BLAKE3, CborValue::Bytes(&reply.request_blake3)),
        (KEY_CACHE_HIT, CborValue::Uint(u64::from(reply.cache_hit))),
        (
            KEY_OUTPUT_TOKENS,
            CborValue::Uint(u64::from(reply.output_tokens)),
        ),
        (
            KEY_REQUESTS_USED,
            CborValue::Uint(u64::from(reply.requests_used)),
        ),
        (
            KEY_DAILY_REQUEST_QUOTA,
            CborValue::Uint(u64::from(reply.daily_request_quota)),
        ),
        (KEY_LINES, lines_val),
        (KEY_SERVER_NOW_MICROS, CborValue::Uint(now_u64)),
    ])
}
