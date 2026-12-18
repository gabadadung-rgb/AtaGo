//! Bounded domain types and parity limits for `/v1/b/ai/...` Cloud VLM MVP (ADR-0173).
//!
//! Strictly enforces Zero-Catalog Leakage and redacted `Debug` (zero raw receipt text in logs).

use std::fmt;

use crate::heavy_brain_error::HeavyBrainError;

/// Canonical CBOR wire schema version for `/v1/b/ai/...`.
pub const AI_WIRE_SCHEMA_V1: u64 = 1;

/// Maximum CBOR HTTP body length for `POST /v1/b/ai/extract-lines` (640 KiB, `< 1 MiB`).
pub const MAX_AI_REQUEST_BYTES: usize = 655_360;

/// Maximum raw receipt lines in a single extract request/reply (matches `pii_redactor`).
pub const MAX_AI_LINES: usize = 64;

/// Maximum bounded image crops in a single extract request (matches `pii_redactor`).
pub const MAX_AI_CROPS: usize = 8;

/// Maximum bytes in a single bounded image crop (128 KiB, matches `pii_redactor`).
pub const MAX_SINGLE_CROP_BYTES: usize = 131_072;

/// Maximum total crop bytes across one request (512 KiB, matches `pii_redactor`).
pub const MAX_TOTAL_CROP_BYTES: usize = 524_288;

/// Maximum UTF-8 byte length for any raw line text field (matches `pii_redactor`).
pub const MAX_AI_FIELD_BYTES: usize = 128;

/// Maximum normalized coordinate scale (`0..=10_000`).
pub const AI_COORD_SCALE: u16 = 10_000;

/// Maximum confidence basis points (`0..=10_000`).
pub const AI_CONFIDENCE_BPS_MAX: u16 = 10_000;

/// Maximum UTF-8 length of a provider code.
pub const MAX_AI_PROVIDER_CODE_BYTES: usize = 32;

/// Daily request quota bounds per tenant.
pub const MIN_AI_DAILY_QUOTA: u32 = 1;
pub const MAX_AI_DAILY_QUOTA: u32 = 10_000;

/// Output token budget bounds per request.
pub const MIN_AI_OUTPUT_TOKENS: u32 = 64;
pub const MAX_AI_OUTPUT_TOKENS: u32 = 4_096;

/// Dedup cache TTL bounds in seconds.
pub const MIN_AI_DEDUP_TTL_SECS: u32 = 60;
pub const MAX_AI_DEDUP_TTL_SECS: u32 = 86_400;

/// Validates a lowercase ASCII provider identifier (`^[a-z0-9_]{1,32}$`).
pub fn validate_ai_provider_code(code: &str) -> Result<(), HeavyBrainError> {
    if code.is_empty() || code.len() > MAX_AI_PROVIDER_CODE_BYTES {
        return Err(HeavyBrainError::InvalidField {
            field: "provider_code",
        });
    }
    if !code
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        return Err(HeavyBrainError::InvalidField {
            field: "provider_code",
        });
    }
    Ok(())
}

/// Validates a bounded text field free of ASCII control characters.
pub fn validate_ai_text_field(value: &str, field: &'static str) -> Result<(), HeavyBrainError> {
    if value.len() > MAX_AI_FIELD_BYTES {
        return Err(HeavyBrainError::InvalidField { field });
    }
    if value.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(HeavyBrainError::InvalidField { field });
    }
    Ok(())
}

/// Request for `POST /v1/b/ai/policy/upsert` (Owner Jalur B).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AiPolicyUpsertRequest {
    pub enabled: bool,
    pub provider_code: String,
    pub daily_request_quota: u32,
    pub max_output_tokens: u32,
    pub dedup_ttl_secs: u32,
}

/// Reply for `POST /v1/b/ai/policy/upsert`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AiPolicyReply {
    pub enabled: bool,
    pub provider_code: String,
    pub daily_request_quota: u32,
    pub max_output_tokens: u32,
    pub dedup_ttl_secs: u32,
    pub server_now_micros: i64,
}

/// Reply for `POST /v1/b/ai/usage/status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AiUsageStatusReply {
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

/// Allowlisted raw redacted receipt line (strictly zero catalog/HPP/PII fields).
#[derive(Clone, PartialEq, Eq)]
pub struct AiRawLineInput {
    pub row_index: u16,
    pub item_text: String,
    pub qty_text: String,
    pub uom_text: String,
    pub price_text: String,
}

impl fmt::Debug for AiRawLineInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AiRawLineInput")
            .field("row_index", &self.row_index)
            .field("item_text_len", &self.item_text.len())
            .finish()
    }
}

/// Bounded monochrome image crop inside normalized `0..=10_000` geometry.
#[derive(Clone, PartialEq, Eq)]
pub struct AiBoundedCropInput {
    pub hole_id: u32,
    pub x: u16,
    pub y: u16,
    pub w: u16,
    pub h: u16,
    pub luma_bytes: Vec<u8>,
}

impl fmt::Debug for AiBoundedCropInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AiBoundedCropInput")
            .field("hole_id", &self.hole_id)
            .field("luma_bytes_len", &self.luma_bytes.len())
            .finish()
    }
}

/// Validated `POST /v1/b/ai/extract-lines` request carrying strictly allowlisted raw lines/crops.
#[derive(Clone, PartialEq, Eq)]
pub struct AiExtractLinesRequest {
    pub request_blake3: [u8; 32],
    pub lines: Vec<AiRawLineInput>,
    pub crops: Vec<AiBoundedCropInput>,
}

impl fmt::Debug for AiExtractLinesRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AiExtractLinesRequest")
            .field("request_blake3", &self.request_blake3)
            .field("line_count", &self.lines.len())
            .field("crop_count", &self.crops.len())
            .finish()
    }
}

/// Raw extracted line returned by a `HeavyBrainServerPort` adapter (SKU matching stays 100% local).
#[derive(Clone, PartialEq, Eq)]
pub struct AiExtractedLine {
    pub row_index: u16,
    pub item_text: String,
    pub qty_text: String,
    pub uom_text: String,
    pub price_text: String,
    pub confidence_bps: u16,
}

impl fmt::Debug for AiExtractedLine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AiExtractedLine")
            .field("row_index", &self.row_index)
            .field("confidence_bps", &self.confidence_bps)
            .finish()
    }
}

/// Input passed from HTTP handler to a `HeavyBrainServerPort` adapter after quota reservation.
#[derive(Debug, Clone)]
pub struct HeavyBrainExtractCall<'a> {
    pub request_blake3: [u8; 32],
    pub lines: &'a [AiRawLineInput],
    pub crops: &'a [AiBoundedCropInput],
    pub max_output_tokens: u32,
}

/// Raw output emitted by a `HeavyBrainServerPort` adapter before server-side token cap enforcement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeavyBrainExtractOutput {
    pub lines: Vec<AiExtractedLine>,
    pub output_tokens: u32,
}

/// Reply for `POST /v1/b/ai/extract-lines`.
#[derive(Clone, PartialEq, Eq)]
pub struct AiExtractLinesReply {
    pub provider_code: String,
    pub request_blake3: [u8; 32],
    pub cache_hit: bool,
    pub output_tokens: u32,
    pub requests_used: u32,
    pub daily_request_quota: u32,
    pub lines: Vec<AiExtractedLine>,
    pub server_now_micros: i64,
}

impl fmt::Debug for AiExtractLinesReply {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AiExtractLinesReply")
            .field("provider_code", &self.provider_code)
            .field("cache_hit", &self.cache_hit)
            .field("output_tokens", &self.output_tokens)
            .field("line_count", &self.lines.len())
            .finish()
    }
}
