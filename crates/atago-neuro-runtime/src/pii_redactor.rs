//! Structural Allowlist PII Redactor and bounded-crop confirmation gate (ADR-0173).
//!
//! Enforces UU PDP hygiene and Zero-Catalog Leakage: prunes header/footer identity & bank
//! account rows outside the item band, scrubs phone/NIK/account/email tokens, bounds crops,
//! and requires explicit human confirmation over `preview_digest` with opt-in enabled.

use std::fmt;

use zeroize::{Zeroize, Zeroizing};

use crate::constants::{
    COORD_SCALE, MAX_REDACT_CROPS, MAX_REDACT_FIELD_BYTES, MAX_REDACT_ROWS, MAX_SINGLE_CROP_BYTES,
    MAX_TOTAL_CROP_BYTES,
};
use crate::error::NeuroRuntimeError;
use crate::pii_wire::{
    compute_preview_digest, compute_request_blake3, decode_confirmed_wire, encode_confirmed_wire,
    validate_clean_field,
};
use crate::sensor::NormalizedBox;

const REDACTED_MARKER: &str = "<REDACTED>";

const IDENTITY_HEADER_KEYWORDS: [&str; 22] = [
    "pelanggan",
    "customer",
    "kepada",
    "yth",
    "alamat",
    "telp",
    "tlp",
    "hp",
    "wa",
    "whatsapp",
    "rekening",
    "rek",
    "bca",
    "bri",
    "bni",
    "mandiri",
    "bsi",
    "nik",
    "ktp",
    "npwp",
    "email",
    "kasir",
];

/// Raw receipt line candidate positioned inside normalized `0..=10_000` geometry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptZoneRow {
    pub row_index: u16,
    pub bbox: NormalizedBox,
    pub item_text: String,
    pub qty_text: String,
    pub uom_text: String,
    pub price_text: String,
}

/// Bounded monochrome/crop payload attached to an ambiguous typed hole inside the item zone.
#[derive(Clone, PartialEq, Eq)]
pub struct BoundedRedactedCrop {
    pub hole_id: u32,
    pub bbox: NormalizedBox,
    pub luma_bytes: Vec<u8>,
}

impl Zeroize for BoundedRedactedCrop {
    fn zeroize(&mut self) {
        self.luma_bytes.zeroize();
    }
}

impl Drop for BoundedRedactedCrop {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for BoundedRedactedCrop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BoundedRedactedCrop")
            .field("hole_id", &self.hole_id)
            .field("bbox", &self.bbox)
            .field("luma_bytes_len", &self.luma_bytes.len())
            .finish()
    }
}

/// Structural allowlist input describing the allowed vertical item zone and candidate rows/crops.
#[derive(Debug, Clone)]
pub struct ReceiptZoneInput {
    pub line_zone_y_min: u16,
    pub line_zone_y_max: u16,
    pub rows: Vec<ReceiptZoneRow>,
    pub crops: Vec<BoundedRedactedCrop>,
}

/// Sanitized allowlist receipt row containing strictly raw line fields (zero catalog/HPP/PII).
#[derive(Clone, PartialEq, Eq)]
pub struct RedactedLinePayload {
    pub row_index: u16,
    pub item_text: String,
    pub qty_text: String,
    pub uom_text: String,
    pub price_text: String,
}

impl Zeroize for RedactedLinePayload {
    fn zeroize(&mut self) {
        self.item_text.zeroize();
        self.qty_text.zeroize();
        self.uom_text.zeroize();
        self.price_text.zeroize();
    }
}

impl Drop for RedactedLinePayload {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for RedactedLinePayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedactedLinePayload")
            .field("row_index", &self.row_index)
            .field("item_text_len", &self.item_text.len())
            .field("qty_text_len", &self.qty_text.len())
            .field("uom_text_len", &self.uom_text.len())
            .field("price_text_len", &self.price_text.len())
            .finish()
    }
}

/// On-screen redaction preview awaiting explicit human approval before Cloud VLM escalation.
#[derive(Clone, PartialEq, Eq)]
pub struct RedactionPreview {
    pub lines: Vec<RedactedLinePayload>,
    pub crops: Vec<BoundedRedactedCrop>,
    pub pruned_row_count: u32,
    pub redaction_count: u32,
    pub request_blake3: [u8; 32],
    pub preview_digest: [u8; 32],
}

impl Drop for RedactionPreview {
    fn drop(&mut self) {
        for line in &mut self.lines {
            line.zeroize();
        }
        for crop in &mut self.crops {
            crop.zeroize();
        }
    }
}

impl fmt::Debug for RedactionPreview {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedactionPreview")
            .field("line_count", &self.lines.len())
            .field("crop_count", &self.crops.len())
            .field("pruned_row_count", &self.pruned_row_count)
            .field("redaction_count", &self.redaction_count)
            .field("request_blake3", &self.request_blake3)
            .field("preview_digest", &self.preview_digest)
            .finish()
    }
}

/// Human-approved, opt-in Cloud VLM payload carrying strictly allowlisted raw receipt lines/crops.
#[derive(Clone, PartialEq, Eq)]
pub struct ConfirmedCloudVlmPayload {
    lines: Vec<RedactedLinePayload>,
    crops: Vec<BoundedRedactedCrop>,
    redaction_count: u32,
    request_blake3: [u8; 32],
    preview_digest: [u8; 32],
}

impl Drop for ConfirmedCloudVlmPayload {
    fn drop(&mut self) {
        for line in &mut self.lines {
            line.zeroize();
        }
        for crop in &mut self.crops {
            crop.zeroize();
        }
    }
}

impl fmt::Debug for ConfirmedCloudVlmPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConfirmedCloudVlmPayload")
            .field("line_count", &self.lines.len())
            .field("crop_count", &self.crops.len())
            .field("redaction_count", &self.redaction_count)
            .field("request_blake3", &self.request_blake3)
            .field("preview_digest", &self.preview_digest)
            .finish()
    }
}

impl ConfirmedCloudVlmPayload {
    pub fn lines(&self) -> &[RedactedLinePayload] {
        &self.lines
    }

    pub fn crops(&self) -> &[BoundedRedactedCrop] {
        &self.crops
    }

    pub const fn redaction_count(&self) -> u32 {
        self.redaction_count
    }

    pub const fn request_blake3(&self) -> &[u8; 32] {
        &self.request_blake3
    }

    pub const fn preview_digest(&self) -> &[u8; 32] {
        &self.preview_digest
    }

    /// Encodes this approved payload into deterministic little-endian wire bytes for AEAD sealing.
    pub fn encode_wire(&self) -> Result<Zeroizing<Vec<u8>>, NeuroRuntimeError> {
        encode_confirmed_wire(
            &self.lines,
            &self.crops,
            self.redaction_count,
            &self.request_blake3,
            &self.preview_digest,
        )
    }

    /// Decodes and re-verifies `request_blake3` and `preview_digest` from deterministic wire bytes.
    pub fn decode_wire(bytes: &[u8]) -> Result<Self, NeuroRuntimeError> {
        let dec = decode_confirmed_wire(bytes)?;
        Ok(Self {
            lines: dec.lines,
            crops: dec.crops,
            redaction_count: dec.redaction_count,
            request_blake3: dec.request_blake3,
            preview_digest: dec.preview_digest,
        })
    }
}

fn row_is_identity_header_or_footer(item_text: &str) -> bool {
    for raw in item_text.split_whitespace() {
        let word = raw.trim_matches([':', ';', ',', '.', '-', '(', ')', '/', '#']);
        if IDENTITY_HEADER_KEYWORDS
            .iter()
            .any(|&kw| word.eq_ignore_ascii_case(kw))
        {
            return true;
        }
    }
    false
}

fn is_email_token(token: &str) -> bool {
    let Some((local, domain)) = token.split_once('@') else {
        return false;
    };
    !local.is_empty() && domain.contains('.') && domain.len() >= 3
}

fn extract_digits_and_phone_flag(token: &str) -> (usize, bool, bool) {
    let trimmed = token.trim_matches(['(', ')', ',', ';', ':', '.']);
    let mut digits = 0usize;
    let mut non_sep_other = false;
    let mut digit_buf = [0u8; 4];
    let mut buf_len = 0usize;
    let has_plus_prefix = trimmed.starts_with('+');

    for b in trimmed.bytes() {
        if b.is_ascii_digit() {
            digits = digits.saturating_add(1);
            if let Some(slot) = digit_buf.get_mut(buf_len) {
                *slot = b;
                buf_len = buf_len.saturating_add(1);
            }
        } else if !matches!(b, b'+' | b'-' | b'.' | b'(' | b')') {
            non_sep_other = true;
        }
    }
    let phone_prefix = (has_plus_prefix && digit_buf.starts_with(b"62"))
        || digit_buf.starts_with(b"08")
        || digit_buf.starts_with(b"628");
    (digits, !non_sep_other, phone_prefix)
}

fn is_sensitive_numeric_token(token: &str) -> bool {
    let (digits, only_numeric_sep, phone_prefix) = extract_digits_and_phone_flag(token);
    if !only_numeric_sep || digits == 0 {
        return false;
    }
    (phone_prefix && digits >= 9) || digits >= 10
}

fn scrub_text_field(raw: &str) -> Result<(String, u32), NeuroRuntimeError> {
    let trimmed = raw.trim();
    validate_clean_field(trimmed)?;
    let words: Vec<&str> = trimmed.split_whitespace().collect();
    let mut out = Vec::with_capacity(words.len());
    let mut redactions = 0u32;
    let mut idx = 0usize;

    while let Some(&word) = words.get(idx) {
        if is_email_token(word) || is_sensitive_numeric_token(word) {
            out.push(REDACTED_MARKER);
            redactions = redactions.saturating_add(1);
            idx = idx.saturating_add(1);
            continue;
        }
        let (d0, num0, phone0) = extract_digits_and_phone_flag(word);
        if num0 && (d0 >= 3 || (phone0 && d0 >= 2)) {
            let mut span_digits = d0;
            let mut end = idx.saturating_add(1);
            while let Some(&next) = words.get(end) {
                let (dn, num_n, _) = extract_digits_and_phone_flag(next);
                if !num_n || dn == 0 {
                    break;
                }
                span_digits = span_digits.saturating_add(dn);
                end = end.saturating_add(1);
            }
            if end > idx.saturating_add(1) && ((phone0 && span_digits >= 9) || span_digits >= 10) {
                out.push(REDACTED_MARKER);
                redactions = redactions.saturating_add(1);
                idx = end;
                continue;
            }
        }
        out.push(word);
        idx = idx.saturating_add(1);
    }
    let joined = out.join(" ");
    if joined.len() > MAX_REDACT_FIELD_BYTES {
        return Err(NeuroRuntimeError::TokenTextTooLong);
    }
    Ok((joined, redactions))
}

fn validate_crops_in_zone(
    crops: &[BoundedRedactedCrop],
    y_min: u16,
    y_max: u16,
) -> Result<Vec<BoundedRedactedCrop>, NeuroRuntimeError> {
    if crops.len() > MAX_REDACT_CROPS {
        return Err(NeuroRuntimeError::TooManyRedactedCrops);
    }
    let mut total_bytes = 0usize;
    let mut validated = Vec::with_capacity(crops.len());
    for crop in crops {
        if crop.luma_bytes.is_empty() || crop.luma_bytes.len() > MAX_SINGLE_CROP_BYTES {
            return Err(NeuroRuntimeError::RedactedCropTooLarge);
        }
        let y_end = crop
            .bbox
            .y()
            .checked_add(crop.bbox.h())
            .ok_or(NeuroRuntimeError::InvalidCoordinates)?;
        if crop.bbox.y() < y_min || y_end > y_max {
            return Err(NeuroRuntimeError::CropOutsideAllowedZone);
        }
        total_bytes = total_bytes
            .checked_add(crop.luma_bytes.len())
            .ok_or(NeuroRuntimeError::RedactedCropTooLarge)?;
        if total_bytes > MAX_TOTAL_CROP_BYTES {
            return Err(NeuroRuntimeError::RedactedCropTooLarge);
        }
        validated.push(crop.clone());
    }
    Ok(validated)
}

/// Filters receipt rows/crops through a strict Structural Allowlist and builds a screen preview.
pub fn build_allowlist_redaction_preview(
    input: &ReceiptZoneInput,
) -> Result<RedactionPreview, NeuroRuntimeError> {
    if input.line_zone_y_min >= input.line_zone_y_max || input.line_zone_y_max > COORD_SCALE {
        return Err(NeuroRuntimeError::InvalidZoneBounds);
    }
    if input.rows.len() > MAX_REDACT_ROWS {
        return Err(NeuroRuntimeError::TooManyTokens);
    }
    let crops = validate_crops_in_zone(&input.crops, input.line_zone_y_min, input.line_zone_y_max)?;
    let mut lines = Vec::new();
    let mut pruned_row_count = 0u32;
    let mut redaction_count = 0u32;

    for row in &input.rows {
        let y_mid = row.bbox.y().saturating_add(row.bbox.h() / 2);
        if y_mid < input.line_zone_y_min
            || y_mid > input.line_zone_y_max
            || row_is_identity_header_or_footer(&row.item_text)
        {
            pruned_row_count = pruned_row_count.saturating_add(1);
            continue;
        }
        let (item_text, r1) = scrub_text_field(&row.item_text)?;
        let (qty_text, r2) = scrub_text_field(&row.qty_text)?;
        let (uom_text, r3) = scrub_text_field(&row.uom_text)?;
        let (price_text, r4) = scrub_text_field(&row.price_text)?;
        if item_text.is_empty() {
            pruned_row_count = pruned_row_count.saturating_add(1);
            continue;
        }
        redaction_count = redaction_count
            .saturating_add(r1)
            .saturating_add(r2)
            .saturating_add(r3)
            .saturating_add(r4);
        lines.push(RedactedLinePayload {
            row_index: row.row_index,
            item_text,
            qty_text,
            uom_text,
            price_text,
        });
    }
    if lines.is_empty() && crops.is_empty() {
        return Err(NeuroRuntimeError::NoRedactedItemsRemaining);
    }
    let request_blake3 = compute_request_blake3(&lines, &crops);
    let preview_digest =
        compute_preview_digest(&request_blake3, lines.len(), crops.len(), redaction_count);
    Ok(RedactionPreview {
        lines,
        crops,
        pruned_row_count,
        redaction_count,
        request_blake3,
        preview_digest,
    })
}

/// Enforces opt-in policy and explicit human approval over `preview_digest` before VLM escalation.
pub fn confirm_vlm_payload(
    preview: RedactionPreview,
    cloud_opt_in_enabled: bool,
    confirmed_by_human: bool,
    confirmed_preview_digest: [u8; 32],
) -> Result<ConfirmedCloudVlmPayload, NeuroRuntimeError> {
    if !cloud_opt_in_enabled {
        return Err(NeuroRuntimeError::CloudOptInDisabled);
    }
    if !confirmed_by_human {
        return Err(NeuroRuntimeError::HumanConfirmationRequired);
    }
    if confirmed_preview_digest != preview.preview_digest {
        return Err(NeuroRuntimeError::PreviewDigestMismatch);
    }
    let lines = preview.lines.clone();
    let crops = preview.crops.clone();
    let redaction_count = preview.redaction_count;
    let request_blake3 = preview.request_blake3;
    let preview_digest = preview.preview_digest;
    drop(preview);
    Ok(ConfirmedCloudVlmPayload {
        lines,
        crops,
        redaction_count,
        request_blake3,
        preview_digest,
    })
}
