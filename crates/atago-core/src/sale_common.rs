//! Validation shared by `sale`, `sale_authorized`, and the sale extensions (Fase 12B-3).
//!
//! Keeps text, quantity, and line-count rules in one place so both schemas of `sale`
//! (`12B-0 v5` erratum E-117) reject exactly the same malformed payloads.

use crate::constants::{MAX_AMOUNT_MINOR, MAX_CBOR_COLLECTION_ELEMENTS};
use crate::error::DomainError;

/// Maximum number of lines in one sale (CBOR collection cap, `ADR-0118`).
pub const MAX_SALE_LINES: usize = MAX_CBOR_COLLECTION_ELEMENTS;

/// Maximum length of `uom_code` in bytes.
///
/// Re-exported from the catalog so a unit that is valid in the catalog can always be sold.
pub use crate::catalog_uom_upsert::MAX_UOM_CODE_BYTES;

/// Maximum length of `order_label` in bytes.
///
/// TODO(spec): SPEC-12B3-015 - `12B-0 v5` chapter 10.1 makes `order_label` optional text but
/// gives no byte limit; 64 is a provisional safety cap, not a ratified contract value.
pub const MAX_ORDER_LABEL_BYTES: usize = 64;

/// Rejects empty, oversized, or control-character text.
pub fn validate_text(value: &str, max_bytes: usize) -> Result<(), DomainError> {
    if value.is_empty() || value.len() > max_bytes {
        return Err(DomainError::InvalidPosPayload);
    }
    if value.chars().any(char::is_control) {
        return Err(DomainError::InvalidPosPayload);
    }
    Ok(())
}

/// Rejects a line count outside `1..=MAX_SALE_LINES`.
pub fn validate_line_count(lines: usize) -> Result<(), DomainError> {
    if lines == 0 || lines > MAX_SALE_LINES {
        return Err(DomainError::InvalidPosPayload);
    }
    Ok(())
}

/// Rejects quantity zero and quantities above the SQL `NUMERIC(18,4)` ceiling.
pub fn validate_qty_scaled(qty_scaled: u64) -> Result<(), DomainError> {
    if qty_scaled == 0 || qty_scaled > MAX_AMOUNT_MINOR {
        return Err(DomainError::InvalidPosPayload);
    }
    Ok(())
}

/// Rejects `receipt_seq` equal to zero (`12B-0 v5` chapter 10.1: `u64`, `> 0`).
pub fn validate_receipt_seq(receipt_seq: u64) -> Result<u64, DomainError> {
    if receipt_seq == 0 {
        return Err(DomainError::InvalidPosPayload);
    }
    Ok(receipt_seq)
}

/// Accepts an empty `order_label`; otherwise applies the byte and control-character rules.
pub fn validate_order_label(order_label: &str) -> Result<(), DomainError> {
    if order_label.is_empty() {
        return Ok(());
    }
    validate_text(order_label, MAX_ORDER_LABEL_BYTES)
}
