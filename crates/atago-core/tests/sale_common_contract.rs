//! Contract vectors for the shared sale validation (Fase 12B-3, irisan 3B).

use atago_core::error::DomainError;
use atago_core::sale_common::{
    validate_line_count, validate_qty_scaled, validate_text, MAX_ORDER_LABEL_BYTES, MAX_SALE_LINES,
    MAX_UOM_CODE_BYTES,
};

#[test]
fn plain_text_is_accepted_and_blank_text_rejected() {
    assert!(validate_text("PCS", MAX_UOM_CODE_BYTES).is_ok());
    assert!(validate_text("Meja 12 - Budi", MAX_ORDER_LABEL_BYTES).is_ok());
    assert!(validate_text("", MAX_UOM_CODE_BYTES).is_err());
}

#[test]
fn oversized_text_is_rejected_by_byte_length() {
    assert!(validate_text("PCS", 3).is_ok());
    assert!(validate_text("PCSX", 3).is_err());
}

#[test]
fn text_is_measured_in_bytes_not_chars() {
    // "kilogram" is 8 characters but 2 bytes: it must fit a 2-byte limit.
    let two_byte_text = "kg";
    assert_eq!(two_byte_text.chars().count(), 2);
    assert_eq!(two_byte_text.len(), 2);
    assert!(validate_text(two_byte_text, 2).is_ok());
    // "Kilogram" would be 8 bytes and must not fit the same 2-byte limit.
    assert!(validate_text("kilogram", 2).is_err());
    // An 8-byte value is accepted under an 8-byte limit and rejected under 7.
    assert!(validate_text("kilogram", 8).is_ok());
    assert!(validate_text("kilogram", 7).is_err());
}

#[test]
fn control_characters_are_rejected() {
    assert!(validate_text("PCS\n", MAX_UOM_CODE_BYTES).is_err());
    assert!(validate_text("Meja\u{0000}", MAX_ORDER_LABEL_BYTES).is_err());
    assert!(validate_text("PCS\u{001f}", MAX_UOM_CODE_BYTES).is_err());
}

#[test]
fn line_count_bounds_are_enforced() {
    assert!(validate_line_count(1).is_ok());
    assert!(validate_line_count(MAX_SALE_LINES).is_ok());
    assert!(validate_line_count(0).is_err());
    assert!(validate_line_count(MAX_SALE_LINES + 1).is_err());
}

#[test]
fn quantity_bounds_match_the_sql_numeric_scale() {
    assert!(validate_qty_scaled(1).is_ok());
    assert!(validate_qty_scaled(25_000).is_ok());
    assert!(validate_qty_scaled(0).is_err());
    assert!(validate_qty_scaled(i64::MAX as u64).is_ok());
    assert!(validate_qty_scaled(i64::MAX as u64 + 1).is_err());
}

#[test]
fn errors_use_the_existing_pos_variant() {
    assert_eq!(validate_text("", 4), Err(DomainError::InvalidPosPayload));
    assert_eq!(validate_line_count(0), Err(DomainError::InvalidPosPayload));
    assert_eq!(validate_qty_scaled(0), Err(DomainError::InvalidPosPayload));
}
