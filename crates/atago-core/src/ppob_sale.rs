//! Closed-key wire contract and 1:1 journal matcher for `ppob_sale`
//! (RFC 12B-4 sections 5.1-5.3 item 2; ADR-0170). Zero-HPP: forbids `biller_cost_minor`.

use crate::ar_credit_common::{
    read_opt_text_or_empty, validate_optional_text_bounded, validate_u63,
};
use crate::cbor::{decode_deterministic, CborValue};
use crate::constants::{HASH_LEN, UUID_LEN};
use crate::daily_rollup::{resolve_rollup_location, RollupLocationScope};
use crate::error::DomainError;
use crate::ext_common::{read_bytes16, read_choice, read_text, read_u63, require_closed_keys};
use crate::ids::ActorId;
use crate::journal_rows::JournalRow;
use crate::ppob_common::{
    build_ppob_two_row_journal, encode_ppob_payload, open_ppob_ext, read_non_nil_hash32,
    validate_non_nil_hash, validate_ppob_product_code, validate_ppob_two_row_journal,
    PpobPaymentMethod, PpobProductKind, ACCOUNT_PPOB_SALES, EVENT_TYPE_PPOB_SALE,
    MAX_PPOB_PRODUCT_CODE_BYTES,
};
use crate::shift_cash_common::{
    validate_non_nil_id, validate_positive_minor, validate_required_text, KEY_LOCATION_ID,
    MAX_EXTERNAL_REF_BYTES,
};

pub const KEY_INTENT_ID: &str = "intent_id";
pub const KEY_PRODUCT_CODE: &str = "product_code";
pub const KEY_PRODUCT_KIND: &str = "product_kind";
pub const KEY_TARGET_HASH: &str = "target_hash";
pub const KEY_PAYMENT_METHOD: &str = "payment_method";
pub const KEY_PAYMENT_EXTERNAL_REF: &str = "payment_external_ref";
pub const KEY_SELL_PRICE_MINOR: &str = "sell_price_minor";
pub const KEY_CUSTOMER_ADMIN_MINOR: &str = "customer_admin_minor";

const ALLOWED_KEYS: [&str; 9] = [
    KEY_CUSTOMER_ADMIN_MINOR,
    KEY_INTENT_ID,
    KEY_LOCATION_ID,
    KEY_PAYMENT_EXTERNAL_REF,
    KEY_PAYMENT_METHOD,
    KEY_PRODUCT_CODE,
    KEY_PRODUCT_KIND,
    KEY_SELL_PRICE_MINOR,
    KEY_TARGET_HASH,
];

/// Domain payload of `ppob_sale` (`body.ext.ppob`; 0% `biller_cost_minor`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PpobSale {
    pub location_id: [u8; UUID_LEN],
    pub intent_id: [u8; UUID_LEN],
    pub product_code: String,
    pub product_kind: PpobProductKind,
    pub target_hash: [u8; HASH_LEN],
    pub payment_method: PpobPaymentMethod,
    pub payment_external_ref: String,
    pub sell_price_minor: u64,
    pub customer_admin_minor: u64,
}

/// Validates domain invariants for `ppob_sale` (RFC 12B-4 §5.1, §5.3 item 2).
pub fn validate_ppob_sale(spec: &PpobSale) -> Result<(), DomainError> {
    resolve_rollup_location(RollupLocationScope::StrictBranch(spec.location_id))?;
    validate_non_nil_id(&spec.intent_id)?;
    validate_ppob_product_code(&spec.product_code)?;
    validate_non_nil_hash(&spec.target_hash)?;
    validate_positive_minor(spec.sell_price_minor)?;
    validate_u63(spec.customer_admin_minor)?;
    if spec.customer_admin_minor >= spec.sell_price_minor {
        return Err(DomainError::InvalidPosPayload);
    }
    if spec.payment_method.requires_external_ref() {
        validate_required_text(&spec.payment_external_ref, MAX_EXTERNAL_REF_BYTES)?;
    } else {
        validate_optional_text_bounded(&spec.payment_external_ref, MAX_EXTERNAL_REF_BYTES)?;
    }
    Ok(())
}

/// Encodes a deterministic CBOR `ppob_sale` payload with its 2-row journal.
pub fn encode_ppob_sale(
    actor_id: [u8; UUID_LEN],
    spec: &PpobSale,
    debit_entry_id: [u8; UUID_LEN],
    credit_entry_id: [u8; UUID_LEN],
) -> Result<Vec<u8>, DomainError> {
    validate_ppob_sale(spec)?;
    let entries = build_ppob_two_row_journal(
        spec.payment_method.debit_account_code(),
        ACCOUNT_PPOB_SALES,
        spec.sell_price_minor,
        debit_entry_id,
        credit_entry_id,
    )?;
    let ppob = CborValue::Map(vec![
        (
            KEY_CUSTOMER_ADMIN_MINOR,
            CborValue::Uint(spec.customer_admin_minor),
        ),
        (KEY_INTENT_ID, CborValue::Bytes(&spec.intent_id)),
        (KEY_LOCATION_ID, CborValue::Bytes(&spec.location_id)),
        (
            KEY_PAYMENT_EXTERNAL_REF,
            CborValue::Text(&spec.payment_external_ref),
        ),
        (
            KEY_PAYMENT_METHOD,
            CborValue::Text(spec.payment_method.as_code()),
        ),
        (KEY_PRODUCT_CODE, CborValue::Text(&spec.product_code)),
        (
            KEY_PRODUCT_KIND,
            CborValue::Text(spec.product_kind.as_code()),
        ),
        (KEY_SELL_PRICE_MINOR, CborValue::Uint(spec.sell_price_minor)),
        (KEY_TARGET_HASH, CborValue::Bytes(&spec.target_hash)),
    ]);
    encode_ppob_payload(
        EVENT_TYPE_PPOB_SALE,
        &ActorId::from_bytes(actor_id),
        ppob,
        None,
        &entries,
    )
}

/// Decodes `ppob_sale` and validates both its closed keys and 2-row journal.
pub fn parse_and_validate_ppob_sale_with_journal(
    payload_bytes: &[u8],
) -> Result<(PpobSale, Vec<JournalRow>), DomainError> {
    let root = decode_deterministic(payload_bytes)?;
    let view = open_ppob_ext(&root, EVENT_TYPE_PPOB_SALE, false)?;
    require_closed_keys(view.ppob, &ALLOWED_KEYS)?;
    let raw_kind = read_choice(view.ppob, KEY_PRODUCT_KIND, &PpobProductKind::ALLOWED)?;
    let raw_method = read_choice(view.ppob, KEY_PAYMENT_METHOD, &PpobPaymentMethod::ALLOWED)?;
    let spec = PpobSale {
        location_id: read_bytes16(view.ppob, KEY_LOCATION_ID)?,
        intent_id: read_bytes16(view.ppob, KEY_INTENT_ID)?,
        product_code: read_text(view.ppob, KEY_PRODUCT_CODE, MAX_PPOB_PRODUCT_CODE_BYTES)?
            .to_owned(),
        product_kind: PpobProductKind::parse_code(raw_kind)?,
        target_hash: read_non_nil_hash32(view.ppob, KEY_TARGET_HASH)?,
        payment_method: PpobPaymentMethod::parse_code(raw_method)?,
        payment_external_ref: read_opt_text_or_empty(
            view.ppob,
            KEY_PAYMENT_EXTERNAL_REF,
            MAX_EXTERNAL_REF_BYTES,
        )?
        .to_owned(),
        sell_price_minor: read_u63(view.ppob, KEY_SELL_PRICE_MINOR)?,
        customer_admin_minor: read_u63(view.ppob, KEY_CUSTOMER_ADMIN_MINOR)?,
    };
    validate_ppob_sale(&spec)?;
    validate_ppob_two_row_journal(
        &view.entries,
        spec.payment_method.debit_account_code(),
        ACCOUNT_PPOB_SALES,
        spec.sell_price_minor,
    )?;
    Ok((spec, view.entries))
}

/// Decodes and validates a `ppob_sale` payload (including its 2-row journal).
pub fn parse_ppob_sale(payload_bytes: &[u8]) -> Result<PpobSale, DomainError> {
    parse_and_validate_ppob_sale_with_journal(payload_bytes).map(|(spec, _)| spec)
}
