//! Closed-key wire contract and 1:1 journal matcher for `ppob_settled`
//! (RFC 12B-4 section 5.3 item 3; ADR-0170).
//!
//! Server-only (`GATEWAY_SETTLER`): carries `biller_cost_minor` and must never be
//! transmitted to or accepted by cashier SQLCipher vaults.

use crate::cbor::{decode_deterministic, CborValue};
use crate::constants::{HASH_LEN, UUID_LEN};
use crate::daily_rollup::{resolve_rollup_location, RollupLocationScope};
use crate::error::DomainError;
use crate::ext_common::{read_bytes16, read_text, read_u63, require_closed_keys};
use crate::ids::ActorId;
use crate::journal_rows::JournalRow;
use crate::ppob_common::{
    build_ppob_two_row_journal, encode_ppob_payload, open_ppob_ext, read_non_nil_hash32,
    validate_non_nil_hash, validate_ppob_product_code, validate_ppob_two_row_journal,
    ACCOUNT_PPOB_BILLER_COST, ACCOUNT_PPOB_DEPOSIT_BALANCE, EVENT_TYPE_PPOB_SETTLED,
    MAX_PPOB_PRODUCT_CODE_BYTES,
};
use crate::ppob_sale::{KEY_INTENT_ID, KEY_PRODUCT_CODE};
use crate::shift_cash_common::{
    validate_non_nil_id, validate_positive_minor, validate_required_text, KEY_LOCATION_ID,
    MAX_EXTERNAL_REF_BYTES,
};

pub const KEY_SALE_EVENT_ID: &str = "sale_event_id";
pub const KEY_BILLER_REF: &str = "biller_ref";
pub const KEY_BILLER_COST_MINOR: &str = "biller_cost_minor";
pub const KEY_SN_HASH: &str = "sn_hash";

const ALLOWED_KEYS: [&str; 7] = [
    KEY_BILLER_COST_MINOR,
    KEY_BILLER_REF,
    KEY_INTENT_ID,
    KEY_LOCATION_ID,
    KEY_PRODUCT_CODE,
    KEY_SALE_EVENT_ID,
    KEY_SN_HASH,
];

/// Domain payload of `ppob_settled` (`body.ext.ppob`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PpobSettled {
    pub location_id: [u8; UUID_LEN],
    pub sale_event_id: [u8; UUID_LEN],
    pub intent_id: [u8; UUID_LEN],
    pub product_code: String,
    pub biller_ref: String,
    pub biller_cost_minor: u64,
    pub sn_hash: [u8; HASH_LEN],
}

/// Validates domain invariants for `ppob_settled`.
pub fn validate_ppob_settled(spec: &PpobSettled) -> Result<(), DomainError> {
    resolve_rollup_location(RollupLocationScope::StrictBranch(spec.location_id))?;
    validate_non_nil_id(&spec.sale_event_id)?;
    validate_non_nil_id(&spec.intent_id)?;
    validate_ppob_product_code(&spec.product_code)?;
    validate_required_text(&spec.biller_ref, MAX_EXTERNAL_REF_BYTES)?;
    validate_positive_minor(spec.biller_cost_minor)?;
    validate_non_nil_hash(&spec.sn_hash)
}

/// Encodes a deterministic CBOR `ppob_settled` payload with its 2-row journal.
pub fn encode_ppob_settled(
    actor_id: [u8; UUID_LEN],
    spec: &PpobSettled,
    debit_entry_id: [u8; UUID_LEN],
    credit_entry_id: [u8; UUID_LEN],
) -> Result<Vec<u8>, DomainError> {
    validate_ppob_settled(spec)?;
    let entries = build_ppob_two_row_journal(
        ACCOUNT_PPOB_BILLER_COST,
        ACCOUNT_PPOB_DEPOSIT_BALANCE,
        spec.biller_cost_minor,
        debit_entry_id,
        credit_entry_id,
    )?;
    let ppob = CborValue::Map(vec![
        (
            KEY_BILLER_COST_MINOR,
            CborValue::Uint(spec.biller_cost_minor),
        ),
        (KEY_BILLER_REF, CborValue::Text(&spec.biller_ref)),
        (KEY_INTENT_ID, CborValue::Bytes(&spec.intent_id)),
        (KEY_LOCATION_ID, CborValue::Bytes(&spec.location_id)),
        (KEY_PRODUCT_CODE, CborValue::Text(&spec.product_code)),
        (KEY_SALE_EVENT_ID, CborValue::Bytes(&spec.sale_event_id)),
        (KEY_SN_HASH, CborValue::Bytes(&spec.sn_hash)),
    ]);
    encode_ppob_payload(
        EVENT_TYPE_PPOB_SETTLED,
        &ActorId::from_bytes(actor_id),
        ppob,
        None,
        &entries,
    )
}

/// Decodes `ppob_settled` and validates both its closed keys and 2-row journal.
pub fn parse_and_validate_ppob_settled_with_journal(
    payload_bytes: &[u8],
) -> Result<(PpobSettled, Vec<JournalRow>), DomainError> {
    let root = decode_deterministic(payload_bytes)?;
    let view = open_ppob_ext(&root, EVENT_TYPE_PPOB_SETTLED, false)?;
    require_closed_keys(view.ppob, &ALLOWED_KEYS)?;
    let spec = PpobSettled {
        location_id: read_bytes16(view.ppob, KEY_LOCATION_ID)?,
        sale_event_id: read_bytes16(view.ppob, KEY_SALE_EVENT_ID)?,
        intent_id: read_bytes16(view.ppob, KEY_INTENT_ID)?,
        product_code: read_text(view.ppob, KEY_PRODUCT_CODE, MAX_PPOB_PRODUCT_CODE_BYTES)?
            .to_owned(),
        biller_ref: read_text(view.ppob, KEY_BILLER_REF, MAX_EXTERNAL_REF_BYTES)?.to_owned(),
        biller_cost_minor: read_u63(view.ppob, KEY_BILLER_COST_MINOR)?,
        sn_hash: read_non_nil_hash32(view.ppob, KEY_SN_HASH)?,
    };
    validate_ppob_settled(&spec)?;
    validate_ppob_two_row_journal(
        &view.entries,
        ACCOUNT_PPOB_BILLER_COST,
        ACCOUNT_PPOB_DEPOSIT_BALANCE,
        spec.biller_cost_minor,
    )?;
    Ok((spec, view.entries))
}

/// Decodes and validates a `ppob_settled` payload (including its 2-row journal).
pub fn parse_ppob_settled(payload_bytes: &[u8]) -> Result<PpobSettled, DomainError> {
    parse_and_validate_ppob_settled_with_journal(payload_bytes).map(|(spec, _)| spec)
}
