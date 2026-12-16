//! Closed-key wire contract and 1:1 journal matcher for `ppob_refund`
//! (RFC 12B-4 sections 5.3 item 4 and 6.1 #26; ADR-0170).

use crate::ar_credit_common::{parse_zero_threshold_step_up, to_zero_threshold_step_up_cbor};
use crate::cbor::{decode_deterministic, CborValue};
use crate::constants::UUID_LEN;
use crate::daily_rollup::{resolve_rollup_location, RollupLocationScope};
use crate::error::DomainError;
use crate::ext_common::{read_bytes16, read_choice, read_text, read_u63, require_closed_keys};
use crate::ext_step_up::StepUpReasonCode;
use crate::ids::ActorId;
use crate::journal_rows::JournalRow;
use crate::ppob_common::{
    build_ppob_two_row_journal, encode_ppob_payload, open_ppob_ext, validate_ppob_two_row_journal,
    PpobRefundMethod, ACCOUNT_PPOB_SALES, EVENT_TYPE_PPOB_REFUND,
};
use crate::ppob_sale::KEY_INTENT_ID;
use crate::ppob_settled::KEY_SALE_EVENT_ID;
use crate::shift_cash_common::{
    validate_non_nil_id, validate_positive_minor, validate_required_text, KEY_LOCATION_ID,
    KEY_NOTE, MAX_NOTE_BYTES,
};

pub const KEY_REFUND_METHOD: &str = "refund_method";
pub const KEY_REFUND_MINOR: &str = "refund_minor";

const ALLOWED_KEYS: [&str; 6] = [
    KEY_INTENT_ID,
    KEY_LOCATION_ID,
    KEY_NOTE,
    KEY_REFUND_METHOD,
    KEY_REFUND_MINOR,
    KEY_SALE_EVENT_ID,
];

/// Domain payload of `ppob_refund` (`body.ext.ppob`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PpobRefund {
    pub location_id: [u8; UUID_LEN],
    pub sale_event_id: [u8; UUID_LEN],
    pub intent_id: [u8; UUID_LEN],
    pub refund_method: PpobRefundMethod,
    pub refund_minor: u64,
    pub note: String,
}

/// Validates domain invariants for `ppob_refund` (mandatory non-empty `note` 1..=256 bytes).
pub fn validate_ppob_refund(spec: &PpobRefund) -> Result<(), DomainError> {
    resolve_rollup_location(RollupLocationScope::StrictBranch(spec.location_id))?;
    validate_non_nil_id(&spec.sale_event_id)?;
    validate_non_nil_id(&spec.intent_id)?;
    validate_positive_minor(spec.refund_minor)?;
    validate_required_text(&spec.note, MAX_NOTE_BYTES)
}

/// Encodes a deterministic CBOR `ppob_refund` payload with step-up and 2-row journal.
pub fn encode_ppob_refund(
    actor_id: [u8; UUID_LEN],
    spec: &PpobRefund,
    debit_entry_id: [u8; UUID_LEN],
    credit_entry_id: [u8; UUID_LEN],
) -> Result<Vec<u8>, DomainError> {
    validate_ppob_refund(spec)?;
    let entries = build_ppob_two_row_journal(
        ACCOUNT_PPOB_SALES,
        spec.refund_method.credit_account_code(),
        spec.refund_minor,
        debit_entry_id,
        credit_entry_id,
    )?;
    let ppob = CborValue::Map(vec![
        (KEY_INTENT_ID, CborValue::Bytes(&spec.intent_id)),
        (KEY_LOCATION_ID, CborValue::Bytes(&spec.location_id)),
        (KEY_NOTE, CborValue::Text(&spec.note)),
        (
            KEY_REFUND_METHOD,
            CborValue::Text(spec.refund_method.as_code()),
        ),
        (KEY_REFUND_MINOR, CborValue::Uint(spec.refund_minor)),
        (KEY_SALE_EVENT_ID, CborValue::Bytes(&spec.sale_event_id)),
    ]);
    let step_up = to_zero_threshold_step_up_cbor(
        StepUpReasonCode::PpobRefundFailedBiller,
        spec.refund_minor,
    )?;
    encode_ppob_payload(
        EVENT_TYPE_PPOB_REFUND,
        &ActorId::from_bytes(actor_id),
        ppob,
        Some(step_up),
        &entries,
    )
}

/// Decodes `ppob_refund` and verifies step-up evidence and its 2-row journal.
pub fn parse_and_validate_ppob_refund_with_journal(
    payload_bytes: &[u8],
) -> Result<(PpobRefund, Vec<JournalRow>), DomainError> {
    let root = decode_deterministic(payload_bytes)?;
    let view = open_ppob_ext(&root, EVENT_TYPE_PPOB_REFUND, true)?;
    require_closed_keys(view.ppob, &ALLOWED_KEYS)?;
    let raw_method = read_choice(view.ppob, KEY_REFUND_METHOD, &PpobRefundMethod::ALLOWED)?;
    let spec = PpobRefund {
        location_id: read_bytes16(view.ppob, KEY_LOCATION_ID)?,
        sale_event_id: read_bytes16(view.ppob, KEY_SALE_EVENT_ID)?,
        intent_id: read_bytes16(view.ppob, KEY_INTENT_ID)?,
        refund_method: PpobRefundMethod::parse_code(raw_method)?,
        refund_minor: read_u63(view.ppob, KEY_REFUND_MINOR)?,
        note: read_text(view.ppob, KEY_NOTE, MAX_NOTE_BYTES)?.to_owned(),
    };
    validate_ppob_refund(&spec)?;
    parse_zero_threshold_step_up(
        view.ext,
        StepUpReasonCode::PpobRefundFailedBiller,
        spec.refund_minor,
    )?;
    validate_ppob_two_row_journal(
        &view.entries,
        ACCOUNT_PPOB_SALES,
        spec.refund_method.credit_account_code(),
        spec.refund_minor,
    )?;
    Ok((spec, view.entries))
}

/// Decodes and validates a `ppob_refund` payload (including step-up and journal).
pub fn parse_ppob_refund(payload_bytes: &[u8]) -> Result<PpobRefund, DomainError> {
    parse_and_validate_ppob_refund_with_journal(payload_bytes).map(|(spec, _)| spec)
}
