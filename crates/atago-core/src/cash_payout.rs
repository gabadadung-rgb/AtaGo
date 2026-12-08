//! Drawer petty-cash payout contract (`cash_payout`, RFC 12B-0 v5, chapters 9 and 10.5).

use crate::cbor::{decode_deterministic, CborValue};
use crate::constants::{INVENTORY_SCHEMA_VERSION, UUID_LEN};
use crate::error::DomainError;
use crate::ext_common::{
    read_bytes16, read_text, read_text_or_empty, read_u63, require_closed_keys,
};
use crate::ext_step_up::{
    parse_required_step_up_with_reason, to_step_up_cbor, StepUpEvidence, StepUpReasonCode,
};
use crate::ids::{ActorId, LocationId};
use crate::journal_rows::JournalRow;
use crate::shift_cash_common::{
    encode_shift_cash_payload, open_shift_cash_ext, validate_non_nil_id, validate_positive_minor,
    validate_required_text, validate_two_account_journal, ACCOUNT_CASH_DRAWER,
    ACCOUNT_OPERATING_EXPENSE, KEY_AMOUNT, KEY_EXPENSE_CATEGORY, KEY_LOCATION_ID, KEY_NOTE,
    KEY_SHIFT_ID, MAX_EXPENSE_CATEGORY_BYTES, MAX_NOTE_BYTES,
};
use crate::stock_movement_common::validate_optional_text;
use crate::type_registry::{JournalPolicy, StepUpPolicy, TimePolicy, TypeRegistry};

pub const EVENT_TYPE_CASH_PAYOUT: &str = "cash_payout";

const ALLOWED_KEYS: [&str; 5] = [
    KEY_AMOUNT,
    KEY_EXPENSE_CATEGORY,
    KEY_LOCATION_ID,
    KEY_NOTE,
    KEY_SHIFT_ID,
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CashPayoutSpec {
    pub actor_id: ActorId,
    pub shift_id: [u8; UUID_LEN],
    pub location_id: LocationId,
    pub expense_category: String,
    pub amount_minor: u64,
    pub note: String,
    pub step_up: StepUpEvidence,
    pub entries: Vec<JournalRow>,
}

/// Validates domain, step-up, and journal rules for `cash_payout`.
pub fn validate_cash_payout(spec: &CashPayoutSpec) -> Result<(), DomainError> {
    validate_non_nil_id(&spec.shift_id)?;
    validate_non_nil_id(spec.location_id.as_bytes())?;
    validate_required_text(&spec.expense_category, MAX_EXPENSE_CATEGORY_BYTES)?;
    validate_optional_text(&spec.note, MAX_NOTE_BYTES)?;
    validate_positive_minor(spec.amount_minor)?;
    if spec.step_up.reason_code != StepUpReasonCode::CashPayout {
        return Err(DomainError::InvalidPosPayload);
    }
    validate_two_account_journal(
        &spec.entries,
        ACCOUNT_OPERATING_EXPENSE,
        ACCOUNT_CASH_DRAWER,
        spec.amount_minor,
    )
}

/// Registers `cash_payout` (`OfflinePos`, `JournalPolicy::Required`, `StepUpPolicy::Required`).
pub fn register_cash_payout_type(registry: &mut TypeRegistry) -> Result<(), DomainError> {
    registry.register_with_all_policies(
        EVENT_TYPE_CASH_PAYOUT,
        &[INVENTORY_SCHEMA_VERSION],
        StepUpPolicy::Required,
        TimePolicy::OfflinePos,
        JournalPolicy::Required,
    )
}

/// Encodes a deterministic CBOR payload after validating `spec`.
pub fn encode_cash_payout(spec: &CashPayoutSpec) -> Result<Vec<u8>, DomainError> {
    validate_cash_payout(spec)?;
    let map = CborValue::Map(vec![
        (KEY_AMOUNT, CborValue::Uint(spec.amount_minor)),
        (
            KEY_EXPENSE_CATEGORY,
            CborValue::Text(&spec.expense_category),
        ),
        (
            KEY_LOCATION_ID,
            CborValue::Bytes(spec.location_id.as_bytes()),
        ),
        (KEY_NOTE, CborValue::Text(&spec.note)),
        (KEY_SHIFT_ID, CborValue::Bytes(&spec.shift_id)),
    ]);
    encode_shift_cash_payload(
        EVENT_TYPE_CASH_PAYOUT,
        &spec.actor_id,
        map,
        Some(to_step_up_cbor(&spec.step_up)?),
        Some(&spec.entries),
    )
}

/// Decodes and validates a `cash_payout` CBOR payload.
pub fn parse_cash_payout(payload_bytes: &[u8]) -> Result<CashPayoutSpec, DomainError> {
    let root = decode_deterministic(payload_bytes)?;
    let view = open_shift_cash_ext(&root, EVENT_TYPE_CASH_PAYOUT, true, true)?;
    require_closed_keys(view.shift_cash, &ALLOWED_KEYS)?;
    let spec = CashPayoutSpec {
        actor_id: view.actor_id,
        shift_id: read_bytes16(view.shift_cash, KEY_SHIFT_ID)?,
        location_id: LocationId::from_bytes(read_bytes16(view.shift_cash, KEY_LOCATION_ID)?),
        expense_category: read_text(
            view.shift_cash,
            KEY_EXPENSE_CATEGORY,
            MAX_EXPENSE_CATEGORY_BYTES,
        )?
        .to_owned(),
        amount_minor: read_u63(view.shift_cash, KEY_AMOUNT)?,
        note: read_text_or_empty(view.shift_cash, KEY_NOTE, MAX_NOTE_BYTES)?.to_owned(),
        step_up: parse_required_step_up_with_reason(view.ext, StepUpReasonCode::CashPayout)?,
        entries: view.entries,
    };
    validate_cash_payout(&spec)?;
    Ok(spec)
}
