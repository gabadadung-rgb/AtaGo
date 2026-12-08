//! Treasury expense contract (`treasury_expense`, RFC 12B-0 v5, chapters 9 and 10.5).

use crate::cbor::{decode_deterministic, CborValue};
use crate::constants::{INVENTORY_SCHEMA_VERSION, UUID_LEN};
use crate::error::DomainError;
use crate::ext_common::{
    read_bytes16, read_choice, read_text, read_text_or_empty, read_u63, require_closed_keys,
};
use crate::ext_step_up::{
    parse_required_step_up_with_reason, to_step_up_cbor, StepUpEvidence, StepUpReasonCode,
};
use crate::ids::{ActorId, LocationId};
use crate::journal_rows::JournalRow;
use crate::shift_cash_common::{
    encode_shift_cash_payload, open_shift_cash_ext, validate_non_nil_id, validate_positive_minor,
    validate_required_text, validate_two_account_journal, TreasuryAccount,
    ACCOUNT_OPERATING_EXPENSE, KEY_AMOUNT, KEY_EXPENSE_CATEGORY, KEY_EXTERNAL_REF, KEY_LOCATION_ID,
    KEY_NOTE, MAX_EXPENSE_CATEGORY_BYTES, MAX_EXTERNAL_REF_BYTES, MAX_NOTE_BYTES,
};
use crate::stock_movement_common::validate_optional_text;
use crate::type_registry::{JournalPolicy, StepUpPolicy, TimePolicy, TypeRegistry};

pub const EVENT_TYPE_TREASURY_EXPENSE: &str = "treasury_expense";
pub const KEY_EXPENSE_ID: &str = "expense_id";
pub const KEY_SOURCE_ACCOUNT: &str = "source_account";

const ALLOWED_KEYS: [&str; 7] = [
    KEY_AMOUNT,
    KEY_EXPENSE_CATEGORY,
    KEY_EXPENSE_ID,
    KEY_EXTERNAL_REF,
    KEY_LOCATION_ID,
    KEY_NOTE,
    KEY_SOURCE_ACCOUNT,
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreasuryExpenseSpec {
    pub actor_id: ActorId,
    pub expense_id: [u8; UUID_LEN],
    pub location_id: LocationId,
    pub source_account: TreasuryAccount,
    pub expense_category: String,
    pub amount_minor: u64,
    pub external_ref: String,
    pub note: String,
    pub step_up: StepUpEvidence,
    pub entries: Vec<JournalRow>,
}

/// Validates domain, step-up, and journal rules for `treasury_expense`.
pub fn validate_treasury_expense(spec: &TreasuryExpenseSpec) -> Result<(), DomainError> {
    validate_non_nil_id(&spec.expense_id)?;
    validate_non_nil_id(spec.location_id.as_bytes())?;
    validate_required_text(&spec.expense_category, MAX_EXPENSE_CATEGORY_BYTES)?;
    validate_optional_text(&spec.external_ref, MAX_EXTERNAL_REF_BYTES)?;
    validate_optional_text(&spec.note, MAX_NOTE_BYTES)?;
    validate_positive_minor(spec.amount_minor)?;
    if spec.step_up.reason_code != StepUpReasonCode::TreasuryExpense {
        return Err(DomainError::InvalidPosPayload);
    }
    validate_two_account_journal(
        &spec.entries,
        ACCOUNT_OPERATING_EXPENSE,
        spec.source_account.as_str(),
        spec.amount_minor,
    )
}

/// Registers `treasury_expense` (`OfflinePos`, `JournalPolicy::Required`, `StepUpPolicy::Required`).
pub fn register_treasury_expense_type(registry: &mut TypeRegistry) -> Result<(), DomainError> {
    registry.register_with_all_policies(
        EVENT_TYPE_TREASURY_EXPENSE,
        &[INVENTORY_SCHEMA_VERSION],
        StepUpPolicy::Required,
        TimePolicy::OfflinePos,
        JournalPolicy::Required,
    )
}

/// Encodes a deterministic CBOR payload after validating `spec`.
pub fn encode_treasury_expense(spec: &TreasuryExpenseSpec) -> Result<Vec<u8>, DomainError> {
    validate_treasury_expense(spec)?;
    let map = CborValue::Map(vec![
        (KEY_AMOUNT, CborValue::Uint(spec.amount_minor)),
        (
            KEY_EXPENSE_CATEGORY,
            CborValue::Text(&spec.expense_category),
        ),
        (KEY_EXPENSE_ID, CborValue::Bytes(&spec.expense_id)),
        (KEY_EXTERNAL_REF, CborValue::Text(&spec.external_ref)),
        (
            KEY_LOCATION_ID,
            CborValue::Bytes(spec.location_id.as_bytes()),
        ),
        (KEY_NOTE, CborValue::Text(&spec.note)),
        (
            KEY_SOURCE_ACCOUNT,
            CborValue::Text(spec.source_account.as_str()),
        ),
    ]);
    encode_shift_cash_payload(
        EVENT_TYPE_TREASURY_EXPENSE,
        &spec.actor_id,
        map,
        Some(to_step_up_cbor(&spec.step_up)?),
        Some(&spec.entries),
    )
}

/// Decodes and validates a `treasury_expense` CBOR payload.
pub fn parse_treasury_expense(payload_bytes: &[u8]) -> Result<TreasuryExpenseSpec, DomainError> {
    let root = decode_deterministic(payload_bytes)?;
    let view = open_shift_cash_ext(&root, EVENT_TYPE_TREASURY_EXPENSE, true, true)?;
    require_closed_keys(view.shift_cash, &ALLOWED_KEYS)?;
    let src_raw = read_choice(
        view.shift_cash,
        KEY_SOURCE_ACCOUNT,
        &TreasuryAccount::ALLOWED,
    )?;
    let spec = TreasuryExpenseSpec {
        actor_id: view.actor_id,
        expense_id: read_bytes16(view.shift_cash, KEY_EXPENSE_ID)?,
        location_id: LocationId::from_bytes(read_bytes16(view.shift_cash, KEY_LOCATION_ID)?),
        source_account: TreasuryAccount::parse(src_raw)?,
        expense_category: read_text(
            view.shift_cash,
            KEY_EXPENSE_CATEGORY,
            MAX_EXPENSE_CATEGORY_BYTES,
        )?
        .to_owned(),
        amount_minor: read_u63(view.shift_cash, KEY_AMOUNT)?,
        external_ref: read_text_or_empty(
            view.shift_cash,
            KEY_EXTERNAL_REF,
            MAX_EXTERNAL_REF_BYTES,
        )?
        .to_owned(),
        note: read_text_or_empty(view.shift_cash, KEY_NOTE, MAX_NOTE_BYTES)?.to_owned(),
        step_up: parse_required_step_up_with_reason(view.ext, StepUpReasonCode::TreasuryExpense)?,
        entries: view.entries,
    };
    validate_treasury_expense(&spec)?;
    Ok(spec)
}
