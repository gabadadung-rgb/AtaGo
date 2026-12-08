//! Vault <-> bank transfer contract (`treasury_transfer`, RFC 12B-0 v5, chapters 9 and 10.5).

use crate::cbor::{decode_deterministic, CborValue};
use crate::constants::{INVENTORY_SCHEMA_VERSION, UUID_LEN};
use crate::error::DomainError;
use crate::ext_common::{
    read_bytes16, read_choice, read_text_or_empty, read_u63, require_closed_keys,
};
use crate::ext_step_up::{
    parse_required_step_up_with_reason, to_step_up_cbor, StepUpEvidence, StepUpReasonCode,
};
use crate::ids::{ActorId, LocationId};
use crate::journal_rows::JournalRow;
use crate::shift_cash_common::{
    encode_shift_cash_payload, open_shift_cash_ext, validate_non_nil_id, validate_positive_minor,
    validate_two_account_journal, TreasuryAccount, KEY_AMOUNT, KEY_EXTERNAL_REF, KEY_LOCATION_ID,
    MAX_EXTERNAL_REF_BYTES,
};
use crate::stock_movement_common::validate_optional_text;
use crate::type_registry::{JournalPolicy, StepUpPolicy, TimePolicy, TypeRegistry};

pub const EVENT_TYPE_TREASURY_TRANSFER: &str = "treasury_transfer";
pub const KEY_TRANSFER_ID: &str = "transfer_id";
pub const KEY_FROM_ACCOUNT: &str = "from_account";
pub const KEY_TO_ACCOUNT: &str = "to_account";

const ALLOWED_KEYS: [&str; 6] = [
    KEY_AMOUNT,
    KEY_EXTERNAL_REF,
    KEY_FROM_ACCOUNT,
    KEY_LOCATION_ID,
    KEY_TO_ACCOUNT,
    KEY_TRANSFER_ID,
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreasuryTransferSpec {
    pub actor_id: ActorId,
    pub transfer_id: [u8; UUID_LEN],
    pub location_id: LocationId,
    pub from_account: TreasuryAccount,
    pub to_account: TreasuryAccount,
    pub amount_minor: u64,
    pub external_ref: String,
    pub step_up: StepUpEvidence,
    pub entries: Vec<JournalRow>,
}

/// Validates domain, step-up, and journal rules for `treasury_transfer`.
pub fn validate_treasury_transfer(spec: &TreasuryTransferSpec) -> Result<(), DomainError> {
    validate_non_nil_id(&spec.transfer_id)?;
    validate_non_nil_id(spec.location_id.as_bytes())?;
    if spec.from_account == spec.to_account {
        return Err(DomainError::InvalidPosPayload);
    }
    validate_optional_text(&spec.external_ref, MAX_EXTERNAL_REF_BYTES)?;
    validate_positive_minor(spec.amount_minor)?;
    if spec.step_up.reason_code != StepUpReasonCode::TreasuryTransfer {
        return Err(DomainError::InvalidPosPayload);
    }
    validate_two_account_journal(
        &spec.entries,
        spec.to_account.as_str(),
        spec.from_account.as_str(),
        spec.amount_minor,
    )
}

/// Registers `treasury_transfer` (`OfflinePos`, `JournalPolicy::Required`, `StepUpPolicy::Required`).
pub fn register_treasury_transfer_type(registry: &mut TypeRegistry) -> Result<(), DomainError> {
    registry.register_with_all_policies(
        EVENT_TYPE_TREASURY_TRANSFER,
        &[INVENTORY_SCHEMA_VERSION],
        StepUpPolicy::Required,
        TimePolicy::OfflinePos,
        JournalPolicy::Required,
    )
}

/// Encodes a deterministic CBOR payload after validating `spec`.
pub fn encode_treasury_transfer(spec: &TreasuryTransferSpec) -> Result<Vec<u8>, DomainError> {
    validate_treasury_transfer(spec)?;
    let map = CborValue::Map(vec![
        (KEY_AMOUNT, CborValue::Uint(spec.amount_minor)),
        (KEY_EXTERNAL_REF, CborValue::Text(&spec.external_ref)),
        (
            KEY_FROM_ACCOUNT,
            CborValue::Text(spec.from_account.as_str()),
        ),
        (
            KEY_LOCATION_ID,
            CborValue::Bytes(spec.location_id.as_bytes()),
        ),
        (KEY_TO_ACCOUNT, CborValue::Text(spec.to_account.as_str())),
        (KEY_TRANSFER_ID, CborValue::Bytes(&spec.transfer_id)),
    ]);
    encode_shift_cash_payload(
        EVENT_TYPE_TREASURY_TRANSFER,
        &spec.actor_id,
        map,
        Some(to_step_up_cbor(&spec.step_up)?),
        Some(&spec.entries),
    )
}

/// Decodes and validates a `treasury_transfer` CBOR payload.
pub fn parse_treasury_transfer(payload_bytes: &[u8]) -> Result<TreasuryTransferSpec, DomainError> {
    let root = decode_deterministic(payload_bytes)?;
    let view = open_shift_cash_ext(&root, EVENT_TYPE_TREASURY_TRANSFER, true, true)?;
    require_closed_keys(view.shift_cash, &ALLOWED_KEYS)?;
    let from_raw = read_choice(view.shift_cash, KEY_FROM_ACCOUNT, &TreasuryAccount::ALLOWED)?;
    let to_raw = read_choice(view.shift_cash, KEY_TO_ACCOUNT, &TreasuryAccount::ALLOWED)?;
    let spec = TreasuryTransferSpec {
        actor_id: view.actor_id,
        transfer_id: read_bytes16(view.shift_cash, KEY_TRANSFER_ID)?,
        location_id: LocationId::from_bytes(read_bytes16(view.shift_cash, KEY_LOCATION_ID)?),
        from_account: TreasuryAccount::parse(from_raw)?,
        to_account: TreasuryAccount::parse(to_raw)?,
        amount_minor: read_u63(view.shift_cash, KEY_AMOUNT)?,
        external_ref: read_text_or_empty(
            view.shift_cash,
            KEY_EXTERNAL_REF,
            MAX_EXTERNAL_REF_BYTES,
        )?
        .to_owned(),
        step_up: parse_required_step_up_with_reason(view.ext, StepUpReasonCode::TreasuryTransfer)?,
        entries: view.entries,
    };
    validate_treasury_transfer(&spec)?;
    Ok(spec)
}
