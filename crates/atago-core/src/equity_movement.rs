//! Owner equity inject/draw contract (`equity_movement`, RFC 12B-0 v5, chapters 9 and 10.5).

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
    validate_two_account_journal, TreasuryAccount, ACCOUNT_OWNER_DRAW, ACCOUNT_OWNER_EQUITY,
    KEY_AMOUNT, KEY_EXTERNAL_REF, KEY_LOCATION_ID, KEY_NOTE, MAX_EXTERNAL_REF_BYTES,
    MAX_NOTE_BYTES,
};
use crate::stock_movement_common::validate_optional_text;
use crate::type_registry::{JournalPolicy, StepUpPolicy, TimePolicy, TypeRegistry};

pub const EVENT_TYPE_EQUITY_MOVEMENT: &str = "equity_movement";
pub const KEY_MOVEMENT_ID: &str = "movement_id";
pub const KEY_DIRECTION: &str = "direction";
pub const KEY_ACCOUNT_CODE: &str = "account_code";

const ALLOWED_KEYS: [&str; 7] = [
    KEY_ACCOUNT_CODE,
    KEY_AMOUNT,
    KEY_DIRECTION,
    KEY_EXTERNAL_REF,
    KEY_LOCATION_ID,
    KEY_MOVEMENT_ID,
    KEY_NOTE,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EquityDirection {
    Inject,
    Draw,
}

impl EquityDirection {
    const ALLOWED: [&'static str; 2] = ["INJECT", "DRAW"];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Inject => "INJECT",
            Self::Draw => "DRAW",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        match raw {
            "INJECT" => Ok(Self::Inject),
            "DRAW" => Ok(Self::Draw),
            _ => Err(DomainError::InvalidPosPayload),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EquityMovementSpec {
    pub actor_id: ActorId,
    pub movement_id: [u8; UUID_LEN],
    pub location_id: LocationId,
    pub direction: EquityDirection,
    pub account_code: TreasuryAccount,
    pub amount_minor: u64,
    pub external_ref: String,
    pub note: String,
    pub step_up: StepUpEvidence,
    pub entries: Vec<JournalRow>,
}

/// Validates domain, step-up, and journal rules for `equity_movement`.
pub fn validate_equity_movement(spec: &EquityMovementSpec) -> Result<(), DomainError> {
    validate_non_nil_id(&spec.movement_id)?;
    validate_non_nil_id(spec.location_id.as_bytes())?;
    validate_optional_text(&spec.external_ref, MAX_EXTERNAL_REF_BYTES)?;
    validate_optional_text(&spec.note, MAX_NOTE_BYTES)?;
    validate_positive_minor(spec.amount_minor)?;
    if spec.step_up.reason_code != StepUpReasonCode::EquityMovement {
        return Err(DomainError::InvalidPosPayload);
    }
    let (debit, credit) = match spec.direction {
        EquityDirection::Inject => (spec.account_code.as_str(), ACCOUNT_OWNER_EQUITY),
        EquityDirection::Draw => (ACCOUNT_OWNER_DRAW, spec.account_code.as_str()),
    };
    validate_two_account_journal(&spec.entries, debit, credit, spec.amount_minor)
}

/// Registers `equity_movement` (`OfflinePos`, `JournalPolicy::Required`, `StepUpPolicy::Required`).
pub fn register_equity_movement_type(registry: &mut TypeRegistry) -> Result<(), DomainError> {
    registry.register_with_all_policies(
        EVENT_TYPE_EQUITY_MOVEMENT,
        &[INVENTORY_SCHEMA_VERSION],
        StepUpPolicy::Required,
        TimePolicy::OfflinePos,
        JournalPolicy::Required,
    )
}

/// Encodes a deterministic CBOR payload after validating `spec`.
pub fn encode_equity_movement(spec: &EquityMovementSpec) -> Result<Vec<u8>, DomainError> {
    validate_equity_movement(spec)?;
    let map = CborValue::Map(vec![
        (
            KEY_ACCOUNT_CODE,
            CborValue::Text(spec.account_code.as_str()),
        ),
        (KEY_AMOUNT, CborValue::Uint(spec.amount_minor)),
        (KEY_DIRECTION, CborValue::Text(spec.direction.as_str())),
        (KEY_EXTERNAL_REF, CborValue::Text(&spec.external_ref)),
        (
            KEY_LOCATION_ID,
            CborValue::Bytes(spec.location_id.as_bytes()),
        ),
        (KEY_MOVEMENT_ID, CborValue::Bytes(&spec.movement_id)),
        (KEY_NOTE, CborValue::Text(&spec.note)),
    ]);
    encode_shift_cash_payload(
        EVENT_TYPE_EQUITY_MOVEMENT,
        &spec.actor_id,
        map,
        Some(to_step_up_cbor(&spec.step_up)?),
        Some(&spec.entries),
    )
}

/// Decodes and validates an `equity_movement` CBOR payload.
pub fn parse_equity_movement(payload_bytes: &[u8]) -> Result<EquityMovementSpec, DomainError> {
    let root = decode_deterministic(payload_bytes)?;
    let view = open_shift_cash_ext(&root, EVENT_TYPE_EQUITY_MOVEMENT, true, true)?;
    require_closed_keys(view.shift_cash, &ALLOWED_KEYS)?;
    let dir_raw = read_choice(view.shift_cash, KEY_DIRECTION, &EquityDirection::ALLOWED)?;
    let acct_raw = read_choice(view.shift_cash, KEY_ACCOUNT_CODE, &TreasuryAccount::ALLOWED)?;
    let spec = EquityMovementSpec {
        actor_id: view.actor_id,
        movement_id: read_bytes16(view.shift_cash, KEY_MOVEMENT_ID)?,
        location_id: LocationId::from_bytes(read_bytes16(view.shift_cash, KEY_LOCATION_ID)?),
        direction: EquityDirection::parse(dir_raw)?,
        account_code: TreasuryAccount::parse(acct_raw)?,
        amount_minor: read_u63(view.shift_cash, KEY_AMOUNT)?,
        external_ref: read_text_or_empty(
            view.shift_cash,
            KEY_EXTERNAL_REF,
            MAX_EXTERNAL_REF_BYTES,
        )?
        .to_owned(),
        note: read_text_or_empty(view.shift_cash, KEY_NOTE, MAX_NOTE_BYTES)?.to_owned(),
        step_up: parse_required_step_up_with_reason(view.ext, StepUpReasonCode::EquityMovement)?,
        entries: view.entries,
    };
    validate_equity_movement(&spec)?;
    Ok(spec)
}
