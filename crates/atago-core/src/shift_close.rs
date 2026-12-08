//! Cashier shift close contract (`shift_close`, RFC 12B-0 v5, chapters 9 and 10.5).

use crate::cbor::{decode_deterministic, CborValue};
use crate::constants::{INVENTORY_SCHEMA_VERSION, MAX_AMOUNT_MINOR, UUID_LEN};
use crate::error::DomainError;
use crate::ext_common::{read_bytes16, read_choice, read_u63, require_closed_keys};
use crate::ext_step_up::{
    parse_required_step_up_with_reason, to_step_up_cbor, StepUpEvidence, StepUpReasonCode,
};
use crate::ids::{ActorId, LocationId};
use crate::journal_rows::JournalRow;
use crate::shift_cash_common::{
    encode_shift_cash_payload, has_journal_pair, open_shift_cash_ext, validate_non_nil_id,
    ACCOUNT_CASH_DRAWER, ACCOUNT_CASH_OVER_SHORT, ACCOUNT_CASH_VAULT, KEY_LOCATION_ID,
    KEY_SHIFT_ID,
};
use crate::type_registry::{JournalPolicy, StepUpPolicy, TimePolicy, TypeRegistry};

pub const EVENT_TYPE_SHIFT_CLOSE: &str = "shift_close";
pub const KEY_EXPECTED_CASH_MINOR: &str = "expected_cash_minor";
pub const KEY_COUNTED_CASH_MINOR: &str = "counted_cash_minor";
pub const KEY_VARIANCE_DIRECTION: &str = "variance_direction";
pub const KEY_VARIANCE_MINOR: &str = "variance_minor";

const ALLOWED_KEYS: [&str; 6] = [
    KEY_COUNTED_CASH_MINOR,
    KEY_EXPECTED_CASH_MINOR,
    KEY_LOCATION_ID,
    KEY_SHIFT_ID,
    KEY_VARIANCE_DIRECTION,
    KEY_VARIANCE_MINOR,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VarianceDirection {
    None,
    Over,
    Short,
}

impl VarianceDirection {
    const ALLOWED: [&'static str; 3] = ["NONE", "OVER", "SHORT"];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "NONE",
            Self::Over => "OVER",
            Self::Short => "SHORT",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        match raw {
            "NONE" => Ok(Self::None),
            "OVER" => Ok(Self::Over),
            "SHORT" => Ok(Self::Short),
            _ => Err(DomainError::InvalidPosPayload),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShiftCloseSpec {
    pub actor_id: ActorId,
    pub shift_id: [u8; UUID_LEN],
    pub location_id: LocationId,
    pub expected_cash_minor: u64,
    pub counted_cash_minor: u64,
    pub variance_direction: VarianceDirection,
    pub variance_minor: u64,
    pub step_up: StepUpEvidence,
    pub entries: Vec<JournalRow>,
}

fn invalid() -> DomainError {
    DomainError::InvalidPosPayload
}

fn validate_variance_math(spec: &ShiftCloseSpec) -> Result<(), DomainError> {
    if spec.expected_cash_minor > MAX_AMOUNT_MINOR
        || spec.counted_cash_minor > MAX_AMOUNT_MINOR
        || spec.variance_minor > MAX_AMOUNT_MINOR
        || (spec.counted_cash_minor == 0 && spec.variance_minor == 0)
    {
        return Err(invalid());
    }
    let ok = match spec.variance_direction {
        VarianceDirection::None => {
            spec.variance_minor == 0 && spec.counted_cash_minor == spec.expected_cash_minor
        }
        VarianceDirection::Over => {
            spec.variance_minor > 0
                && spec.expected_cash_minor.checked_add(spec.variance_minor)
                    == Some(spec.counted_cash_minor)
        }
        VarianceDirection::Short => {
            spec.variance_minor > 0
                && spec.counted_cash_minor.checked_add(spec.variance_minor)
                    == Some(spec.expected_cash_minor)
        }
    };
    if ok {
        Ok(())
    } else {
        Err(invalid())
    }
}

fn validate_shift_close_journal(spec: &ShiftCloseSpec) -> Result<(), DomainError> {
    let mut expected_rows = 0usize;
    if spec.counted_cash_minor > 0 {
        let amt = i64::try_from(spec.counted_cash_minor).map_err(|_| invalid())?;
        if !has_journal_pair(&spec.entries, ACCOUNT_CASH_VAULT, ACCOUNT_CASH_DRAWER, amt) {
            return Err(invalid());
        }
        expected_rows += 2;
    }
    if spec.variance_minor > 0 {
        let amt = i64::try_from(spec.variance_minor).map_err(|_| invalid())?;
        let pair_ok = match spec.variance_direction {
            VarianceDirection::Over => has_journal_pair(
                &spec.entries,
                ACCOUNT_CASH_DRAWER,
                ACCOUNT_CASH_OVER_SHORT,
                amt,
            ),
            VarianceDirection::Short => has_journal_pair(
                &spec.entries,
                ACCOUNT_CASH_OVER_SHORT,
                ACCOUNT_CASH_DRAWER,
                amt,
            ),
            VarianceDirection::None => false,
        };
        if !pair_ok {
            return Err(invalid());
        }
        expected_rows += 2;
    }
    if spec.entries.len() == expected_rows {
        Ok(())
    } else {
        Err(invalid())
    }
}

/// Validates domain, step-up, variance math, and journal rules for `shift_close`.
pub fn validate_shift_close(spec: &ShiftCloseSpec) -> Result<(), DomainError> {
    validate_non_nil_id(&spec.shift_id)?;
    validate_non_nil_id(spec.location_id.as_bytes())?;
    if spec.step_up.reason_code != StepUpReasonCode::ShiftVariance {
        return Err(invalid());
    }
    validate_variance_math(spec)?;
    validate_shift_close_journal(spec)
}

/// Registers `shift_close` (`OfflinePos`, `JournalPolicy::Required`, `StepUpPolicy::Required`).
pub fn register_shift_close_type(registry: &mut TypeRegistry) -> Result<(), DomainError> {
    registry.register_with_all_policies(
        EVENT_TYPE_SHIFT_CLOSE,
        &[INVENTORY_SCHEMA_VERSION],
        StepUpPolicy::Required,
        TimePolicy::OfflinePos,
        JournalPolicy::Required,
    )
}

/// Encodes a deterministic CBOR payload after validating `spec`.
pub fn encode_shift_close(spec: &ShiftCloseSpec) -> Result<Vec<u8>, DomainError> {
    validate_shift_close(spec)?;
    let map = CborValue::Map(vec![
        (
            KEY_COUNTED_CASH_MINOR,
            CborValue::Uint(spec.counted_cash_minor),
        ),
        (
            KEY_EXPECTED_CASH_MINOR,
            CborValue::Uint(spec.expected_cash_minor),
        ),
        (
            KEY_LOCATION_ID,
            CborValue::Bytes(spec.location_id.as_bytes()),
        ),
        (KEY_SHIFT_ID, CborValue::Bytes(&spec.shift_id)),
        (
            KEY_VARIANCE_DIRECTION,
            CborValue::Text(spec.variance_direction.as_str()),
        ),
        (KEY_VARIANCE_MINOR, CborValue::Uint(spec.variance_minor)),
    ]);
    encode_shift_cash_payload(
        EVENT_TYPE_SHIFT_CLOSE,
        &spec.actor_id,
        map,
        Some(to_step_up_cbor(&spec.step_up)?),
        Some(&spec.entries),
    )
}

/// Decodes and validates a `shift_close` CBOR payload.
pub fn parse_shift_close(payload_bytes: &[u8]) -> Result<ShiftCloseSpec, DomainError> {
    let root = decode_deterministic(payload_bytes)?;
    let view = open_shift_cash_ext(&root, EVENT_TYPE_SHIFT_CLOSE, true, true)?;
    require_closed_keys(view.shift_cash, &ALLOWED_KEYS)?;
    let dir_raw = read_choice(
        view.shift_cash,
        KEY_VARIANCE_DIRECTION,
        &VarianceDirection::ALLOWED,
    )?;
    let spec = ShiftCloseSpec {
        actor_id: view.actor_id,
        shift_id: read_bytes16(view.shift_cash, KEY_SHIFT_ID)?,
        location_id: LocationId::from_bytes(read_bytes16(view.shift_cash, KEY_LOCATION_ID)?),
        expected_cash_minor: read_u63(view.shift_cash, KEY_EXPECTED_CASH_MINOR)?,
        counted_cash_minor: read_u63(view.shift_cash, KEY_COUNTED_CASH_MINOR)?,
        variance_direction: VarianceDirection::parse(dir_raw)?,
        variance_minor: read_u63(view.shift_cash, KEY_VARIANCE_MINOR)?,
        step_up: parse_required_step_up_with_reason(view.ext, StepUpReasonCode::ShiftVariance)?,
        entries: view.entries,
    };
    validate_shift_close(&spec)?;
    Ok(spec)
}
