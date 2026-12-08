//! Cashier shift open contract (`shift_open`, RFC 12B-0 v5, chapters 9 and 10.5).

use crate::cbor::{decode_deterministic, CborValue};
use crate::constants::{INVENTORY_SCHEMA_VERSION, UUID_LEN};
use crate::error::DomainError;
use crate::ext_common::{read_bytes16, read_u63, require_closed_keys};
use crate::ids::{ActorId, LocationId};
use crate::journal_rows::JournalRow;
use crate::shift_cash_common::{
    encode_shift_cash_payload, open_shift_cash_ext, validate_non_nil_id, validate_positive_minor,
    validate_two_account_journal, ACCOUNT_CASH_DRAWER, ACCOUNT_CASH_VAULT, KEY_LOCATION_ID,
    KEY_SHIFT_ID,
};
use crate::type_registry::{JournalPolicy, StepUpPolicy, TimePolicy, TypeRegistry};

pub const EVENT_TYPE_SHIFT_OPEN: &str = "shift_open";
pub const KEY_OPENING_CASH_MINOR: &str = "opening_cash_minor";

const ALLOWED_KEYS: [&str; 3] = [KEY_LOCATION_ID, KEY_OPENING_CASH_MINOR, KEY_SHIFT_ID];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShiftOpenSpec {
    pub actor_id: ActorId,
    pub shift_id: [u8; UUID_LEN],
    pub location_id: LocationId,
    pub opening_cash_minor: u64,
    pub entries: Vec<JournalRow>,
}

/// Validates domain and journal-matching rules for `shift_open`.
pub fn validate_shift_open(spec: &ShiftOpenSpec) -> Result<(), DomainError> {
    validate_non_nil_id(&spec.shift_id)?;
    validate_non_nil_id(spec.location_id.as_bytes())?;
    validate_positive_minor(spec.opening_cash_minor)?;
    validate_two_account_journal(
        &spec.entries,
        ACCOUNT_CASH_DRAWER,
        ACCOUNT_CASH_VAULT,
        spec.opening_cash_minor,
    )
}

/// Registers `shift_open` (`OfflinePos`, `JournalPolicy::Required`, no step-up).
pub fn register_shift_open_type(registry: &mut TypeRegistry) -> Result<(), DomainError> {
    registry.register_with_all_policies(
        EVENT_TYPE_SHIFT_OPEN,
        &[INVENTORY_SCHEMA_VERSION],
        StepUpPolicy::NotRequired,
        TimePolicy::OfflinePos,
        JournalPolicy::Required,
    )
}

/// Encodes a deterministic CBOR payload after validating `spec`.
pub fn encode_shift_open(spec: &ShiftOpenSpec) -> Result<Vec<u8>, DomainError> {
    validate_shift_open(spec)?;
    let map = CborValue::Map(vec![
        (
            KEY_LOCATION_ID,
            CborValue::Bytes(spec.location_id.as_bytes()),
        ),
        (
            KEY_OPENING_CASH_MINOR,
            CborValue::Uint(spec.opening_cash_minor),
        ),
        (KEY_SHIFT_ID, CborValue::Bytes(&spec.shift_id)),
    ]);
    encode_shift_cash_payload(
        EVENT_TYPE_SHIFT_OPEN,
        &spec.actor_id,
        map,
        None,
        Some(&spec.entries),
    )
}

/// Decodes and validates a `shift_open` CBOR payload.
pub fn parse_shift_open(payload_bytes: &[u8]) -> Result<ShiftOpenSpec, DomainError> {
    let root = decode_deterministic(payload_bytes)?;
    let view = open_shift_cash_ext(&root, EVENT_TYPE_SHIFT_OPEN, false, true)?;
    require_closed_keys(view.shift_cash, &ALLOWED_KEYS)?;
    let spec = ShiftOpenSpec {
        actor_id: view.actor_id,
        shift_id: read_bytes16(view.shift_cash, KEY_SHIFT_ID)?,
        location_id: LocationId::from_bytes(read_bytes16(view.shift_cash, KEY_LOCATION_ID)?),
        opening_cash_minor: read_u63(view.shift_cash, KEY_OPENING_CASH_MINOR)?,
        entries: view.entries,
    };
    validate_shift_open(&spec)?;
    Ok(spec)
}
