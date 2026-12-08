//! Branch daily close contract (`daily_close`, RFC 12B-0 v5, chapters 9 and 10.5).

use std::collections::BTreeSet;

use crate::cbor::{decode_deterministic, CborValue};
use crate::constants::{INVENTORY_SCHEMA_VERSION, MAX_AMOUNT_MINOR, UUID_LEN};
use crate::error::DomainError;
use crate::ext_common::{
    read_bytes16, read_rows, read_text, read_u63, require_closed_keys, MapView,
};
use crate::ext_step_up::{
    parse_required_step_up_with_reason, to_step_up_cbor, StepUpEvidence, StepUpReasonCode,
};
use crate::ids::{ActorId, LocationId};
use crate::shift_cash_common::{
    encode_shift_cash_payload, open_shift_cash_ext, validate_non_nil_id, KEY_LOCATION_ID,
    KEY_SHIFT_ID, MAX_DAILY_CLOSE_SHIFTS,
};
use crate::stock_movement_common::{validate_expiry_date, EXPIRY_DATE_LEN};
use crate::type_registry::{JournalPolicy, StepUpPolicy, TimePolicy, TypeRegistry};

pub const EVENT_TYPE_DAILY_CLOSE: &str = "daily_close";
pub const KEY_BUSINESS_DATE_UTC: &str = "business_date_utc";
pub const KEY_CLOSED_SHIFT_IDS: &str = "closed_shift_ids";
pub const KEY_TOTAL_NET_SALES_MINOR: &str = "total_net_sales_minor";

const ALLOWED_KEYS: [&str; 4] = [
    KEY_BUSINESS_DATE_UTC,
    KEY_CLOSED_SHIFT_IDS,
    KEY_LOCATION_ID,
    KEY_TOTAL_NET_SALES_MINOR,
];
const ALLOWED_SHIFT_ROW_KEYS: [&str; 1] = [KEY_SHIFT_ID];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DailyCloseSpec {
    pub actor_id: ActorId,
    pub location_id: LocationId,
    pub business_date_utc: String,
    pub closed_shift_ids: Vec<[u8; UUID_LEN]>,
    pub total_net_sales_minor: u64,
    pub step_up: StepUpEvidence,
}

fn invalid() -> DomainError {
    DomainError::InvalidPosPayload
}

/// Validates domain and step-up rules for `daily_close`.
pub fn validate_daily_close(spec: &DailyCloseSpec) -> Result<(), DomainError> {
    validate_non_nil_id(spec.location_id.as_bytes())?;
    if spec.business_date_utc.len() != EXPIRY_DATE_LEN {
        return Err(invalid());
    }
    validate_expiry_date(&spec.business_date_utc)?;
    if !(1..=MAX_DAILY_CLOSE_SHIFTS).contains(&spec.closed_shift_ids.len()) {
        return Err(invalid());
    }
    let mut seen = BTreeSet::new();
    for shift_id in &spec.closed_shift_ids {
        validate_non_nil_id(shift_id)?;
        if !seen.insert(*shift_id) {
            return Err(invalid());
        }
    }
    if spec.total_net_sales_minor > MAX_AMOUNT_MINOR
        || spec.step_up.reason_code != StepUpReasonCode::DailyClose
    {
        return Err(invalid());
    }
    Ok(())
}

/// Registers `daily_close` (`StrictLww`, `JournalPolicy::Forbidden`, `StepUpPolicy::Required`).
pub fn register_daily_close_type(registry: &mut TypeRegistry) -> Result<(), DomainError> {
    registry.register_with_all_policies(
        EVENT_TYPE_DAILY_CLOSE,
        &[INVENTORY_SCHEMA_VERSION],
        StepUpPolicy::Required,
        TimePolicy::StrictLww,
        JournalPolicy::Forbidden,
    )
}

/// Encodes a deterministic CBOR payload after validating `spec`.
pub fn encode_daily_close(spec: &DailyCloseSpec) -> Result<Vec<u8>, DomainError> {
    validate_daily_close(spec)?;
    let shift_rows = spec
        .closed_shift_ids
        .iter()
        .map(|id| vec![(KEY_SHIFT_ID, CborValue::Bytes(id))])
        .collect();
    let map = CborValue::Map(vec![
        (
            KEY_BUSINESS_DATE_UTC,
            CborValue::Text(&spec.business_date_utc),
        ),
        (KEY_CLOSED_SHIFT_IDS, CborValue::MapList(shift_rows)),
        (
            KEY_LOCATION_ID,
            CborValue::Bytes(spec.location_id.as_bytes()),
        ),
        (
            KEY_TOTAL_NET_SALES_MINOR,
            CborValue::Uint(spec.total_net_sales_minor),
        ),
    ]);
    encode_shift_cash_payload(
        EVENT_TYPE_DAILY_CLOSE,
        &spec.actor_id,
        map,
        Some(to_step_up_cbor(&spec.step_up)?),
        None,
    )
}

fn parse_shift_row(row: MapView<'_, '_>) -> Result<[u8; UUID_LEN], DomainError> {
    require_closed_keys(row, &ALLOWED_SHIFT_ROW_KEYS)?;
    read_bytes16(row, KEY_SHIFT_ID)
}

/// Decodes and validates a `daily_close` CBOR payload.
pub fn parse_daily_close(payload_bytes: &[u8]) -> Result<DailyCloseSpec, DomainError> {
    let root = decode_deterministic(payload_bytes)?;
    let view = open_shift_cash_ext(&root, EVENT_TYPE_DAILY_CLOSE, true, false)?;
    require_closed_keys(view.shift_cash, &ALLOWED_KEYS)?;
    let rows = read_rows(
        view.shift_cash,
        KEY_CLOSED_SHIFT_IDS,
        1,
        MAX_DAILY_CLOSE_SHIFTS,
    )?;
    let closed_shift_ids = rows
        .iter()
        .map(|r| parse_shift_row(r.as_slice()))
        .collect::<Result<Vec<_>, _>>()?;
    let spec = DailyCloseSpec {
        actor_id: view.actor_id,
        location_id: LocationId::from_bytes(read_bytes16(view.shift_cash, KEY_LOCATION_ID)?),
        business_date_utc: read_text(view.shift_cash, KEY_BUSINESS_DATE_UTC, EXPIRY_DATE_LEN)?
            .to_owned(),
        closed_shift_ids,
        total_net_sales_minor: read_u63(view.shift_cash, KEY_TOTAL_NET_SALES_MINOR)?,
        step_up: parse_required_step_up_with_reason(view.ext, StepUpReasonCode::DailyClose)?,
    };
    validate_daily_close(&spec)?;
    Ok(spec)
}
