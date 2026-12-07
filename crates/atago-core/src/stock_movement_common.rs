//! Shared stock-movement shape for `body.ext.inventory` (RFC 12B-0 v5, chapter 10.3).
//!
//! Used by `initial_stock`, `stock_in`, `stock_in_bonus`, `consignment_stock_in`,
//! `stock_adjustment`, and `purchase_return`. Each event type is a thin layer on top.
//! Open specification questions are tracked in `docs/spec-todo.md` (`SPEC-12B1A-*`).

use std::collections::BTreeSet;

use crate::cbor::{decode_deterministic, CborValue};
use crate::constants::{INVENTORY_QTY_SCALE, INVENTORY_SCHEMA_VERSION, MAX_AMOUNT_MINOR, UUID_LEN};
use crate::error::DomainError;
use crate::ext_common::{
    encode_inventory_payload, open_ext, read_bytes16, read_choice, read_opt_bytes16, read_rows,
    read_text_list, read_text_or_empty, read_u63, require_closed_keys, MapView,
};
use crate::ids::{ActorId, LocationId};
use crate::type_registry::{JournalPolicy, StepUpPolicy, TimePolicy, TypeRegistry};

// TODO(spec): SPEC-12B1A-016 contract gives no length limits for these fields nor a maximum
// number of lines; owner-approved defaults (2026-12-06), pending contract erratum.
/// Maximum number of `lines` rows per document.
pub const MAX_MOVEMENT_LINES: usize = 256;
/// Maximum UTF-8 byte length of `batch_code`.
pub const MAX_BATCH_CODE_BYTES: usize = 32;
/// Maximum UTF-8 byte length of `supplier_ref`.
pub const MAX_SUPPLIER_REF_BYTES: usize = 64;
/// Maximum UTF-8 byte length of one serial number.
pub const MAX_SERIAL_BYTES: usize = 64;
/// Maximum number of serial numbers on one line.
pub const MAX_SERIALS_PER_LINE: usize = 1024;
/// Largest base quantity representable on the wire.
pub(crate) const MAX_BASE_QTY_SCALED: u64 = MAX_AMOUNT_MINOR;

/// Required length of `expiry_date_utc` when present (`YYYY-MM-DD`).
const EXPIRY_DATE_LEN: usize = 10;
const YEAR_DIGITS: usize = 4;
const PART_DIGITS: usize = 2;
const MIN_EXPIRY_YEAR: u32 = 1;
const FEBRUARY: u32 = 2;
const DAYS_IN_MONTH: [u32; 12] = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
const LEAP_CYCLE_YEARS: u32 = 4;
const CENTURY_YEARS: u32 = 100;
const GREGORIAN_CYCLE_YEARS: u32 = 400;

pub const KEY_MOVEMENT_ID: &str = "movement_id";
pub const KEY_LOCATION_ID: &str = "location_id";
pub const KEY_DIRECTION: &str = "direction";
pub const KEY_ADJUSTMENT_REASON: &str = "adjustment_reason";
pub const KEY_SUPPLIER_ID: &str = "supplier_id";
pub const KEY_SUPPLIER_REF: &str = "supplier_ref";
pub const KEY_FREIGHT_MINOR: &str = "freight_minor";
pub const KEY_LINES: &str = "lines";

pub const KEY_ITEM_ID: &str = "item_id";
pub const KEY_BASE_QTY_SCALED: &str = "base_qty_scaled";
pub const KEY_UNIT_COST_MINOR: &str = "unit_cost_minor";
pub const KEY_LINE_COST_MINOR: &str = "line_cost_minor";
pub const KEY_BATCH_CODE: &str = "batch_code";
pub const KEY_EXPIRY_DATE_UTC: &str = "expiry_date_utc";
pub const KEY_SERIAL_NUMBERS: &str = "serial_numbers";

const ALLOWED_INVENTORY_KEYS: [&str; 8] = [
    KEY_MOVEMENT_ID,
    KEY_LOCATION_ID,
    KEY_DIRECTION,
    KEY_ADJUSTMENT_REASON,
    KEY_SUPPLIER_ID,
    KEY_SUPPLIER_REF,
    KEY_FREIGHT_MINOR,
    KEY_LINES,
];

const ALLOWED_LINE_KEYS: [&str; 7] = [
    KEY_ITEM_ID,
    KEY_BASE_QTY_SCALED,
    KEY_UNIT_COST_MINOR,
    KEY_LINE_COST_MINOR,
    KEY_BATCH_CODE,
    KEY_EXPIRY_DATE_UTC,
    KEY_SERIAL_NUMBERS,
];

const ALLOWED_DIRECTIONS: [&str; 2] = ["IN", "OUT"];

/// Empty string means "not an adjustment".
const ALLOWED_ADJUSTMENT_REASONS: [&str; 4] = [
    "",
    "OPNAME_VARIANCE",
    "DAMAGED_EXPIRED",
    "INTERNAL_USE_PROMO",
];

/// Direction of a stock movement (RFC 12B-0 v5 §10.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MovementDirection {
    In,
    Out,
}

impl MovementDirection {
    /// Wire string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::In => "IN",
            Self::Out => "OUT",
        }
    }

    /// Parses one of the 2 allowed wire directions.
    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        match raw {
            "IN" => Ok(Self::In),
            "OUT" => Ok(Self::Out),
            _ => Err(DomainError::InvalidPosPayload),
        }
    }
}

/// One stock line of a movement document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StockLineSpec {
    pub item_id: [u8; UUID_LEN],
    pub base_qty_scaled: u64,
    pub unit_cost_minor: u64,
    pub line_cost_minor: u64,
    pub batch_code: String,
    pub expiry_date_utc: String,
    pub serial_numbers: Vec<String>,
}

/// Specification and decoded shape shared by all stock-movement event types.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StockMovementSpec {
    pub actor_id: ActorId,
    pub movement_id: [u8; UUID_LEN],
    pub location_id: LocationId,
    pub direction: MovementDirection,
    pub adjustment_reason: String,
    pub supplier_id: Option<[u8; UUID_LEN]>,
    pub supplier_ref: String,
    pub freight_minor: u64,
    pub lines: Vec<StockLineSpec>,
}

fn invalid() -> DomainError {
    DomainError::InvalidPosPayload
}

fn is_clean_text(raw: &str, max_bytes: usize) -> bool {
    !raw.trim().is_empty() && raw.len() <= max_bytes && !raw.chars().any(char::is_control)
}

fn validate_optional_text(raw: &str, max_bytes: usize) -> Result<(), DomainError> {
    if raw.is_empty() || is_clean_text(raw, max_bytes) {
        Ok(())
    } else {
        Err(invalid())
    }
}

fn divisible(value: u32, by: u32) -> bool {
    value.checked_rem(by) == Some(0)
}

fn parse_digits(part: &str, len: usize) -> Option<u32> {
    if part.len() != len || !part.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    part.parse::<u32>().ok()
}

fn parse_ymd(raw: &str) -> Option<(u32, u32, u32)> {
    let mut parts = raw.split('-');
    let year = parse_digits(parts.next()?, YEAR_DIGITS)?;
    let month = parse_digits(parts.next()?, PART_DIGITS)?;
    let day = parse_digits(parts.next()?, PART_DIGITS)?;
    if parts.next().is_some() {
        return None;
    }
    Some((year, month, day))
}

fn days_in_month(year: u32, month: u32) -> Option<u32> {
    let idx = usize::try_from(month.checked_sub(1)?).ok()?;
    let base = *DAYS_IN_MONTH.get(idx)?;
    let leap = divisible(year, LEAP_CYCLE_YEARS)
        && (!divisible(year, CENTURY_YEARS) || divisible(year, GREGORIAN_CYCLE_YEARS));
    if month == FEBRUARY && leap {
        base.checked_add(1)
    } else {
        Some(base)
    }
}

fn validate_expiry_date(raw: &str) -> Result<(), DomainError> {
    // TODO(spec): SPEC-12B1A-015 contract gives only the `YYYY-MM-DD` shape; owner-approved
    // default (2026-12-06): real calendar date required, past dates allowed.
    if raw.is_empty() {
        return Ok(());
    }
    let valid = raw.len() == EXPIRY_DATE_LEN
        && parse_ymd(raw).is_some_and(|(year, month, day)| {
            year >= MIN_EXPIRY_YEAR
                && days_in_month(year, month).is_some_and(|last| (1..=last).contains(&day))
        });
    if valid {
        Ok(())
    } else {
        Err(invalid())
    }
}

fn all_unique<T: Ord>(items: impl Iterator<Item = T>) -> bool {
    let mut seen = BTreeSet::new();
    items.into_iter().all(|item| seen.insert(item))
}

fn validate_serials(line: &StockLineSpec) -> Result<(), DomainError> {
    // TODO(spec): SPEC-12B1A-017 contract only says serials are optional; owner-approved default
    // (2026-12-06): when present they are unique and exactly one per whole base unit.
    // Whether an item *requires* serials is catalog data, checked outside `atago-core`.
    let serials = &line.serial_numbers;
    if serials.is_empty() {
        return Ok(());
    }
    let count = u64::try_from(serials.len()).map_err(|_| invalid())?;
    let whole_units = line
        .base_qty_scaled
        .checked_div(INVENTORY_QTY_SCALE)
        .ok_or_else(invalid)?;
    let whole_only = line.base_qty_scaled.checked_rem(INVENTORY_QTY_SCALE) == Some(0);
    let clean = serials
        .iter()
        .all(|serial| is_clean_text(serial, MAX_SERIAL_BYTES));
    if !clean
        || !whole_only
        || count != whole_units
        || serials.len() > MAX_SERIALS_PER_LINE
        || !all_unique(serials.iter())
    {
        return Err(invalid());
    }
    Ok(())
}

fn validate_line(line: &StockLineSpec) -> Result<(), DomainError> {
    let qty_ok = (1..=MAX_BASE_QTY_SCALED).contains(&line.base_qty_scaled);
    let cost_ok =
        line.unit_cost_minor <= MAX_AMOUNT_MINOR && line.line_cost_minor <= MAX_AMOUNT_MINOR;
    if !qty_ok || !cost_ok {
        return Err(invalid());
    }
    validate_expiry_date(&line.expiry_date_utc)?;
    validate_serials(line)
}

fn validate_text_limits(spec: &StockMovementSpec) -> Result<(), DomainError> {
    validate_optional_text(&spec.supplier_ref, MAX_SUPPLIER_REF_BYTES)?;
    spec.lines
        .iter()
        .try_for_each(|line| validate_optional_text(&line.batch_code, MAX_BATCH_CODE_BYTES))
}

fn validate_lines_unique(lines: &[StockLineSpec]) -> Result<(), DomainError> {
    // TODO(spec): SPEC-12B1A-019 contract does not say whether identical rows are allowed;
    // owner-approved default (2026-12-06): (item, batch, expiry) must be unique per document.
    let identities = lines.iter().map(|line| {
        (
            line.item_id,
            line.batch_code.as_str(),
            line.expiry_date_utc.as_str(),
        )
    });
    if all_unique(identities) {
        Ok(())
    } else {
        Err(invalid())
    }
}

/// Validates the parts every stock-movement event type shares.
pub fn validate_movement_core(spec: &StockMovementSpec) -> Result<(), DomainError> {
    let reason_ok = ALLOWED_ADJUSTMENT_REASONS.contains(&spec.adjustment_reason.as_str());
    let lines_ok = (1..=MAX_MOVEMENT_LINES).contains(&spec.lines.len());
    if !reason_ok || !lines_ok || spec.freight_minor > MAX_AMOUNT_MINOR {
        return Err(invalid());
    }
    validate_text_limits(spec)?;
    spec.lines.iter().try_for_each(validate_line)?;
    validate_lines_unique(&spec.lines)
}

fn validate_line_cost(lines: &[StockLineSpec]) -> Result<(), DomainError> {
    // TODO(spec): SPEC-12B1A-014 / SPEC-12B1A-018 contract requires zero unit cost only for
    // `stock_in_bonus`; owner-approved default (2026-12-06): unit and line cost are both zero
    // for bonus and consignment receipts (no journal, so no inventory value may appear).
    if lines
        .iter()
        .all(|line| line.unit_cost_minor == 0 && line.line_cost_minor == 0)
    {
        Ok(())
    } else {
        Err(invalid())
    }
}

/// Extra rules for receipts without a journal (`stock_in_bonus`, `consignment_stock_in`).
pub fn validate_free_receipt(spec: &StockMovementSpec) -> Result<(), DomainError> {
    // TODO(spec): SPEC-12B1A-021 contract does not say whether `freight_minor` may be set on
    // receipts without a journal; owner-approved default (2026-12-06): must be 0, because no
    // journal line could record the money. Direction is always `IN` (errata E-020).
    if spec.direction != MovementDirection::In
        || !spec.adjustment_reason.is_empty()
        || spec.freight_minor != 0
    {
        return Err(invalid());
    }
    validate_line_cost(&spec.lines)
}

/// Registers a receipt type without journal and without step-up (`OfflinePos`).
pub fn register_free_receipt(
    registry: &mut TypeRegistry,
    event_type: &'static str,
) -> Result<(), DomainError> {
    registry.register_with_all_policies(
        event_type,
        &[INVENTORY_SCHEMA_VERSION],
        StepUpPolicy::NotRequired,
        TimePolicy::OfflinePos,
        JournalPolicy::Forbidden,
    )
}

fn encode_line(line: &StockLineSpec) -> Vec<(&'static str, CborValue<'_>)> {
    vec![
        (KEY_BASE_QTY_SCALED, CborValue::Uint(line.base_qty_scaled)),
        (KEY_BATCH_CODE, CborValue::Text(&line.batch_code)),
        (KEY_EXPIRY_DATE_UTC, CborValue::Text(&line.expiry_date_utc)),
        (KEY_ITEM_ID, CborValue::Bytes(&line.item_id)),
        (KEY_LINE_COST_MINOR, CborValue::Uint(line.line_cost_minor)),
        (
            KEY_SERIAL_NUMBERS,
            CborValue::TextList(line.serial_numbers.iter().map(String::as_str).collect()),
        ),
        (KEY_UNIT_COST_MINOR, CborValue::Uint(line.unit_cost_minor)),
    ]
}

pub(crate) fn build_inventory_fields(spec: &StockMovementSpec) -> Vec<(&str, CborValue<'_>)> {
    let rows = spec.lines.iter().map(encode_line).collect();
    let mut fields: Vec<(&str, CborValue<'_>)> = vec![
        (
            KEY_ADJUSTMENT_REASON,
            CborValue::Text(&spec.adjustment_reason),
        ),
        (KEY_DIRECTION, CborValue::Text(spec.direction.as_str())),
        (KEY_FREIGHT_MINOR, CborValue::Uint(spec.freight_minor)),
        (KEY_LINES, CborValue::MapList(rows)),
        (
            KEY_LOCATION_ID,
            CborValue::Bytes(spec.location_id.as_bytes()),
        ),
        (KEY_MOVEMENT_ID, CborValue::Bytes(&spec.movement_id)),
        (KEY_SUPPLIER_REF, CborValue::Text(&spec.supplier_ref)),
    ];
    if let Some(supplier_id) = &spec.supplier_id {
        fields.push((KEY_SUPPLIER_ID, CborValue::Bytes(supplier_id)));
    }
    fields
}

/// Encodes a deterministic payload (no step-up) after the shared validation.
pub fn encode_movement(event_type: &str, spec: &StockMovementSpec) -> Result<Vec<u8>, DomainError> {
    validate_movement_core(spec)?;
    encode_inventory_payload(
        event_type,
        &spec.actor_id,
        CborValue::Map(build_inventory_fields(spec)),
        None,
    )
}

fn parse_line(row: MapView<'_, '_>) -> Result<StockLineSpec, DomainError> {
    require_closed_keys(row, &ALLOWED_LINE_KEYS)?;
    let serials = read_text_list(
        row,
        KEY_SERIAL_NUMBERS,
        MAX_SERIALS_PER_LINE,
        MAX_SERIAL_BYTES,
    )?;
    Ok(StockLineSpec {
        item_id: read_bytes16(row, KEY_ITEM_ID)?,
        base_qty_scaled: read_u63(row, KEY_BASE_QTY_SCALED)?,
        unit_cost_minor: read_u63(row, KEY_UNIT_COST_MINOR)?,
        line_cost_minor: read_u63(row, KEY_LINE_COST_MINOR)?,
        batch_code: read_text_or_empty(row, KEY_BATCH_CODE, MAX_BATCH_CODE_BYTES)?.to_owned(),
        expiry_date_utc: read_text_or_empty(row, KEY_EXPIRY_DATE_UTC, EXPIRY_DATE_LEN)?.to_owned(),
        serial_numbers: serials.into_iter().map(str::to_owned).collect(),
    })
}

fn parse_lines(map: MapView<'_, '_>) -> Result<Vec<StockLineSpec>, DomainError> {
    let raw_rows = read_rows(map, KEY_LINES, 1, MAX_MOVEMENT_LINES)?;
    raw_rows
        .iter()
        .map(|row| parse_line(row.as_slice()))
        .collect()
}

/// Decodes a payload (no step-up allowed) and runs the shared validation.
pub fn parse_movement(
    event_type: &str,
    payload_bytes: &[u8],
) -> Result<StockMovementSpec, DomainError> {
    let root = decode_deterministic(payload_bytes)?;
    let view = open_ext(&root, event_type, false)?;
    read_movement_spec(view.actor_id, view.inventory)
}

/// Reads and validates the stock data of `body.ext.inventory` (shared with journaled types).
pub(crate) fn read_movement_spec(
    actor_id: ActorId,
    inv: MapView<'_, '_>,
) -> Result<StockMovementSpec, DomainError> {
    require_closed_keys(inv, &ALLOWED_INVENTORY_KEYS)?;
    let spec = StockMovementSpec {
        actor_id,
        movement_id: read_bytes16(inv, KEY_MOVEMENT_ID)?,
        location_id: LocationId::from_bytes(read_bytes16(inv, KEY_LOCATION_ID)?),
        direction: MovementDirection::parse(read_choice(inv, KEY_DIRECTION, &ALLOWED_DIRECTIONS)?)?,
        adjustment_reason: read_choice(inv, KEY_ADJUSTMENT_REASON, &ALLOWED_ADJUSTMENT_REASONS)?
            .to_owned(),
        supplier_id: read_opt_bytes16(inv, KEY_SUPPLIER_ID)?,
        supplier_ref: read_text_or_empty(inv, KEY_SUPPLIER_REF, MAX_SUPPLIER_REF_BYTES)?.to_owned(),
        freight_minor: read_u63(inv, KEY_FREIGHT_MINOR)?,
        lines: parse_lines(inv)?,
    };
    validate_movement_core(&spec)?;
    Ok(spec)
}

#[cfg(test)]
pub(crate) mod fixtures {
    use super::*;
    use crate::ext_step_up::{to_step_up_cbor, StepUpEvidence, StepUpReasonCode};

    pub const ACTOR: [u8; UUID_LEN] = [0x12; UUID_LEN];
    pub const MOVEMENT_ID: [u8; UUID_LEN] = [0x71; UUID_LEN];
    pub const LOCATION: [u8; UUID_LEN] = [0x31; UUID_LEN];
    pub const SUPPLIER: [u8; UUID_LEN] = [0x41; UUID_LEN];
    pub const ITEM_BERAS: [u8; UUID_LEN] = [0x51; UUID_LEN];
    pub const ITEM_MINYAK: [u8; UUID_LEN] = [0x52; UUID_LEN];

    pub fn free_line(
        item_id: [u8; UUID_LEN],
        qty_units: u64,
        batch: &str,
        expiry: &str,
    ) -> StockLineSpec {
        StockLineSpec {
            item_id,
            base_qty_scaled: qty_units * INVENTORY_QTY_SCALE,
            unit_cost_minor: 0,
            line_cost_minor: 0,
            batch_code: batch.to_owned(),
            expiry_date_utc: expiry.to_owned(),
            serial_numbers: Vec::new(),
        }
    }

    pub fn free_movement() -> StockMovementSpec {
        StockMovementSpec {
            actor_id: ActorId::from_bytes(ACTOR),
            movement_id: MOVEMENT_ID,
            location_id: LocationId::from_bytes(LOCATION),
            direction: MovementDirection::In,
            adjustment_reason: String::new(),
            supplier_id: Some(SUPPLIER),
            supplier_ref: "SJ-2026-001".to_owned(),
            freight_minor: 0,
            lines: vec![
                free_line(ITEM_BERAS, 5, "B-001", "2027-06-30"),
                free_line(ITEM_MINYAK, 2, "", ""),
            ],
        }
    }

    /// Payloads with a PII key or a step-up block must be rejected by `parse`.
    pub fn assert_parser_rejects_foreign_keys(
        event_type: &str,
        valid: &[u8],
        parse: fn(&[u8]) -> Result<StockMovementSpec, DomainError>,
    ) -> Result<(), DomainError> {
        let root = decode_deterministic(valid)?;
        let view = open_ext(&root, event_type, false)?;
        let actor = ActorId::from_bytes(ACTOR);

        let mut with_pii: Vec<(&str, CborValue<'_>)> = view.inventory.to_vec();
        with_pii.push(("customer_name_pii", CborValue::Text("Budi Santoso")));
        let pii = encode_inventory_payload(event_type, &actor, CborValue::Map(with_pii), None)?;
        assert_eq!(parse(&pii), Err(DomainError::InvalidPosPayload));

        let evidence = StepUpEvidence {
            reason_code: StepUpReasonCode::CustomerPolicy,
            threshold_value: 0,
            observed_value: 1,
        };
        let with_step_up = encode_inventory_payload(
            event_type,
            &actor,
            CborValue::Map(view.inventory.to_vec()),
            Some(to_step_up_cbor(&evidence)?),
        )?;
        assert_eq!(parse(&with_step_up), Err(DomainError::InvalidPosPayload));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::fixtures::{free_line, free_movement, ITEM_BERAS};
    use super::*;

    fn rejected_core(mutate: impl FnOnce(&mut StockMovementSpec)) -> bool {
        let mut spec = free_movement();
        mutate(&mut spec);
        validate_movement_core(&spec).is_err()
    }

    fn rejected_free(mutate: impl FnOnce(&mut StockMovementSpec)) -> bool {
        let mut spec = free_movement();
        mutate(&mut spec);
        validate_free_receipt(&spec).is_err()
    }

    fn rejected_line(mutate: impl FnOnce(&mut StockLineSpec)) -> bool {
        rejected_core(|spec| {
            if let Some(line) = spec.lines.first_mut() {
                mutate(line);
            }
        })
    }

    #[test]
    fn baseline_movement_is_valid() {
        assert!(validate_movement_core(&free_movement()).is_ok());
        assert!(validate_free_receipt(&free_movement()).is_ok());
    }

    #[test]
    fn expiry_date_checks_the_real_calendar() {
        for good in ["", "2027-06-30", "2028-02-29", "2020-01-01"] {
            assert!(validate_expiry_date(good).is_ok(), "{good}");
        }
        let bad = [
            "2026-02-30",
            "2027-02-29",
            "2100-02-29",
            "2026-13-01",
            "2026-00-10",
            "2026-04-31",
            "26-01-01",
            "2026-1-01",
            "2026/01/01",
            "0000-01-01",
            "2026-01-01 ",
            "+026-01-01",
        ];
        for text in bad {
            assert!(validate_expiry_date(text).is_err(), "{text}");
        }
    }

    #[test]
    fn rejects_invalid_lines_and_documents() {
        assert!(rejected_core(|s| s.lines.clear()));
        assert!(rejected_core(|s| {
            s.lines = (0..=MAX_MOVEMENT_LINES)
                .map(|n| free_line(ITEM_BERAS, 1, &format!("B{n}"), ""))
                .collect();
        }));
        assert!(rejected_core(|s| s.adjustment_reason = "LAINNYA".to_owned()));
        assert!(rejected_core(|s| s.freight_minor = MAX_AMOUNT_MINOR + 1));
        assert!(rejected_line(|l| l.base_qty_scaled = 0));
        assert!(rejected_line(|l| l.unit_cost_minor = MAX_AMOUNT_MINOR + 1));
        assert!(rejected_line(|l| l.line_cost_minor = MAX_AMOUNT_MINOR + 1));
        assert!(rejected_line(
            |l| l.expiry_date_utc = "2026-02-30".to_owned()
        ));
    }

    #[test]
    fn rejects_bad_text_fields() {
        assert!(rejected_core(|s| s.supplier_ref = "  ".to_owned()));
        assert!(rejected_core(|s| s.supplier_ref = "A\nB".to_owned()));
        assert!(rejected_core(|s| {
            s.supplier_ref = "X".repeat(MAX_SUPPLIER_REF_BYTES + 1);
        }));
        assert!(rejected_line(
            |l| l.batch_code = "X".repeat(MAX_BATCH_CODE_BYTES + 1)
        ));
        assert!(rejected_line(|l| l.batch_code = "A\tB".to_owned()));
    }

    #[test]
    fn rejects_duplicate_rows_but_allows_different_batches() {
        assert!(rejected_core(|s| {
            s.lines
                .push(free_line(ITEM_BERAS, 1, "B-001", "2027-06-30"));
        }));
        assert!(!rejected_core(|s| {
            s.lines
                .push(free_line(ITEM_BERAS, 1, "B-002", "2027-06-30"));
        }));
        assert!(!rejected_core(|s| {
            s.lines
                .push(free_line(ITEM_BERAS, 1, "B-001", "2027-07-31"));
        }));
    }

    #[test]
    fn serials_must_match_whole_units_and_be_unique() {
        let serials = |items: &[&str]| items.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        let mut spec = free_movement();
        if let Some(line) = spec.lines.first_mut() {
            line.base_qty_scaled = 3 * INVENTORY_QTY_SCALE;
            line.serial_numbers = serials(&["S1", "S2", "S3"]);
        }
        assert!(validate_movement_core(&spec).is_ok());
        assert!(rejected_line(|l| l.serial_numbers = serials(&["S1", "S2"])));
        assert!(rejected_line(|l| {
            l.base_qty_scaled = 2 * INVENTORY_QTY_SCALE;
            l.serial_numbers = serials(&["S1", "S1"]);
        }));
        assert!(rejected_line(|l| {
            l.base_qty_scaled = INVENTORY_QTY_SCALE + 1;
            l.serial_numbers = serials(&["S1"]);
        }));
        assert!(rejected_line(|l| {
            l.base_qty_scaled = INVENTORY_QTY_SCALE;
            l.serial_numbers = serials(&[" "]);
        }));
        assert!(rejected_line(|l| {
            l.base_qty_scaled = INVENTORY_QTY_SCALE;
            l.serial_numbers = vec!["S".repeat(MAX_SERIAL_BYTES + 1)];
        }));
    }

    #[test]
    fn free_receipt_rejects_direction_reason_freight_and_cost() {
        assert!(rejected_free(|s| s.direction = MovementDirection::Out));
        assert!(rejected_free(
            |s| s.adjustment_reason = "OPNAME_VARIANCE".to_owned()
        ));
        assert!(rejected_free(|s| s.freight_minor = 1));
        assert!(rejected_free(|s| {
            if let Some(line) = s.lines.first_mut() {
                line.unit_cost_minor = 1;
            }
        }));
        assert!(rejected_free(|s| {
            if let Some(line) = s.lines.first_mut() {
                line.line_cost_minor = 1;
            }
        }));
    }
}
