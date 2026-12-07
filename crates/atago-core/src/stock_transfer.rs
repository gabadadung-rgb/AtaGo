//! Inter-branch stock transfer contract (`stock_transfer`, RFC 12B-0 v5, chapters 9 and 10.3).
//!
//! `OfflinePos`, `JournalPolicy::Forbidden`, `StepUpPolicy::Required` (`STOCK_TRANSFER`).
//! Moves stock and moving-average cost (HPP MAC) between two distinct locations without
//! touching `atago_core::admit()`.

use std::collections::BTreeSet;

use crate::cbor::{decode_deterministic, CborValue};
use crate::constants::{EXT_NS_STEP_UP, INVENTORY_QTY_SCALE, INVENTORY_SCHEMA_VERSION, UUID_LEN};
use crate::error::DomainError;
use crate::ext_common::{
    encode_inventory_payload, open_ext, read_bytes16, read_choice, read_opt_map, read_rows,
    read_text_list, read_text_or_empty, read_u63, require_closed_keys, MapView,
};
use crate::ext_step_up::{to_step_up_cbor, StepUpEvidence, StepUpReasonCode};
use crate::ids::{ActorId, LocationId};
use crate::stock_movement_common::{
    KEY_BASE_QTY_SCALED, KEY_BATCH_CODE, KEY_ITEM_ID, KEY_LINES, KEY_SERIAL_NUMBERS,
    MAX_BATCH_CODE_BYTES, MAX_MOVEMENT_LINES, MAX_SERIALS_PER_LINE, MAX_SERIAL_BYTES,
};
use crate::type_registry::{JournalPolicy, StepUpPolicy, TimePolicy, TypeRegistry};

/// Event type name of this module.
pub const EVENT_TYPE_STOCK_TRANSFER: &str = "stock_transfer";

pub const KEY_TRANSFER_ID: &str = "transfer_id";
pub const KEY_FROM_LOCATION_ID: &str = "from_location_id";
pub const KEY_TO_LOCATION_ID: &str = "to_location_id";

const KEY_REASON_CODE: &str = "reason_code";
const KEY_THRESHOLD_VALUE: &str = "threshold_value";
const KEY_OBSERVED_VALUE: &str = "observed_value";
const REASON_STOCK_TRANSFER: &str = "STOCK_TRANSFER";

const ALLOWED_TRANSFER_KEYS: [&str; 4] = [
    KEY_TRANSFER_ID,
    KEY_FROM_LOCATION_ID,
    KEY_TO_LOCATION_ID,
    KEY_LINES,
];

const ALLOWED_TRANSFER_LINE_KEYS: [&str; 4] = [
    KEY_ITEM_ID,
    KEY_BASE_QTY_SCALED,
    KEY_BATCH_CODE,
    KEY_SERIAL_NUMBERS,
];

const ALLOWED_STEP_UP_KEYS: [&str; 3] = [KEY_REASON_CODE, KEY_THRESHOLD_VALUE, KEY_OBSERVED_VALUE];

/// One line item in a `stock_transfer` document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StockTransferLine {
    pub item_id: [u8; UUID_LEN],
    pub base_qty_scaled: u64,
    pub batch_code: String,
    pub serial_numbers: Vec<String>,
}

/// Decoded and validated shape of a `stock_transfer` payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StockTransferSpec {
    pub actor_id: ActorId,
    pub transfer_id: [u8; UUID_LEN],
    pub from_location_id: LocationId,
    pub to_location_id: LocationId,
    pub lines: Vec<StockTransferLine>,
    pub step_up: StepUpEvidence,
}

fn invalid() -> DomainError {
    DomainError::InvalidPosPayload
}

fn is_clean_non_blank(raw: &str, max_bytes: usize) -> bool {
    !raw.trim().is_empty() && raw.len() <= max_bytes && !raw.chars().any(char::is_control)
}

fn all_unique<T: Ord>(items: impl Iterator<Item = T>) -> bool {
    let mut seen = BTreeSet::new();
    items.into_iter().all(|item| seen.insert(item))
}

fn validate_serials(line: &StockTransferLine) -> Result<(), DomainError> {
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
        .all(|serial| is_clean_non_blank(serial, MAX_SERIAL_BYTES));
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

fn validate_line(line: &StockTransferLine) -> Result<(), DomainError> {
    let qty_ok =
        (1..=crate::stock_movement_common::MAX_BASE_QTY_SCALED).contains(&line.base_qty_scaled);
    let batch_ok =
        line.batch_code.is_empty() || is_clean_non_blank(&line.batch_code, MAX_BATCH_CODE_BYTES);
    if !qty_ok || !batch_ok {
        return Err(invalid());
    }
    validate_serials(line)
}

/// Validates domain rules for `stock_transfer` (RFC 12B-0 v5 §10.3; errata E-037..E-039).
pub fn validate_stock_transfer(spec: &StockTransferSpec) -> Result<(), DomainError> {
    let distinct_locations = spec.from_location_id != spec.to_location_id;
    let step_up_ok = spec.step_up.reason_code == StepUpReasonCode::StockTransfer;
    let lines_ok = (1..=MAX_MOVEMENT_LINES).contains(&spec.lines.len());
    if !distinct_locations || !step_up_ok || !lines_ok {
        return Err(invalid());
    }
    spec.lines.iter().try_for_each(validate_line)?;
    let identities = spec
        .lines
        .iter()
        .map(|line| (line.item_id, line.batch_code.as_str()));
    if all_unique(identities) {
        Ok(())
    } else {
        Err(invalid())
    }
}

/// Registers `stock_transfer` (`OfflinePos`, `JournalPolicy::Forbidden`, `StepUpPolicy::Required`).
pub fn register_stock_transfer_type(registry: &mut TypeRegistry) -> Result<(), DomainError> {
    registry.register_with_all_policies(
        EVENT_TYPE_STOCK_TRANSFER,
        &[INVENTORY_SCHEMA_VERSION],
        StepUpPolicy::Required,
        TimePolicy::OfflinePos,
        JournalPolicy::Forbidden,
    )
}

fn encode_line(line: &StockTransferLine) -> Vec<(&'static str, CborValue<'_>)> {
    vec![
        (KEY_BASE_QTY_SCALED, CborValue::Uint(line.base_qty_scaled)),
        (KEY_BATCH_CODE, CborValue::Text(&line.batch_code)),
        (KEY_ITEM_ID, CborValue::Bytes(&line.item_id)),
        (
            KEY_SERIAL_NUMBERS,
            CborValue::TextList(line.serial_numbers.iter().map(String::as_str).collect()),
        ),
    ]
}

fn build_transfer_fields(spec: &StockTransferSpec) -> Vec<(&'static str, CborValue<'_>)> {
    let rows = spec.lines.iter().map(encode_line).collect();
    vec![
        (
            KEY_FROM_LOCATION_ID,
            CborValue::Bytes(spec.from_location_id.as_bytes()),
        ),
        (KEY_LINES, CborValue::MapList(rows)),
        (
            KEY_TO_LOCATION_ID,
            CborValue::Bytes(spec.to_location_id.as_bytes()),
        ),
        (KEY_TRANSFER_ID, CborValue::Bytes(&spec.transfer_id)),
    ]
}

/// Encodes a deterministic CBOR payload after validating `spec`.
pub fn encode_stock_transfer(spec: &StockTransferSpec) -> Result<Vec<u8>, DomainError> {
    validate_stock_transfer(spec)?;
    let step_up = to_step_up_cbor(&spec.step_up)?;
    encode_inventory_payload(
        EVENT_TYPE_STOCK_TRANSFER,
        &spec.actor_id,
        CborValue::Map(build_transfer_fields(spec)),
        Some(step_up),
    )
}

fn parse_line(row: MapView<'_, '_>) -> Result<StockTransferLine, DomainError> {
    require_closed_keys(row, &ALLOWED_TRANSFER_LINE_KEYS)?;
    let serials = read_text_list(
        row,
        KEY_SERIAL_NUMBERS,
        MAX_SERIALS_PER_LINE,
        MAX_SERIAL_BYTES,
    )?;
    Ok(StockTransferLine {
        item_id: read_bytes16(row, KEY_ITEM_ID)?,
        base_qty_scaled: read_u63(row, KEY_BASE_QTY_SCALED)?,
        batch_code: read_text_or_empty(row, KEY_BATCH_CODE, MAX_BATCH_CODE_BYTES)?.to_owned(),
        serial_numbers: serials.into_iter().map(str::to_owned).collect(),
    })
}

fn parse_step_up_evidence(ext: MapView<'_, '_>) -> Result<StepUpEvidence, DomainError> {
    let map = read_opt_map(ext, EXT_NS_STEP_UP)?.ok_or_else(invalid)?;
    require_closed_keys(map, &ALLOWED_STEP_UP_KEYS)?;
    let _ = read_choice(map, KEY_REASON_CODE, &[REASON_STOCK_TRANSFER])?;
    Ok(StepUpEvidence {
        reason_code: StepUpReasonCode::StockTransfer,
        threshold_value: read_u63(map, KEY_THRESHOLD_VALUE)?,
        observed_value: read_u63(map, KEY_OBSERVED_VALUE)?,
    })
}

/// Decodes and validates a `stock_transfer` CBOR payload.
pub fn parse_stock_transfer(payload_bytes: &[u8]) -> Result<StockTransferSpec, DomainError> {
    let root = decode_deterministic(payload_bytes)?;
    let view = open_ext(&root, EVENT_TYPE_STOCK_TRANSFER, true)?;
    require_closed_keys(view.inventory, &ALLOWED_TRANSFER_KEYS)?;
    let raw_rows = read_rows(view.inventory, KEY_LINES, 1, MAX_MOVEMENT_LINES)?;
    let lines = raw_rows
        .iter()
        .map(|row| parse_line(row.as_slice()))
        .collect::<Result<Vec<_>, _>>()?;
    let spec = StockTransferSpec {
        actor_id: view.actor_id,
        transfer_id: read_bytes16(view.inventory, KEY_TRANSFER_ID)?,
        from_location_id: LocationId::from_bytes(read_bytes16(
            view.inventory,
            KEY_FROM_LOCATION_ID,
        )?),
        to_location_id: LocationId::from_bytes(read_bytes16(view.inventory, KEY_TO_LOCATION_ID)?),
        lines,
        step_up: parse_step_up_evidence(view.ext)?,
    };
    validate_stock_transfer(&spec)?;
    Ok(spec)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cbor::{decode_deterministic, CborValue};
    use crate::constants::INVENTORY_QTY_SCALE;
    use crate::ext_common::{encode_inventory_payload, encode_inventory_payload_with_entries};
    use crate::ext_step_up::to_step_up_cbor;
    use crate::stock_movement_common::fixtures::{ACTOR, ITEM_BERAS, ITEM_MINYAK, LOCATION};
    use crate::type_registry::{JournalPolicy, TimePolicy};

    const TRANSFER_ID: [u8; UUID_LEN] = [0x88; UUID_LEN];
    const TO_LOCATION: [u8; UUID_LEN] = [0x32; UUID_LEN];
    const ENTRY_A: [u8; UUID_LEN] = [0xe1; UUID_LEN];
    const ENTRY_B: [u8; UUID_LEN] = [0xe2; UUID_LEN];

    fn line(item_id: [u8; UUID_LEN], units: u64, batch: &str) -> StockTransferLine {
        StockTransferLine {
            item_id,
            base_qty_scaled: units * INVENTORY_QTY_SCALE,
            batch_code: batch.to_owned(),
            serial_numbers: Vec::new(),
        }
    }

    fn valid_spec() -> StockTransferSpec {
        StockTransferSpec {
            actor_id: ActorId::from_bytes(ACTOR),
            transfer_id: TRANSFER_ID,
            from_location_id: LocationId::from_bytes(LOCATION),
            to_location_id: LocationId::from_bytes(TO_LOCATION),
            lines: vec![line(ITEM_BERAS, 5, "B-001"), line(ITEM_MINYAK, 2, "")],
            step_up: StepUpEvidence {
                reason_code: StepUpReasonCode::StockTransfer,
                threshold_value: 0,
                observed_value: 1,
            },
        }
    }

    fn rejected(mutate: impl FnOnce(&mut StockTransferSpec)) -> bool {
        let mut spec = valid_spec();
        mutate(&mut spec);
        encode_stock_transfer(&spec) == Err(DomainError::InvalidPosPayload)
    }

    #[test]
    fn registers_without_journal_and_with_step_up() -> Result<(), DomainError> {
        let mut registry = TypeRegistry::new();
        register_stock_transfer_type(&mut registry)?;
        assert!(registry.requires_step_up(EVENT_TYPE_STOCK_TRANSFER));
        assert_eq!(
            registry.time_policy(EVENT_TYPE_STOCK_TRANSFER),
            TimePolicy::OfflinePos
        );
        assert_eq!(
            registry.journal_policy(EVENT_TYPE_STOCK_TRANSFER),
            JournalPolicy::Forbidden
        );
        assert_eq!(
            register_stock_transfer_type(&mut registry),
            Err(DomainError::DuplicateTypeRegistration)
        );
        Ok(())
    }

    #[test]
    fn roundtrips_valid_transfer() -> Result<(), DomainError> {
        let spec = valid_spec();
        let bytes = encode_stock_transfer(&spec)?;
        assert_eq!(parse_stock_transfer(&bytes)?, spec);
        Ok(())
    }

    #[test]
    fn rejects_same_source_and_destination_location() {
        assert!(encode_stock_transfer(&valid_spec()).is_ok());
        assert!(rejected(|s| s.to_location_id = s.from_location_id));
    }

    #[test]
    fn rejects_empty_or_oversize_lines_and_zero_qty() {
        assert!(encode_stock_transfer(&valid_spec()).is_ok());
        assert!(rejected(|s| s.lines.clear()));
        assert!(rejected(|s| {
            s.lines = (0..=MAX_MOVEMENT_LINES)
                .map(|n| line(ITEM_BERAS, 1, &format!("B{n}")))
                .collect();
        }));
        assert!(rejected(|s| {
            if let Some(first) = s.lines.first_mut() {
                first.base_qty_scaled = 0;
            }
        }));
    }

    #[test]
    fn rejects_duplicate_item_and_batch_combination() {
        assert!(encode_stock_transfer(&valid_spec()).is_ok());
        assert!(rejected(|s| s.lines.push(line(ITEM_BERAS, 1, "B-001"))));
        assert!(rejected(|s| s.lines.push(line(ITEM_MINYAK, 3, ""))));
        let mut diff_batch = valid_spec();
        diff_batch.lines.push(line(ITEM_BERAS, 1, "B-002"));
        assert!(encode_stock_transfer(&diff_batch).is_ok());
    }

    #[test]
    fn rejects_invalid_batch_code() {
        assert!(encode_stock_transfer(&valid_spec()).is_ok());
        assert!(rejected(|s| {
            if let Some(first) = s.lines.first_mut() {
                first.batch_code = " ".to_owned();
            }
        }));
        assert!(rejected(|s| {
            if let Some(first) = s.lines.first_mut() {
                first.batch_code = "A\nB".to_owned();
            }
        }));
        assert!(rejected(|s| {
            if let Some(first) = s.lines.first_mut() {
                first.batch_code = "X".repeat(MAX_BATCH_CODE_BYTES + 1);
            }
        }));
    }

    #[test]
    fn validates_serial_numbers_when_present() {
        let serials = |items: &[&str]| items.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        let mut with_serials = valid_spec();
        if let Some(first) = with_serials.lines.first_mut() {
            first.base_qty_scaled = 2 * INVENTORY_QTY_SCALE;
            first.serial_numbers = serials(&["SN-1", "SN-2"]);
        }
        assert!(encode_stock_transfer(&with_serials).is_ok());

        assert!(rejected(|s| {
            if let Some(first) = s.lines.first_mut() {
                first.base_qty_scaled = 2 * INVENTORY_QTY_SCALE;
                first.serial_numbers = serials(&["SN-1"]);
            }
        }));
        assert!(rejected(|s| {
            if let Some(first) = s.lines.first_mut() {
                first.base_qty_scaled = 2 * INVENTORY_QTY_SCALE;
                first.serial_numbers = serials(&["SN-1", "SN-1"]);
            }
        }));
        assert!(rejected(|s| {
            if let Some(first) = s.lines.first_mut() {
                first.base_qty_scaled = INVENTORY_QTY_SCALE + 1;
                first.serial_numbers = serials(&["SN-1"]);
            }
        }));
        assert!(rejected(|s| {
            if let Some(first) = s.lines.first_mut() {
                first.base_qty_scaled = INVENTORY_QTY_SCALE;
                first.serial_numbers = serials(&[" "]);
            }
        }));
    }

    #[test]
    fn rejects_wrong_step_up_reason_or_missing_step_up() -> Result<(), DomainError> {
        assert!(encode_stock_transfer(&valid_spec()).is_ok());
        assert!(rejected(
            |s| s.step_up.reason_code = StepUpReasonCode::SaleReversal
        ));

        let valid = encode_stock_transfer(&valid_spec())?;
        let root = decode_deterministic(&valid)?;
        let actor = ActorId::from_bytes(ACTOR);
        let view = crate::ext_common::open_ext(&root, EVENT_TYPE_STOCK_TRANSFER, true)?;
        let without_step_up = encode_inventory_payload(
            EVENT_TYPE_STOCK_TRANSFER,
            &actor,
            CborValue::Map(view.inventory.to_vec()),
            None,
        )?;
        assert_eq!(
            parse_stock_transfer(&without_step_up),
            Err(DomainError::InvalidPosPayload)
        );
        Ok(())
    }

    #[test]
    fn rejects_foreign_keys_and_entries() -> Result<(), DomainError> {
        let valid = encode_stock_transfer(&valid_spec())?;
        let root = decode_deterministic(&valid)?;
        let actor = ActorId::from_bytes(ACTOR);
        let view = crate::ext_common::open_ext(&root, EVENT_TYPE_STOCK_TRANSFER, true)?;

        let mut with_pii = view.inventory.to_vec();
        with_pii.push(("driver_name_pii", CborValue::Text("Andi")));
        let step_up = to_step_up_cbor(&valid_spec().step_up)?;
        let pii_bytes = encode_inventory_payload(
            EVENT_TYPE_STOCK_TRANSFER,
            &actor,
            CborValue::Map(with_pii),
            Some(step_up),
        )?;
        assert_eq!(
            parse_stock_transfer(&pii_bytes),
            Err(DomainError::InvalidPosPayload)
        );

        let entries = CborValue::MapList(vec![
            vec![
                ("entry_id", CborValue::Bytes(&ENTRY_A)),
                ("account_code", CborValue::Text("INVENTORY")),
                ("direction", CborValue::Text("DEBIT")),
                ("amount_minor", CborValue::Uint(1_000)),
            ],
            vec![
                ("entry_id", CborValue::Bytes(&ENTRY_B)),
                ("account_code", CborValue::Text("INVENTORY")),
                ("direction", CborValue::Text("CREDIT")),
                ("amount_minor", CborValue::Uint(1_000)),
            ],
        ]);
        let with_entries = encode_inventory_payload_with_entries(
            EVENT_TYPE_STOCK_TRANSFER,
            &actor,
            CborValue::Map(view.inventory.to_vec()),
            Some(to_step_up_cbor(&valid_spec().step_up)?),
            Some(entries),
        )?;
        assert_eq!(
            parse_stock_transfer(&with_entries),
            Err(DomainError::InvalidPosPayload)
        );
        Ok(())
    }
}
