//! Production / repacking stock assembly contract (`stock_assembly`, RFC 12B-0 v5, chapters 9 and 10.3).
//!
//! `OfflinePos`, `JournalPolicy::Forbidden`, `StepUpPolicy::NotRequired`. Converts raw material
//! inputs (`used + waste`) into finished goods (`output_item_id`) at a single `location_id`.

use std::collections::BTreeSet;

use crate::cbor::{decode_deterministic, CborValue};
use crate::constants::{INVENTORY_SCHEMA_VERSION, UUID_LEN};
use crate::error::DomainError;
use crate::ext_common::{
    encode_inventory_payload, open_ext, read_bytes16, read_rows, read_text_or_empty, read_u63,
    require_closed_keys, MapView,
};
use crate::ids::{ActorId, LocationId};
use crate::stock_movement_common::{
    validate_expiry_date, validate_optional_text, EXPIRY_DATE_LEN, MAX_BASE_QTY_SCALED,
    MAX_BATCH_CODE_BYTES,
};
use crate::type_registry::{JournalPolicy, StepUpPolicy, TimePolicy, TypeRegistry};

/// Event type name of this module.
pub const EVENT_TYPE_STOCK_ASSEMBLY: &str = "stock_assembly";

pub const KEY_ASSEMBLY_ID: &str = "assembly_id";
pub const KEY_LOCATION_ID: &str = "location_id";
pub const KEY_OUTPUT_ITEM_ID: &str = "output_item_id";
pub const KEY_OUTPUT_BASE_QTY_SCALED: &str = "output_base_qty_scaled";
pub const KEY_OUTPUT_BATCH_CODE: &str = "output_batch_code";
pub const KEY_OUTPUT_EXPIRY_DATE_UTC: &str = "output_expiry_date_utc";
pub const KEY_INPUTS: &str = "inputs";

pub const KEY_ITEM_ID: &str = "item_id";
pub const KEY_USED_BASE_QTY_SCALED: &str = "used_base_qty_scaled";
pub const KEY_WASTE_BASE_QTY_SCALED: &str = "waste_base_qty_scaled";
pub const KEY_BATCH_CODE: &str = "batch_code";

/// Upper bound of input rows in one assembly document (`SPEC-12B1B-007`, provisional).
pub const MAX_ASSEMBLY_INPUTS: usize = 64;

/// All-zero identifier: never a real item (`SPEC-12B1B-009`).
const NIL_ITEM_ID: [u8; UUID_LEN] = [0; UUID_LEN];

const ALLOWED_ASSEMBLY_KEYS: [&str; 7] = [
    KEY_ASSEMBLY_ID,
    KEY_LOCATION_ID,
    KEY_OUTPUT_ITEM_ID,
    KEY_OUTPUT_BASE_QTY_SCALED,
    KEY_OUTPUT_BATCH_CODE,
    KEY_OUTPUT_EXPIRY_DATE_UTC,
    KEY_INPUTS,
];

const ALLOWED_INPUT_KEYS: [&str; 4] = [
    KEY_ITEM_ID,
    KEY_USED_BASE_QTY_SCALED,
    KEY_WASTE_BASE_QTY_SCALED,
    KEY_BATCH_CODE,
];

/// One raw-material input line of a `stock_assembly` document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssemblyInputLine {
    pub item_id: [u8; UUID_LEN],
    pub used_base_qty_scaled: u64,
    pub waste_base_qty_scaled: u64,
    pub batch_code: String,
}

/// Decoded and validated shape of a `stock_assembly` payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StockAssemblySpec {
    pub actor_id: ActorId,
    pub assembly_id: [u8; UUID_LEN],
    pub location_id: LocationId,
    pub output_item_id: [u8; UUID_LEN],
    pub output_base_qty_scaled: u64,
    pub output_batch_code: String,
    pub output_expiry_date_utc: String,
    pub inputs: Vec<AssemblyInputLine>,
}

fn invalid() -> DomainError {
    DomainError::InvalidPosPayload
}

fn validate_input_line(
    output_item_id: &[u8; UUID_LEN],
    line: &AssemblyInputLine,
) -> Result<(), DomainError> {
    if line.item_id == NIL_ITEM_ID || line.item_id == *output_item_id {
        return Err(invalid());
    }
    let total = line
        .used_base_qty_scaled
        .checked_add(line.waste_base_qty_scaled)
        .ok_or_else(invalid)?;
    if !(1..=MAX_BASE_QTY_SCALED).contains(&total) {
        return Err(invalid());
    }
    validate_optional_text(&line.batch_code, MAX_BATCH_CODE_BYTES)
}

/// Validates domain rules for `stock_assembly`.
pub fn validate_stock_assembly(spec: &StockAssemblySpec) -> Result<(), DomainError> {
    let out_qty_ok = (1..=MAX_BASE_QTY_SCALED).contains(&spec.output_base_qty_scaled);
    let inputs_ok = (1..=MAX_ASSEMBLY_INPUTS).contains(&spec.inputs.len());
    if spec.output_item_id == NIL_ITEM_ID || !out_qty_ok || !inputs_ok {
        return Err(invalid());
    }
    validate_optional_text(&spec.output_batch_code, MAX_BATCH_CODE_BYTES)?;
    validate_expiry_date(&spec.output_expiry_date_utc)?;
    spec.inputs
        .iter()
        .try_for_each(|line| validate_input_line(&spec.output_item_id, line))?;
    let mut seen = BTreeSet::new();
    let all_distinct = spec
        .inputs
        .iter()
        .all(|line| seen.insert((line.item_id, line.batch_code.as_str())));
    if all_distinct {
        Ok(())
    } else {
        Err(invalid())
    }
}

/// Registers `stock_assembly` (`OfflinePos`, `JournalPolicy::Forbidden`, no step-up).
pub fn register_stock_assembly_type(registry: &mut TypeRegistry) -> Result<(), DomainError> {
    registry.register_with_all_policies(
        EVENT_TYPE_STOCK_ASSEMBLY,
        &[INVENTORY_SCHEMA_VERSION],
        StepUpPolicy::NotRequired,
        TimePolicy::OfflinePos,
        JournalPolicy::Forbidden,
    )
}

fn encode_input_row(line: &AssemblyInputLine) -> Vec<(&'static str, CborValue<'_>)> {
    vec![
        (KEY_BATCH_CODE, CborValue::Text(&line.batch_code)),
        (KEY_ITEM_ID, CborValue::Bytes(&line.item_id)),
        (
            KEY_USED_BASE_QTY_SCALED,
            CborValue::Uint(line.used_base_qty_scaled),
        ),
        (
            KEY_WASTE_BASE_QTY_SCALED,
            CborValue::Uint(line.waste_base_qty_scaled),
        ),
    ]
}

fn build_assembly_fields(spec: &StockAssemblySpec) -> Vec<(&'static str, CborValue<'_>)> {
    let rows = spec.inputs.iter().map(encode_input_row).collect();
    vec![
        (KEY_ASSEMBLY_ID, CborValue::Bytes(&spec.assembly_id)),
        (KEY_INPUTS, CborValue::MapList(rows)),
        (
            KEY_LOCATION_ID,
            CborValue::Bytes(spec.location_id.as_bytes()),
        ),
        (
            KEY_OUTPUT_BASE_QTY_SCALED,
            CborValue::Uint(spec.output_base_qty_scaled),
        ),
        (
            KEY_OUTPUT_BATCH_CODE,
            CborValue::Text(&spec.output_batch_code),
        ),
        (
            KEY_OUTPUT_EXPIRY_DATE_UTC,
            CborValue::Text(&spec.output_expiry_date_utc),
        ),
        (KEY_OUTPUT_ITEM_ID, CborValue::Bytes(&spec.output_item_id)),
    ]
}

/// Encodes a deterministic CBOR payload after validating `spec`.
pub fn encode_stock_assembly(spec: &StockAssemblySpec) -> Result<Vec<u8>, DomainError> {
    validate_stock_assembly(spec)?;
    encode_inventory_payload(
        EVENT_TYPE_STOCK_ASSEMBLY,
        &spec.actor_id,
        CborValue::Map(build_assembly_fields(spec)),
        None,
    )
}

fn parse_input_row(row: MapView<'_, '_>) -> Result<AssemblyInputLine, DomainError> {
    require_closed_keys(row, &ALLOWED_INPUT_KEYS)?;
    Ok(AssemblyInputLine {
        item_id: read_bytes16(row, KEY_ITEM_ID)?,
        used_base_qty_scaled: read_u63(row, KEY_USED_BASE_QTY_SCALED)?,
        waste_base_qty_scaled: read_u63(row, KEY_WASTE_BASE_QTY_SCALED)?,
        batch_code: read_text_or_empty(row, KEY_BATCH_CODE, MAX_BATCH_CODE_BYTES)?.to_owned(),
    })
}

/// Decodes and validates a `stock_assembly` CBOR payload.
pub fn parse_stock_assembly(payload_bytes: &[u8]) -> Result<StockAssemblySpec, DomainError> {
    let root = decode_deterministic(payload_bytes)?;
    let view = open_ext(&root, EVENT_TYPE_STOCK_ASSEMBLY, false)?;
    require_closed_keys(view.inventory, &ALLOWED_ASSEMBLY_KEYS)?;
    let raw_rows = read_rows(view.inventory, KEY_INPUTS, 1, MAX_ASSEMBLY_INPUTS)?;
    let inputs = raw_rows
        .iter()
        .map(|row| parse_input_row(row.as_slice()))
        .collect::<Result<Vec<_>, _>>()?;
    let spec = StockAssemblySpec {
        actor_id: view.actor_id,
        assembly_id: read_bytes16(view.inventory, KEY_ASSEMBLY_ID)?,
        location_id: LocationId::from_bytes(read_bytes16(view.inventory, KEY_LOCATION_ID)?),
        output_item_id: read_bytes16(view.inventory, KEY_OUTPUT_ITEM_ID)?,
        output_base_qty_scaled: read_u63(view.inventory, KEY_OUTPUT_BASE_QTY_SCALED)?,
        output_batch_code: read_text_or_empty(
            view.inventory,
            KEY_OUTPUT_BATCH_CODE,
            MAX_BATCH_CODE_BYTES,
        )?
        .to_owned(),
        output_expiry_date_utc: read_text_or_empty(
            view.inventory,
            KEY_OUTPUT_EXPIRY_DATE_UTC,
            EXPIRY_DATE_LEN,
        )?
        .to_owned(),
        inputs,
    };
    validate_stock_assembly(&spec)?;
    Ok(spec)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cbor::CborValue;
    use crate::ext_step_up::{to_step_up_cbor, StepUpEvidence, StepUpReasonCode};

    const OUTPUT_ITEM: u8 = 2;

    fn id(n: u8) -> [u8; UUID_LEN] {
        [n; UUID_LEN]
    }

    fn actor() -> ActorId {
        ActorId::from_bytes(id(9))
    }

    fn location() -> LocationId {
        LocationId::from_bytes(id(3))
    }

    fn input_line(item: u8, used: u64, waste: u64, batch: &str) -> AssemblyInputLine {
        AssemblyInputLine {
            item_id: id(item),
            used_base_qty_scaled: used,
            waste_base_qty_scaled: waste,
            batch_code: batch.to_owned(),
        }
    }

    fn good_spec() -> StockAssemblySpec {
        StockAssemblySpec {
            actor_id: actor(),
            assembly_id: id(1),
            location_id: location(),
            output_item_id: id(OUTPUT_ITEM),
            output_base_qty_scaled: 490_000,
            output_batch_code: "PACK-01".to_owned(),
            output_expiry_date_utc: "2027-06-30".to_owned(),
            inputs: vec![
                input_line(10, 490_000, 10_000, "B-KARUNG-1"),
                input_line(11, 490_000, 0, ""),
            ],
        }
    }

    fn many_inputs(count: usize) -> Vec<AssemblyInputLine> {
        let count = u8::try_from(count).unwrap_or(u8::MAX);
        (0..count)
            .map(|i| input_line(i.saturating_add(10), 10_000, 0, ""))
            .collect()
    }

    fn raw_payload(
        event_type: &str,
        inventory: CborValue<'_>,
        with_entries: bool,
        with_step_up: bool,
    ) -> Result<Vec<u8>, DomainError> {
        let mut ext = vec![("inventory", inventory)];
        if with_step_up {
            let ev = StepUpEvidence {
                reason_code: StepUpReasonCode::StockAdjustment,
                threshold_value: 0,
                observed_value: 1,
            };
            ext.push(("step_up", to_step_up_cbor(&ev)?));
        }
        let actor_bytes = actor().as_bytes().to_vec();
        let mut body = vec![
            ("actor_id", CborValue::Bytes(&actor_bytes)),
            ("ext", CborValue::Map(ext)),
        ];
        if with_entries {
            body.push(("entries", CborValue::TextList(vec![])));
        }
        let root = CborValue::Map(vec![
            ("body", CborValue::Map(body)),
            ("schema", CborValue::Uint(1)),
            ("type", CborValue::Text(event_type)),
        ]);
        crate::cbor::encode(&root)
    }

    fn valid_raw_input<'a>(item: &'a [u8], batch: &'a str) -> Vec<(&'a str, CborValue<'a>)> {
        vec![
            ("batch_code", CborValue::Text(batch)),
            ("item_id", CborValue::Bytes(item)),
            ("used_base_qty_scaled", CborValue::Uint(10_000)),
            ("waste_base_qty_scaled", CborValue::Uint(0)),
        ]
    }

    fn valid_raw_inventory<'a>(
        assembly: &'a [u8],
        loc: &'a [u8],
        out_item: &'a [u8],
        inputs: Vec<Vec<(&'a str, CborValue<'a>)>>,
        extra: Option<(&'a str, CborValue<'a>)>,
    ) -> CborValue<'a> {
        let mut fields = vec![
            ("assembly_id", CborValue::Bytes(assembly)),
            ("inputs", CborValue::MapList(inputs)),
            ("location_id", CborValue::Bytes(loc)),
            ("output_base_qty_scaled", CborValue::Uint(10_000)),
            ("output_batch_code", CborValue::Text("")),
            ("output_expiry_date_utc", CborValue::Text("")),
            ("output_item_id", CborValue::Bytes(out_item)),
        ];
        if let Some(pair) = extra {
            fields.push(pair);
        }
        CborValue::Map(fields)
    }

    #[test]
    fn roundtrip_and_deterministic_encoding() -> Result<(), DomainError> {
        let spec = good_spec();
        let first = encode_stock_assembly(&spec)?;
        let second = encode_stock_assembly(&spec)?;
        assert_eq!(first, second);
        assert_eq!(parse_stock_assembly(&first)?, spec);
        Ok(())
    }

    #[test]
    fn rejects_empty_or_over_limit_inputs() {
        let mut empty = good_spec();
        empty.inputs = vec![];
        assert!(validate_stock_assembly(&empty).is_err());

        let mut at_limit = good_spec();
        at_limit.inputs = many_inputs(MAX_ASSEMBLY_INPUTS);
        assert!(validate_stock_assembly(&at_limit).is_ok());

        let mut over_limit = good_spec();
        over_limit.inputs = many_inputs(MAX_ASSEMBLY_INPUTS + 1);
        assert!(validate_stock_assembly(&over_limit).is_err());
    }

    #[test]
    fn validates_output_and_input_quantities() {
        let mut zero_out = good_spec();
        zero_out.output_base_qty_scaled = 0;
        assert!(validate_stock_assembly(&zero_out).is_err());

        let mut over_out = good_spec();
        over_out.output_base_qty_scaled = MAX_BASE_QTY_SCALED + 1;
        assert!(validate_stock_assembly(&over_out).is_err());

        let mut zero_both = good_spec();
        zero_both.inputs = vec![input_line(10, 0, 0, "")];
        assert!(validate_stock_assembly(&zero_both).is_err());

        let mut waste_only = good_spec();
        waste_only.inputs = vec![input_line(10, 0, 5_000, "")];
        assert!(validate_stock_assembly(&waste_only).is_ok());

        let mut sum_overflow = good_spec();
        sum_overflow.inputs = vec![input_line(10, MAX_BASE_QTY_SCALED, 1, "")];
        assert!(validate_stock_assembly(&sum_overflow).is_err());

        let mut max_sum = good_spec();
        max_sum.inputs = vec![input_line(10, MAX_BASE_QTY_SCALED - 1, 1, "")];
        assert!(validate_stock_assembly(&max_sum).is_ok());
    }

    #[test]
    fn rejects_nil_ids_self_input_and_duplicate_input_batch() {
        let mut nil_out = good_spec();
        nil_out.output_item_id = NIL_ITEM_ID;
        assert!(validate_stock_assembly(&nil_out).is_err());

        let mut nil_in = good_spec();
        nil_in.inputs = vec![input_line(0, 10_000, 0, "")];
        assert!(validate_stock_assembly(&nil_in).is_err());

        let mut self_in = good_spec();
        self_in.inputs = vec![input_line(OUTPUT_ITEM, 10_000, 0, "")];
        assert!(validate_stock_assembly(&self_in).is_err());

        let mut dup_batch = good_spec();
        dup_batch.inputs = vec![
            input_line(10, 5_000, 0, "B1"),
            input_line(10, 5_000, 0, "B1"),
        ];
        assert!(validate_stock_assembly(&dup_batch).is_err());

        let mut diff_batch = good_spec();
        diff_batch.inputs = vec![
            input_line(10, 5_000, 0, "B1"),
            input_line(10, 5_000, 0, "B2"),
        ];
        assert!(validate_stock_assembly(&diff_batch).is_ok());
    }

    #[test]
    fn validates_batch_codes_and_expiry_date() {
        let mut long_out_batch = good_spec();
        long_out_batch.output_batch_code = "X".repeat(MAX_BATCH_CODE_BYTES + 1);
        assert!(validate_stock_assembly(&long_out_batch).is_err());

        let mut ctrl_in_batch = good_spec();
        ctrl_in_batch.inputs = vec![input_line(10, 10_000, 0, "B\n1")];
        assert!(validate_stock_assembly(&ctrl_in_batch).is_err());

        let mut bad_expiry = good_spec();
        bad_expiry.output_expiry_date_utc = "2027-02-30".to_owned();
        assert!(validate_stock_assembly(&bad_expiry).is_err());

        let mut empty_optional = good_spec();
        empty_optional.output_batch_code.clear();
        empty_optional.output_expiry_date_utc.clear();
        assert!(validate_stock_assembly(&empty_optional).is_ok());
    }

    #[test]
    fn rejects_corrupt_truncated_or_unexpected_wire_shapes() -> Result<(), DomainError> {
        assert!(parse_stock_assembly(&[]).is_err());
        assert!(parse_stock_assembly(&[0xFF; 64]).is_err());

        let valid = encode_stock_assembly(&good_spec())?;
        for cut in 0..valid.len() {
            let prefix = valid.get(..cut).unwrap_or_default();
            assert!(parse_stock_assembly(prefix).is_err(), "cut at {cut}");
        }

        let assembly = id(1);
        let loc = id(3);
        let out = id(OUTPUT_ITEM);
        let in_item = id(10);

        let wrong_type = raw_payload(
            "stock_transfer",
            valid_raw_inventory(
                &assembly,
                &loc,
                &out,
                vec![valid_raw_input(&in_item, "")],
                None,
            ),
            false,
            false,
        )?;
        assert!(parse_stock_assembly(&wrong_type).is_err());

        let with_entries = raw_payload(
            EVENT_TYPE_STOCK_ASSEMBLY,
            valid_raw_inventory(
                &assembly,
                &loc,
                &out,
                vec![valid_raw_input(&in_item, "")],
                None,
            ),
            true,
            false,
        )?;
        assert!(parse_stock_assembly(&with_entries).is_err());

        let with_step_up = raw_payload(
            EVENT_TYPE_STOCK_ASSEMBLY,
            valid_raw_inventory(
                &assembly,
                &loc,
                &out,
                vec![valid_raw_input(&in_item, "")],
                None,
            ),
            false,
            true,
        )?;
        assert!(parse_stock_assembly(&with_step_up).is_err());

        let extra_key = raw_payload(
            EVENT_TYPE_STOCK_ASSEMBLY,
            valid_raw_inventory(
                &assembly,
                &loc,
                &out,
                vec![valid_raw_input(&in_item, "")],
                Some(("extra", CborValue::Uint(1))),
            ),
            false,
            false,
        )?;
        assert!(parse_stock_assembly(&extra_key).is_err());
        Ok(())
    }

    #[test]
    fn registers_policy_offline_pos_forbidden_journal_no_step_up() -> Result<(), DomainError> {
        let mut registry = TypeRegistry::new();
        register_stock_assembly_type(&mut registry)?;
        assert!(!registry.requires_step_up(EVENT_TYPE_STOCK_ASSEMBLY));
        assert_eq!(
            registry.time_policy(EVENT_TYPE_STOCK_ASSEMBLY),
            TimePolicy::OfflinePos
        );
        assert_eq!(
            registry.journal_policy(EVENT_TYPE_STOCK_ASSEMBLY),
            JournalPolicy::Forbidden
        );
        Ok(())
    }
}
