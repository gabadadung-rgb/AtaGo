//! Journaled stock-movement document (`initial_stock`, `stock_in`, `stock_adjustment`,
//! `purchase_return`, RFC 12B-0 v5, chapters 8, 9 and 10.3).
//!
//! One generic wrapper shared by the four journaled types: stock data in `body.ext.inventory`,
//! optional `body.ext.step_up`, and the journal rows in `body.entries`. Pure functions only.
//! `atago_core::admit()` is not touched.

use crate::cbor::{decode_deterministic, CborValue};
use crate::constants::{
    INVENTORY_SCHEMA_VERSION, KEY_ACCOUNT_CODE, KEY_AMOUNT_MINOR, KEY_DIRECTION, KEY_ENTRIES,
    KEY_ENTRY_ID,
};
use crate::error::DomainError;
use crate::ext_common::{encode_inventory_payload_with_entries, open_ext_with_body_keys};
use crate::ext_step_up::{
    parse_required_step_up_with_reason, to_step_up_cbor, StepUpEvidence, StepUpReasonCode,
};
use crate::journal_rows::{extract_journal_rows, JournalRow};
use crate::stock_cost_check::{inventory_total_minor, validate_line_costs, LineCostRule};
use crate::stock_journal_match::{validate_journal_matches, JournalTemplate};
use crate::stock_movement_common::{
    build_inventory_fields, read_movement_spec, validate_movement_core, StockMovementSpec,
};
use crate::type_registry::{JournalPolicy, StepUpPolicy, TimePolicy, TypeRegistry};

/// Static description of one journaled event type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JournaledKind {
    pub event_type: &'static str,
    /// `Some(reason)` when the type requires step-up with exactly that reason code.
    pub step_up_reason: Option<StepUpReasonCode>,
    pub cost_rule: LineCostRule,
    /// Whether `freight_minor` may be greater than zero.
    pub allows_freight: bool,
}

/// Decoded document: stock data, journal rows and optional step-up evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournaledMovement {
    pub movement: StockMovementSpec,
    pub entries: Vec<JournalRow>,
    pub step_up: Option<StepUpEvidence>,
}

fn invalid() -> DomainError {
    DomainError::InvalidPosPayload
}

/// Registers the type with a mandatory journal, `OfflinePos` and the step-up policy of `kind`.
pub fn register_journaled_type(
    registry: &mut TypeRegistry,
    kind: &JournaledKind,
) -> Result<(), DomainError> {
    let step_up = if kind.step_up_reason.is_some() {
        StepUpPolicy::Required
    } else {
        StepUpPolicy::NotRequired
    };
    registry.register_with_all_policies(
        kind.event_type,
        &[INVENTORY_SCHEMA_VERSION],
        step_up,
        TimePolicy::OfflinePos,
        JournalPolicy::Required,
    )
}

fn validate_step_up(
    kind: &JournaledKind,
    step_up: Option<&StepUpEvidence>,
) -> Result<(), DomainError> {
    match (kind.step_up_reason, step_up) {
        (None, None) => Ok(()),
        (Some(expected), Some(found)) if found.reason_code == expected => Ok(()),
        _ => Err(invalid()),
    }
}

/// Everything that does not depend on the per-type journal template. Returns the inventory total.
fn validate_document_body(
    kind: &JournaledKind,
    doc: &JournaledMovement,
) -> Result<u64, DomainError> {
    validate_movement_core(&doc.movement)?;
    validate_step_up(kind, doc.step_up.as_ref())?;
    if !kind.allows_freight && doc.movement.freight_minor != 0 {
        return Err(invalid());
    }
    let lines_total = validate_line_costs(&doc.movement.lines, kind.cost_rule)?;
    inventory_total_minor(lines_total, doc.movement.freight_minor)
}

/// Validates stock data, costs, freight, step-up consistency and journal against `template`.
pub fn validate_journaled_document(
    kind: &JournaledKind,
    template: &JournalTemplate,
    doc: &JournaledMovement,
) -> Result<(), DomainError> {
    let inventory_total = validate_document_body(kind, doc)?;
    validate_journal_matches(template, inventory_total, &doc.entries)
}

fn entry_map(row: &JournalRow) -> Result<Vec<(&'static str, CborValue<'_>)>, DomainError> {
    let amount = u64::try_from(row.amount_minor).map_err(|_| invalid())?;
    Ok(vec![
        (KEY_ENTRY_ID, CborValue::Bytes(&row.entry_id)),
        (KEY_ACCOUNT_CODE, CborValue::Text(&row.account_code)),
        (KEY_DIRECTION, CborValue::Text(row.side.label())),
        (KEY_AMOUNT_MINOR, CborValue::Uint(amount)),
    ])
}

fn entries_cbor(rows: &[JournalRow]) -> Result<CborValue<'_>, DomainError> {
    let maps = rows
        .iter()
        .map(entry_map)
        .collect::<Result<Vec<_>, DomainError>>()?;
    Ok(CborValue::MapList(maps))
}

/// Encodes a deterministic payload after [`validate_journaled_document`].
pub fn encode_journaled_payload(
    kind: &JournaledKind,
    template: &JournalTemplate,
    doc: &JournaledMovement,
) -> Result<Vec<u8>, DomainError> {
    validate_journaled_document(kind, template, doc)?;
    let inventory = CborValue::Map(build_inventory_fields(&doc.movement));
    let step_up = doc.step_up.as_ref().map(to_step_up_cbor).transpose()?;
    let entries = entries_cbor(&doc.entries)?;
    encode_inventory_payload_with_entries(
        kind.event_type,
        &doc.movement.actor_id,
        inventory,
        step_up,
        Some(entries),
    )
}

/// Decodes a payload: structure, step-up presence, stock data, costs and balanced journal rows.
/// The per-type journal template is checked by the caller (it depends on direction and reason).
pub fn parse_journaled_payload(
    kind: &JournaledKind,
    payload_bytes: &[u8],
) -> Result<JournaledMovement, DomainError> {
    let root = decode_deterministic(payload_bytes)?;
    let allow_step_up = kind.step_up_reason.is_some();
    let view = open_ext_with_body_keys(&root, kind.event_type, allow_step_up, &[KEY_ENTRIES])?;
    let step_up = match kind.step_up_reason {
        Some(reason) => Some(parse_required_step_up_with_reason(view.ext, reason)?),
        None => None,
    };
    let movement = read_movement_spec(view.actor_id, view.inventory)?;
    let entries = extract_journal_rows(&root).map_err(|_| invalid())?;
    if entries.is_empty() {
        return Err(invalid());
    }
    let doc = JournaledMovement {
        movement,
        entries,
        step_up,
    };
    validate_document_body(kind, &doc)?;
    Ok(doc)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cbor::{decode_deterministic, CborValue};
    use crate::constants::UUID_LEN;
    use crate::ext_common::{encode_inventory_payload_with_entries, open_ext_with_body_keys};
    use crate::ext_step_up::to_step_up_cbor;
    use crate::ids::{ActorId, LocationId};
    use crate::journal_rows::JournalSide;
    use crate::stock_journal_match::{
        ACCOUNT_CASH_VAULT, ACCOUNT_INVENTORY, ACCOUNT_OPENING_EQUITY, INITIAL_STOCK_TEMPLATE,
        STOCK_IN_TEMPLATE,
    };
    use crate::stock_movement_common::fixtures::{
        ACTOR, ITEM_BERAS, ITEM_MINYAK, LOCATION, MOVEMENT_ID, SUPPLIER,
    };
    use crate::stock_movement_common::{MovementDirection, StockLineSpec};
    use crate::type_registry::{JournalPolicy, TimePolicy};

    const ENTRIES_KEY: &str = "entries";
    const QTY_SCALE: u64 = 10_000;
    const BERAS_UNITS: u64 = 5;
    const MINYAK_UNITS: u64 = 2;
    const BERAS_UNIT_COST: u64 = 10_000;
    const MINYAK_UNIT_COST: u64 = 15_000;
    const BERAS_LINE_COST: u64 = 50_000;
    const MINYAK_LINE_COST: u64 = 30_000;
    const LINES_TOTAL: i64 = 80_000;
    const BERAS_ONLY_TOTAL: i64 = 50_000;
    const FREIGHT_MINOR: u64 = 1_000;
    const TOTAL_WITH_FREIGHT: i64 = 81_000;
    const SHORT_TOTAL: i64 = 79_999;
    const SUPPLIER_REF: &str = "INV-77";
    const SECOND_LINE: usize = 1;

    const STOCK_IN_KIND: JournaledKind = JournaledKind {
        event_type: "stock_in",
        step_up_reason: None,
        cost_rule: LineCostRule::EveryLinePositive,
        allows_freight: true,
    };
    const INITIAL_KIND: JournaledKind = JournaledKind {
        event_type: "initial_stock",
        step_up_reason: Some(StepUpReasonCode::InitialStock),
        cost_rule: LineCostRule::ZeroLineAllowed,
        allows_freight: false,
    };

    fn costed_line(
        item_id: [u8; UUID_LEN],
        units: u64,
        unit_cost_minor: u64,
        line_cost_minor: u64,
    ) -> StockLineSpec {
        StockLineSpec {
            item_id,
            base_qty_scaled: units * QTY_SCALE,
            unit_cost_minor,
            line_cost_minor,
            batch_code: String::new(),
            expiry_date_utc: String::new(),
            serial_numbers: Vec::new(),
        }
    }

    fn movement(with_supplier: bool) -> StockMovementSpec {
        StockMovementSpec {
            actor_id: ActorId::from_bytes(ACTOR),
            movement_id: MOVEMENT_ID,
            location_id: LocationId::from_bytes(LOCATION),
            direction: MovementDirection::In,
            adjustment_reason: String::new(),
            supplier_id: with_supplier.then_some(SUPPLIER),
            supplier_ref: if with_supplier {
                SUPPLIER_REF.to_owned()
            } else {
                String::new()
            },
            freight_minor: 0,
            lines: vec![
                costed_line(ITEM_BERAS, BERAS_UNITS, BERAS_UNIT_COST, BERAS_LINE_COST),
                costed_line(
                    ITEM_MINYAK,
                    MINYAK_UNITS,
                    MINYAK_UNIT_COST,
                    MINYAK_LINE_COST,
                ),
            ],
        }
    }

    fn row(id: u8, account: &str, side: JournalSide, amount_minor: i64) -> JournalRow {
        JournalRow {
            entry_id: [id; UUID_LEN],
            account_code: account.to_owned(),
            side,
            amount_minor,
        }
    }

    fn stock_in_rows(total: i64) -> Vec<JournalRow> {
        vec![
            row(0xa1, ACCOUNT_INVENTORY, JournalSide::Debit, total),
            row(0xa2, ACCOUNT_CASH_VAULT, JournalSide::Credit, total),
        ]
    }

    fn initial_rows(total: i64) -> Vec<JournalRow> {
        vec![
            row(0xa1, ACCOUNT_INVENTORY, JournalSide::Debit, total),
            row(0xa2, ACCOUNT_OPENING_EQUITY, JournalSide::Credit, total),
        ]
    }

    fn evidence(reason_code: StepUpReasonCode) -> StepUpEvidence {
        StepUpEvidence {
            reason_code,
            threshold_value: 1,
            observed_value: 2,
        }
    }

    fn stock_in_doc() -> JournaledMovement {
        JournaledMovement {
            movement: movement(true),
            entries: stock_in_rows(LINES_TOTAL),
            step_up: None,
        }
    }

    fn initial_doc() -> JournaledMovement {
        JournaledMovement {
            movement: movement(false),
            entries: initial_rows(LINES_TOTAL),
            step_up: Some(evidence(StepUpReasonCode::InitialStock)),
        }
    }

    fn zero_line(doc: &mut JournaledMovement, index: usize) {
        if let Some(line) = doc.movement.lines.get_mut(index) {
            line.unit_cost_minor = 0;
            line.line_cost_minor = 0;
        }
    }

    fn encode_stock_in(doc: &JournaledMovement) -> Result<Vec<u8>, DomainError> {
        encode_journaled_payload(&STOCK_IN_KIND, &STOCK_IN_TEMPLATE, doc)
    }

    fn encode_initial(doc: &JournaledMovement) -> Result<Vec<u8>, DomainError> {
        encode_journaled_payload(&INITIAL_KIND, &INITIAL_STOCK_TEMPLATE, doc)
    }

    fn rejected(result: Result<Vec<u8>, DomainError>) -> bool {
        result == Err(DomainError::InvalidPosPayload)
    }

    fn rows_cbor(rows: &[JournalRow]) -> CborValue<'_> {
        CborValue::MapList(
            rows.iter()
                .map(|r| {
                    vec![
                        ("entry_id", CborValue::Bytes(&r.entry_id)),
                        ("account_code", CborValue::Text(&r.account_code)),
                        ("direction", CborValue::Text(r.side.label())),
                        (
                            "amount_minor",
                            CborValue::Uint(u64::try_from(r.amount_minor).unwrap_or(0)),
                        ),
                    ]
                })
                .collect(),
        )
    }

    /// Re-encodes a valid payload with chosen step-up, journal rows and an optional PII key.
    fn rebuild_payload(
        kind: &JournaledKind,
        bytes: &[u8],
        step_up: Option<&StepUpEvidence>,
        entries: Option<&[JournalRow]>,
        with_pii: bool,
    ) -> Result<Vec<u8>, DomainError> {
        let root = decode_deterministic(bytes)?;
        let view = open_ext_with_body_keys(
            &root,
            kind.event_type,
            kind.step_up_reason.is_some(),
            &[ENTRIES_KEY],
        )?;
        let mut inventory: Vec<(&str, CborValue<'_>)> = view.inventory.to_vec();
        if with_pii {
            inventory.push(("customer_name_pii", CborValue::Text("Budi Santoso")));
        }
        let step_up_cbor = step_up.map(to_step_up_cbor).transpose()?;
        encode_inventory_payload_with_entries(
            kind.event_type,
            &view.actor_id,
            CborValue::Map(inventory),
            step_up_cbor,
            entries.map(rows_cbor),
        )
    }

    #[test]
    fn registers_with_journal_policy_and_step_up_per_kind() -> Result<(), DomainError> {
        let mut registry = TypeRegistry::new();
        register_journaled_type(&mut registry, &STOCK_IN_KIND)?;
        register_journaled_type(&mut registry, &INITIAL_KIND)?;
        assert!(!registry.requires_step_up(STOCK_IN_KIND.event_type));
        assert!(registry.requires_step_up(INITIAL_KIND.event_type));
        for kind in [STOCK_IN_KIND, INITIAL_KIND] {
            assert_eq!(
                registry.time_policy(kind.event_type),
                TimePolicy::OfflinePos
            );
            assert_eq!(
                registry.journal_policy(kind.event_type),
                JournalPolicy::Required
            );
        }
        assert_eq!(
            register_journaled_type(&mut registry, &STOCK_IN_KIND),
            Err(DomainError::DuplicateTypeRegistration)
        );
        Ok(())
    }

    #[test]
    fn roundtrip_without_step_up() -> Result<(), DomainError> {
        let doc = stock_in_doc();
        let bytes = encode_stock_in(&doc)?;
        assert_eq!(parse_journaled_payload(&STOCK_IN_KIND, &bytes)?, doc);
        Ok(())
    }

    #[test]
    fn roundtrip_with_step_up() -> Result<(), DomainError> {
        let doc = initial_doc();
        let bytes = encode_initial(&doc)?;
        assert_eq!(parse_journaled_payload(&INITIAL_KIND, &bytes)?, doc);
        Ok(())
    }

    #[test]
    fn freight_is_part_of_inventory_total_when_allowed() -> Result<(), DomainError> {
        let mut doc = stock_in_doc();
        doc.movement.freight_minor = FREIGHT_MINOR;
        doc.entries = stock_in_rows(TOTAL_WITH_FREIGHT);
        let bytes = encode_stock_in(&doc)?;
        assert_eq!(parse_journaled_payload(&STOCK_IN_KIND, &bytes)?, doc);
        let mut without_freight_rows = doc.clone();
        without_freight_rows.entries = stock_in_rows(LINES_TOTAL);
        assert!(rejected(encode_stock_in(&without_freight_rows)));
        Ok(())
    }

    #[test]
    fn encode_requires_matching_step_up() {
        assert!(encode_stock_in(&stock_in_doc()).is_ok());
        assert!(encode_initial(&initial_doc()).is_ok());
        let mut unexpected = stock_in_doc();
        unexpected.step_up = Some(evidence(StepUpReasonCode::InitialStock));
        assert!(rejected(encode_stock_in(&unexpected)));
        let mut missing = initial_doc();
        missing.step_up = None;
        assert!(rejected(encode_initial(&missing)));
        let mut wrong_reason = initial_doc();
        wrong_reason.step_up = Some(evidence(StepUpReasonCode::LocationPolicy));
        assert!(rejected(encode_initial(&wrong_reason)));
    }

    #[test]
    fn encode_rejects_journal_that_does_not_match_lines() {
        assert!(encode_stock_in(&stock_in_doc()).is_ok());
        let mut short = stock_in_doc();
        short.entries = stock_in_rows(SHORT_TOTAL);
        let mut foreign = stock_in_doc();
        foreign.entries = vec![
            row(0xa1, ACCOUNT_INVENTORY, JournalSide::Debit, LINES_TOTAL),
            row(0xa2, "SALES", JournalSide::Credit, LINES_TOTAL),
        ];
        let mut wrong_side = stock_in_doc();
        wrong_side.entries = vec![
            row(0xa1, ACCOUNT_INVENTORY, JournalSide::Credit, LINES_TOTAL),
            row(0xa2, ACCOUNT_CASH_VAULT, JournalSide::Debit, LINES_TOTAL),
        ];
        for doc in [short, foreign, wrong_side] {
            assert!(rejected(encode_stock_in(&doc)));
        }
    }

    #[test]
    fn encode_rejects_freight_when_kind_forbids_it() {
        assert!(encode_initial(&initial_doc()).is_ok());
        let mut doc = initial_doc();
        doc.movement.freight_minor = 1;
        assert!(rejected(encode_initial(&doc)));
        let mut with_matching_rows = doc.clone();
        with_matching_rows.entries = initial_rows(LINES_TOTAL + 1);
        assert!(rejected(encode_initial(&with_matching_rows)));
    }

    #[test]
    fn encode_applies_the_cost_rule() {
        assert!(encode_stock_in(&stock_in_doc()).is_ok());
        let mut free_line = stock_in_doc();
        zero_line(&mut free_line, SECOND_LINE);
        free_line.entries = stock_in_rows(BERAS_ONLY_TOTAL);
        assert!(rejected(encode_stock_in(&free_line)));

        let mut mismatch = stock_in_doc();
        if let Some(line) = mismatch.movement.lines.first_mut() {
            line.unit_cost_minor += 1;
        }
        assert!(rejected(encode_stock_in(&mismatch)));

        let mut zero_allowed = initial_doc();
        zero_line(&mut zero_allowed, SECOND_LINE);
        zero_allowed.entries = initial_rows(BERAS_ONLY_TOTAL);
        assert!(encode_initial(&zero_allowed).is_ok());

        let mut all_free = initial_doc();
        zero_line(&mut all_free, 0);
        zero_line(&mut all_free, SECOND_LINE);
        assert!(rejected(encode_initial(&all_free)));
    }

    #[test]
    fn parse_rejects_missing_entries_and_missing_step_up() -> Result<(), DomainError> {
        let doc = initial_doc();
        let bytes = encode_initial(&doc)?;
        let control = rebuild_payload(
            &INITIAL_KIND,
            &bytes,
            doc.step_up.as_ref(),
            Some(&doc.entries),
            false,
        )?;
        assert_eq!(parse_journaled_payload(&INITIAL_KIND, &control)?, doc);

        let no_entries = rebuild_payload(&INITIAL_KIND, &bytes, doc.step_up.as_ref(), None, false)?;
        assert_eq!(
            parse_journaled_payload(&INITIAL_KIND, &no_entries),
            Err(DomainError::InvalidPosPayload)
        );
        let no_step_up = rebuild_payload(&INITIAL_KIND, &bytes, None, Some(&doc.entries), false)?;
        assert_eq!(
            parse_journaled_payload(&INITIAL_KIND, &no_step_up),
            Err(DomainError::InvalidPosPayload)
        );
        Ok(())
    }

    #[test]
    fn parse_rejects_pii_key_and_unbalanced_entries() -> Result<(), DomainError> {
        let doc = initial_doc();
        let bytes = encode_initial(&doc)?;
        let control = rebuild_payload(
            &INITIAL_KIND,
            &bytes,
            doc.step_up.as_ref(),
            Some(&doc.entries),
            false,
        )?;
        assert_eq!(parse_journaled_payload(&INITIAL_KIND, &control)?, doc);

        let with_pii = rebuild_payload(
            &INITIAL_KIND,
            &bytes,
            doc.step_up.as_ref(),
            Some(&doc.entries),
            true,
        )?;
        assert_eq!(
            parse_journaled_payload(&INITIAL_KIND, &with_pii),
            Err(DomainError::InvalidPosPayload)
        );

        let mut unbalanced = doc.entries.clone();
        if let Some(credit) = unbalanced.get_mut(1) {
            credit.amount_minor = SHORT_TOTAL;
        }
        let refused = match rebuild_payload(
            &INITIAL_KIND,
            &bytes,
            doc.step_up.as_ref(),
            Some(&unbalanced),
            false,
        ) {
            Err(_) => true,
            Ok(raw) => parse_journaled_payload(&INITIAL_KIND, &raw).is_err(),
        };
        assert!(refused);
        Ok(())
    }

    #[test]
    fn parse_rejects_payload_of_another_type() -> Result<(), DomainError> {
        let doc = stock_in_doc();
        let bytes = encode_stock_in(&doc)?;
        assert_eq!(parse_journaled_payload(&STOCK_IN_KIND, &bytes)?, doc);
        assert_eq!(
            parse_journaled_payload(&INITIAL_KIND, &bytes),
            Err(DomainError::InvalidPosPayload)
        );
        Ok(())
    }

    #[test]
    fn parse_rejects_duplicate_entry_id_inside_one_document() -> Result<(), DomainError> {
        let doc = initial_doc();
        let bytes = encode_initial(&doc)?;
        let control = rebuild_payload(
            &INITIAL_KIND,
            &bytes,
            doc.step_up.as_ref(),
            Some(&doc.entries),
            false,
        )?;
        assert_eq!(parse_journaled_payload(&INITIAL_KIND, &control)?, doc);

        let mut duplicated = doc.entries.clone();
        let first_id = duplicated.first().map(|row| row.entry_id);
        if let (Some(second), Some(id)) = (duplicated.get_mut(1), first_id) {
            second.entry_id = id;
        }
        let raw = rebuild_payload(
            &INITIAL_KIND,
            &bytes,
            doc.step_up.as_ref(),
            Some(&duplicated),
            false,
        )?;
        assert_eq!(
            parse_journaled_payload(&INITIAL_KIND, &raw),
            Err(DomainError::InvalidPosPayload)
        );
        Ok(())
    }
}
