//! `initial_stock`: opening balance of goods already on the shelf, with a mandatory journal and
//! mandatory step-up (RFC 12B-0 v5, chapters 9 and 10.3; rules R1, R4, R9, R10 in errata).
//!
//! Thin type module: the shared work lives in `journaled_movement`. `atago_core::admit()` is
//! not touched.

use crate::error::DomainError;
use crate::ext_step_up::StepUpReasonCode;
use crate::journaled_movement::{
    encode_journaled_payload, parse_journaled_payload, register_journaled_type,
    validate_journaled_document, JournaledKind, JournaledMovement,
};
use crate::stock_cost_check::LineCostRule;
use crate::stock_journal_match::INITIAL_STOCK_TEMPLATE;
use crate::stock_movement_common::MovementDirection;
use crate::type_registry::TypeRegistry;

/// Event type name of this module.
pub const EVENT_TYPE_INITIAL_STOCK: &str = "initial_stock";

/// Journaled kind: step-up required, zero-cost lines allowed, no freight.
pub const INITIAL_STOCK_KIND: JournaledKind = JournaledKind {
    event_type: EVENT_TYPE_INITIAL_STOCK,
    step_up_reason: Some(StepUpReasonCode::InitialStock),
    cost_rule: LineCostRule::ZeroLineAllowed,
    allows_freight: false,
};

/// Rules that only `initial_stock` has: direction, adjustment reason and supplier fields.
///
/// Rules: errata E-033, E-035 (ratified 2026-12-06).
fn validate_type_rules(doc: &JournaledMovement) -> Result<(), DomainError> {
    let movement = &doc.movement;
    let no_supplier = movement.supplier_id.is_none() && movement.supplier_ref.is_empty();
    if movement.direction == MovementDirection::In
        && movement.adjustment_reason.is_empty()
        && no_supplier
    {
        Ok(())
    } else {
        Err(DomainError::InvalidPosPayload)
    }
}

/// Type-specific rules plus the shared journaled checks.
pub fn validate_initial_stock(doc: &JournaledMovement) -> Result<(), DomainError> {
    validate_type_rules(doc)?;
    validate_journaled_document(&INITIAL_STOCK_KIND, &INITIAL_STOCK_TEMPLATE, doc)
}

/// Encodes a deterministic payload after the type rules and the shared checks.
pub fn encode_initial_stock(doc: &JournaledMovement) -> Result<Vec<u8>, DomainError> {
    validate_type_rules(doc)?;
    encode_journaled_payload(&INITIAL_STOCK_KIND, &INITIAL_STOCK_TEMPLATE, doc)
}

/// Decodes a payload and applies [`validate_initial_stock`] to the result.
pub fn parse_initial_stock(payload_bytes: &[u8]) -> Result<JournaledMovement, DomainError> {
    let doc = parse_journaled_payload(&INITIAL_STOCK_KIND, payload_bytes)?;
    validate_initial_stock(&doc)?;
    Ok(doc)
}

/// Registers `initial_stock` (journal required, `OfflinePos`, step-up required).
pub fn register_initial_stock_type(registry: &mut TypeRegistry) -> Result<(), DomainError> {
    register_journaled_type(registry, &INITIAL_STOCK_KIND)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::UUID_LEN;
    use crate::ext_step_up::StepUpEvidence;
    use crate::ids::{ActorId, LocationId};
    use crate::journal_rows::{JournalRow, JournalSide};
    use crate::stock_journal_match::{
        ACCOUNT_CASH_VAULT, ACCOUNT_INVENTORY, ACCOUNT_OPENING_EQUITY,
    };
    use crate::stock_movement_common::fixtures::{
        ACTOR, ITEM_BERAS, ITEM_MINYAK, LOCATION, MOVEMENT_ID, SUPPLIER,
    };
    use crate::stock_movement_common::{MovementDirection, StockLineSpec, StockMovementSpec};
    use crate::type_registry::{JournalPolicy, TimePolicy};

    const QTY_SCALE: u64 = 10_000;
    const BERAS_UNITS: u64 = 5;
    const MINYAK_UNITS: u64 = 2;
    const BERAS_UNIT_COST: u64 = 10_000;
    const MINYAK_UNIT_COST: u64 = 15_000;
    const BERAS_LINE_COST: u64 = 50_000;
    const MINYAK_LINE_COST: u64 = 30_000;
    const LINES_TOTAL: i64 = 80_000;
    const BERAS_ONLY_TOTAL: i64 = 50_000;
    const SUPPLIER_REF: &str = "INV-77";
    const SECOND_LINE: usize = 1;
    const FIRST_LINE: usize = 0;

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

    fn movement() -> StockMovementSpec {
        StockMovementSpec {
            actor_id: ActorId::from_bytes(ACTOR),
            movement_id: MOVEMENT_ID,
            location_id: LocationId::from_bytes(LOCATION),
            direction: MovementDirection::In,
            adjustment_reason: String::new(),
            supplier_id: None,
            supplier_ref: String::new(),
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

    fn opening_rows(total: i64) -> Vec<JournalRow> {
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

    fn valid_doc() -> JournaledMovement {
        JournaledMovement {
            movement: movement(),
            entries: opening_rows(LINES_TOTAL),
            step_up: Some(evidence(StepUpReasonCode::InitialStock)),
        }
    }

    fn zero_line(doc: &mut JournaledMovement, index: usize) {
        if let Some(line) = doc.movement.lines.get_mut(index) {
            line.unit_cost_minor = 0;
            line.line_cost_minor = 0;
        }
    }

    fn rejected(doc: &JournaledMovement) -> bool {
        encode_initial_stock(doc) == Err(DomainError::InvalidPosPayload)
    }

    #[test]
    fn registers_as_journaled_type_with_step_up() -> Result<(), DomainError> {
        let mut registry = TypeRegistry::new();
        register_initial_stock_type(&mut registry)?;
        assert!(registry.requires_step_up(EVENT_TYPE_INITIAL_STOCK));
        assert_eq!(
            registry.time_policy(EVENT_TYPE_INITIAL_STOCK),
            TimePolicy::OfflinePos
        );
        assert_eq!(
            registry.journal_policy(EVENT_TYPE_INITIAL_STOCK),
            JournalPolicy::Required
        );
        assert_eq!(
            register_initial_stock_type(&mut registry),
            Err(DomainError::DuplicateTypeRegistration)
        );
        Ok(())
    }

    #[test]
    fn accepts_opening_balance_and_roundtrips() -> Result<(), DomainError> {
        let doc = valid_doc();
        assert_eq!(validate_initial_stock(&doc), Ok(()));
        assert_eq!(parse_initial_stock(&encode_initial_stock(&doc)?)?, doc);
        Ok(())
    }

    #[test]
    fn accepts_a_free_line_when_total_is_positive() -> Result<(), DomainError> {
        let mut doc = valid_doc();
        zero_line(&mut doc, SECOND_LINE);
        doc.entries = opening_rows(BERAS_ONLY_TOTAL);
        assert_eq!(parse_initial_stock(&encode_initial_stock(&doc)?)?, doc);
        let mut all_free = valid_doc();
        zero_line(&mut all_free, FIRST_LINE);
        zero_line(&mut all_free, SECOND_LINE);
        assert!(rejected(&all_free));
        Ok(())
    }

    #[test]
    fn rejects_outgoing_direction_and_adjustment_reason() {
        assert!(encode_initial_stock(&valid_doc()).is_ok());
        let mut outgoing = valid_doc();
        outgoing.movement.direction = MovementDirection::Out;
        assert!(rejected(&outgoing));
        let mut reasoned = valid_doc();
        reasoned.movement.adjustment_reason = "OPNAME_VARIANCE".to_owned();
        assert!(rejected(&reasoned));
    }

    #[test]
    fn rejects_supplier_fields() {
        assert!(encode_initial_stock(&valid_doc()).is_ok());
        let mut with_id = valid_doc();
        with_id.movement.supplier_id = Some(SUPPLIER);
        with_id.movement.supplier_ref = SUPPLIER_REF.to_owned();
        assert!(rejected(&with_id));
        let mut with_ref_only = valid_doc();
        with_ref_only.movement.supplier_ref = SUPPLIER_REF.to_owned();
        assert!(rejected(&with_ref_only));
    }

    #[test]
    fn rejects_freight() {
        assert!(encode_initial_stock(&valid_doc()).is_ok());
        let mut doc = valid_doc();
        doc.movement.freight_minor = 1;
        doc.entries = opening_rows(LINES_TOTAL + 1);
        assert!(rejected(&doc));
    }

    #[test]
    fn rejects_missing_or_wrong_step_up() {
        assert!(encode_initial_stock(&valid_doc()).is_ok());
        let mut missing = valid_doc();
        missing.step_up = None;
        assert!(rejected(&missing));
        let mut wrong = valid_doc();
        wrong.step_up = Some(evidence(StepUpReasonCode::LocationPolicy));
        assert!(rejected(&wrong));
    }

    #[test]
    fn rejects_journal_with_other_counter_account() {
        assert!(encode_initial_stock(&valid_doc()).is_ok());
        let mut doc = valid_doc();
        doc.entries = vec![
            row(0xa1, ACCOUNT_INVENTORY, JournalSide::Debit, LINES_TOTAL),
            row(0xa2, ACCOUNT_CASH_VAULT, JournalSide::Credit, LINES_TOTAL),
        ];
        assert!(rejected(&doc));
    }
}
