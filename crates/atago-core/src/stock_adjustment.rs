//! `stock_adjustment`: stock written off, used internally or corrected by a count, with a
//! mandatory journal and mandatory step-up (RFC 12B-0 v5, chapters 9 and 10.3; rules R1, R4, R7,
//! R9, R10 in errata).
//!
//! The journal shape depends on the reason and direction. `atago_core::admit()` is not touched.

use crate::error::DomainError;
use crate::ext_step_up::StepUpReasonCode;
use crate::journal_rows::JournalSide;
use crate::journaled_movement::{
    encode_journaled_payload, parse_journaled_payload, register_journaled_type,
    validate_journaled_document, JournaledKind, JournaledMovement,
};
use crate::stock_cost_check::LineCostRule;
use crate::stock_journal_match::{
    JournalTemplate, ACCOUNT_INVENTORY_ADJUSTMENT, ACCOUNT_OPERATING_EXPENSE,
};
use crate::stock_movement_common::MovementDirection;
use crate::type_registry::TypeRegistry;

/// Event type name of this module.
pub const EVENT_TYPE_STOCK_ADJUSTMENT: &str = "stock_adjustment";

/// Adjustment reasons that have their own journal shape.
pub const REASON_DAMAGED_EXPIRED: &str = "DAMAGED_EXPIRED";
pub const REASON_INTERNAL_USE_PROMO: &str = "INTERNAL_USE_PROMO";
pub const REASON_OPNAME_VARIANCE: &str = "OPNAME_VARIANCE";

/// Journaled kind: step-up required, zero-cost lines allowed, no freight.
pub const STOCK_ADJUSTMENT_KIND: JournaledKind = JournaledKind {
    event_type: EVENT_TYPE_STOCK_ADJUSTMENT,
    step_up_reason: Some(StepUpReasonCode::StockAdjustment),
    cost_rule: LineCostRule::ZeroLineAllowed,
    allows_freight: false,
};

/// Goods leave and the loss goes to `INVENTORY_ADJUSTMENT`: CREDIT `INVENTORY`.
const LOSS_TEMPLATE: JournalTemplate = JournalTemplate {
    inventory_side: JournalSide::Credit,
    counter_accounts: &[ACCOUNT_INVENTORY_ADJUSTMENT],
};

/// Goods leave for internal use and the cost goes to `OPERATING_EXPENSE`: CREDIT `INVENTORY`.
const EXPENSE_TEMPLATE: JournalTemplate = JournalTemplate {
    inventory_side: JournalSide::Credit,
    counter_accounts: &[ACCOUNT_OPERATING_EXPENSE],
};

/// Count found more goods than the books: DEBIT `INVENTORY`, CREDIT `INVENTORY_ADJUSTMENT`.
const GAIN_TEMPLATE: JournalTemplate = JournalTemplate {
    inventory_side: JournalSide::Debit,
    counter_accounts: &[ACCOUNT_INVENTORY_ADJUSTMENT],
};

/// Picks the journal shape for a reason and direction; unknown reasons and wrong directions fail.
///
/// Rules: errata E-033, E-034 (ratified 2026-12-06).
pub fn journal_template(
    reason: &str,
    direction: MovementDirection,
) -> Result<JournalTemplate, DomainError> {
    match (reason, direction) {
        (REASON_DAMAGED_EXPIRED, MovementDirection::Out)
        | (REASON_OPNAME_VARIANCE, MovementDirection::Out) => Ok(LOSS_TEMPLATE),
        (REASON_INTERNAL_USE_PROMO, MovementDirection::Out) => Ok(EXPENSE_TEMPLATE),
        (REASON_OPNAME_VARIANCE, MovementDirection::In) => Ok(GAIN_TEMPLATE),
        _ => Err(DomainError::InvalidPosPayload),
    }
}

/// Supplier fields do not belong to an adjustment (errata E-035).
///
/// Rules: errata E-035 (ratified 2026-12-06).
fn validate_type_rules(doc: &JournaledMovement) -> Result<(), DomainError> {
    let movement = &doc.movement;
    if movement.supplier_id.is_none() && movement.supplier_ref.is_empty() {
        Ok(())
    } else {
        Err(DomainError::InvalidPosPayload)
    }
}

/// Type-specific rules plus the shared journaled checks.
pub fn validate_stock_adjustment(doc: &JournaledMovement) -> Result<(), DomainError> {
    validate_type_rules(doc)?;
    let template = journal_template(&doc.movement.adjustment_reason, doc.movement.direction)?;
    validate_journaled_document(&STOCK_ADJUSTMENT_KIND, &template, doc)
}

/// Encodes a deterministic payload after the type rules and the shared checks.
pub fn encode_stock_adjustment(doc: &JournaledMovement) -> Result<Vec<u8>, DomainError> {
    validate_type_rules(doc)?;
    let template = journal_template(&doc.movement.adjustment_reason, doc.movement.direction)?;
    encode_journaled_payload(&STOCK_ADJUSTMENT_KIND, &template, doc)
}

/// Decodes a payload and applies [`validate_stock_adjustment`] to the result.
pub fn parse_stock_adjustment(payload_bytes: &[u8]) -> Result<JournaledMovement, DomainError> {
    let doc = parse_journaled_payload(&STOCK_ADJUSTMENT_KIND, payload_bytes)?;
    validate_stock_adjustment(&doc)?;
    Ok(doc)
}

/// Registers `stock_adjustment` (journal required, `OfflinePos`, step-up required).
pub fn register_stock_adjustment_type(registry: &mut TypeRegistry) -> Result<(), DomainError> {
    register_journaled_type(registry, &STOCK_ADJUSTMENT_KIND)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::UUID_LEN;
    use crate::ext_step_up::StepUpEvidence;
    use crate::ids::{ActorId, LocationId};
    use crate::journal_rows::JournalRow;
    use crate::stock_journal_match::ACCOUNT_INVENTORY;
    use crate::stock_movement_common::fixtures::{
        ACTOR, ITEM_BERAS, ITEM_MINYAK, LOCATION, MOVEMENT_ID, SUPPLIER,
    };
    use crate::stock_movement_common::{StockLineSpec, StockMovementSpec};
    use crate::type_registry::{JournalPolicy, TimePolicy};

    const QTY_SCALE: u64 = 10_000;
    const BERAS_UNITS: u64 = 5;
    const MINYAK_UNITS: u64 = 2;
    const BERAS_UNIT_COST: u64 = 10_000;
    const MINYAK_UNIT_COST: u64 = 15_000;
    const BERAS_LINE_COST: u64 = 50_000;
    const MINYAK_LINE_COST: u64 = 30_000;
    const LINES_TOTAL: i64 = 80_000;
    const SUPPLIER_REF: &str = "INV-77";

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

    fn movement(reason: &str, direction: MovementDirection) -> StockMovementSpec {
        StockMovementSpec {
            actor_id: ActorId::from_bytes(ACTOR),
            movement_id: MOVEMENT_ID,
            location_id: LocationId::from_bytes(LOCATION),
            direction,
            adjustment_reason: reason.to_owned(),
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

    fn rows(direction: MovementDirection, counter_account: &str, total: i64) -> Vec<JournalRow> {
        let (inventory_side, counter_side) = match direction {
            MovementDirection::In => (JournalSide::Debit, JournalSide::Credit),
            MovementDirection::Out => (JournalSide::Credit, JournalSide::Debit),
        };
        vec![
            row(0xa1, ACCOUNT_INVENTORY, inventory_side, total),
            row(0xa2, counter_account, counter_side, total),
        ]
    }

    fn doc(reason: &str, direction: MovementDirection, counter_account: &str) -> JournaledMovement {
        JournaledMovement {
            movement: movement(reason, direction),
            entries: rows(direction, counter_account, LINES_TOTAL),
            step_up: Some(evidence(StepUpReasonCode::StockAdjustment)),
        }
    }

    fn evidence(reason_code: StepUpReasonCode) -> StepUpEvidence {
        StepUpEvidence {
            reason_code,
            threshold_value: 1,
            observed_value: 2,
        }
    }

    fn damaged_doc() -> JournaledMovement {
        doc(
            REASON_DAMAGED_EXPIRED,
            MovementDirection::Out,
            ACCOUNT_INVENTORY_ADJUSTMENT,
        )
    }

    fn rejected(doc: &JournaledMovement) -> bool {
        encode_stock_adjustment(doc) == Err(DomainError::InvalidPosPayload)
    }

    #[test]
    fn registers_as_journaled_type_with_step_up() -> Result<(), DomainError> {
        let mut registry = TypeRegistry::new();
        register_stock_adjustment_type(&mut registry)?;
        assert!(registry.requires_step_up(EVENT_TYPE_STOCK_ADJUSTMENT));
        assert_eq!(
            registry.time_policy(EVENT_TYPE_STOCK_ADJUSTMENT),
            TimePolicy::OfflinePos
        );
        assert_eq!(
            registry.journal_policy(EVENT_TYPE_STOCK_ADJUSTMENT),
            JournalPolicy::Required
        );
        assert_eq!(
            register_stock_adjustment_type(&mut registry),
            Err(DomainError::DuplicateTypeRegistration)
        );
        Ok(())
    }

    #[test]
    fn accepts_damaged_and_internal_use_write_offs() -> Result<(), DomainError> {
        let promo = doc(
            REASON_INTERNAL_USE_PROMO,
            MovementDirection::Out,
            ACCOUNT_OPERATING_EXPENSE,
        );
        for document in [damaged_doc(), promo] {
            assert_eq!(validate_stock_adjustment(&document), Ok(()));
            let bytes = encode_stock_adjustment(&document)?;
            assert_eq!(parse_stock_adjustment(&bytes)?, document);
        }
        Ok(())
    }

    #[test]
    fn accepts_count_variance_in_either_direction() -> Result<(), DomainError> {
        for direction in [MovementDirection::In, MovementDirection::Out] {
            let document = doc(
                REASON_OPNAME_VARIANCE,
                direction,
                ACCOUNT_INVENTORY_ADJUSTMENT,
            );
            let bytes = encode_stock_adjustment(&document)?;
            assert_eq!(parse_stock_adjustment(&bytes)?, document);
        }
        Ok(())
    }

    #[test]
    fn rejects_incoming_write_offs() {
        assert!(encode_stock_adjustment(&damaged_doc()).is_ok());
        let damaged_in = doc(
            REASON_DAMAGED_EXPIRED,
            MovementDirection::In,
            ACCOUNT_INVENTORY_ADJUSTMENT,
        );
        let promo_in = doc(
            REASON_INTERNAL_USE_PROMO,
            MovementDirection::In,
            ACCOUNT_OPERATING_EXPENSE,
        );
        assert!(rejected(&damaged_in));
        assert!(rejected(&promo_in));
    }

    #[test]
    fn rejects_missing_or_unknown_reason() {
        assert!(encode_stock_adjustment(&damaged_doc()).is_ok());
        for reason in ["", "OTHER"] {
            let document = doc(reason, MovementDirection::Out, ACCOUNT_INVENTORY_ADJUSTMENT);
            assert!(rejected(&document));
        }
    }

    #[test]
    fn rejects_counter_account_that_does_not_fit_the_reason() {
        assert!(encode_stock_adjustment(&damaged_doc()).is_ok());
        let damaged_as_expense = doc(
            REASON_DAMAGED_EXPIRED,
            MovementDirection::Out,
            ACCOUNT_OPERATING_EXPENSE,
        );
        let promo_as_loss = doc(
            REASON_INTERNAL_USE_PROMO,
            MovementDirection::Out,
            ACCOUNT_INVENTORY_ADJUSTMENT,
        );
        let variance_as_expense = doc(
            REASON_OPNAME_VARIANCE,
            MovementDirection::In,
            ACCOUNT_OPERATING_EXPENSE,
        );
        for document in [damaged_as_expense, promo_as_loss, variance_as_expense] {
            assert!(rejected(&document));
        }
    }

    #[test]
    fn rejects_supplier_fields_and_freight() {
        assert!(encode_stock_adjustment(&damaged_doc()).is_ok());
        let mut with_supplier = damaged_doc();
        with_supplier.movement.supplier_id = Some(SUPPLIER);
        with_supplier.movement.supplier_ref = SUPPLIER_REF.to_owned();
        assert!(rejected(&with_supplier));
        let mut with_ref_only = damaged_doc();
        with_ref_only.movement.supplier_ref = SUPPLIER_REF.to_owned();
        assert!(rejected(&with_ref_only));
        let mut with_freight = damaged_doc();
        with_freight.movement.freight_minor = 1;
        with_freight.entries = rows(
            MovementDirection::Out,
            ACCOUNT_INVENTORY_ADJUSTMENT,
            LINES_TOTAL + 1,
        );
        assert!(rejected(&with_freight));
    }

    #[test]
    fn rejects_missing_or_wrong_step_up() {
        assert!(encode_stock_adjustment(&damaged_doc()).is_ok());
        let mut missing = damaged_doc();
        missing.step_up = None;
        assert!(rejected(&missing));
        let mut wrong = damaged_doc();
        wrong.step_up = Some(evidence(StepUpReasonCode::InitialStock));
        assert!(rejected(&wrong));
    }

    #[test]
    fn rejects_journal_that_does_not_match_goods() {
        assert!(encode_stock_adjustment(&damaged_doc()).is_ok());
        let mut doc = damaged_doc();
        doc.entries = rows(
            MovementDirection::Out,
            ACCOUNT_INVENTORY_ADJUSTMENT,
            LINES_TOTAL - 1,
        );
        assert!(rejected(&doc));
    }
}
