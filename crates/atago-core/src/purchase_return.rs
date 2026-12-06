//! `purchase_return`: goods sent back to a supplier, with a mandatory journal and mandatory
//! step-up (RFC 12B-0 v5, chapters 9 and 10.3; rules R1, R4, R8, R10 in errata).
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
use crate::stock_journal_match::PURCHASE_RETURN_TEMPLATE;
use crate::stock_movement_common::MovementDirection;
use crate::type_registry::TypeRegistry;

/// Event type name of this module.
pub const EVENT_TYPE_PURCHASE_RETURN: &str = "purchase_return";

/// Journaled kind: step-up required, zero-cost lines allowed, no freight.
pub const PURCHASE_RETURN_KIND: JournaledKind = JournaledKind {
    event_type: EVENT_TYPE_PURCHASE_RETURN,
    step_up_reason: Some(StepUpReasonCode::PurchaseReturn),
    cost_rule: LineCostRule::ZeroLineAllowed,
    allows_freight: false,
};

/// Rules that only `purchase_return` has: direction, adjustment reason and supplier.
///
/// Rules: errata E-033, E-035 (ratified 2026-12-06).
fn validate_type_rules(doc: &JournaledMovement) -> Result<(), DomainError> {
    let movement = &doc.movement;
    if movement.direction == MovementDirection::Out
        && movement.adjustment_reason.is_empty()
        && movement.supplier_id.is_some()
    {
        Ok(())
    } else {
        Err(DomainError::InvalidPosPayload)
    }
}

/// Type-specific rules plus the shared journaled checks.
pub fn validate_purchase_return(doc: &JournaledMovement) -> Result<(), DomainError> {
    validate_type_rules(doc)?;
    validate_journaled_document(&PURCHASE_RETURN_KIND, &PURCHASE_RETURN_TEMPLATE, doc)
}

/// Encodes a deterministic payload after the type rules and the shared checks.
pub fn encode_purchase_return(doc: &JournaledMovement) -> Result<Vec<u8>, DomainError> {
    validate_type_rules(doc)?;
    encode_journaled_payload(&PURCHASE_RETURN_KIND, &PURCHASE_RETURN_TEMPLATE, doc)
}

/// Decodes a payload and applies [`validate_purchase_return`] to the result.
pub fn parse_purchase_return(payload_bytes: &[u8]) -> Result<JournaledMovement, DomainError> {
    let doc = parse_journaled_payload(&PURCHASE_RETURN_KIND, payload_bytes)?;
    validate_purchase_return(&doc)?;
    Ok(doc)
}

/// Registers `purchase_return` (journal required, `OfflinePos`, step-up required).
pub fn register_purchase_return_type(registry: &mut TypeRegistry) -> Result<(), DomainError> {
    register_journaled_type(registry, &PURCHASE_RETURN_KIND)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::UUID_LEN;
    use crate::ext_step_up::StepUpEvidence;
    use crate::ids::{ActorId, LocationId};
    use crate::journal_rows::{JournalRow, JournalSide};
    use crate::stock_journal_match::{
        ACCOUNT_AP_SUPPLIER, ACCOUNT_CASH_VAULT, ACCOUNT_INVENTORY, ACCOUNT_OPENING_EQUITY,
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
    const ACCOUNT_PART: i64 = 50_000;
    const CASH_PART: i64 = 30_000;
    const SUPPLIER_REF: &str = "RET-9";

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
            direction: MovementDirection::Out,
            adjustment_reason: String::new(),
            supplier_id: Some(SUPPLIER),
            supplier_ref: SUPPLIER_REF.to_owned(),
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

    fn payable_rows() -> Vec<JournalRow> {
        vec![
            row(0xa1, ACCOUNT_AP_SUPPLIER, JournalSide::Debit, LINES_TOTAL),
            row(0xa2, ACCOUNT_INVENTORY, JournalSide::Credit, LINES_TOTAL),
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
            entries: payable_rows(),
            step_up: Some(evidence(StepUpReasonCode::PurchaseReturn)),
        }
    }

    fn rejected(doc: &JournaledMovement) -> bool {
        encode_purchase_return(doc) == Err(DomainError::InvalidPosPayload)
    }

    #[test]
    fn registers_as_journaled_type_with_step_up() -> Result<(), DomainError> {
        let mut registry = TypeRegistry::new();
        register_purchase_return_type(&mut registry)?;
        assert!(registry.requires_step_up(EVENT_TYPE_PURCHASE_RETURN));
        assert_eq!(
            registry.time_policy(EVENT_TYPE_PURCHASE_RETURN),
            TimePolicy::OfflinePos
        );
        assert_eq!(
            registry.journal_policy(EVENT_TYPE_PURCHASE_RETURN),
            JournalPolicy::Required
        );
        assert_eq!(
            register_purchase_return_type(&mut registry),
            Err(DomainError::DuplicateTypeRegistration)
        );
        Ok(())
    }

    #[test]
    fn accepts_return_against_supplier_payable_and_roundtrips() -> Result<(), DomainError> {
        let doc = valid_doc();
        assert_eq!(validate_purchase_return(&doc), Ok(()));
        assert_eq!(parse_purchase_return(&encode_purchase_return(&doc)?)?, doc);
        Ok(())
    }

    #[test]
    fn accepts_part_payable_part_cash_refund() -> Result<(), DomainError> {
        let mut doc = valid_doc();
        doc.entries = vec![
            row(0xa1, ACCOUNT_AP_SUPPLIER, JournalSide::Debit, ACCOUNT_PART),
            row(0xa2, ACCOUNT_CASH_VAULT, JournalSide::Debit, CASH_PART),
            row(0xa3, ACCOUNT_INVENTORY, JournalSide::Credit, LINES_TOTAL),
        ];
        assert_eq!(parse_purchase_return(&encode_purchase_return(&doc)?)?, doc);
        Ok(())
    }

    #[test]
    fn rejects_incoming_direction_and_adjustment_reason() {
        assert!(encode_purchase_return(&valid_doc()).is_ok());
        let mut incoming = valid_doc();
        incoming.movement.direction = MovementDirection::In;
        assert!(rejected(&incoming));
        let mut reasoned = valid_doc();
        reasoned.movement.adjustment_reason = "DAMAGED_EXPIRED".to_owned();
        assert!(rejected(&reasoned));
    }

    #[test]
    fn requires_supplier_id() {
        assert!(encode_purchase_return(&valid_doc()).is_ok());
        let mut doc = valid_doc();
        doc.movement.supplier_id = None;
        doc.movement.supplier_ref = String::new();
        assert!(rejected(&doc));
    }

    #[test]
    fn rejects_freight() {
        assert!(encode_purchase_return(&valid_doc()).is_ok());
        let mut doc = valid_doc();
        doc.movement.freight_minor = 1;
        doc.entries = vec![
            row(
                0xa1,
                ACCOUNT_AP_SUPPLIER,
                JournalSide::Debit,
                LINES_TOTAL + 1,
            ),
            row(
                0xa2,
                ACCOUNT_INVENTORY,
                JournalSide::Credit,
                LINES_TOTAL + 1,
            ),
        ];
        assert!(rejected(&doc));
    }

    #[test]
    fn rejects_missing_or_wrong_step_up() {
        assert!(encode_purchase_return(&valid_doc()).is_ok());
        let mut missing = valid_doc();
        missing.step_up = None;
        assert!(rejected(&missing));
        let mut wrong = valid_doc();
        wrong.step_up = Some(evidence(StepUpReasonCode::InitialStock));
        assert!(rejected(&wrong));
    }

    #[test]
    fn rejects_journal_shaped_like_a_purchase_or_with_other_account() {
        assert!(encode_purchase_return(&valid_doc()).is_ok());
        let mut purchase_shape = valid_doc();
        purchase_shape.entries = vec![
            row(0xa1, ACCOUNT_INVENTORY, JournalSide::Debit, LINES_TOTAL),
            row(0xa2, ACCOUNT_AP_SUPPLIER, JournalSide::Credit, LINES_TOTAL),
        ];
        assert!(rejected(&purchase_shape));
        let mut other_account = valid_doc();
        other_account.entries = vec![
            row(
                0xa1,
                ACCOUNT_OPENING_EQUITY,
                JournalSide::Debit,
                LINES_TOTAL,
            ),
            row(0xa2, ACCOUNT_INVENTORY, JournalSide::Credit, LINES_TOTAL),
        ];
        assert!(rejected(&other_account));
    }
}
