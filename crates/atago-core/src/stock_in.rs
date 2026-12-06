//! `stock_in`: purchased goods received into stock with a mandatory journal
//! (RFC 12B-0 v5, chapters 9 and 10.3; rules R1, R3, R4, R8, R10 in errata).
//!
//! Thin type module: the shared work lives in `journaled_movement`. `atago_core::admit()` is
//! not touched.

use crate::error::DomainError;
use crate::journaled_movement::{
    encode_journaled_payload, parse_journaled_payload, register_journaled_type,
    validate_journaled_document, JournaledKind, JournaledMovement,
};
use crate::stock_cost_check::LineCostRule;
use crate::stock_journal_match::{journal_uses_account, ACCOUNT_AP_SUPPLIER, STOCK_IN_TEMPLATE};
use crate::stock_movement_common::MovementDirection;
use crate::type_registry::TypeRegistry;

/// Event type name of this module.
pub const EVENT_TYPE_STOCK_IN: &str = "stock_in";

/// Journaled kind: no step-up, every line costs more than zero, freight allowed.
pub const STOCK_IN_KIND: JournaledKind = JournaledKind {
    event_type: EVENT_TYPE_STOCK_IN,
    step_up_reason: None,
    cost_rule: LineCostRule::EveryLinePositive,
    allows_freight: true,
};

/// Rules that only `stock_in` has: direction, adjustment reason and supplier.
///
/// Rules: errata E-033, E-035 (ratified 2026-12-06).
fn validate_type_rules(doc: &JournaledMovement) -> Result<(), DomainError> {
    let movement = &doc.movement;
    let owes_supplier = journal_uses_account(&doc.entries, ACCOUNT_AP_SUPPLIER);
    let supplier_ok = !owes_supplier || movement.supplier_id.is_some();
    if movement.direction == MovementDirection::In
        && movement.adjustment_reason.is_empty()
        && supplier_ok
    {
        Ok(())
    } else {
        Err(DomainError::InvalidPosPayload)
    }
}

/// Type-specific rules plus the shared journaled checks.
pub fn validate_stock_in(doc: &JournaledMovement) -> Result<(), DomainError> {
    validate_type_rules(doc)?;
    validate_journaled_document(&STOCK_IN_KIND, &STOCK_IN_TEMPLATE, doc)
}

/// Encodes a deterministic payload after the type rules and the shared checks.
pub fn encode_stock_in(doc: &JournaledMovement) -> Result<Vec<u8>, DomainError> {
    validate_type_rules(doc)?;
    encode_journaled_payload(&STOCK_IN_KIND, &STOCK_IN_TEMPLATE, doc)
}

/// Decodes a payload and applies [`validate_stock_in`] to the result.
pub fn parse_stock_in(payload_bytes: &[u8]) -> Result<JournaledMovement, DomainError> {
    let doc = parse_journaled_payload(&STOCK_IN_KIND, payload_bytes)?;
    validate_stock_in(&doc)?;
    Ok(doc)
}

/// Registers `stock_in` (journal required, `OfflinePos`, no step-up).
pub fn register_stock_in_type(registry: &mut TypeRegistry) -> Result<(), DomainError> {
    register_journaled_type(registry, &STOCK_IN_KIND)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::UUID_LEN;
    use crate::ext_step_up::{StepUpEvidence, StepUpReasonCode};
    use crate::ids::{ActorId, LocationId};
    use crate::journal_rows::{JournalRow, JournalSide};
    use crate::stock_journal_match::{ACCOUNT_AP_SUPPLIER, ACCOUNT_CASH_VAULT, ACCOUNT_INVENTORY};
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
    const FREIGHT_MINOR: u64 = 1_000;
    const TOTAL_WITH_FREIGHT: i64 = 81_000;
    const CASH_PART: i64 = 30_000;
    const CREDIT_PART: i64 = 50_000;
    const SUPPLIER_REF: &str = "INV-77";
    const SECOND_LINE: usize = 1;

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

    fn cash_rows(total: i64) -> Vec<JournalRow> {
        vec![
            row(0xa1, ACCOUNT_INVENTORY, JournalSide::Debit, total),
            row(0xa2, ACCOUNT_CASH_VAULT, JournalSide::Credit, total),
        ]
    }

    fn cash_doc() -> JournaledMovement {
        JournaledMovement {
            movement: movement(false),
            entries: cash_rows(LINES_TOTAL),
            step_up: None,
        }
    }

    fn credit_doc() -> JournaledMovement {
        JournaledMovement {
            movement: movement(true),
            entries: vec![
                row(0xa1, ACCOUNT_INVENTORY, JournalSide::Debit, LINES_TOTAL),
                row(0xa2, ACCOUNT_CASH_VAULT, JournalSide::Credit, CASH_PART),
                row(0xa3, ACCOUNT_AP_SUPPLIER, JournalSide::Credit, CREDIT_PART),
            ],
            step_up: None,
        }
    }

    fn rejected(doc: &JournaledMovement) -> bool {
        encode_stock_in(doc) == Err(DomainError::InvalidPosPayload)
    }

    #[test]
    fn registers_as_journaled_type_without_step_up() -> Result<(), DomainError> {
        let mut registry = TypeRegistry::new();
        register_stock_in_type(&mut registry)?;
        assert!(!registry.requires_step_up(EVENT_TYPE_STOCK_IN));
        assert_eq!(
            registry.time_policy(EVENT_TYPE_STOCK_IN),
            TimePolicy::OfflinePos
        );
        assert_eq!(
            registry.journal_policy(EVENT_TYPE_STOCK_IN),
            JournalPolicy::Required
        );
        assert_eq!(
            register_stock_in_type(&mut registry),
            Err(DomainError::DuplicateTypeRegistration)
        );
        Ok(())
    }

    #[test]
    fn accepts_cash_purchase_with_freight_and_roundtrips() -> Result<(), DomainError> {
        let plain = cash_doc();
        assert_eq!(parse_stock_in(&encode_stock_in(&plain)?)?, plain);
        let mut with_freight = cash_doc();
        with_freight.movement.freight_minor = FREIGHT_MINOR;
        with_freight.entries = cash_rows(TOTAL_WITH_FREIGHT);
        assert_eq!(
            parse_stock_in(&encode_stock_in(&with_freight)?)?,
            with_freight
        );
        Ok(())
    }

    #[test]
    fn accepts_part_cash_part_credit_purchase_with_supplier() -> Result<(), DomainError> {
        let doc = credit_doc();
        assert_eq!(parse_stock_in(&encode_stock_in(&doc)?)?, doc);
        Ok(())
    }

    #[test]
    fn rejects_outgoing_direction() {
        assert!(encode_stock_in(&cash_doc()).is_ok());
        let mut doc = cash_doc();
        doc.movement.direction = MovementDirection::Out;
        assert!(rejected(&doc));
    }

    #[test]
    fn rejects_adjustment_reason() {
        assert!(encode_stock_in(&cash_doc()).is_ok());
        let mut doc = cash_doc();
        doc.movement.adjustment_reason = "DAMAGED_EXPIRED".to_owned();
        assert!(rejected(&doc));
    }

    #[test]
    fn requires_supplier_when_journal_uses_supplier_payable() {
        assert!(encode_stock_in(&credit_doc()).is_ok());
        let mut doc = credit_doc();
        doc.movement.supplier_id = None;
        doc.movement.supplier_ref = String::new();
        assert!(rejected(&doc));
    }

    #[test]
    fn rejects_free_line_and_step_up() {
        assert!(encode_stock_in(&cash_doc()).is_ok());
        let mut free = cash_doc();
        if let Some(line) = free.movement.lines.get_mut(SECOND_LINE) {
            line.unit_cost_minor = 0;
            line.line_cost_minor = 0;
        }
        free.entries = cash_rows(BERAS_ONLY_TOTAL);
        assert!(rejected(&free));
        let mut with_step_up = cash_doc();
        with_step_up.step_up = Some(StepUpEvidence {
            reason_code: StepUpReasonCode::InitialStock,
            threshold_value: 1,
            observed_value: 2,
        });
        assert!(rejected(&with_step_up));
    }

    #[test]
    fn rejects_journal_that_does_not_match_goods() {
        assert!(encode_stock_in(&cash_doc()).is_ok());
        let mut doc = cash_doc();
        doc.entries = cash_rows(LINES_TOTAL - 1);
        assert!(rejected(&doc));
    }
}
