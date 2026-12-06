//! Supplier bonus receipt contract (`stock_in_bonus`, RFC 12B-0 v5, chapters 9 and 10.3).
//!
//! `OfflinePos`, `JournalPolicy::Forbidden`, `StepUpPolicy::NotRequired`. Every line has zero cost,
//! which lowers the moving-average cost (HPP MAC). `atago_core::admit()` is not touched.

use crate::error::DomainError;
use crate::stock_movement_common::{
    encode_movement, parse_movement, register_free_receipt, validate_free_receipt,
    StockMovementSpec,
};
use crate::type_registry::TypeRegistry;

/// Event type for supplier bonus receipts.
pub const EVENT_TYPE_STOCK_IN_BONUS: &str = "stock_in_bonus";

/// Registers `"stock_in_bonus"` in [`TypeRegistry`].
pub fn register_stock_in_bonus_type(registry: &mut TypeRegistry) -> Result<(), DomainError> {
    register_free_receipt(registry, EVENT_TYPE_STOCK_IN_BONUS)
}

/// Encodes a deterministic CBOR payload for `"stock_in_bonus"`.
pub fn encode_stock_in_bonus_payload(spec: &StockMovementSpec) -> Result<Vec<u8>, DomainError> {
    validate_free_receipt(spec)?;
    encode_movement(EVENT_TYPE_STOCK_IN_BONUS, spec)
}

/// Decodes and validates a `"stock_in_bonus"` CBOR payload.
pub fn parse_stock_in_bonus_payload(
    payload_bytes: &[u8],
) -> Result<StockMovementSpec, DomainError> {
    let spec = parse_movement(EVENT_TYPE_STOCK_IN_BONUS, payload_bytes)?;
    validate_free_receipt(&spec)?;
    Ok(spec)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stock_movement_common::fixtures::{
        assert_parser_rejects_foreign_keys, free_movement,
    };
    use crate::stock_movement_common::MovementDirection;
    use crate::type_registry::{JournalPolicy, TimePolicy};

    #[test]
    fn registers_without_journal_or_step_up() -> Result<(), DomainError> {
        let mut registry = TypeRegistry::new();
        register_stock_in_bonus_type(&mut registry)?;
        assert!(!registry.requires_step_up(EVENT_TYPE_STOCK_IN_BONUS));
        assert_eq!(
            registry.time_policy(EVENT_TYPE_STOCK_IN_BONUS),
            TimePolicy::OfflinePos
        );
        assert_eq!(
            registry.journal_policy(EVENT_TYPE_STOCK_IN_BONUS),
            JournalPolicy::Forbidden
        );
        Ok(())
    }

    #[test]
    fn roundtrip_with_and_without_supplier() -> Result<(), DomainError> {
        let spec = free_movement();
        let encoded = encode_stock_in_bonus_payload(&spec)?;
        assert_eq!(parse_stock_in_bonus_payload(&encoded)?, spec);

        let mut anonymous = free_movement();
        anonymous.supplier_id = None;
        anonymous.supplier_ref.clear();
        let encoded_anonymous = encode_stock_in_bonus_payload(&anonymous)?;
        assert_eq!(parse_stock_in_bonus_payload(&encoded_anonymous)?, anonymous);
        Ok(())
    }

    #[test]
    fn encoder_rejects_paid_outgoing_or_freight_bonus() {
        let reject = |mutate: fn(&mut StockMovementSpec)| {
            let mut spec = free_movement();
            mutate(&mut spec);
            encode_stock_in_bonus_payload(&spec) == Err(DomainError::InvalidPosPayload)
        };
        assert!(reject(|s| s.direction = MovementDirection::Out));
        assert!(reject(|s| s.freight_minor = 1));
        assert!(reject(
            |s| s.adjustment_reason = "DAMAGED_EXPIRED".to_owned()
        ));
        assert!(reject(|s| {
            if let Some(line) = s.lines.first_mut() {
                line.unit_cost_minor = 100;
            }
        }));
    }

    #[test]
    fn parser_revalidates_wire_valid_but_paid_bonus() -> Result<(), DomainError> {
        let mut paid = free_movement();
        if let Some(line) = paid.lines.first_mut() {
            line.unit_cost_minor = 100;
            line.line_cost_minor = 500;
        }
        let bytes = encode_movement(EVENT_TYPE_STOCK_IN_BONUS, &paid)?;
        assert_eq!(
            parse_stock_in_bonus_payload(&bytes),
            Err(DomainError::InvalidPosPayload)
        );
        Ok(())
    }

    #[test]
    fn rejects_unexpected_step_up_and_pii_extra_keys() -> Result<(), DomainError> {
        let valid = encode_stock_in_bonus_payload(&free_movement())?;
        assert_parser_rejects_foreign_keys(
            EVENT_TYPE_STOCK_IN_BONUS,
            &valid,
            parse_stock_in_bonus_payload,
        )
    }
}
