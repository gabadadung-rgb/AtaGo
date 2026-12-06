//! Consignment (titip jual) receipt contract (`consignment_stock_in`, RFC 12B-0 v5, chapters 9, 10.3).
//!
//! `OfflinePos`, `JournalPolicy::Forbidden`, `StepUpPolicy::NotRequired`. No money is recorded when
//! consigned goods arrive, so every cost is zero. `atago_core::admit()` is not touched.

use crate::error::DomainError;
use crate::stock_movement_common::{
    encode_movement, parse_movement, register_free_receipt, validate_free_receipt,
    StockMovementSpec,
};
use crate::type_registry::TypeRegistry;

/// Event type for consignment receipts.
pub const EVENT_TYPE_CONSIGNMENT_STOCK_IN: &str = "consignment_stock_in";

/// Registers `"consignment_stock_in"` in [`TypeRegistry`].
pub fn register_consignment_stock_in_type(registry: &mut TypeRegistry) -> Result<(), DomainError> {
    register_free_receipt(registry, EVENT_TYPE_CONSIGNMENT_STOCK_IN)
}

/// Encodes a deterministic CBOR payload for `"consignment_stock_in"`.
pub fn encode_consignment_stock_in_payload(
    spec: &StockMovementSpec,
) -> Result<Vec<u8>, DomainError> {
    validate_free_receipt(spec)?;
    encode_movement(EVENT_TYPE_CONSIGNMENT_STOCK_IN, spec)
}

/// Decodes and validates a `"consignment_stock_in"` CBOR payload.
pub fn parse_consignment_stock_in_payload(
    payload_bytes: &[u8],
) -> Result<StockMovementSpec, DomainError> {
    let spec = parse_movement(EVENT_TYPE_CONSIGNMENT_STOCK_IN, payload_bytes)?;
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
        register_consignment_stock_in_type(&mut registry)?;
        assert!(!registry.requires_step_up(EVENT_TYPE_CONSIGNMENT_STOCK_IN));
        assert_eq!(
            registry.time_policy(EVENT_TYPE_CONSIGNMENT_STOCK_IN),
            TimePolicy::OfflinePos
        );
        assert_eq!(
            registry.journal_policy(EVENT_TYPE_CONSIGNMENT_STOCK_IN),
            JournalPolicy::Forbidden
        );
        Ok(())
    }

    #[test]
    fn roundtrip_consignment_receipt() -> Result<(), DomainError> {
        let spec = free_movement();
        let encoded = encode_consignment_stock_in_payload(&spec)?;
        assert_eq!(parse_consignment_stock_in_payload(&encoded)?, spec);
        Ok(())
    }

    #[test]
    fn rejects_priced_outgoing_or_freight_consignment() -> Result<(), DomainError> {
        let reject = |mutate: fn(&mut StockMovementSpec)| {
            let mut spec = free_movement();
            mutate(&mut spec);
            encode_consignment_stock_in_payload(&spec) == Err(DomainError::InvalidPosPayload)
        };
        assert!(reject(|s| s.direction = MovementDirection::Out));
        assert!(reject(|s| s.freight_minor = 1));
        assert!(reject(|s| {
            if let Some(line) = s.lines.first_mut() {
                line.line_cost_minor = 1;
            }
        }));

        let mut priced = free_movement();
        if let Some(line) = priced.lines.first_mut() {
            line.unit_cost_minor = 100;
        }
        let bytes = encode_movement(EVENT_TYPE_CONSIGNMENT_STOCK_IN, &priced)?;
        assert_eq!(
            parse_consignment_stock_in_payload(&bytes),
            Err(DomainError::InvalidPosPayload)
        );
        Ok(())
    }

    #[test]
    fn rejects_unexpected_step_up_and_pii_extra_keys() -> Result<(), DomainError> {
        let valid = encode_consignment_stock_in_payload(&free_movement())?;
        assert_parser_rejects_foreign_keys(
            EVENT_TYPE_CONSIGNMENT_STOCK_IN,
            &valid,
            parse_consignment_stock_in_payload,
        )
    }
}
