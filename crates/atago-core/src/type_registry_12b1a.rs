//! Aggregated type registration for the implemented Fase 12B-1A event contracts.

use crate::catalog_uom_upsert::register_catalog_uom_upsert_type;
use crate::consignment_stock_in::register_consignment_stock_in_type;
use crate::error::DomainError;
use crate::initial_stock::register_initial_stock_type;
use crate::item_bom_upsert::register_item_bom_upsert_type;
use crate::location_upsert::register_location_upsert_type;
use crate::price_book_upsert::register_price_book_upsert_type;
use crate::promo_upsert::register_promo_upsert_type;
use crate::purchase_return::register_purchase_return_type;
use crate::stock_adjustment::register_stock_adjustment_type;
use crate::stock_assembly::register_stock_assembly_type;
use crate::stock_in::register_stock_in_type;
use crate::stock_in_bonus::register_stock_in_bonus_type;
use crate::stock_transfer::register_stock_transfer_type;
use crate::type_registry::TypeRegistry;

/// Registers all event types implemented by Fase 12B-1A without changing their policies.
pub fn register_12b1a_types(registry: &mut TypeRegistry) -> Result<(), DomainError> {
    register_location_upsert_type(registry)?;
    register_catalog_uom_upsert_type(registry)?;
    register_price_book_upsert_type(registry)?;
    register_promo_upsert_type(registry)?;
    register_initial_stock_type(registry)?;
    register_stock_in_type(registry)?;
    register_stock_in_bonus_type(registry)?;
    register_consignment_stock_in_type(registry)?;
    register_stock_transfer_type(registry)?;
    register_stock_adjustment_type(registry)?;
    register_purchase_return_type(registry)?;
    register_item_bom_upsert_type(registry)?;
    register_stock_assembly_type(registry)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::type_registry::{JournalPolicy, TimePolicy};

    #[test]
    fn registers_all_twelve_b_one_a_types_with_contract_policies() -> Result<(), DomainError> {
        let mut registry = TypeRegistry::new();
        register_12b1a_types(&mut registry)?;

        let expectations = [
            (
                "location_upsert",
                true,
                TimePolicy::StrictLww,
                JournalPolicy::Forbidden,
            ),
            (
                "catalog_uom_upsert",
                false,
                TimePolicy::StrictLww,
                JournalPolicy::Forbidden,
            ),
            (
                "price_book_upsert",
                false,
                TimePolicy::StrictLww,
                JournalPolicy::Forbidden,
            ),
            (
                "promo_upsert",
                false,
                TimePolicy::StrictLww,
                JournalPolicy::Forbidden,
            ),
            (
                "initial_stock",
                true,
                TimePolicy::OfflinePos,
                JournalPolicy::Required,
            ),
            (
                "stock_in",
                false,
                TimePolicy::OfflinePos,
                JournalPolicy::Required,
            ),
            (
                "stock_in_bonus",
                false,
                TimePolicy::OfflinePos,
                JournalPolicy::Forbidden,
            ),
            (
                "consignment_stock_in",
                false,
                TimePolicy::OfflinePos,
                JournalPolicy::Forbidden,
            ),
            (
                "stock_transfer",
                true,
                TimePolicy::OfflinePos,
                JournalPolicy::Forbidden,
            ),
            (
                "stock_adjustment",
                true,
                TimePolicy::OfflinePos,
                JournalPolicy::Required,
            ),
            (
                "purchase_return",
                true,
                TimePolicy::OfflinePos,
                JournalPolicy::Required,
            ),
            (
                "item_bom_upsert",
                false,
                TimePolicy::StrictLww,
                JournalPolicy::Forbidden,
            ),
            (
                "stock_assembly",
                false,
                TimePolicy::OfflinePos,
                JournalPolicy::Forbidden,
            ),
        ];
        for (event_type, step_up, time, journal) in expectations {
            assert_eq!(
                registry.requires_step_up(event_type),
                step_up,
                "{event_type}"
            );
            assert_eq!(registry.time_policy(event_type), time, "{event_type}");
            assert_eq!(registry.journal_policy(event_type), journal, "{event_type}");
        }
        assert_eq!(expectations.len(), 13);
        Ok(())
    }
}
