//! Aggregated type registration for all three Fase 12B-3H returnable-container event types:
//! `container_loan_return`, `container_deposit_refund`, and `supplier_container_exchange`.

use crate::container_deposit_refund::register_container_deposit_refund_type;
use crate::container_loan_return::register_container_loan_return_type;
use crate::error::DomainError;
use crate::supplier_container_exchange::register_supplier_container_exchange_type;
use crate::type_registry::TypeRegistry;

/// Registers all three Fase 12B-3H event types implemented in `atago-core`.
pub fn register_3h_types(registry: &mut TypeRegistry) -> Result<(), DomainError> {
    register_container_loan_return_type(registry)?;
    register_container_deposit_refund_type(registry)?;
    register_supplier_container_exchange_type(registry)
}
