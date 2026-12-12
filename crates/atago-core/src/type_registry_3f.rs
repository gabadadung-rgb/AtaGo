//! Aggregated type registration for Fase 12B-3F customer credit, deposits, and AR/AP types.
//!
//! Irisan 3F-alpha registers `customer_credit_policy_upsert` and `customer_deposit_in`.
//! Irisan 3F-beta extends this function with `debt_settlement`, `ap_settlement`,
//! and `ar_ap_adjustment`.

use crate::customer_credit_policy_upsert::register_customer_credit_policy_upsert_type;
use crate::customer_deposit_in::register_customer_deposit_in_type;
use crate::error::DomainError;
use crate::type_registry::TypeRegistry;

/// Registers the Fase 12B-3F event types implemented in `atago-core`.
pub fn register_3f_types(registry: &mut TypeRegistry) -> Result<(), DomainError> {
    register_customer_credit_policy_upsert_type(registry)?;
    register_customer_deposit_in_type(registry)
}
