//! Aggregated type registration for all five Fase 12B-3F event types:
//! `customer_credit_policy_upsert`, `customer_deposit_in`, `debt_settlement`,
//! `ap_settlement`, and `ar_ap_adjustment`.

use crate::ap_settlement::register_ap_settlement_type;
use crate::ar_ap_adjustment::register_ar_ap_adjustment_type;
use crate::customer_credit_policy_upsert::register_customer_credit_policy_upsert_type;
use crate::customer_deposit_in::register_customer_deposit_in_type;
use crate::debt_settlement::register_debt_settlement_type;
use crate::error::DomainError;
use crate::type_registry::TypeRegistry;

/// Registers all five Fase 12B-3F event types implemented in `atago-core`.
pub fn register_3f_types(registry: &mut TypeRegistry) -> Result<(), DomainError> {
    register_customer_credit_policy_upsert_type(registry)?;
    register_customer_deposit_in_type(registry)?;
    register_debt_settlement_type(registry)?;
    register_ap_settlement_type(registry)?;
    register_ar_ap_adjustment_type(registry)
}
