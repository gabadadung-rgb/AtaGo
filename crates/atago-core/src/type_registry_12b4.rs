//! Aggregated type registration for Fase 12B-4 digital payment and PPOB event types
//! (ADR-0170 R5, E-258; RFC 12B-4 §4.1, §5.3).

use crate::digital_payment_common::{
    DIGITAL_PAYMENT_SCHEMA_VERSION, EVENT_TYPE_DIGITAL_PAYMENT_SETTLED,
};
use crate::error::DomainError;
use crate::ppob_common::{
    EVENT_TYPE_PPOB_DEPOSIT_TOPUP, EVENT_TYPE_PPOB_REFUND, EVENT_TYPE_PPOB_SALE,
    EVENT_TYPE_PPOB_SETTLED, PPOB_SCHEMA_VERSION,
};
use crate::tender_saga_takeover::register_tender_saga_takeover_type;
use crate::type_registry::{JournalPolicy, StepUpPolicy, TimePolicy, TypeRegistry};

/// Registers client-safe PPOB event types (`ppob_deposit_topup`, `ppob_sale`, `ppob_refund`).
/// Explicitly excludes `ppob_settled` to preserve Zero-HPP isolation on cashier vaults.
pub fn register_12b4_client_ppob_types(registry: &mut TypeRegistry) -> Result<(), DomainError> {
    registry.register_with_all_policies(
        EVENT_TYPE_PPOB_DEPOSIT_TOPUP,
        &[PPOB_SCHEMA_VERSION],
        StepUpPolicy::Required,
        TimePolicy::StrictLww,
        JournalPolicy::Required,
    )?;
    registry.register_with_all_policies(
        EVENT_TYPE_PPOB_SALE,
        &[PPOB_SCHEMA_VERSION],
        StepUpPolicy::NotRequired,
        TimePolicy::StrictLww,
        JournalPolicy::Required,
    )?;
    registry.register_with_all_policies(
        EVENT_TYPE_PPOB_REFUND,
        &[PPOB_SCHEMA_VERSION],
        StepUpPolicy::Required,
        TimePolicy::StrictLww,
        JournalPolicy::Required,
    )
}

/// Registers all 4 PPOB event types (including server-only `ppob_settled`) for `atago-admit`.
pub fn register_12b4_ppob_types(registry: &mut TypeRegistry) -> Result<(), DomainError> {
    register_12b4_client_ppob_types(registry)?;
    registry.register_with_all_policies(
        EVENT_TYPE_PPOB_SETTLED,
        &[PPOB_SCHEMA_VERSION],
        StepUpPolicy::NotRequired,
        TimePolicy::StrictLww,
        JournalPolicy::Required,
    )
}

/// Registers `digital_payment_settled` (RFC 12B-4 §4.1), `tender_saga_takeover` (E-258),
/// and all 4 PPOB Non-Custodial event types (RFC 12B-4 §5.3).
pub fn register_12b4_types(registry: &mut TypeRegistry) -> Result<(), DomainError> {
    registry.register_with_all_policies(
        EVENT_TYPE_DIGITAL_PAYMENT_SETTLED,
        &[DIGITAL_PAYMENT_SCHEMA_VERSION],
        StepUpPolicy::NotRequired,
        TimePolicy::StrictLww,
        JournalPolicy::Required,
    )?;
    register_tender_saga_takeover_type(registry)?;
    register_12b4_ppob_types(registry)
}
