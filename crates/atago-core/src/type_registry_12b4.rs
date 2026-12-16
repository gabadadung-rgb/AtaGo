//! Aggregated type registration for Fase 12B-4 digital payment event types (ADR-0170 R5, E-258).

use crate::digital_payment_common::{
    DIGITAL_PAYMENT_SCHEMA_VERSION, EVENT_TYPE_DIGITAL_PAYMENT_SETTLED,
};
use crate::error::DomainError;
use crate::tender_saga_takeover::register_tender_saga_takeover_type;
use crate::type_registry::{JournalPolicy, StepUpPolicy, TimePolicy, TypeRegistry};

/// Registers `digital_payment_settled` (RFC 12B-4 §4.1) and `tender_saga_takeover` (E-258).
pub fn register_12b4_types(registry: &mut TypeRegistry) -> Result<(), DomainError> {
    registry.register_with_all_policies(
        EVENT_TYPE_DIGITAL_PAYMENT_SETTLED,
        &[DIGITAL_PAYMENT_SCHEMA_VERSION],
        StepUpPolicy::NotRequired,
        TimePolicy::StrictLww,
        JournalPolicy::Required,
    )?;
    register_tender_saga_takeover_type(registry)
}
