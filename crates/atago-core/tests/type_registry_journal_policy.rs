//! Journal policy of the type registry (ADR-0119 item 2, ADR-0120 item 1).
//!
//! Pure tests: the registry is a plain value, no SQL and no clock. Only the registry changes
//! in this step, so `admit()` and its corpus fingerprints are untouched.

use atago_core::error::DomainError;
use atago_core::type_registry::{JournalPolicy, StepUpPolicy, TimePolicy, TypeRegistry};

const SCHEMA_V1: [u64; 1] = [1];

fn forbidden_price_change(registry: &mut TypeRegistry) -> Result<(), DomainError> {
    registry.register_with_all_policies(
        "price_change",
        &SCHEMA_V1,
        StepUpPolicy::NotRequired,
        TimePolicy::StrictLww,
        JournalPolicy::Forbidden,
    )
}

#[test]
fn journal_policy_default_is_required() {
    assert_eq!(JournalPolicy::default(), JournalPolicy::Required);
}

#[test]
fn register_defaults_to_required() {
    let mut registry = TypeRegistry::new();
    assert!(registry.register("sale", &SCHEMA_V1).is_ok());
    assert_eq!(registry.journal_policy("sale"), JournalPolicy::Required);
}

#[test]
fn register_with_policy_defaults_to_required() {
    let mut registry = TypeRegistry::new();
    assert!(registry
        .register_with_policy("sale", &SCHEMA_V1, StepUpPolicy::Required)
        .is_ok());
    assert_eq!(registry.journal_policy("sale"), JournalPolicy::Required);
}

#[test]
fn register_with_policies_defaults_to_required() {
    let mut registry = TypeRegistry::new();
    assert!(registry
        .register_with_policies(
            "price_change",
            &SCHEMA_V1,
            StepUpPolicy::NotRequired,
            TimePolicy::StrictLww,
        )
        .is_ok());
    assert_eq!(
        registry.journal_policy("price_change"),
        JournalPolicy::Required
    );
}

#[test]
fn explicit_forbidden_is_stored_and_other_policies_are_kept() {
    let mut registry = TypeRegistry::new();
    assert!(registry
        .register_with_all_policies(
            "price_change",
            &SCHEMA_V1,
            StepUpPolicy::Required,
            TimePolicy::StrictLww,
            JournalPolicy::Forbidden,
        )
        .is_ok());
    assert_eq!(
        registry.journal_policy("price_change"),
        JournalPolicy::Forbidden
    );
    assert!(registry.requires_step_up("price_change"));
    assert_eq!(registry.time_policy("price_change"), TimePolicy::StrictLww);
}

#[test]
fn explicit_required_is_stored() {
    let mut registry = TypeRegistry::new();
    assert!(registry
        .register_with_all_policies(
            "sale",
            &SCHEMA_V1,
            StepUpPolicy::NotRequired,
            TimePolicy::OfflinePos,
            JournalPolicy::Required,
        )
        .is_ok());
    assert_eq!(registry.journal_policy("sale"), JournalPolicy::Required);
}

#[test]
fn unregistered_type_is_required() {
    let mut registry = TypeRegistry::new();
    assert!(forbidden_price_change(&mut registry).is_ok());
    assert_eq!(registry.journal_policy("unknown"), JournalPolicy::Required);
    assert_eq!(registry.journal_policy(""), JournalPolicy::Required);
}

#[test]
fn journal_policy_lookup_is_case_sensitive() {
    let mut registry = TypeRegistry::new();
    assert!(forbidden_price_change(&mut registry).is_ok());
    assert_eq!(
        registry.journal_policy("Price_Change"),
        JournalPolicy::Required
    );
}

#[test]
fn duplicate_registration_keeps_the_first_journal_policy() {
    let mut registry = TypeRegistry::new();
    assert!(forbidden_price_change(&mut registry).is_ok());
    let second = registry.register_with_all_policies(
        "price_change",
        &SCHEMA_V1,
        StepUpPolicy::NotRequired,
        TimePolicy::StrictLww,
        JournalPolicy::Required,
    );
    assert!(matches!(
        second,
        Err(DomainError::DuplicateTypeRegistration)
    ));
    assert_eq!(
        registry.journal_policy("price_change"),
        JournalPolicy::Forbidden
    );
}

#[test]
fn failed_registrations_leave_no_journal_policy() {
    let mut registry = TypeRegistry::new();
    let empty_name = registry.register_with_all_policies(
        "",
        &SCHEMA_V1,
        StepUpPolicy::NotRequired,
        TimePolicy::OfflinePos,
        JournalPolicy::Forbidden,
    );
    assert!(matches!(empty_name, Err(DomainError::EmptyEventType)));

    let reserved = registry.register_with_all_policies(
        "approve",
        &SCHEMA_V1,
        StepUpPolicy::NotRequired,
        TimePolicy::OfflinePos,
        JournalPolicy::Forbidden,
    );
    assert!(matches!(reserved, Err(DomainError::ReservedEventType)));

    let no_schema = registry.register_with_all_policies(
        "catalog_item",
        &[],
        StepUpPolicy::NotRequired,
        TimePolicy::StrictLww,
        JournalPolicy::Forbidden,
    );
    assert!(matches!(no_schema, Err(DomainError::EmptySchemaVersions)));

    assert_eq!(registry.journal_policy("approve"), JournalPolicy::Required);
    assert_eq!(
        registry.journal_policy("catalog_item"),
        JournalPolicy::Required
    );
}
