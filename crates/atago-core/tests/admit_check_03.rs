//! admit() check #3, known type (SAD section 5; ADR-0013).
//! A type is known when it is registered AND the payload schema is supported for it.
//! Every rejection is paired with an accepted control, so an always-reject or
//! always-accept stub fails.

use atago_core::decision::RejectCode;
use atago_core::error::DomainError;
use atago_core::ids::ActorId;
use atago_core::payload_shape::PayloadView;
use atago_core::type_registry::{check_known_type, TypeRegistry};

fn view(event_type: &'static str, schema: u64) -> PayloadView<'static> {
    PayloadView {
        schema,
        event_type,
        actor_id: ActorId::from_bytes([0x11; 16]),
    }
}

fn registry_with_sale_v1() -> Result<TypeRegistry, DomainError> {
    let mut registry = TypeRegistry::new();
    registry.register("sale", &[1])?;
    Ok(registry)
}

#[test]
fn registered_type_with_supported_schema_passes() -> Result<(), DomainError> {
    let registry = registry_with_sale_v1()?;
    assert_eq!(check_known_type(&view("sale", 1), &registry), Ok(()));
    Ok(())
}

#[test]
fn every_listed_schema_version_is_supported() -> Result<(), DomainError> {
    let mut registry = TypeRegistry::new();
    registry.register("sale", &[1, 3])?;
    assert_eq!(check_known_type(&view("sale", 1), &registry), Ok(()));
    assert_eq!(check_known_type(&view("sale", 3), &registry), Ok(()));
    assert_eq!(
        check_known_type(&view("sale", 2), &registry),
        Err(RejectCode::UnknownType)
    );
    Ok(())
}

#[test]
fn unregistered_type_is_unknown() -> Result<(), DomainError> {
    let registry = registry_with_sale_v1()?;
    assert_eq!(
        check_known_type(&view("refund", 1), &registry),
        Err(RejectCode::UnknownType)
    );
    Ok(())
}

#[test]
fn empty_type_is_unknown() -> Result<(), DomainError> {
    let registry = registry_with_sale_v1()?;
    assert_eq!(
        check_known_type(&view("", 1), &registry),
        Err(RejectCode::UnknownType)
    );
    Ok(())
}

#[test]
fn unsupported_schema_is_unknown_type() -> Result<(), DomainError> {
    let registry = registry_with_sale_v1()?;
    for schema in [2, u64::MAX] {
        assert_eq!(
            check_known_type(&view("sale", schema), &registry),
            Err(RejectCode::UnknownType),
            "schema {schema}"
        );
    }
    Ok(())
}

#[test]
fn type_match_is_case_sensitive() -> Result<(), DomainError> {
    let registry = registry_with_sale_v1()?;
    for name in ["Sale", "SALE", "sale "] {
        assert_eq!(
            check_known_type(&view(name, 1), &registry),
            Err(RejectCode::UnknownType),
            "{name:?}"
        );
    }
    Ok(())
}

#[test]
fn empty_registry_rejects_everything() {
    let registry = TypeRegistry::new();
    assert_eq!(
        check_known_type(&view("sale", 1), &registry),
        Err(RejectCode::UnknownType)
    );
}

#[test]
fn schema_versions_belong_to_their_own_type() -> Result<(), DomainError> {
    let mut registry = TypeRegistry::new();
    registry.register("sale", &[1])?;
    registry.register("adjustment", &[2])?;
    assert_eq!(check_known_type(&view("adjustment", 2), &registry), Ok(()));
    assert_eq!(
        check_known_type(&view("adjustment", 1), &registry),
        Err(RejectCode::UnknownType)
    );
    assert_eq!(
        check_known_type(&view("sale", 2), &registry),
        Err(RejectCode::UnknownType)
    );
    Ok(())
}

#[test]
fn duplicate_registration_is_an_error_and_keeps_the_original() -> Result<(), DomainError> {
    let mut registry = registry_with_sale_v1()?;
    assert_eq!(
        registry.register("sale", &[2]),
        Err(DomainError::DuplicateTypeRegistration)
    );
    assert_eq!(check_known_type(&view("sale", 1), &registry), Ok(()));
    assert_eq!(
        check_known_type(&view("sale", 2), &registry),
        Err(RejectCode::UnknownType)
    );
    Ok(())
}

#[test]
fn empty_schema_list_is_an_error_and_registers_nothing() {
    let mut registry = TypeRegistry::new();
    assert_eq!(
        registry.register("sale", &[]),
        Err(DomainError::EmptySchemaVersions)
    );
    assert_eq!(
        check_known_type(&view("sale", 1), &registry),
        Err(RejectCode::UnknownType)
    );
}

#[test]
fn empty_event_type_cannot_be_registered() {
    let mut registry = TypeRegistry::new();
    assert_eq!(
        registry.register("", &[1]),
        Err(DomainError::EmptyEventType)
    );
    assert_eq!(
        check_known_type(&view("", 1), &registry),
        Err(RejectCode::UnknownType)
    );
}
