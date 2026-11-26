//! The type name `approve` is reserved for the approver capability (ADR-0106).

use atago_core::decision::RejectCode;
use atago_core::error::DomainError;
use atago_core::ids::ActorId;
use atago_core::payload_shape::PayloadView;
use atago_core::type_registry::{check_known_type, StepUpPolicy, TypeRegistry};

const SCHEMAS: &[u64] = &[1];
const RESERVED: Result<(), DomainError> = Err(DomainError::ReservedEventType);

#[test]
fn the_name_approve_is_refused() {
    let mut registry = TypeRegistry::new();
    assert_eq!(registry.register("approve", SCHEMAS), RESERVED);
}

#[test]
fn a_refused_approve_leaves_nothing_behind() {
    let mut registry = TypeRegistry::new();
    let first = registry.register_with_policy("approve", SCHEMAS, StepUpPolicy::Required);
    assert_eq!(first, RESERVED);
    assert!(!registry.requires_step_up("approve"));
    // A stored first attempt would turn this into DuplicateTypeRegistration.
    let second = registry.register_with_policy("approve", SCHEMAS, StepUpPolicy::Required);
    assert_eq!(second, RESERVED);
}

#[test]
fn approve_with_empty_schemas_is_refused_as_reserved() {
    let mut registry = TypeRegistry::new();
    assert_eq!(registry.register("approve", &[]), RESERVED);
}

#[test]
fn lookalike_names_are_accepted() {
    let mut registry = TypeRegistry::new();
    for name in [
        "Approve",
        "APPROVE",
        "approve ",
        " approve",
        "sale.approve",
        "approve.sale",
    ] {
        assert!(registry.register(name, SCHEMAS).is_ok(), "name {name:?}");
    }
}

#[test]
fn an_event_typed_approve_is_an_unknown_type_at_check_3() {
    let mut registry = TypeRegistry::new();
    assert_eq!(registry.register("approve", SCHEMAS), RESERVED);
    let view = PayloadView {
        schema: 1,
        event_type: "approve",
        actor_id: ActorId::from_bytes([0u8; 16]),
    };
    assert_eq!(
        check_known_type(&view, &registry),
        Err(RejectCode::UnknownType)
    );
}
