//! admit() check #3, known type (SAD section 5; ADR-0013), and the step-up marker (ADR-0023).
//!
//! A type is known when it is registered and the payload schema is supported for it.
//! The registry is a plain value passed into `admit()`: no global state, no I/O.

use std::collections::{BTreeMap, BTreeSet};

use crate::constants::APPROVE_ACTION;
use crate::decision::RejectCode;
use crate::error::DomainError;
use crate::payload_shape::PayloadView;

/// Whether a type needs a second (approver) signature (SAD 5.2, ADR-0023).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepUpPolicy {
    NotRequired,
    Required,
}

/// Maps an event type name to the schema versions supported for it.
#[derive(Debug, Default)]
pub struct TypeRegistry {
    supported: BTreeMap<String, BTreeSet<u64>>,
    step_up: BTreeSet<String>,
}

impl TypeRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a type without step-up. Same rules as `register_with_policy`.
    pub fn register(
        &mut self,
        event_type: &str,
        schema_versions: &[u64],
    ) -> Result<(), DomainError> {
        self.register_with_policy(event_type, schema_versions, StepUpPolicy::NotRequired)
    }

    /// Registers a type. Never overwrites: a second registration of the same name is an
    /// error and leaves the original untouched. Match is case-sensitive.
    pub fn register_with_policy(
        &mut self,
        event_type: &str,
        schema_versions: &[u64],
        policy: StepUpPolicy,
    ) -> Result<(), DomainError> {
        if event_type.is_empty() {
            return Err(DomainError::EmptyEventType);
        }
        // The required action equals the type name (ADR-0021), so this name would merge
        // the right to issue the event with the right to approve (ADR-0106).
        if event_type == APPROVE_ACTION {
            return Err(DomainError::ReservedEventType);
        }
        if schema_versions.is_empty() {
            return Err(DomainError::EmptySchemaVersions);
        }
        if self.supported.contains_key(event_type) {
            return Err(DomainError::DuplicateTypeRegistration);
        }
        self.supported.insert(
            event_type.to_owned(),
            schema_versions.iter().copied().collect(),
        );
        if policy == StepUpPolicy::Required {
            self.step_up.insert(event_type.to_owned());
        }
        Ok(())
    }

    /// True only for a registered type marked `Required`. An unregistered type is `false`:
    /// its rejection belongs to check #3.
    pub fn requires_step_up(&self, event_type: &str) -> bool {
        self.step_up.contains(event_type)
    }

    fn supports(&self, event_type: &str, schema: u64) -> bool {
        self.supported
            .get(event_type)
            .is_some_and(|versions| versions.contains(&schema))
    }
}

/// admit() check #3. Unregistered type or unsupported schema is UNKNOWN_TYPE (ADR-0013).
pub fn check_known_type(view: &PayloadView<'_>, registry: &TypeRegistry) -> Result<(), RejectCode> {
    if registry.supports(view.event_type, view.schema) {
        Ok(())
    } else {
        Err(RejectCode::UnknownType)
    }
}
