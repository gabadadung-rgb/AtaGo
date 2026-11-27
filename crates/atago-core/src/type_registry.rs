//! admit() check #3, known type (SAD section 5; ADR-0013), step-up marker (ADR-0023),
//! and per-type offline time policy (ADR-0111).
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

/// How past event timestamps are evaluated against `clock_now` (SAD section 3, ADR-0111).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TimePolicy {
    /// Catalog/price LWW events keep the strict 15-minute past normal limit.
    StrictLww,
    /// Operational POS events use the tenant's `OfflinePolicy` window.
    #[default]
    OfflinePos,
}

/// Maps an event type name to the schema versions and policies supported for it.
#[derive(Debug, Default)]
pub struct TypeRegistry {
    supported: BTreeMap<String, BTreeSet<u64>>,
    step_up: BTreeSet<String>,
    time_policies: BTreeMap<String, TimePolicy>,
}

impl TypeRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a type without step-up and with `TimePolicy::OfflinePos`.
    pub fn register(
        &mut self,
        event_type: &str,
        schema_versions: &[u64],
    ) -> Result<(), DomainError> {
        self.register_with_policies(
            event_type,
            schema_versions,
            StepUpPolicy::NotRequired,
            TimePolicy::OfflinePos,
        )
    }

    /// Registers a type with step-up policy and default `TimePolicy::OfflinePos`.
    pub fn register_with_policy(
        &mut self,
        event_type: &str,
        schema_versions: &[u64],
        policy: StepUpPolicy,
    ) -> Result<(), DomainError> {
        self.register_with_policies(event_type, schema_versions, policy, TimePolicy::OfflinePos)
    }

    /// Registers a type with explicit step-up and time policies. Never overwrites.
    pub fn register_with_policies(
        &mut self,
        event_type: &str,
        schema_versions: &[u64],
        step_up: StepUpPolicy,
        time_policy: TimePolicy,
    ) -> Result<(), DomainError> {
        if event_type.is_empty() {
            return Err(DomainError::EmptyEventType);
        }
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
        if step_up == StepUpPolicy::Required {
            self.step_up.insert(event_type.to_owned());
        }
        self.time_policies
            .insert(event_type.to_owned(), time_policy);
        Ok(())
    }

    /// True only for a registered type marked `Required`.
    pub fn requires_step_up(&self, event_type: &str) -> bool {
        self.step_up.contains(event_type)
    }

    /// Returns the time policy for a registered type, defaulting to `OfflinePos`.
    pub fn time_policy(&self, event_type: &str) -> TimePolicy {
        self.time_policies
            .get(event_type)
            .copied()
            .unwrap_or(TimePolicy::OfflinePos)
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
