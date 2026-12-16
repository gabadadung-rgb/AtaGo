//! Hexagonal `PpobBillerPort` trait and runtime-profile-guarded `PpobBillerRegistry`
//! (RFC 12B-4 §5.2; errata E-257, E-267; ADR-0170 §15).

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::payment_gateway_types::{GatewayWebhookRequest, ServerRuntimeProfile};
use crate::ppob_biller_error::PpobBillerError;
use crate::ppob_biller_types::{
    validate_provider_code, PpobExecuteRequest, PpobExecuteResponse, PpobInquiryRequest,
    PpobInquiryResponse, PpobQueryStatusRequest, PpobStatusReport, PpobWebhookEvent,
};

/// Hexagonal port isolating PPOB biller vendor dialects outside `atago-core`.
pub trait PpobBillerPort: Send + Sync {
    /// Stable lowercase ASCII provider identifier (e.g. `"mock_ppob"`).
    fn provider_code(&self) -> &'static str;

    /// Returns `true` for test/simulation adapters that must never run in production.
    fn is_simulation_adapter(&self) -> bool;

    /// Queries a POSTPAID bill amount and biller cost quote without charging deposit.
    fn inquiry(&self, req: &PpobInquiryRequest) -> Result<PpobInquiryResponse, PpobBillerError>;

    /// Executes a PREPAID or POSTPAID PPOB order against the tenant's own biller deposit.
    fn execute(&self, req: &PpobExecuteRequest) -> Result<PpobExecuteResponse, PpobBillerError>;

    /// Actively polls biller fulfillment status for an existing `external_ref` (`Active Pull`).
    fn query_status(
        &self,
        req: &PpobQueryStatusRequest,
    ) -> Result<PpobStatusReport, PpobBillerError>;

    /// Verifies cryptographic signature and parses an incoming PPOB webhook payload.
    fn verify_and_parse_webhook(
        &self,
        req: &GatewayWebhookRequest<'_>,
    ) -> Result<PpobWebhookEvent, PpobBillerError>;
}

/// Runtime-profile-guarded registry of `PpobBillerPort` adapters.
pub struct PpobBillerRegistry {
    profile: ServerRuntimeProfile,
    adapters: BTreeMap<String, Arc<dyn PpobBillerPort>>,
}

impl PpobBillerRegistry {
    /// Creates an empty PPOB adapter registry locked to `profile`.
    pub fn new(profile: ServerRuntimeProfile) -> Self {
        Self {
            profile,
            adapters: BTreeMap::new(),
        }
    }

    /// Returns the runtime profile enforced by this registry.
    pub const fn profile(&self) -> ServerRuntimeProfile {
        self.profile
    }

    /// Registers a PPOB biller adapter, rejecting simulation adapters in production fail-closed.
    pub fn register(&mut self, adapter: Arc<dyn PpobBillerPort>) -> Result<(), PpobBillerError> {
        let code = adapter.provider_code();
        validate_provider_code(code)?;
        if self.profile.is_production() && adapter.is_simulation_adapter() {
            return Err(PpobBillerError::MockAdapterForbiddenInProduction);
        }
        if self.adapters.contains_key(code) {
            return Err(PpobBillerError::DuplicateProviderRegistration);
        }
        self.adapters.insert(code.to_owned(), adapter);
        Ok(())
    }

    /// Resolves a registered PPOB adapter by provider code with a production safety re-check.
    pub fn resolve(&self, provider_code: &str) -> Result<Arc<dyn PpobBillerPort>, PpobBillerError> {
        let adapter = self
            .adapters
            .get(provider_code)
            .ok_or(PpobBillerError::UnknownProvider)?;
        if self.profile.is_production() && adapter.is_simulation_adapter() {
            return Err(PpobBillerError::MockAdapterForbiddenInProduction);
        }
        Ok(Arc::clone(adapter))
    }

    /// Lists registered PPOB provider codes in deterministic ASCII order.
    pub fn registered_providers(&self) -> Vec<&str> {
        self.adapters.keys().map(String::as_str).collect()
    }
}
