//! Hexagonal `HeavyBrainServerPort` trait and runtime-profile-guarded `HeavyBrainAdapterRegistry`
//! (ADR-0173, mirrors `PaymentGatewayPort` / `PpobBillerPort` fail-closed Production guard).

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::heavy_brain_error::HeavyBrainError;
use crate::heavy_brain_types::{
    validate_ai_provider_code, HeavyBrainExtractCall, HeavyBrainExtractOutput,
};
use crate::payment_gateway_types::ServerRuntimeProfile;

/// Hexagonal server-side port isolating external Cloud VLM providers outside `atago-core`.
pub trait HeavyBrainServerPort: Send + Sync {
    /// Stable lowercase ASCII provider identifier (e.g. `"mock_sim_vlm"`).
    fn provider_code(&self) -> &'static str;

    /// Returns `true` for simulation adapters that are strictly forbidden in production.
    fn is_simulation_adapter(&self) -> bool;

    /// Extracts raw receipt line fields `{item_text, qty_text, uom_text, price_text}` only.
    /// Zero catalog/HPP context is ever supplied or returned.
    fn extract_lines(
        &self,
        call: &HeavyBrainExtractCall<'_>,
    ) -> Result<HeavyBrainExtractOutput, HeavyBrainError>;
}

/// Runtime-profile-guarded registry of `HeavyBrainServerPort` adapters.
pub struct HeavyBrainAdapterRegistry {
    profile: ServerRuntimeProfile,
    adapters: BTreeMap<String, Arc<dyn HeavyBrainServerPort>>,
}

impl HeavyBrainAdapterRegistry {
    /// Creates an empty adapter registry locked to `profile`.
    pub fn new(profile: ServerRuntimeProfile) -> Self {
        Self {
            profile,
            adapters: BTreeMap::new(),
        }
    }

    pub const fn profile(&self) -> ServerRuntimeProfile {
        self.profile
    }

    /// Registers a Cloud VLM adapter, rejecting simulation adapters fail-closed in production.
    pub fn register(
        &mut self,
        adapter: Arc<dyn HeavyBrainServerPort>,
    ) -> Result<(), HeavyBrainError> {
        let code = adapter.provider_code();
        validate_ai_provider_code(code)?;
        if self.profile.is_production() && adapter.is_simulation_adapter() {
            return Err(HeavyBrainError::MockAdapterForbiddenInProduction);
        }
        if self.adapters.contains_key(code) {
            return Err(HeavyBrainError::DuplicateProviderRegistration);
        }
        self.adapters.insert(code.to_owned(), adapter);
        Ok(())
    }

    /// Resolves a registered Cloud VLM adapter by code with a production safety re-check.
    pub fn resolve(
        &self,
        provider_code: &str,
    ) -> Result<Arc<dyn HeavyBrainServerPort>, HeavyBrainError> {
        let adapter = self
            .adapters
            .get(provider_code)
            .ok_or(HeavyBrainError::UnknownProvider)?;
        if self.profile.is_production() && adapter.is_simulation_adapter() {
            return Err(HeavyBrainError::MockAdapterForbiddenInProduction);
        }
        Ok(Arc::clone(adapter))
    }

    /// Lists registered provider codes in deterministic ASCII order.
    pub fn registered_providers(&self) -> Vec<&str> {
        self.adapters.keys().map(String::as_str).collect()
    }
}
