//! Hexagonal `PaymentGatewayPort` trait, constant-time comparator, and runtime-guarded
//! adapter registry (RFC 12B-4 §1.2, §3.2; errata E-257; ADR-0170).

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::payment_gateway_error::PaymentGatewayError;
use crate::payment_gateway_types::{
    validate_non_empty_text, GatewayCancelIntentRequest, GatewayCancelOutcome,
    GatewayCreateIntentRequest, GatewayCreateIntentResponse, GatewayQueryStatusRequest,
    GatewayStatusReport, GatewayWebhookEvent, GatewayWebhookRequest, ServerRuntimeProfile,
    MAX_PROVIDER_CODE_BYTES,
};

/// Hexagonal port isolating payment gateway vendor dialects outside `atago-core`.
pub trait PaymentGatewayPort: Send + Sync {
    /// Stable ASCII provider identifier (e.g. `"mock_sim"`).
    fn provider_code(&self) -> &'static str;

    /// Returns `true` for test/simulation adapters that must never run in production.
    fn is_simulation_adapter(&self) -> bool;

    /// Creates a new Dynamic QRIS or Virtual Account payment intent.
    fn create_intent(
        &self,
        req: &GatewayCreateIntentRequest,
    ) -> Result<GatewayCreateIntentResponse, PaymentGatewayError>;

    /// Actively polls payment status for an existing `external_ref` (`Active Pull`).
    fn query_status(
        &self,
        req: &GatewayQueryStatusRequest,
    ) -> Result<GatewayStatusReport, PaymentGatewayError>;

    /// Cancels an unpaid `PENDING` intent (`E-252`).
    fn cancel_intent(
        &self,
        req: &GatewayCancelIntentRequest,
    ) -> Result<GatewayCancelOutcome, PaymentGatewayError>;

    /// Verifies cryptographic signature and parses an incoming webhook payload.
    fn verify_and_parse_webhook(
        &self,
        req: &GatewayWebhookRequest<'_>,
    ) -> Result<GatewayWebhookEvent, PaymentGatewayError>;
}

/// Compares two byte slices in constant time via OpenSSL `CRYPTO_memcmp`.
pub fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    if left.is_empty() {
        return true;
    }
    openssl::memcmp::eq(left, right)
}

/// Runtime-profile-guarded registry of `PaymentGatewayPort` adapters.
pub struct GatewayAdapterRegistry {
    profile: ServerRuntimeProfile,
    adapters: BTreeMap<String, Arc<dyn PaymentGatewayPort>>,
}

impl GatewayAdapterRegistry {
    /// Creates an empty adapter registry locked to `profile`.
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

    /// Registers a gateway adapter, rejecting simulation adapters in production fail-closed.
    pub fn register(
        &mut self,
        adapter: Arc<dyn PaymentGatewayPort>,
    ) -> Result<(), PaymentGatewayError> {
        let code = adapter.provider_code();
        validate_non_empty_text(code, MAX_PROVIDER_CODE_BYTES, "provider_code")?;
        if self.profile.is_production() && adapter.is_simulation_adapter() {
            return Err(PaymentGatewayError::MockAdapterForbiddenInProduction);
        }
        if self.adapters.contains_key(code) {
            return Err(PaymentGatewayError::DuplicateProviderRegistration);
        }
        self.adapters.insert(code.to_owned(), adapter);
        Ok(())
    }

    /// Resolves a registered adapter by provider code with a production safety re-check.
    pub fn resolve(
        &self,
        provider_code: &str,
    ) -> Result<Arc<dyn PaymentGatewayPort>, PaymentGatewayError> {
        let adapter = self
            .adapters
            .get(provider_code)
            .ok_or(PaymentGatewayError::UnknownProvider)?;
        if self.profile.is_production() && adapter.is_simulation_adapter() {
            return Err(PaymentGatewayError::MockAdapterForbiddenInProduction);
        }
        Ok(Arc::clone(adapter))
    }

    /// Lists registered provider codes in deterministic ASCII order.
    pub fn registered_providers(&self) -> Vec<&str> {
        self.adapters.keys().map(String::as_str).collect()
    }
}
