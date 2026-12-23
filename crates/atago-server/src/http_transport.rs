//! Thin Axum HTTP transport for Jalur A (SAD 2, 3, 7.1, 13; ADR-0113).
//!
//! No `admit()` rules and no ledger writes live here. Every authenticated request delegates
//! to `VerifiedApiTx` (`atago_api_user`, `role_name = 'API'`).

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use atago_core::constants::UUID_LEN;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::header::{
    AUTHORIZATION, CONTENT_ENCODING, CONTENT_TYPE, STRICT_TRANSPORT_SECURITY,
};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{from_fn_with_state, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;

use crate::api_error::ServerError;
use crate::digital_payment_http::{
    handle_dp_intent_cancel, handle_dp_intent_create, handle_dp_intent_status,
    handle_dp_profile_upsert, handle_dp_settler_configure, handle_dp_webhook,
};
use crate::enrollment_db::EnrollmentStore;
use crate::enrollment_http::{
    handle_enrollment_claim, handle_enrollment_claim_status, handle_enrollment_join_code_create,
    handle_enrollment_join_code_revoke, handle_enrollment_prepare, handle_enrollment_renew_request,
    handle_enrollment_requests_approve, handle_enrollment_requests_list,
    handle_enrollment_requests_reject,
};
use crate::genesis_constants::{GENESIS_MAX_BODY_BYTES, POW_TARGET_BITS_DEFAULT};
use crate::genesis_db::GenesisStore;
use crate::genesis_gate::{PowMacKeyRing, RegistrationGatePort, TrustedProxies};
use crate::genesis_http::{
    handle_genesis_challenge, handle_genesis_claim_commit, handle_genesis_claim_prepare,
    handle_genesis_direct, handle_genesis_pending,
};
use crate::heavy_brain_http::{
    handle_ai_extract_lines, handle_ai_policy_upsert, handle_ai_usage_status,
};
use crate::heavy_brain_port::HeavyBrainAdapterRegistry;
use crate::heavy_brain_types::MAX_AI_REQUEST_BYTES;
use crate::lane_b_http::{
    handle_lane_b_actor_enroll, handle_lane_b_actor_revoke, handle_lane_b_cert_issue,
    handle_lane_b_cert_revoke, handle_lane_b_device_enroll, handle_lane_b_device_revoke,
    handle_lane_b_quarantine_dismiss, handle_lane_b_quarantine_release,
    handle_lane_b_session_challenge, handle_lane_b_session_login, handle_lane_b_session_revoke,
    handle_lane_b_vt_challenge, handle_lane_b_vt_device_enroll, handle_lane_b_vt_events,
    handle_lane_b_vt_policy, handle_lane_b_webauthn_register, handle_lane_b_webauthn_revoke,
};
use crate::lane_b_session::AuthDbConnector;
use crate::lane_b_vt_events::MAX_VT_EVENT_BODY_BYTES;
use crate::lane_b_wire::MAX_LANE_B_BODY_BYTES;
use crate::owner_keys::{EmptyOwnerPubResolver, OwnerPubResolver};
use crate::owner_report_http::{
    handle_owner_report_aging, handle_owner_report_income_statement,
    handle_owner_report_inventory_valuation, handle_owner_report_shift_audit,
    handle_owner_report_trial_balance,
};
use crate::owner_report_session::OwnerReportConnector;
use crate::payment_gateway_port::GatewayAdapterRegistry;
use crate::payment_gateway_types::ServerRuntimeProfile;
use crate::pii_http::{handle_pii_erase, handle_pii_sync};
use crate::pii_tombstone_signer::PiiTombstoneSigner;
use crate::ppob_biller_port::PpobBillerRegistry;
use crate::ppob_http::{
    handle_ppob_execute, handle_ppob_inquiry, handle_ppob_profile_upsert,
    handle_ppob_sku_map_upsert, handle_ppob_status, handle_ppob_webhook,
};
use crate::protocol::default_step_up_types;
use crate::roster_signer::StoreRosterSigner;
use crate::session::{ApiSession, VerifiedApiTx};
use crate::store_roster::issue_and_sign_store_roster;
use crate::sync_ingest::ingest_sync_batch_with_step_up_types;
use crate::sync_status::query_sync_recovery_reply;
use crate::vt_signer::VirtualTerminalSigner;
use crate::wire_cbor::{
    decode_ingest_request, decode_roster_request, decode_status_request, encode_error_response,
    encode_ingest_response, encode_status_response,
};
use crate::zstd_codec::{
    decompress_zstd_bounded, MAX_ZSTD_COMPRESSED_BYTES, MAX_ZSTD_DECOMPRESSED_BYTES,
};

/// HTTP route for process liveness checks.
pub const ROUTE_HEALTHZ: &str = "/healthz";
/// HTTP route for idempotent Jalur A event batch ingestion.
pub const ROUTE_SYNC_INGEST: &str = "/v1/sync/ingest";
/// HTTP route for Jalur A device horizon and event status recovery queries.
pub const ROUTE_SYNC_STATUS: &str = "/v1/sync/status";
/// HTTP route for the signed store roster (Fase 12A B3-Server).
pub const ROUTE_SYNC_ROSTER: &str = "/v1/sync/roster";
/// HTTP route for Jalur A PII side-channel sync (`H5-zeta`).
pub const ROUTE_PII_SYNC: &str = "/v1/pii/sync";
/// HTTP route for Jalur B OWNER-only PII erasure (`H5-zeta`).
pub const ROUTE_LANE_B_PII_ERASE: &str = "/v1/b/pii/erase";
/// HTTP route for Jalur B device enrollment.
pub const ROUTE_LANE_B_DEVICE_ENROLL: &str = "/v1/b/devices/enroll";
/// HTTP route for Jalur B device revocation.
pub const ROUTE_LANE_B_DEVICE_REVOKE: &str = "/v1/b/devices/revoke";
/// HTTP route for Jalur B actor enrollment.
pub const ROUTE_LANE_B_ACTOR_ENROLL: &str = "/v1/b/actors/enroll";
/// HTTP route for Jalur B actor revocation.
pub const ROUTE_LANE_B_ACTOR_REVOKE: &str = "/v1/b/actors/revoke";
/// HTTP route for Jalur B capability certificate issuance.
pub const ROUTE_LANE_B_CERT_ISSUE: &str = "/v1/b/certs/issue";
/// HTTP route for Jalur B login challenge issuance.
pub const ROUTE_LANE_B_SESSION_CHALLENGE: &str = "/v1/b/session/challenge";
/// HTTP route for Jalur B dual-signature session login.
pub const ROUTE_LANE_B_SESSION_LOGIN: &str = "/v1/b/session/login";
/// HTTP route for Jalur B active session revocation.
pub const ROUTE_LANE_B_SESSION_REVOKE: &str = "/v1/b/session/revoke";
/// HTTP route for Jalur B capability certificate revocation.
pub const ROUTE_LANE_B_CERT_REVOKE: &str = "/v1/b/certs/revoke";
/// HTTP route for Jalur B quarantine release command queuing.
pub const ROUTE_LANE_B_QUARANTINE_RELEASE: &str = "/v1/b/quarantine/release";
/// HTTP route for Jalur B quarantine dismiss command queuing (ADR-0135).
pub const ROUTE_LANE_B_QUARANTINE_DISMISS: &str = "/v1/b/quarantine/dismiss";
/// HTTP route for Jalur B tenant virtual terminal policy configuration.
pub const ROUTE_LANE_B_VT_POLICY: &str = "/v1/b/vt/policy";
/// HTTP route for Jalur B WEB_VIRTUAL_TERMINAL enrollment.
pub const ROUTE_LANE_B_VT_DEVICE_ENROLL: &str = "/v1/b/vt/devices/enroll";
/// HTTP route for Jalur B actor WebAuthn credential registration.
pub const ROUTE_LANE_B_WEBAUTHN_REGISTER: &str = "/v1/b/webauthn/register";
/// HTTP route for Jalur B actor WebAuthn credential revocation.
pub const ROUTE_LANE_B_WEBAUTHN_REVOKE: &str = "/v1/b/webauthn/revoke";
/// HTTP route for Jalur B WEB_VIRTUAL_TERMINAL FIDO2 challenge issuance.
pub const ROUTE_LANE_B_VT_CHALLENGE: &str = "/v1/b/vt/challenge";
/// HTTP route for Jalur B WEB_VIRTUAL_TERMINAL FIDO2 + KMS event submission.
pub const ROUTE_LANE_B_VT_EVENTS: &str = "/v1/b/vt/events";
/// HTTP route for Owner Report 1: Income Statement / Laba Rugi (RFC 12B-4 §8.1, E-261).
pub const ROUTE_OWNER_REPORT_INCOME_STATEMENT: &str = "/v1/owner/reports/income-statement";
/// HTTP route for Owner Report 2: Trial Balance / Neraca Saldo (RFC 12B-4 §8.1, E-261).
pub const ROUTE_OWNER_REPORT_TRIAL_BALANCE: &str = "/v1/owner/reports/trial-balance";
/// HTTP route for Owner Report 3: AR/AP Aging (RFC 12B-4 §8.1, E-250).
pub const ROUTE_OWNER_REPORT_AGING: &str = "/v1/owner/reports/aging";
/// HTTP route for Owner Report 4: FEFO/MAC Inventory Valuation (RFC 12B-4 §8.1, E-250).
pub const ROUTE_OWNER_REPORT_INVENTORY_VALUATION: &str = "/v1/owner/reports/inventory-valuation";
/// HTTP route for Owner Report 5: Cashier Shift Audit & EDC Reconciliation (RFC 12B-4 §8.1, E-261).
pub const ROUTE_OWNER_REPORT_SHIFT_AUDIT: &str = "/v1/owner/reports/shift-audit";
/// HTTP route for Owner digital payment profile upsert (RFC 12B-4 §8.1, E-250, E-257).
pub const ROUTE_LANE_B_DP_PROFILE_UPSERT: &str = "/v1/b/digital-payments/profiles/upsert";
/// HTTP route for Owner GATEWAY_SETTLER binding configuration (D1, E-256).
pub const ROUTE_LANE_B_DP_SETTLER_CONFIGURE: &str = "/v1/b/digital-payments/settler/configure";
/// HTTP route for device API digital payment intent creation (E-250, E-252).
pub const ROUTE_DP_INTENTS_CREATE: &str = "/v1/digital-payments/intents/create";
/// HTTP route for device API digital payment intent status + Active Pull (E-250).
pub const ROUTE_DP_INTENTS_STATUS: &str = "/v1/digital-payments/intents/status";
/// HTTP route for device API digital payment intent cancellation (E-250, E-252).
pub const ROUTE_DP_INTENTS_CANCEL: &str = "/v1/digital-payments/intents/cancel";
/// HTTP route for verified vendor payment webhooks (64 KiB cap, pre-tx crypto).
pub const ROUTE_DP_WEBHOOK_PROVIDER: &str = "/v1/webhooks/payment/{provider}";
/// HTTP route for Owner PPOB profile upsert (RFC 12B-4 §8.1, E-250, E-267).
pub const ROUTE_LANE_B_PPOB_PROFILE_UPSERT: &str = "/v1/b/ppob/profiles/upsert";
/// HTTP route for Owner PPOB SKU map upsert (E-250, E-267).
pub const ROUTE_LANE_B_PPOB_SKU_MAP_UPSERT: &str = "/v1/b/ppob/sku-map/upsert";
/// HTTP route for device API PPOB POSTPAID inquiry (E-250, E-267).
pub const ROUTE_PPOB_INQUIRY: &str = "/v1/ppob/inquiry";
/// HTTP route for device API PPOB PREPAID/POSTPAID execute (E-250, E-267).
pub const ROUTE_PPOB_EXECUTE: &str = "/v1/ppob/execute";
/// HTTP route for device API PPOB status + Active Pull (E-250, E-267).
pub const ROUTE_PPOB_STATUS: &str = "/v1/ppob/status";
/// HTTP route for verified PPOB biller webhooks (64 KiB cap, pre-tx crypto).
pub const ROUTE_PPOB_WEBHOOK_PROVIDER: &str = "/v1/webhooks/ppob/{provider}";
/// HTTP route for Owner AI opt-in policy & quota configuration (ADR-0173, 13B-gamma).
pub const ROUTE_LANE_B_AI_POLICY_UPSERT: &str = "/v1/b/ai/policy/upsert";
/// HTTP route for Owner AI raw receipt line extraction (ADR-0173, 13B-gamma).
pub const ROUTE_LANE_B_AI_EXTRACT_LINES: &str = "/v1/b/ai/extract-lines";
/// HTTP route for Owner AI daily usage & quota status (ADR-0173, 13B-gamma).
pub const ROUTE_LANE_B_AI_USAGE_STATUS: &str = "/v1/b/ai/usage/status";
/// HTTP route for stateless genesis PoW challenge issuance (`ADR-0182`).
pub const ROUTE_GENESIS_CHALLENGE: &str = "/v1/genesis/challenge";
/// HTTP route for direct single-device tenant genesis (`ADR-0182`).
pub const ROUTE_GENESIS_DIRECT: &str = "/v1/genesis/direct";
/// HTTP route for pending tenant genesis returning a claim code (`ADR-0182`).
pub const ROUTE_GENESIS_PENDING: &str = "/v1/genesis/pending";
/// HTTP route for pre-tenant claim preparation returning non-PII summary (`ADR-0182`).
pub const ROUTE_GENESIS_CLAIM_PREPARE: &str = "/v1/genesis/claim/prepare";
/// HTTP route for committing a claimed pending tenant (`ADR-0182`).
pub const ROUTE_GENESIS_CLAIM_COMMIT: &str = "/v1/genesis/claim/commit";
/// HTTP route for pre-tenant zero-hex join code preparation returning `(tenant_id, owner_ed25519_pub)` (0 PII).
pub const ROUTE_ENROLLMENT_PREPARE: &str = "/v1/enrollment/prepare";
/// HTTP route for pre-tenant cashier device enrollment claim (`ADR-0182`).
pub const ROUTE_ENROLLMENT_CLAIM: &str = "/v1/enrollment/claim";
/// HTTP route for device-signed enrollment claim status polling (`ADR-0182`).
pub const ROUTE_ENROLLMENT_CLAIM_STATUS: &str = "/v1/enrollment/claim-status";
/// HTTP route for 3-key signed certificate renewal requests (`ADR-0182`).
pub const ROUTE_ENROLLMENT_RENEW_REQUEST: &str = "/v1/enrollment/renew-request";
/// HTTP route for Owner Jalur B join code creation (`ADR-0182`).
pub const ROUTE_LANE_B_ENROLLMENT_JOIN_CODE_CREATE: &str = "/v1/b/enrollment/join-codes/create";
/// HTTP route for Owner Jalur B join code revocation (`ADR-0182`).
pub const ROUTE_LANE_B_ENROLLMENT_JOIN_CODE_REVOKE: &str = "/v1/b/enrollment/join-codes/revoke";
/// HTTP route for Owner Jalur B enrollment request listing (`ADR-0182`).
pub const ROUTE_LANE_B_ENROLLMENT_REQUESTS_LIST: &str = "/v1/b/enrollment/requests/list";
/// HTTP route for Owner Jalur B enrollment request approval (`ADR-0182`).
pub const ROUTE_LANE_B_ENROLLMENT_REQUESTS_APPROVE: &str = "/v1/b/enrollment/requests/approve";
/// HTTP route for Owner Jalur B enrollment request rejection (`ADR-0182`).
pub const ROUTE_LANE_B_ENROLLMENT_REQUESTS_REJECT: &str = "/v1/b/enrollment/requests/reject";
/// Canonical HSTS response header value when serving over TLS 1.3 (SAD 2.1, ADR-0125).
pub const HSTS_HEADER_VALUE: &str = "max-age=31536000; includeSubDomains";

/// Header carrying the 32-hex tenant identifier.
pub const HEADER_TENANT_ID: &str = "x-tenant-id";
/// Header carrying the 32-hex device identifier.
pub const HEADER_DEVICE_ID: &str = "x-device-id";

/// Required media type for Jalur A CBOR bodies.
pub const MEDIA_TYPE_CBOR: &str = "application/cbor";
/// Required content encoding for Jalur A requests.
pub const CONTENT_ENCODING_ZSTD: &str = "zstd";

const BEARER_PREFIX: &str = "Bearer ";
const HEX_UUID_LEN: usize = UUID_LEN * 2;
const HEALTHZ_OK_BODY: &str = "ok";

/// Abstraction over session-scoped PostgreSQL execution for Jalur A handlers.
pub trait ApiDbConnector: Send + Sync + 'static {
    /// Opens an `atago_api_user` transaction verified by `atago.current_api_session()`,
    /// executes `op`, and commits on success.
    fn run_in_session<F, T>(&self, session: &ApiSession, op: F) -> Result<T, ServerError>
    where
        F: FnOnce(&mut VerifiedApiTx<'_>) -> Result<T, ServerError> + Send,
        T: Send;
}

/// Shared application state injected into the Axum router.
pub struct ServerAppState<C: ApiDbConnector> {
    pub connector: Arc<C>,
    pub auth_connector: Option<Arc<dyn AuthDbConnector>>,
    pub owner_report_connector: Option<Arc<dyn OwnerReportConnector>>,
    pub owner_keys: Arc<dyn OwnerPubResolver>,
    pub vt_signer: Option<Arc<dyn VirtualTerminalSigner>>,
    pub roster_signer: Option<Arc<dyn StoreRosterSigner>>,
    pub pii_tombstone_signer: Option<Arc<dyn PiiTombstoneSigner>>,
    pub gateway_registry: Arc<GatewayAdapterRegistry>,
    pub ppob_registry: Arc<PpobBillerRegistry>,
    pub heavy_brain_registry: Arc<HeavyBrainAdapterRegistry>,
    pub settler_signer: Option<Arc<dyn VirtualTerminalSigner>>,
    pub vt_webauthn_origin: Option<String>,
    pub step_up_types: Arc<BTreeSet<String>>,
    pub tls_enabled: bool,
    pub max_compressed_bytes: usize,
    pub max_decompressed_bytes: usize,
    pub max_lane_b_body_bytes: usize,
    pub max_vt_event_body_bytes: usize,
    pub max_ai_body_bytes: usize,
    pub genesis_gate: Option<Arc<dyn RegistrationGatePort>>,
    pub pow_keys: Option<Arc<Mutex<PowMacKeyRing>>>,
    pub trusted_proxies: Arc<TrustedProxies>,
    pub min_pow_target_bits: u8,
    pub genesis_store: Option<Arc<dyn GenesisStore>>,
    pub enrollment_store: Option<Arc<dyn EnrollmentStore>>,
}

impl<C: ApiDbConnector> Clone for ServerAppState<C> {
    fn clone(&self) -> Self {
        Self {
            connector: Arc::clone(&self.connector),
            auth_connector: self.auth_connector.as_ref().map(Arc::clone),
            owner_report_connector: self.owner_report_connector.as_ref().map(Arc::clone),
            owner_keys: Arc::clone(&self.owner_keys),
            vt_signer: self.vt_signer.as_ref().map(Arc::clone),
            roster_signer: self.roster_signer.as_ref().map(Arc::clone),
            pii_tombstone_signer: self.pii_tombstone_signer.as_ref().map(Arc::clone),
            gateway_registry: Arc::clone(&self.gateway_registry),
            ppob_registry: Arc::clone(&self.ppob_registry),
            heavy_brain_registry: Arc::clone(&self.heavy_brain_registry),
            settler_signer: self.settler_signer.as_ref().map(Arc::clone),
            vt_webauthn_origin: self.vt_webauthn_origin.clone(),
            step_up_types: Arc::clone(&self.step_up_types),
            tls_enabled: self.tls_enabled,
            max_compressed_bytes: self.max_compressed_bytes,
            max_decompressed_bytes: self.max_decompressed_bytes,
            max_lane_b_body_bytes: self.max_lane_b_body_bytes,
            max_vt_event_body_bytes: self.max_vt_event_body_bytes,
            max_ai_body_bytes: self.max_ai_body_bytes,
            genesis_gate: self.genesis_gate.as_ref().map(Arc::clone),
            pow_keys: self.pow_keys.as_ref().map(Arc::clone),
            trusted_proxies: Arc::clone(&self.trusted_proxies),
            min_pow_target_bits: self.min_pow_target_bits,
            genesis_store: self.genesis_store.as_ref().map(Arc::clone),
            enrollment_store: self.enrollment_store.as_ref().map(Arc::clone),
        }
    }
}

impl<C: ApiDbConnector> ServerAppState<C> {
    /// Creates `ServerAppState` with canonical ADR-0113 byte limits and Jalur B disabled fail-closed.
    pub fn new(connector: Arc<C>) -> Self {
        Self {
            connector,
            auth_connector: None,
            owner_report_connector: None,
            owner_keys: Arc::new(EmptyOwnerPubResolver),
            vt_signer: None,
            roster_signer: None,
            pii_tombstone_signer: None,
            gateway_registry: Arc::new(GatewayAdapterRegistry::new(
                ServerRuntimeProfile::Production,
            )),
            ppob_registry: Arc::new(PpobBillerRegistry::new(ServerRuntimeProfile::Production)),
            heavy_brain_registry: Arc::new(HeavyBrainAdapterRegistry::new(
                ServerRuntimeProfile::Production,
            )),
            settler_signer: None,
            vt_webauthn_origin: None,
            step_up_types: Arc::new(default_step_up_types()),
            tls_enabled: false,
            max_compressed_bytes: MAX_ZSTD_COMPRESSED_BYTES,
            max_decompressed_bytes: MAX_ZSTD_DECOMPRESSED_BYTES,
            max_lane_b_body_bytes: MAX_LANE_B_BODY_BYTES,
            max_vt_event_body_bytes: MAX_VT_EVENT_BODY_BYTES,
            max_ai_body_bytes: MAX_AI_REQUEST_BYTES,
            genesis_gate: None,
            pow_keys: None,
            trusted_proxies: Arc::new(TrustedProxies::empty()),
            min_pow_target_bits: POW_TARGET_BITS_DEFAULT,
            genesis_store: None,
            enrollment_store: None,
        }
    }

    /// Overrides the Jalur A step-up approver event type allowlist (ADR-0023 Option A).
    pub fn with_step_up_types(mut self, step_up_types: BTreeSet<String>) -> Self {
        self.step_up_types = Arc::new(step_up_types);
        self
    }

    /// Marks whether the HTTP transport is mounted behind an active TLS 1.3 listener.
    pub fn with_tls_enabled(mut self, enabled: bool) -> Self {
        self.tls_enabled = enabled;
        self
    }

    /// Attaches the Jalur B `atago_auth_user` PostgreSQL connector.
    pub fn with_auth_connector(mut self, auth_connector: Arc<dyn AuthDbConnector>) -> Self {
        self.auth_connector = Some(auth_connector);
        self
    }

    /// Attaches the read-only `atago_owner_reader` PostgreSQL connector for Owner reports.
    pub fn with_owner_report_connector(mut self, connector: Arc<dyn OwnerReportConnector>) -> Self {
        self.owner_report_connector = Some(connector);
        self
    }

    /// Attaches the trusted tenant owner Ed25519 public key resolver.
    pub fn with_owner_keys(mut self, owner_keys: Arc<dyn OwnerPubResolver>) -> Self {
        self.owner_keys = owner_keys;
        self
    }

    /// Attaches the KMS-backed store roster signer (Fase 12A B3-Server).
    pub fn with_roster_signer(mut self, signer: Arc<dyn StoreRosterSigner>) -> Self {
        self.roster_signer = Some(signer);
        self
    }

    /// Attaches the KMS-backed PII tombstone signer (`H5-zeta`).
    pub fn with_pii_tombstone_signer(mut self, signer: Arc<dyn PiiTombstoneSigner>) -> Self {
        self.pii_tombstone_signer = Some(signer);
        self
    }

    /// Attaches the KMS-backed `WEB_VIRTUAL_TERMINAL` signer and strict WebAuthn origin.
    pub fn with_vt_signer(
        mut self,
        signer: Arc<dyn VirtualTerminalSigner>,
        webauthn_origin: impl Into<String>,
    ) -> Self {
        self.vt_signer = Some(signer);
        self.vt_webauthn_origin = Some(webauthn_origin.into());
        self
    }

    /// Overrides the payment gateway adapter registry (production CLI stays fail-closed `Production`).
    pub fn with_gateway_registry(mut self, registry: Arc<GatewayAdapterRegistry>) -> Self {
        self.gateway_registry = registry;
        self
    }

    /// Overrides the PPOB biller adapter registry (production CLI stays fail-closed `Production`).
    pub fn with_heavy_brain_registry(mut self, registry: Arc<HeavyBrainAdapterRegistry>) -> Self {
        self.heavy_brain_registry = registry;
        self
    }

    pub fn with_ppob_registry(mut self, registry: Arc<PpobBillerRegistry>) -> Self {
        self.ppob_registry = registry;
        self
    }

    /// Attaches an explicit KMS-backed signer for `GATEWAY_SETTLER` (`D2`).
    pub fn with_settler_signer(mut self, signer: Arc<dyn VirtualTerminalSigner>) -> Self {
        self.settler_signer = Some(signer);
        self
    }

    /// Attaches the anti-abuse registration gate for `/v1/genesis/*`.
    pub fn with_genesis_gate(mut self, gate: Arc<dyn RegistrationGatePort>) -> Self {
        self.genesis_gate = Some(gate);
        self
    }

    /// Attaches the rotating PoW MAC key ring for stateless genesis challenges.
    pub fn with_pow_keys(mut self, keys: Arc<Mutex<PowMacKeyRing>>) -> Self {
        self.pow_keys = Some(keys);
        self
    }

    /// Configures trusted reverse proxy CIDRs for `X-Forwarded-For` resolution.
    pub fn with_trusted_proxies(mut self, trusted: Arc<TrustedProxies>) -> Self {
        self.trusted_proxies = trusted;
        self
    }

    /// Configures the minimum PoW difficulty target (leading zero bits).
    pub fn with_min_pow_target_bits(mut self, bits: u8) -> Self {
        self.min_pow_target_bits = bits;
        self
    }

    /// Attaches the pre-tenant genesis persistence store.
    pub fn with_genesis_store(mut self, store: Arc<dyn GenesisStore>) -> Self {
        self.genesis_store = Some(store);
        self
    }

    /// Attaches the enrollment persistence store.
    pub fn with_enrollment_store(mut self, store: Arc<dyn EnrollmentStore>) -> Self {
        self.enrollment_store = Some(store);
        self
    }
}

/// Builds the Jalur A Axum `Router` with bounded request body limits.
pub fn build_jalur_a_router<C: ApiDbConnector>(state: ServerAppState<C>) -> Router {
    let body_limit = state.max_compressed_bytes;
    Router::new()
        .route(ROUTE_HEALTHZ, get(handle_healthz))
        .route(ROUTE_SYNC_INGEST, post(handle_sync_ingest::<C>))
        .route(ROUTE_SYNC_STATUS, post(handle_sync_status::<C>))
        .route(ROUTE_SYNC_ROSTER, post(handle_sync_roster::<C>))
        .route(ROUTE_PII_SYNC, post(handle_pii_sync::<C>))
        .route(ROUTE_LANE_B_PII_ERASE, post(handle_pii_erase::<C>))
        .route(
            ROUTE_LANE_B_DEVICE_ENROLL,
            post(handle_lane_b_device_enroll::<C>),
        )
        .route(
            ROUTE_LANE_B_DEVICE_REVOKE,
            post(handle_lane_b_device_revoke::<C>),
        )
        .route(
            ROUTE_LANE_B_ACTOR_ENROLL,
            post(handle_lane_b_actor_enroll::<C>),
        )
        .route(
            ROUTE_LANE_B_ACTOR_REVOKE,
            post(handle_lane_b_actor_revoke::<C>),
        )
        .route(ROUTE_LANE_B_CERT_ISSUE, post(handle_lane_b_cert_issue::<C>))
        .route(
            ROUTE_LANE_B_CERT_REVOKE,
            post(handle_lane_b_cert_revoke::<C>),
        )
        .route(
            ROUTE_LANE_B_SESSION_CHALLENGE,
            post(handle_lane_b_session_challenge::<C>),
        )
        .route(
            ROUTE_LANE_B_SESSION_LOGIN,
            post(handle_lane_b_session_login::<C>),
        )
        .route(
            ROUTE_LANE_B_SESSION_REVOKE,
            post(handle_lane_b_session_revoke::<C>),
        )
        .route(
            ROUTE_LANE_B_QUARANTINE_RELEASE,
            post(handle_lane_b_quarantine_release::<C>),
        )
        .route(
            ROUTE_LANE_B_QUARANTINE_DISMISS,
            post(handle_lane_b_quarantine_dismiss::<C>),
        )
        .route(ROUTE_LANE_B_VT_POLICY, post(handle_lane_b_vt_policy::<C>))
        .route(
            ROUTE_LANE_B_VT_DEVICE_ENROLL,
            post(handle_lane_b_vt_device_enroll::<C>),
        )
        .route(
            ROUTE_LANE_B_WEBAUTHN_REGISTER,
            post(handle_lane_b_webauthn_register::<C>),
        )
        .route(
            ROUTE_LANE_B_WEBAUTHN_REVOKE,
            post(handle_lane_b_webauthn_revoke::<C>),
        )
        .route(
            ROUTE_LANE_B_VT_CHALLENGE,
            post(handle_lane_b_vt_challenge::<C>),
        )
        .route(ROUTE_LANE_B_VT_EVENTS, post(handle_lane_b_vt_events::<C>))
        .route(
            ROUTE_OWNER_REPORT_INCOME_STATEMENT,
            post(handle_owner_report_income_statement::<C>),
        )
        .route(
            ROUTE_OWNER_REPORT_TRIAL_BALANCE,
            post(handle_owner_report_trial_balance::<C>),
        )
        .route(
            ROUTE_OWNER_REPORT_AGING,
            post(handle_owner_report_aging::<C>),
        )
        .route(
            ROUTE_OWNER_REPORT_INVENTORY_VALUATION,
            post(handle_owner_report_inventory_valuation::<C>),
        )
        .route(
            ROUTE_OWNER_REPORT_SHIFT_AUDIT,
            post(handle_owner_report_shift_audit::<C>),
        )
        .route(
            ROUTE_LANE_B_DP_PROFILE_UPSERT,
            post(handle_dp_profile_upsert::<C>),
        )
        .route(
            ROUTE_LANE_B_DP_SETTLER_CONFIGURE,
            post(handle_dp_settler_configure::<C>),
        )
        .route(ROUTE_DP_INTENTS_CREATE, post(handle_dp_intent_create::<C>))
        .route(ROUTE_DP_INTENTS_STATUS, post(handle_dp_intent_status::<C>))
        .route(ROUTE_DP_INTENTS_CANCEL, post(handle_dp_intent_cancel::<C>))
        .route(ROUTE_DP_WEBHOOK_PROVIDER, post(handle_dp_webhook::<C>))
        .route(
            ROUTE_LANE_B_PPOB_PROFILE_UPSERT,
            post(handle_ppob_profile_upsert::<C>),
        )
        .route(
            ROUTE_LANE_B_PPOB_SKU_MAP_UPSERT,
            post(handle_ppob_sku_map_upsert::<C>),
        )
        .route(ROUTE_PPOB_INQUIRY, post(handle_ppob_inquiry::<C>))
        .route(ROUTE_PPOB_EXECUTE, post(handle_ppob_execute::<C>))
        .route(ROUTE_PPOB_STATUS, post(handle_ppob_status::<C>))
        .route(ROUTE_PPOB_WEBHOOK_PROVIDER, post(handle_ppob_webhook::<C>))
        .route(
            ROUTE_LANE_B_AI_POLICY_UPSERT,
            post(handle_ai_policy_upsert::<C>),
        )
        .route(
            ROUTE_LANE_B_AI_EXTRACT_LINES,
            post(handle_ai_extract_lines::<C>),
        )
        .route(
            ROUTE_LANE_B_AI_USAGE_STATUS,
            post(handle_ai_usage_status::<C>),
        )
        .route(
            ROUTE_GENESIS_CHALLENGE,
            post(handle_genesis_challenge::<C>)
                .layer(DefaultBodyLimit::max(GENESIS_MAX_BODY_BYTES)),
        )
        .route(
            ROUTE_GENESIS_DIRECT,
            post(handle_genesis_direct::<C>).layer(DefaultBodyLimit::max(GENESIS_MAX_BODY_BYTES)),
        )
        .route(
            ROUTE_GENESIS_PENDING,
            post(handle_genesis_pending::<C>).layer(DefaultBodyLimit::max(GENESIS_MAX_BODY_BYTES)),
        )
        .route(
            ROUTE_GENESIS_CLAIM_PREPARE,
            post(handle_genesis_claim_prepare::<C>)
                .layer(DefaultBodyLimit::max(GENESIS_MAX_BODY_BYTES)),
        )
        .route(
            ROUTE_GENESIS_CLAIM_COMMIT,
            post(handle_genesis_claim_commit::<C>)
                .layer(DefaultBodyLimit::max(GENESIS_MAX_BODY_BYTES)),
        )
        .route(
            ROUTE_ENROLLMENT_PREPARE,
            post(handle_enrollment_prepare::<C>)
                .layer(DefaultBodyLimit::max(GENESIS_MAX_BODY_BYTES)),
        )
        .route(
            ROUTE_ENROLLMENT_CLAIM,
            post(handle_enrollment_claim::<C>).layer(DefaultBodyLimit::max(GENESIS_MAX_BODY_BYTES)),
        )
        .route(
            ROUTE_ENROLLMENT_CLAIM_STATUS,
            post(handle_enrollment_claim_status::<C>)
                .layer(DefaultBodyLimit::max(GENESIS_MAX_BODY_BYTES)),
        )
        .route(
            ROUTE_ENROLLMENT_RENEW_REQUEST,
            post(handle_enrollment_renew_request::<C>)
                .layer(DefaultBodyLimit::max(GENESIS_MAX_BODY_BYTES)),
        )
        .route(
            ROUTE_LANE_B_ENROLLMENT_JOIN_CODE_CREATE,
            post(handle_enrollment_join_code_create::<C>)
                .layer(DefaultBodyLimit::max(GENESIS_MAX_BODY_BYTES)),
        )
        .route(
            ROUTE_LANE_B_ENROLLMENT_JOIN_CODE_REVOKE,
            post(handle_enrollment_join_code_revoke::<C>)
                .layer(DefaultBodyLimit::max(GENESIS_MAX_BODY_BYTES)),
        )
        .route(
            ROUTE_LANE_B_ENROLLMENT_REQUESTS_LIST,
            post(handle_enrollment_requests_list::<C>)
                .layer(DefaultBodyLimit::max(GENESIS_MAX_BODY_BYTES)),
        )
        .route(
            ROUTE_LANE_B_ENROLLMENT_REQUESTS_APPROVE,
            post(handle_enrollment_requests_approve::<C>)
                .layer(DefaultBodyLimit::max(GENESIS_MAX_BODY_BYTES)),
        )
        .route(
            ROUTE_LANE_B_ENROLLMENT_REQUESTS_REJECT,
            post(handle_enrollment_requests_reject::<C>)
                .layer(DefaultBodyLimit::max(GENESIS_MAX_BODY_BYTES)),
        )
        .layer(DefaultBodyLimit::max(
            body_limit.max(state.max_ai_body_bytes.saturating_add(1024)),
        ))
        .layer(from_fn_with_state(
            state.clone(),
            apply_hsts_middleware::<C>,
        ))
        .with_state(state)
}

pub(crate) fn cbor_response(status: StatusCode, body: Vec<u8>) -> Response {
    let mut resp = (status, body).into_response();
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(MEDIA_TYPE_CBOR));
    resp
}

pub(crate) fn error_response(error: &ServerError) -> Response {
    cbor_response(error.status_code(), encode_error_response(error))
}

fn decode_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn parse_hex_uuid16(raw: &str) -> Option<[u8; UUID_LEN]> {
    let trimmed = raw.trim();
    if trimmed.len() != HEX_UUID_LEN {
        return None;
    }
    let mut out = [0u8; UUID_LEN];
    let (pairs, _) = trimmed.as_bytes().as_chunks::<2>();
    for (dst, &[hi_b, lo_b]) in out.iter_mut().zip(pairs) {
        let hi = decode_hex_nibble(hi_b)?;
        let lo = decode_hex_nibble(lo_b)?;
        *dst = (hi << 4) | lo;
    }
    Some(out)
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name)?.to_str().ok()
}

/// Extracts and validates the format of `ApiSession` headers before hitting PostgreSQL.
pub fn extract_api_session(headers: &HeaderMap) -> Result<ApiSession, ServerError> {
    let auth = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or(ServerError::InvalidSessionHeaders)?;
    let session_hex = auth
        .strip_prefix(BEARER_PREFIX)
        .ok_or(ServerError::InvalidSessionHeaders)?;
    let session_id = parse_hex_uuid16(session_hex).ok_or(ServerError::InvalidSessionHeaders)?;
    let tenant_hex =
        header_str(headers, HEADER_TENANT_ID).ok_or(ServerError::InvalidSessionHeaders)?;
    let tenant_id = parse_hex_uuid16(tenant_hex).ok_or(ServerError::InvalidSessionHeaders)?;
    let device_hex =
        header_str(headers, HEADER_DEVICE_ID).ok_or(ServerError::InvalidSessionHeaders)?;
    let device_id = parse_hex_uuid16(device_hex).ok_or(ServerError::InvalidSessionHeaders)?;
    Ok(ApiSession {
        session_id,
        tenant_id,
        device_id,
    })
}

fn validate_wire_headers(headers: &HeaderMap) -> Result<(), ServerError> {
    let raw_ct = headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .ok_or(ServerError::UnsupportedMediaType)?;
    let media_type = raw_ct.split(';').next().unwrap_or("").trim();
    if !media_type.eq_ignore_ascii_case(MEDIA_TYPE_CBOR) {
        return Err(ServerError::UnsupportedMediaType);
    }
    let raw_ce = headers
        .get(CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .ok_or(ServerError::UnsupportedContentEncoding)?;
    if !raw_ce.trim().eq_ignore_ascii_case(CONTENT_ENCODING_ZSTD) {
        return Err(ServerError::UnsupportedContentEncoding);
    }
    Ok(())
}

async fn handle_healthz() -> impl IntoResponse {
    (StatusCode::OK, HEALTHZ_OK_BODY)
}

async fn handle_sync_ingest<C: ApiDbConnector>(
    State(state): State<ServerAppState<C>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(err) = validate_wire_headers(&headers) {
        return error_response(&err);
    }
    let session = match extract_api_session(&headers) {
        Ok(s) => s,
        Err(err) => return error_response(&err),
    };
    let decompressed = match decompress_zstd_bounded(
        &body,
        state.max_compressed_bytes,
        state.max_decompressed_bytes,
    ) {
        Ok(raw) => raw,
        Err(err) => return error_response(&err),
    };
    let events = match decode_ingest_request(&decompressed) {
        Ok(list) => list,
        Err(err) => return error_response(&err),
    };
    let connector = Arc::clone(&state.connector);
    let step_up_types = Arc::clone(&state.step_up_types);
    let db_result = tokio::task::spawn_blocking(move || {
        connector.run_in_session(&session, |tx| {
            ingest_sync_batch_with_step_up_types(tx, &events, &step_up_types)
        })
    })
    .await;

    let outcome = match db_result {
        Ok(Ok(res)) => res,
        Ok(Err(err)) => return error_response(&err),
        Err(_) => return error_response(&ServerError::InternalServerError),
    };
    match encode_ingest_response(&outcome) {
        Ok(encoded) => cbor_response(StatusCode::OK, encoded),
        Err(err) => error_response(&err),
    }
}

async fn handle_sync_status<C: ApiDbConnector>(
    State(state): State<ServerAppState<C>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(err) = validate_wire_headers(&headers) {
        return error_response(&err);
    }
    let session = match extract_api_session(&headers) {
        Ok(s) => s,
        Err(err) => return error_response(&err),
    };
    let decompressed = match decompress_zstd_bounded(
        &body,
        state.max_compressed_bytes,
        state.max_decompressed_bytes,
    ) {
        Ok(raw) => raw,
        Err(err) => return error_response(&err),
    };
    let event_ids = match decode_status_request(&decompressed) {
        Ok(ids) => ids,
        Err(err) => return error_response(&err),
    };
    let connector = Arc::clone(&state.connector);
    let db_result = tokio::task::spawn_blocking(move || {
        connector.run_in_session(&session, |tx| query_sync_recovery_reply(tx, &event_ids))
    })
    .await;

    let reply = match db_result {
        Ok(Ok(res)) => res,
        Ok(Err(err)) => return error_response(&err),
        Err(_) => return error_response(&ServerError::InternalServerError),
    };
    match encode_status_response(&reply) {
        Ok(encoded) => cbor_response(StatusCode::OK, encoded),
        Err(err) => error_response(&err),
    }
}

async fn handle_sync_roster<C: ApiDbConnector>(
    State(state): State<ServerAppState<C>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(err) = validate_wire_headers(&headers) {
        return error_response(&err);
    }
    let session = match extract_api_session(&headers) {
        Ok(s) => s,
        Err(err) => return error_response(&err),
    };
    let Some(signer) = state.roster_signer.as_ref().map(Arc::clone) else {
        return error_response(&ServerError::RosterSignerUnavailable);
    };
    let decompressed = match decompress_zstd_bounded(
        &body,
        state.max_compressed_bytes,
        state.max_decompressed_bytes,
    ) {
        Ok(raw) => raw,
        Err(err) => return error_response(&err),
    };
    if let Err(err) = decode_roster_request(&decompressed) {
        return error_response(&err);
    }
    let connector = Arc::clone(&state.connector);
    let db_result = tokio::task::spawn_blocking(move || {
        connector.run_in_session(&session, |tx| {
            issue_and_sign_store_roster(tx, signer.as_ref())
        })
    })
    .await;
    match db_result {
        Ok(Ok(encoded)) => cbor_response(StatusCode::OK, encoded),
        Ok(Err(err)) => error_response(&err),
        Err(_) => error_response(&ServerError::InternalServerError),
    }
}

async fn apply_hsts_middleware<C: ApiDbConnector>(
    State(state): State<ServerAppState<C>>,
    request: Request,
    next: Next,
) -> Response {
    let mut response = next.run(request).await;
    if state.tls_enabled {
        response.headers_mut().insert(
            STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static(HSTS_HEADER_VALUE),
        );
    }
    response
}
