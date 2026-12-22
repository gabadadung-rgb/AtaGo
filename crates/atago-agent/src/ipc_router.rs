//! Loopback TLS 1.3 HTTP/1.1 router, pairing-token -> HttpOnly cookie exchange,
//! OS PIN dialog dispatch, idempotent checkout, and post-commit peripheral triggers (`ADR-0139`).

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use atago_client_engine::{
    AppViewState, CartLineView, CatalogItemView, ClientEngineError, ClientEngineHandle, Intent,
    OutboxSummaryView, ReceiptKind, ReceiptViewState, SessionLockReason, VaultUiStatus,
};
use atago_client_engine::{StepUpV2Action, StepUpWithPinV2Request, UnlockVaultV2Request};
use atago_core::ids::{EventId, ItemId};
use atago_core::vault_policy::ProtectionLevel;
use atago_core::vault_v2::error::VaultV2Error;
use atago_core::vault_v2::types::ActorId as VaultV2ActorId;
use openssl::sha::sha256;
use openssl::ssl::{Ssl, SslAcceptor};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio_openssl::SslStream;
use zeroize::Zeroizing;

use crate::agent_state::{
    load_agent_enrollment_state, verify_local_cert_for_unlock, AgentEnrollmentState,
};
use crate::config::{AgentConfig, AgentError, MAX_LOCAL_HTTP_HEAD_BYTES, MAX_LOCAL_IPC_BODY_BYTES};
use crate::peripheral_hal::{
    normalize_barcode_scan, resolve_catalog_item_by_barcode, PosPeripheralHal,
};
use crate::pin_dialog::{OsPinPromptPort, PinPromptPurpose};
use crate::static_ui::{load_verified_static_asset, STRICT_WEB_UI_CSP};
use crate::tls_loopback::{
    build_loopback_tls13_acceptor, format_strict_session_cookie, generate_pairing_token_hex,
    load_or_provision_loopback_tls, validate_local_http_request, validate_pna_preflight_origin,
    LoopbackTlsBundle,
};

const HTTP_READ_CHUNK_BYTES: usize = 8 * 1024;
const CONNECTION_IO_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_IDEMPOTENCY_ENTRIES: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
struct CachedCheckoutRecord {
    request_digest: [u8; 32],
    response_json: String,
}

/// Shared runtime state backing the local TLS 1.3 loopback agent server.
pub struct LocalAgentRuntime<P> {
    pub(crate) config: AgentConfig,
    pub(crate) engine: ClientEngineHandle,
    pub(crate) pin_prompter: P,
    pub(crate) peripheral_hal: PosPeripheralHal,
    pairing_token_hex: Zeroizing<String>,
    session_cookie_hex: Zeroizing<String>,
    allowed_hosts: Vec<String>,
    allowed_origins: Vec<String>,
    checkout_cache: Mutex<BTreeMap<[u8; 16], CachedCheckoutRecord>>,
}

impl<P> LocalAgentRuntime<P>
where
    P: OsPinPromptPort + 'static,
{
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        config: AgentConfig,
        bound_addr: SocketAddr,
        engine: ClientEngineHandle,
        pin_prompter: P,
        peripheral_hal: PosPeripheralHal,
        pairing_token_hex: Zeroizing<String>,
        session_cookie_hex: Zeroizing<String>,
    ) -> Self {
        let port = bound_addr.port();
        let ip_str = bound_addr.ip().to_string();
        let mut allowed_hosts = vec![
            "127.0.0.1".to_owned(),
            "localhost".to_owned(),
            format!("127.0.0.1:{port}"),
            format!("localhost:{port}"),
            ip_str.clone(),
            format!("{ip_str}:{port}"),
        ];
        allowed_hosts.sort();
        allowed_hosts.dedup();

        let mut allowed_origins = vec![
            "https://127.0.0.1".to_owned(),
            "https://localhost".to_owned(),
            format!("https://127.0.0.1:{port}"),
            format!("https://localhost:{port}"),
            format!("https://{ip_str}"),
            format!("https://{ip_str}:{port}"),
        ];
        for extra in &config.allowed_origins {
            let trimmed = extra.trim();
            if !trimmed.is_empty() {
                allowed_origins.push(trimmed.to_owned());
            }
        }
        allowed_origins.sort();
        allowed_origins.dedup();

        Self {
            config,
            engine,
            pin_prompter,
            peripheral_hal,
            pairing_token_hex,
            session_cookie_hex,
            allowed_hosts,
            allowed_origins,
            checkout_cache: Mutex::new(BTreeMap::new()),
        }
    }

    pub fn pairing_token(&self) -> &str {
        self.pairing_token_hex.as_str()
    }

    pub fn pin_prompter(&self) -> &P {
        &self.pin_prompter
    }

    pub(crate) fn allowed_supervisor_actor_ids(&self) -> Option<Vec<atago_core::ids::ActorId>> {
        match load_agent_enrollment_state(&self.config.state_dir) {
            AgentEnrollmentState::Enrolled(meta) => Some(
                meta.supervisor_actor_ids
                    .into_iter()
                    .map(atago_core::ids::ActorId::from_bytes)
                    .collect(),
            ),
            _ => Some(Vec::new()),
        }
    }

    pub fn session_cookie_token(&self) -> &str {
        self.session_cookie_hex.as_str()
    }

    pub fn allowed_hosts(&self) -> &[String] {
        &self.allowed_hosts
    }

    pub fn allowed_origins(&self) -> &[String] {
        &self.allowed_origins
    }

    /// Handles a single parsed local HTTP/1.1 request and returns a structured HTTP response.
    pub async fn handle_http_request(&self, req: &ParsedHttpRequest) -> HttpRawResponse {
        if req.method.eq_ignore_ascii_case("OPTIONS") {
            return self.handle_options_preflight(req);
        }

        if !req.path.starts_with("/api/") {
            return self.handle_static_ui_request(req);
        }

        if req.path == "/api/v1/session/pair" {
            return self.handle_session_pair(req);
        }

        if let Err(err) = self.authorize_api_request(req) {
            return json_error_response(403, "UNAUTHORIZED_ORIGIN_OR_SESSION", &err.to_string());
        }

        if req.path.starts_with("/api/v1/pii/") || req.path.starts_with("/api/v1/owner/pii/") {
            return self.handle_pii_route(req).await;
        }

        if req.path.starts_with("/api/v1/ppob/")
            && matches!(self.engine.sandbox_active().await, Ok(true))
        {
            return crate::fulfillment_sandbox_ipc::sandbox_blocked_response(
                atago_client_engine::sandbox::SandboxBlockedSideEffect::PpobBiller,
            );
        }

        match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/api/v1/state") => self.route_get_state().await,
            ("GET", "/api/v1/enrollment/status") => self.route_enrollment_status(),
            ("POST", "/api/v1/enrollment/complete") => self.route_enrollment_complete(),
            ("POST", "/api/v1/vault/provision") => self.route_vault_provision().await,
            ("POST", "/api/v1/vault/unlock") => self.route_vault_unlock(&req.body).await,
            ("POST", "/api/v1/vault/lock") => self.route_vault_lock().await,
            ("POST", "/api/v1/vault/activity") => self.route_vault_activity().await,
            ("POST", "/api/v1/catalog/upsert") => self.route_catalog_upsert(&req.body).await,
            ("POST", "/api/v1/catalog/price") => self.route_catalog_price(&req.body).await,
            ("POST", "/api/v1/cart/add") => self.route_cart_add(&req.body).await,
            ("POST", "/api/v1/cart/qty") => self.route_cart_qty(&req.body).await,
            ("POST", "/api/v1/cart/remove") => self.route_cart_remove(&req.body).await,
            ("POST", "/api/v1/cart/clear") => self.route_cart_clear().await,
            ("POST", "/api/v1/checkout") => self.route_checkout(&req.body).await,
            ("POST", "/api/v1/sale/void") => self.route_sale_void(&req.body).await,
            ("POST", "/api/v1/sync/now") => self.route_sync_now().await,
            ("POST", "/api/v1/recovery/resign") => self.route_recovery_resign(&req.body).await,
            ("POST", "/api/v1/recovery/abandon") => self.route_recovery_abandon(&req.body).await,
            ("POST", "/api/v1/peripheral/print-last") => self.route_peripheral_print_last().await,
            ("POST", "/api/v1/peripheral/open-drawer") => self.route_peripheral_open_drawer().await,
            ("GET", "/api/v1/neuro/status") => self.route_neuro_status(),
            ("POST", "/api/v1/neuro/evict") => self.route_neuro_evict(),
            ("POST", "/api/v1/ppob/inquiry") => self.route_ppob_inquiry(&req.body).await,
            ("POST", "/api/v1/ppob/execute") => self.route_ppob_execute(&req.body).await,
            ("POST", "/api/v1/ppob/status") => self.route_ppob_status(&req.body).await,
            ("POST", "/api/v1/ppob/sale") => self.route_ppob_sale(&req.body).await,
            ("POST", "/api/v1/ppob/refund") => self.route_ppob_refund(&req.body).await,
            ("POST", "/api/v1/ppob/deposit-topup") => {
                self.route_ppob_deposit_topup(&req.body).await
            }
            ("POST", "/api/v1/fulfillment/ticket/get") => {
                self.route_fulfillment_ticket_get(&req.body).await
            }
            ("POST", "/api/v1/fulfillment/handover") => {
                self.route_fulfillment_handover(&req.body).await
            }
            ("POST", "/api/v1/fulfillment/picking-slip") => {
                self.route_fulfillment_picking_slip(&req.body).await
            }
            ("GET", "/api/v1/sandbox/status") => self.route_sandbox_status().await,
            ("POST", "/api/v1/sandbox/enter") => self.route_sandbox_enter().await,
            ("POST", "/api/v1/sandbox/exit") => self.route_sandbox_exit().await,
            ("POST", "/api/v1/sandbox/sale") => self.route_sandbox_sale(&req.body).await,
            ("POST", "/api/v1/sandbox/picking-slip") => {
                self.route_sandbox_picking_slip(&req.body).await
            }
            ("POST", "/api/v1/rescue/phone") => self.route_phone_rescue(&req.body).await,
            _ => json_error_response(404, "ROUTE_NOT_FOUND", "Endpoint lokal tidak ditemukan."),
        }
    }

    fn handle_options_preflight(&self, req: &ParsedHttpRequest) -> HttpRawResponse {
        let host = req.header("host");
        let origin = req.header("origin");
        if validate_pna_preflight_origin(host, origin, &self.allowed_hosts, &self.allowed_origins)
            .is_err()
        {
            return json_error_response(
                403,
                "PNA_PREFLIGHT_REJECTED",
                "Permintaan preflight jaringan lokal ditolak.",
            );
        }
        let origin_val = origin.unwrap_or("https://127.0.0.1").trim().to_owned();
        let mut headers = base_security_headers();
        headers.push(("Access-Control-Allow-Origin".to_owned(), origin_val));
        headers.push((
            "Access-Control-Allow-Credentials".to_owned(),
            "true".to_owned(),
        ));
        headers.push((
            "Access-Control-Allow-Methods".to_owned(),
            "GET, POST, OPTIONS".to_owned(),
        ));
        headers.push((
            "Access-Control-Allow-Headers".to_owned(),
            "Content-Type, X-Atago-Pairing-Token".to_owned(),
        ));
        if req
            .header("access-control-request-private-network")
            .map(|v| v.trim().eq_ignore_ascii_case("true"))
            .unwrap_or(false)
        {
            headers.push((
                "Access-Control-Allow-Private-Network".to_owned(),
                "true".to_owned(),
            ));
        }
        headers.push(("Vary".to_owned(), "Origin".to_owned()));
        HttpRawResponse {
            status: 204,
            reason: "No Content",
            headers,
            body: Vec::new(),
        }
    }

    fn handle_static_ui_request(&self, req: &ParsedHttpRequest) -> HttpRawResponse {
        if !req.method.eq_ignore_ascii_case("GET") {
            return json_error_response(405, "METHOD_NOT_ALLOWED", "Metode HTTP tidak diizinkan.");
        }
        let Some(host) = req.header("host").map(str::trim) else {
            return json_error_response(403, "INVALID_HOST", "Header Host wajib disertakan.");
        };
        if !self
            .allowed_hosts
            .iter()
            .any(|h| h.eq_ignore_ascii_case(host))
        {
            return json_error_response(
                403,
                "DNS_REBINDING_BLOCKED",
                "Header Host tidak diizinkan untuk akses lokal.",
            );
        }
        match load_verified_static_asset(
            &self.config.static_ui_dir,
            &req.path,
            &self.config.ui_release_pubkey_ed25519,
        ) {
            Ok(asset) => {
                let mut headers = base_security_headers();
                headers.push(("Content-Type".to_owned(), asset.content_type.to_owned()));
                headers.push((
                    "Content-Security-Policy".to_owned(),
                    asset.csp_header.to_owned(),
                ));
                headers.push(("Cache-Control".to_owned(), "no-store".to_owned()));
                HttpRawResponse {
                    status: 200,
                    reason: "OK",
                    headers,
                    body: asset.bytes,
                }
            }
            Err(err) => json_error_response(403, "STATIC_UI_INTEGRITY_FAILED", &err.to_string()),
        }
    }

    fn handle_session_pair(&self, req: &ParsedHttpRequest) -> HttpRawResponse {
        if !req.method.eq_ignore_ascii_case("POST") {
            return json_error_response(405, "METHOD_NOT_ALLOWED", "Gunakan POST untuk pairing.");
        }
        let host = req.header("host");
        let origin = req.header("origin");
        let pairing = req.header("x-atago-pairing-token");
        if validate_local_http_request(
            host,
            origin,
            pairing,
            None,
            self.pairing_token_hex.as_str(),
            &self.allowed_hosts,
            &self.allowed_origins,
        )
        .is_err()
        {
            return json_error_response(
                403,
                "PAIRING_REJECTED",
                "Token pairing atau asal halaman lokal tidak valid.",
            );
        }

        let cookie_val = format_strict_session_cookie(self.session_cookie_hex.as_str());
        let state = self.engine.current_state();
        let body_json = format!(
            "{{\"ok\":true,\"paired\":true,\"state\":{}}}",
            serialize_app_view_state(&state)
        );
        let mut resp = json_ok_response(body_json, origin);
        resp.headers.push(("Set-Cookie".to_owned(), cookie_val));
        resp
    }

    fn authorize_api_request(&self, req: &ParsedHttpRequest) -> Result<(), AgentError> {
        let host = req.header("host");
        let origin = req.header("origin");
        let pairing = req.header("x-atago-pairing-token");
        let cookie = req.header("cookie");

        if validate_local_http_request(
            host,
            origin,
            None,
            cookie,
            self.session_cookie_hex.as_str(),
            &self.allowed_hosts,
            &self.allowed_origins,
        )
        .is_ok()
        {
            return Ok(());
        }

        validate_local_http_request(
            host,
            origin,
            pairing,
            None,
            self.pairing_token_hex.as_str(),
            &self.allowed_hosts,
            &self.allowed_origins,
        )
    }

    async fn route_get_state(&self) -> HttpRawResponse {
        let _ = self.engine.dispatch(Intent::CheckIdleTimer).await;
        let state = self.engine.current_state();
        json_ok_response(
            format!(
                "{{\"ok\":true,\"state\":{}}}",
                serialize_app_view_state(&state)
            ),
            None,
        )
    }

    async fn route_vault_provision(&self) -> HttpRawResponse {
        self.route_enrollment_complete()
    }

    async fn route_vault_unlock(&self, body: &[u8]) -> HttpRawResponse {
        let meta = match load_agent_enrollment_state(&self.config.state_dir) {
            AgentEnrollmentState::Enrolled(m) => m,
            AgentEnrollmentState::Unenrolled => {
                return agent_err_to_http(&AgentError::AgentUnenrolled);
            }
            AgentEnrollmentState::CorruptOrIncomplete => {
                return agent_err_to_http(&AgentError::AgentStateCorruptOrIncomplete);
            }
        };
        let map = match parse_json_object_bounded(body) {
            Ok(m) => m,
            Err(err) => return agent_err_to_http(&err),
        };
        let actor_bytes = match map.get("actor_id") {
            Some(JsonVal::Str(s)) if !s.trim().is_empty() => match parse_hex_uuid(s) {
                Ok(b) => b,
                Err(err) => return agent_err_to_http(&err),
            },
            _ => meta.default_actor_id,
        };
        let last_local_us = self
            .engine
            .last_local_occurred_at_micros()
            .await
            .ok()
            .flatten();
        let trusted_keys = self
            .engine
            .trusted_owner_pub_keys()
            .await
            .unwrap_or_default();
        let wall_now_us = current_unix_micros();
        let cert_validity = match verify_local_cert_for_unlock(
            &self.config.state_dir,
            &meta.tenant_id,
            &actor_bytes,
            &trusted_keys,
            wall_now_us,
            last_local_us,
        ) {
            Ok(window) => window,
            Err(err) => return agent_err_to_http(&err),
        };
        let pin = match self
            .pin_prompter
            .prompt_pin(&PinPromptPurpose::UnlockCashier)
            .await
        {
            Ok(p) => p,
            Err(err) => return agent_err_to_http(&err),
        };
        match self
            .engine
            .dispatch(Intent::UnlockVaultV2(UnlockVaultV2Request {
                actor_id: VaultV2ActorId(actor_bytes),
                pin,
                cert_validity,
            }))
            .await
        {
            Ok(state) => json_ok_response(
                format!(
                    "{{\"ok\":true,\"state\":{}}}",
                    serialize_app_view_state(&state)
                ),
                None,
            ),
            Err(err) => engine_err_to_http(&err),
        }
    }

    async fn route_vault_lock(&self) -> HttpRawResponse {
        match self.engine.dispatch(Intent::LockShiftChange).await {
            Ok(state) => json_ok_response(
                format!(
                    "{{\"ok\":true,\"state\":{}}}",
                    serialize_app_view_state(&state)
                ),
                None,
            ),
            Err(err) => engine_err_to_http(&err),
        }
    }

    async fn route_vault_activity(&self) -> HttpRawResponse {
        match self.engine.dispatch(Intent::RecordActivity).await {
            Ok(state) => json_ok_response(
                format!(
                    "{{\"ok\":true,\"state\":{}}}",
                    serialize_app_view_state(&state)
                ),
                None,
            ),
            Err(err) => engine_err_to_http(&err),
        }
    }

    async fn route_catalog_upsert(&self, body: &[u8]) -> HttpRawResponse {
        let map = match parse_json_object_bounded(body) {
            Ok(m) => m,
            Err(err) => return agent_err_to_http(&err),
        };
        let item_id = match req_item_id(&map, "item_id") {
            Ok(id) => id,
            Err(err) => return agent_err_to_http(&err),
        };
        let sku = opt_string(&map, "sku");
        let item_name = opt_string(&map, "item_name");
        let selling_price_minor = match opt_i64(&map, "selling_price_minor") {
            Ok(v) => v,
            Err(err) => return agent_err_to_http(&err),
        };
        let is_active = opt_bool(&map, "is_active");

        match self
            .engine
            .dispatch(Intent::UpsertCatalogItem {
                item_id,
                sku,
                item_name,
                selling_price_minor,
                is_active,
            })
            .await
        {
            Ok(state) => json_ok_response(
                format!(
                    "{{\"ok\":true,\"state\":{}}}",
                    serialize_app_view_state(&state)
                ),
                None,
            ),
            Err(err) => engine_err_to_http(&err),
        }
    }

    async fn route_catalog_price(&self, body: &[u8]) -> HttpRawResponse {
        let map = match parse_json_object_bounded(body) {
            Ok(m) => m,
            Err(err) => return agent_err_to_http(&err),
        };
        let item_id = match req_item_id(&map, "item_id") {
            Ok(id) => id,
            Err(err) => return agent_err_to_http(&err),
        };
        let selling_price_minor = match opt_i64(&map, "selling_price_minor") {
            Ok(v) => v,
            Err(err) => return agent_err_to_http(&err),
        };
        let is_active = opt_bool(&map, "is_active");
        let requested_approver = match map.get("approver_actor_id") {
            Some(JsonVal::Str(s)) if !s.trim().is_empty() => match parse_hex_uuid(s) {
                Ok(b) => Some(atago_core::ids::ActorId::from_bytes(b)),
                Err(err) => return agent_err_to_http(&err),
            },
            _ => None,
        };

        let pin = match self
            .pin_prompter
            .prompt_pin(&PinPromptPurpose::StepUpApproval {
                action_label: "Perubahan Harga Katalog".to_owned(),
            })
            .await
        {
            Ok(p) => p,
            Err(err) => return agent_err_to_http(&err),
        };
        let allow_owner_fallback = opt_bool(&map, "allow_owner_fallback").unwrap_or(true);

        match self
            .engine
            .dispatch_step_up_with_pin_v2(StepUpWithPinV2Request {
                approver_actor_id: requested_approver,
                pin,
                allow_owner_fallback,
                allowed_supervisor_actor_ids: self.allowed_supervisor_actor_ids(),
                action: StepUpV2Action::UpdateCatalogPrice {
                    item_id,
                    selling_price_minor,
                    is_active,
                },
            })
            .await
        {
            Ok(state) => json_ok_response(
                format!(
                    "{{\"ok\":true,\"state\":{}}}",
                    serialize_app_view_state(&state)
                ),
                None,
            ),
            Err(err) => engine_err_to_http(&err),
        }
    }

    async fn route_cart_add(&self, body: &[u8]) -> HttpRawResponse {
        let map = match parse_json_object_bounded(body) {
            Ok(m) => m,
            Err(err) => return agent_err_to_http(&err),
        };
        let qty_scaled = match req_u64(&map, "qty_scaled") {
            Ok(q) => q,
            Err(err) => return agent_err_to_http(&err),
        };
        let item_id = if let Some(JsonVal::Str(raw_bc)) = map.get("barcode") {
            let normalized = match normalize_barcode_scan(raw_bc) {
                Ok(bc) => bc,
                Err(err) => return agent_err_to_http(&err),
            };
            let current = self.engine.current_state();
            if current.vault_status != VaultUiStatus::Unlocked {
                return engine_err_to_http(&ClientEngineError::VaultLocked);
            }
            match resolve_catalog_item_by_barcode(&current.catalog, &normalized) {
                Some(id) => id,
                None => return engine_err_to_http(&ClientEngineError::ItemNotFound),
            }
        } else {
            match req_item_id(&map, "item_id") {
                Ok(id) => id,
                Err(err) => return agent_err_to_http(&err),
            }
        };

        match self
            .engine
            .dispatch(Intent::AddCartItem {
                item_id,
                qty_scaled,
            })
            .await
        {
            Ok(state) => json_ok_response(
                format!(
                    "{{\"ok\":true,\"state\":{}}}",
                    serialize_app_view_state(&state)
                ),
                None,
            ),
            Err(err) => engine_err_to_http(&err),
        }
    }

    async fn route_cart_qty(&self, body: &[u8]) -> HttpRawResponse {
        let map = match parse_json_object_bounded(body) {
            Ok(m) => m,
            Err(err) => return agent_err_to_http(&err),
        };
        let item_id = match req_item_id(&map, "item_id") {
            Ok(id) => id,
            Err(err) => return agent_err_to_http(&err),
        };
        let qty_scaled = match req_u64(&map, "qty_scaled") {
            Ok(q) => q,
            Err(err) => return agent_err_to_http(&err),
        };
        match self
            .engine
            .dispatch(Intent::SetCartItemQty {
                item_id,
                qty_scaled,
            })
            .await
        {
            Ok(state) => json_ok_response(
                format!(
                    "{{\"ok\":true,\"state\":{}}}",
                    serialize_app_view_state(&state)
                ),
                None,
            ),
            Err(err) => engine_err_to_http(&err),
        }
    }

    async fn route_cart_remove(&self, body: &[u8]) -> HttpRawResponse {
        let map = match parse_json_object_bounded(body) {
            Ok(m) => m,
            Err(err) => return agent_err_to_http(&err),
        };
        let item_id = match req_item_id(&map, "item_id") {
            Ok(id) => id,
            Err(err) => return agent_err_to_http(&err),
        };
        match self
            .engine
            .dispatch(Intent::RemoveCartItem { item_id })
            .await
        {
            Ok(state) => json_ok_response(
                format!(
                    "{{\"ok\":true,\"state\":{}}}",
                    serialize_app_view_state(&state)
                ),
                None,
            ),
            Err(err) => engine_err_to_http(&err),
        }
    }

    async fn route_cart_clear(&self) -> HttpRawResponse {
        match self.engine.dispatch(Intent::ClearCart).await {
            Ok(state) => json_ok_response(
                format!(
                    "{{\"ok\":true,\"state\":{}}}",
                    serialize_app_view_state(&state)
                ),
                None,
            ),
            Err(err) => engine_err_to_http(&err),
        }
    }

    async fn route_checkout(&self, body: &[u8]) -> HttpRawResponse {
        let map = match parse_json_object_bounded(body) {
            Ok(m) => m,
            Err(err) => return agent_err_to_http(&err),
        };
        let cash_received_minor = match opt_i64(&map, "cash_received_minor") {
            Ok(v) => v,
            Err(err) => return agent_err_to_http(&err),
        };
        let print_receipt = opt_bool(&map, "print_receipt").unwrap_or(false);
        let open_drawer = opt_bool(&map, "open_drawer").unwrap_or(false);

        let idempotency_id = match map.get("client_intent_id") {
            Some(JsonVal::Str(s)) if !s.trim().is_empty() => match parse_hex_uuid(s) {
                Ok(id) => Some(id),
                Err(err) => return agent_err_to_http(&err),
            },
            _ => None,
        };
        let request_digest = sha256(body);

        if let Some(intent_id) = idempotency_id {
            if let Ok(cache) = self.checkout_cache.lock() {
                if let Some(existing) = cache.get(&intent_id) {
                    if existing.request_digest == request_digest {
                        return json_ok_response(existing.response_json.clone(), None);
                    }
                    return json_error_response(
                        409,
                        "CHECKOUT_IDEMPOTENCY_CONFLICT",
                        &AgentError::CheckoutIdempotencyConflict.to_string(),
                    );
                }
            }
        }

        let state = match self
            .engine
            .dispatch(Intent::CheckoutSale {
                cash_received_minor,
            })
            .await
        {
            Ok(st) => st,
            Err(err) => return engine_err_to_http(&err),
        };

        // Post-commit peripheral actions: failures emit warnings without rolling back saved SQLCipher sales.
        let mut warnings = Vec::new();
        let mut printed = false;
        if print_receipt {
            if let Some(receipt) = state.last_receipt.as_ref() {
                match self.peripheral_hal.print_receipt(receipt).await {
                    Ok(did_print) => printed = did_print,
                    Err(err) => warnings.push(err.to_string()),
                }
            }
        }
        let mut drawer_opened = false;
        if open_drawer {
            match self.peripheral_hal.kick_cash_drawer().await {
                Ok(did_kick) => drawer_opened = did_kick,
                Err(err) => warnings.push(err.to_string()),
            }
        }
        let printer_warning_json = if warnings.is_empty() {
            "null".to_owned()
        } else {
            json_quote(&warnings.join(" | "))
        };

        let response_json = format!(
            "{{\"ok\":true,\"sale_committed\":true,\"printed\":{printed},\"drawer_opened\":{drawer_opened},\"printer_warning\":{printer_warning_json},\"state\":{}}}",
            serialize_app_view_state(&state)
        );

        if let Some(intent_id) = idempotency_id {
            if let Ok(mut cache) = self.checkout_cache.lock() {
                if cache.len() >= MAX_IDEMPOTENCY_ENTRIES {
                    if let Some(oldest_key) = cache.keys().next().copied() {
                        cache.remove(&oldest_key);
                    }
                }
                cache.insert(
                    intent_id,
                    CachedCheckoutRecord {
                        request_digest,
                        response_json: response_json.clone(),
                    },
                );
            }
        }

        json_ok_response(response_json, None)
    }

    async fn route_sale_void(&self, body: &[u8]) -> HttpRawResponse {
        let map = match parse_json_object_bounded(body) {
            Ok(m) => m,
            Err(err) => return agent_err_to_http(&err),
        };
        let parent_event_id = match req_event_id(&map, "parent_event_id") {
            Ok(id) => id,
            Err(err) => return agent_err_to_http(&err),
        };
        let requested_approver = match map.get("approver_actor_id") {
            Some(JsonVal::Str(s)) if !s.trim().is_empty() => match parse_hex_uuid(s) {
                Ok(b) => Some(atago_core::ids::ActorId::from_bytes(b)),
                Err(err) => return agent_err_to_http(&err),
            },
            _ => None,
        };
        let print_receipt = opt_bool(&map, "print_receipt").unwrap_or(false);

        let pin = match self
            .pin_prompter
            .prompt_pin(&PinPromptPurpose::StepUpApproval {
                action_label: "Pembatalan Transaksi (Void)".to_owned(),
            })
            .await
        {
            Ok(p) => p,
            Err(err) => return agent_err_to_http(&err),
        };
        let allow_owner_fallback = opt_bool(&map, "allow_owner_fallback").unwrap_or(true);

        let state = match self
            .engine
            .dispatch_step_up_with_pin_v2(StepUpWithPinV2Request {
                approver_actor_id: requested_approver,
                pin,
                allow_owner_fallback,
                allowed_supervisor_actor_ids: self.allowed_supervisor_actor_ids(),
                action: StepUpV2Action::VoidSale { parent_event_id },
            })
            .await
        {
            Ok(st) => st,
            Err(err) => return engine_err_to_http(&err),
        };

        let mut printed = false;
        let mut warning = None;
        if print_receipt {
            if let Some(receipt) = state.last_receipt.as_ref() {
                match self.peripheral_hal.print_receipt(receipt).await {
                    Ok(ok) => printed = ok,
                    Err(err) => warning = Some(err.to_string()),
                }
            }
        }
        let warn_json = warning
            .as_deref()
            .map_or_else(|| "null".to_owned(), json_quote);

        json_ok_response(
            format!(
                "{{\"ok\":true,\"printed\":{printed},\"printer_warning\":{warn_json},\"state\":{}}}",
                serialize_app_view_state(&state)
            ),
            None,
        )
    }

    async fn route_sync_now(&self) -> HttpRawResponse {
        match self.engine.dispatch(Intent::SyncNow).await {
            Ok(state) => json_ok_response(
                format!(
                    "{{\"ok\":true,\"state\":{}}}",
                    serialize_app_view_state(&state)
                ),
                None,
            ),
            Err(err) => engine_err_to_http(&err),
        }
    }

    async fn route_recovery_resign(&self, body: &[u8]) -> HttpRawResponse {
        let map = match parse_json_object_bounded(body) {
            Ok(m) => m,
            Err(err) => return agent_err_to_http(&err),
        };
        let original_event_id = match req_event_id(&map, "original_event_id") {
            Ok(id) => id,
            Err(err) => return agent_err_to_http(&err),
        };
        let needs_step_up = opt_bool(&map, "requires_step_up").unwrap_or(false);
        let requested_approver = match map.get("approver_actor_id") {
            Some(JsonVal::Str(s)) if !s.trim().is_empty() => match parse_hex_uuid(s) {
                Ok(b) => Some(atago_core::ids::ActorId::from_bytes(b)),
                Err(err) => return agent_err_to_http(&err),
            },
            _ => None,
        };
        let dispatch_res = if needs_step_up {
            let pin = match self
                .pin_prompter
                .prompt_pin(&PinPromptPurpose::StepUpApproval {
                    action_label: "Penandatanganan Ulang Pemulihan Outbox".to_owned(),
                })
                .await
            {
                Ok(p) => p,
                Err(err) => return agent_err_to_http(&err),
            };
            let allow_owner_fallback = opt_bool(&map, "allow_owner_fallback").unwrap_or(true);
            self.engine
                .dispatch_step_up_with_pin_v2(StepUpWithPinV2Request {
                    approver_actor_id: requested_approver,
                    pin,
                    allow_owner_fallback,
                    allowed_supervisor_actor_ids: self.allowed_supervisor_actor_ids(),
                    action: StepUpV2Action::ResignRecoveryEvent { original_event_id },
                })
                .await
        } else {
            self.engine
                .dispatch(Intent::ResignRecoveryEvent {
                    original_event_id,
                    approver: None,
                })
                .await
        };

        match dispatch_res {
            Ok(state) => json_ok_response(
                format!(
                    "{{\"ok\":true,\"state\":{}}}",
                    serialize_app_view_state(&state)
                ),
                None,
            ),
            Err(err) => engine_err_to_http(&err),
        }
    }

    async fn route_recovery_abandon(&self, body: &[u8]) -> HttpRawResponse {
        let map = match parse_json_object_bounded(body) {
            Ok(m) => m,
            Err(err) => return agent_err_to_http(&err),
        };
        let original_event_id = match req_event_id(&map, "original_event_id") {
            Ok(id) => id,
            Err(err) => return agent_err_to_http(&err),
        };
        match self
            .engine
            .dispatch(Intent::AbandonRecoveryEvent { original_event_id })
            .await
        {
            Ok(state) => json_ok_response(
                format!(
                    "{{\"ok\":true,\"state\":{}}}",
                    serialize_app_view_state(&state)
                ),
                None,
            ),
            Err(err) => engine_err_to_http(&err),
        }
    }

    async fn route_peripheral_print_last(&self) -> HttpRawResponse {
        let state = self.engine.current_state();
        if state.vault_status != VaultUiStatus::Unlocked {
            return engine_err_to_http(&ClientEngineError::VaultLocked);
        }
        let Some(receipt) = state.last_receipt.as_ref() else {
            return json_error_response(
                404,
                "NO_RECEIPT_AVAILABLE",
                "Belum ada struk aktif pada sesi kasir ini.",
            );
        };
        match self.peripheral_hal.print_receipt(receipt).await {
            Ok(printed) => json_ok_response(format!("{{\"ok\":true,\"printed\":{printed}}}"), None),
            Err(err) => agent_err_to_http(&err),
        }
    }

    async fn route_peripheral_open_drawer(&self) -> HttpRawResponse {
        let state = self.engine.current_state();
        if state.vault_status != VaultUiStatus::Unlocked {
            return engine_err_to_http(&ClientEngineError::VaultLocked);
        }
        if matches!(self.engine.sandbox_active().await, Ok(true)) {
            return crate::fulfillment_sandbox_ipc::sandbox_blocked_response(
                atago_client_engine::sandbox::SandboxBlockedSideEffect::CashDrawerRj11,
            );
        }
        match self.peripheral_hal.kick_cash_drawer().await {
            Ok(opened) => {
                json_ok_response(format!("{{\"ok\":true,\"drawer_opened\":{opened}}}"), None)
            }
            Err(err) => agent_err_to_http(&err),
        }
    }
}

/// Running local TLS 1.3 loopback HTTPS server handle.
pub struct LoopbackAgentServer<P> {
    local_addr: SocketAddr,
    tls_bundle: LoopbackTlsBundle,
    runtime: Arc<LocalAgentRuntime<P>>,
    shutdown_tx: watch::Sender<bool>,
    join_handle: tokio::task::JoinHandle<()>,
}

impl<P> LoopbackAgentServer<P>
where
    P: OsPinPromptPort + 'static,
{
    /// Provisions per-device TLS 1.3 material, binds socket, and starts accepting TLS 1.3 connections.
    pub async fn start(
        config: AgentConfig,
        engine: ClientEngineHandle,
        pin_prompter: P,
        peripheral_hal: PosPeripheralHal,
    ) -> Result<Self, AgentError> {
        let bind_addr = config.bind_mode.validated_socket_addr()?;
        let tls_bundle = load_or_provision_loopback_tls(&config.state_dir)?;
        let acceptor = Arc::new(build_loopback_tls13_acceptor(&tls_bundle)?);

        let mut entropy = atago_vault_platform::OsEntropy::new();
        let pairing_token = generate_pairing_token_hex(&mut entropy)?;
        let session_cookie = generate_pairing_token_hex(&mut entropy)?;

        let listener = TcpListener::bind(bind_addr)
            .await
            .map_err(|_| AgentError::TlsProvisioningFailed)?;
        let actual_addr = listener
            .local_addr()
            .map_err(|_| AgentError::TlsProvisioningFailed)?;

        let runtime = Arc::new(LocalAgentRuntime::new(
            config,
            actual_addr,
            engine,
            pin_prompter,
            peripheral_hal,
            pairing_token,
            session_cookie,
        ));

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let rt_clone = Arc::clone(&runtime);
        let join_handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((tcp, _peer)) = accepted else {
                            continue;
                        };
                        let acc = Arc::clone(&acceptor);
                        let rt = Arc::clone(&rt_clone);
                        tokio::spawn(async move {
                            let _ = serve_single_tls_connection(tcp, &acc, &rt).await;
                        });
                    }
                }
            }
        });

        Ok(Self {
            local_addr: actual_addr,
            tls_bundle,
            runtime,
            shutdown_tx,
            join_handle,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn tls_bundle(&self) -> &LoopbackTlsBundle {
        &self.tls_bundle
    }

    pub fn pairing_token(&self) -> &str {
        self.runtime.pairing_token()
    }

    pub fn runtime(&self) -> &Arc<LocalAgentRuntime<P>> {
        &self.runtime
    }

    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.join_handle.await;
    }
}

async fn serve_single_tls_connection<P>(
    tcp: TcpStream,
    acceptor: &SslAcceptor,
    runtime: &LocalAgentRuntime<P>,
) -> Result<(), AgentError>
where
    P: OsPinPromptPort + 'static,
{
    let ssl = Ssl::new(acceptor.context()).map_err(|_| AgentError::TlsProvisioningFailed)?;
    let mut tls_stream = SslStream::new(ssl, tcp).map_err(|_| AgentError::TlsProvisioningFailed)?;
    tokio::time::timeout(CONNECTION_IO_TIMEOUT, Pin::new(&mut tls_stream).accept())
        .await
        .map_err(|_| AgentError::TlsProvisioningFailed)?
        .map_err(|_| AgentError::TlsProvisioningFailed)?;

    let req = read_bounded_http_request(&mut tls_stream).await?;
    let mut resp = runtime.handle_http_request(&req).await;
    if let Some(origin) = req.header("origin") {
        let trimmed = origin.trim();
        if runtime
            .allowed_origins()
            .iter()
            .any(|o| o.eq_ignore_ascii_case(trimmed))
            && !resp
                .headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("access-control-allow-origin"))
        {
            resp.headers
                .push(("Access-Control-Allow-Origin".to_owned(), trimmed.to_owned()));
            resp.headers.push((
                "Access-Control-Allow-Credentials".to_owned(),
                "true".to_owned(),
            ));
            resp.headers.push(("Vary".to_owned(), "Origin".to_owned()));
        }
    }
    write_http_response(&mut tls_stream, &resp).await?;
    let _ = tls_stream.shutdown().await;
    Ok(())
}

/// Parsed bounded HTTP/1.1 request received on the loopback TLS 1.3 socket.
#[derive(Debug, Clone)]
pub struct ParsedHttpRequest {
    pub method: String,
    pub path: String,
    pub has_query: bool,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl ParsedHttpRequest {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Raw HTTP/1.1 response emitted by `atago-agent`.
#[derive(Debug, Clone)]
pub struct HttpRawResponse {
    pub status: u16,
    pub reason: &'static str,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

async fn read_bounded_http_request(
    stream: &mut SslStream<TcpStream>,
) -> Result<ParsedHttpRequest, AgentError> {
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; HTTP_READ_CHUNK_BYTES];
    let head_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() >= MAX_LOCAL_HTTP_HEAD_BYTES {
            return Err(AgentError::UnauthorizedOriginOrPairingToken);
        }
        let n = tokio::time::timeout(CONNECTION_IO_TIMEOUT, stream.read(&mut chunk))
            .await
            .map_err(|_| AgentError::UnauthorizedOriginOrPairingToken)?
            .map_err(|_| AgentError::UnauthorizedOriginOrPairingToken)?;
        if n == 0 {
            return Err(AgentError::UnauthorizedOriginOrPairingToken);
        }
        let slice = chunk
            .get(..n)
            .ok_or(AgentError::UnauthorizedOriginOrPairingToken)?;
        if buf.len().saturating_add(slice.len())
            > MAX_LOCAL_HTTP_HEAD_BYTES.saturating_add(HTTP_READ_CHUNK_BYTES)
        {
            return Err(AgentError::UnauthorizedOriginOrPairingToken);
        }
        buf.extend_from_slice(slice);
    };

    let head_bytes = buf
        .get(..head_end)
        .ok_or(AgentError::UnauthorizedOriginOrPairingToken)?;
    let head_str = std::str::from_utf8(head_bytes)
        .map_err(|_| AgentError::UnauthorizedOriginOrPairingToken)?;
    let mut lines = head_str.split("\r\n");
    let req_line = lines
        .next()
        .ok_or(AgentError::UnauthorizedOriginOrPairingToken)?;
    let mut parts = req_line.split_whitespace();
    let method = parts
        .next()
        .ok_or(AgentError::UnauthorizedOriginOrPairingToken)?
        .to_owned();
    let raw_target = parts
        .next()
        .ok_or(AgentError::UnauthorizedOriginOrPairingToken)?;
    let has_query = raw_target.contains('?');
    let path = raw_target
        .split(['?', '#'])
        .next()
        .unwrap_or(raw_target)
        .to_owned();

    let mut headers = Vec::new();
    let mut content_length: usize = 0;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (k, v) = line
            .split_once(':')
            .ok_or(AgentError::UnauthorizedOriginOrPairingToken)?;
        let key = k.trim().to_owned();
        let val = v.trim().to_owned();
        if key.eq_ignore_ascii_case("content-length") {
            content_length = val
                .parse()
                .map_err(|_| AgentError::UnauthorizedOriginOrPairingToken)?;
            if content_length > MAX_LOCAL_IPC_BODY_BYTES {
                return Err(AgentError::UnauthorizedOriginOrPairingToken);
            }
        }
        headers.push((key, val));
    }

    let initial_body = buf.get(head_end.saturating_add(4)..).unwrap_or(&[]);
    let mut body = Vec::with_capacity(content_length);
    let take_init = initial_body.len().min(content_length);
    if let Some(prefix) = initial_body.get(..take_init) {
        body.extend_from_slice(prefix);
    }
    while body.len() < content_length {
        let n = tokio::time::timeout(CONNECTION_IO_TIMEOUT, stream.read(&mut chunk))
            .await
            .map_err(|_| AgentError::UnauthorizedOriginOrPairingToken)?
            .map_err(|_| AgentError::UnauthorizedOriginOrPairingToken)?;
        if n == 0 {
            return Err(AgentError::UnauthorizedOriginOrPairingToken);
        }
        let rem = content_length.saturating_sub(body.len());
        let slice = chunk
            .get(..n.min(rem))
            .ok_or(AgentError::UnauthorizedOriginOrPairingToken)?;
        body.extend_from_slice(slice);
    }

    Ok(ParsedHttpRequest {
        method,
        path,
        has_query,
        headers,
        body,
    })
}

async fn write_http_response(
    stream: &mut SslStream<TcpStream>,
    resp: &HttpRawResponse,
) -> Result<(), AgentError> {
    let mut head = format!("HTTP/1.1 {} {}\r\n", resp.status, resp.reason);
    for (k, v) in &resp.headers {
        if !k.bytes().any(|b| b == b'\r' || b == b'\n')
            && !v.bytes().any(|b| b == b'\r' || b == b'\n')
        {
            head.push_str(k);
            head.push_str(": ");
            head.push_str(v);
            head.push_str("\r\n");
        }
    }
    head.push_str(&format!("Content-Length: {}\r\n", resp.body.len()));
    head.push_str("Connection: close\r\n\r\n");

    tokio::time::timeout(CONNECTION_IO_TIMEOUT, stream.write_all(head.as_bytes()))
        .await
        .map_err(|_| AgentError::TlsProvisioningFailed)?
        .map_err(|_| AgentError::TlsProvisioningFailed)?;
    if !resp.body.is_empty() {
        tokio::time::timeout(CONNECTION_IO_TIMEOUT, stream.write_all(&resp.body))
            .await
            .map_err(|_| AgentError::TlsProvisioningFailed)?
            .map_err(|_| AgentError::TlsProvisioningFailed)?;
    }
    tokio::time::timeout(CONNECTION_IO_TIMEOUT, stream.flush())
        .await
        .map_err(|_| AgentError::TlsProvisioningFailed)?
        .map_err(|_| AgentError::TlsProvisioningFailed)
}

fn base_security_headers() -> Vec<(String, String)> {
    vec![
        ("X-Content-Type-Options".to_owned(), "nosniff".to_owned()),
        ("X-Frame-Options".to_owned(), "DENY".to_owned()),
        ("Referrer-Policy".to_owned(), "no-referrer".to_owned()),
        (
            "Content-Security-Policy".to_owned(),
            STRICT_WEB_UI_CSP.to_owned(),
        ),
    ]
}

pub(crate) fn json_ok_response(body_json: String, origin: Option<&str>) -> HttpRawResponse {
    let mut headers = base_security_headers();
    headers.push((
        "Content-Type".to_owned(),
        "application/json; charset=utf-8".to_owned(),
    ));
    headers.push(("Cache-Control".to_owned(), "no-store".to_owned()));
    if let Some(orig) = origin {
        headers.push((
            "Access-Control-Allow-Origin".to_owned(),
            orig.trim().to_owned(),
        ));
        headers.push((
            "Access-Control-Allow-Credentials".to_owned(),
            "true".to_owned(),
        ));
        headers.push(("Vary".to_owned(), "Origin".to_owned()));
    }
    HttpRawResponse {
        status: 200,
        reason: "OK",
        headers,
        body: body_json.into_bytes(),
    }
}

pub(crate) fn json_error_response(status: u16, code: &str, message: &str) -> HttpRawResponse {
    let reason = match status {
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Payload Too Large",
        415 => "Unsupported Media Type",
        423 => "Locked",
        429 => "Too Many Requests",
        503 => "Service Unavailable",
        _ => "Unprocessable Entity",
    };
    let mut headers = base_security_headers();
    headers.push((
        "Content-Type".to_owned(),
        "application/json; charset=utf-8".to_owned(),
    ));
    headers.push(("Cache-Control".to_owned(), "no-store".to_owned()));
    let body = format!(
        "{{\"ok\":false,\"error_code\":{},\"message\":{}}}",
        json_quote(code),
        json_quote(message)
    );
    HttpRawResponse {
        status,
        reason,
        headers,
        body: body.into_bytes(),
    }
}

pub(crate) fn agent_err_to_http(err: &AgentError) -> HttpRawResponse {
    match err {
        AgentError::UnauthorizedOriginOrPairingToken
        | AgentError::StaticUiIntegrityFailed
        | AgentError::InsecureNonLoopbackBindRejected => {
            json_error_response(403, "FORBIDDEN", &err.to_string())
        }
        AgentError::PinPromptCancelledOrTimedOut | AgentError::GuiSessionUnavailable => {
            json_error_response(403, "PIN_PROMPT_FAILED", &err.to_string())
        }
        AgentError::ActorCredentialsUnavailable => {
            json_error_response(403, "ACTOR_UNAVAILABLE", &err.to_string())
        }
        AgentError::SessionLocked(_) => {
            json_error_response(423, "SESSION_LOCKED", &err.to_string())
        }
        AgentError::CheckoutIdempotencyConflict => {
            json_error_response(409, "IDEMPOTENCY_CONFLICT", &err.to_string())
        }
        AgentError::CertExpiredOffline => {
            json_error_response(403, "CERT_EXPIRED_OFFLINE", &err.to_string())
        }
        AgentError::OwnerKeyRosterSyncRequired => {
            json_error_response(409, "OWNER_KEY_ROSTER_SYNC_REQUIRED", &err.to_string())
        }
        AgentError::AgentAlreadyEnrolled => {
            json_error_response(409, "AGENT_ALREADY_ENROLLED", &err.to_string())
        }
        AgentError::AgentUnenrolled => {
            json_error_response(409, "AGENT_UNENROLLED", &err.to_string())
        }
        AgentError::AgentStateCorruptOrIncomplete => {
            json_error_response(503, "AGENT_STATE_CORRUPT_OR_INCOMPLETE", &err.to_string())
        }
        AgentError::ApproverSameAsActor => {
            json_error_response(403, "APPROVER_SAME_AS_ACTOR", &err.to_string())
        }
        AgentError::SupervisorSlotNotEnrolled => {
            json_error_response(403, "SUPERVISOR_SLOT_NOT_ENROLLED", &err.to_string())
        }
        AgentError::SoftwareFallbackDisallowedHighValue => json_error_response(
            403,
            "SOFTWARE_FALLBACK_DISALLOWED_HIGH_VALUE",
            &err.to_string(),
        ),
        AgentError::Engine(e) => engine_err_to_http(e),
        _ => json_error_response(400, "AGENT_ERROR", &err.to_string()),
    }
}

pub(crate) fn engine_err_to_http(err: &ClientEngineError) -> HttpRawResponse {
    if let Some(resp) = crate::fulfillment_sandbox_ipc::map_gamma5_engine_error(err) {
        return resp;
    }
    match err {
        ClientEngineError::VaultLocked
        | ClientEngineError::SessionLocked(_)
        | ClientEngineError::PinWipeRequired => {
            json_error_response(423, "VAULT_LOCKED", &err.to_string())
        }
        ClientEngineError::InvalidPin { remaining } => {
            let body = format!(
                "{{\"ok\":false,\"error_code\":\"INVALID_PIN\",\"remaining\":{remaining},\"message\":{}}}",
                json_quote(&err.to_string())
            );
            let mut headers = base_security_headers();
            headers.push((
                "Content-Type".to_owned(),
                "application/json; charset=utf-8".to_owned(),
            ));
            HttpRawResponse {
                status: 403,
                reason: "Forbidden",
                headers,
                body: body.into_bytes(),
            }
        }
        ClientEngineError::OwnerRoleRequired => {
            json_error_response(403, "FORBIDDEN_OWNER_ROLE", &err.to_string())
        }
        ClientEngineError::ApproverSameAsActor => {
            json_error_response(403, "APPROVER_SAME_AS_ACTOR", &err.to_string())
        }
        ClientEngineError::SupervisorSlotNotEnrolled => {
            json_error_response(403, "SUPERVISOR_SLOT_NOT_ENROLLED", &err.to_string())
        }
        ClientEngineError::SoftwareFallbackDisallowedHighValue => json_error_response(
            403,
            "SOFTWARE_FALLBACK_DISALLOWED_HIGH_VALUE",
            &err.to_string(),
        ),
        ClientEngineError::PinBackoffActive { remaining_ms } => {
            let body = format!(
                "{{\"ok\":false,\"error_code\":\"PIN_BACKOFF_ACTIVE\",\"remaining_ms\":{remaining_ms},\"message\":{}}}",
                json_quote(&err.to_string())
            );
            let mut headers = base_security_headers();
            headers.push((
                "Content-Type".to_owned(),
                "application/json; charset=utf-8".to_owned(),
            ));
            HttpRawResponse {
                status: 429,
                reason: "Too Many Requests",
                headers,
                body: body.into_bytes(),
            }
        }
        ClientEngineError::VaultV2(VaultV2Error::WrongPin { backoff_ms }) => {
            let body = format!(
                "{{\"ok\":false,\"error_code\":\"INVALID_PIN\",\"backoff_ms\":{backoff_ms},\"message\":{}}}",
                json_quote(&err.to_string())
            );
            let mut headers = base_security_headers();
            headers.push((
                "Content-Type".to_owned(),
                "application/json; charset=utf-8".to_owned(),
            ));
            HttpRawResponse {
                status: 403,
                reason: "Forbidden",
                headers,
                body: body.into_bytes(),
            }
        }
        ClientEngineError::ItemNotFound
        | ClientEngineError::ParentSaleNotFound
        | ClientEngineError::RecoveryEventNotFound => {
            json_error_response(404, "NOT_FOUND", &err.to_string())
        }
        _ => json_error_response(422, "ENGINE_REJECTED", &err.to_string()),
    }
}

// --- Zero-dependency, float-free, bounded JSON object parser for local IPC payloads ---

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum JsonVal {
    Null,
    Bool(bool),
    Int(i64),
    Uint(u64),
    Str(String),
}

pub(crate) fn parse_json_object_bounded(
    raw: &[u8],
) -> Result<BTreeMap<String, JsonVal>, AgentError> {
    if raw.len() > MAX_LOCAL_IPC_BODY_BYTES {
        return Err(AgentError::PeripheralIoFailed(
            "Ukuran muatan JSON melebihi 1 MiB.".to_owned(),
        ));
    }
    let text = std::str::from_utf8(raw)
        .map_err(|_| AgentError::PeripheralIoFailed("JSON bukan UTF-8 valid.".to_owned()))?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(BTreeMap::new());
    }
    let mut parser = JsonCursor::new(trimmed);
    parser.skip_ws();
    parser.expect_byte(b'{')?;
    let mut out = BTreeMap::new();
    parser.skip_ws();
    if parser.peek_byte() == Some(b'}') {
        let _ = parser.next_byte();
        return Ok(out);
    }
    loop {
        parser.skip_ws();
        let key = parser.parse_string()?;
        parser.skip_ws();
        parser.expect_byte(b':')?;
        parser.skip_ws();
        let val = parser.parse_scalar_or_skip()?;
        out.insert(key, val);
        parser.skip_ws();
        match parser.next_byte() {
            Some(b',') => continue,
            Some(b'}') => break,
            _ => {
                return Err(AgentError::PeripheralIoFailed(
                    "Struktur objek JSON tidak valid.".to_owned(),
                ))
            }
        }
    }
    Ok(out)
}

struct JsonCursor<'a> {
    src: &'a str,
    pos: usize,
}

impl<'a> JsonCursor<'a> {
    const fn new(src: &'a str) -> Self {
        Self { src, pos: 0 }
    }

    fn remaining(&self) -> &'a str {
        self.src.get(self.pos..).unwrap_or("")
    }

    fn peek_byte(&self) -> Option<u8> {
        self.remaining().as_bytes().first().copied()
    }

    fn next_byte(&mut self) -> Option<u8> {
        let b = self.peek_byte()?;
        self.pos = self.pos.saturating_add(1);
        Some(b)
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek_byte() {
            if b.is_ascii_whitespace() {
                self.pos = self.pos.saturating_add(1);
            } else {
                break;
            }
        }
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), AgentError> {
        if self.next_byte() == Some(expected) {
            Ok(())
        } else {
            Err(AgentError::PeripheralIoFailed(
                "Token JSON tidak sesuai.".to_owned(),
            ))
        }
    }

    fn parse_string(&mut self) -> Result<String, AgentError> {
        self.expect_byte(b'"')?;
        let mut out = String::new();
        loop {
            let rem = self.remaining();
            let Some(ch) = rem.chars().next() else {
                return Err(AgentError::PeripheralIoFailed(
                    "String JSON tidak tertutup.".to_owned(),
                ));
            };
            self.pos = self.pos.saturating_add(ch.len_utf8());
            if ch == '"' {
                return Ok(out);
            }
            if ch == '\\' {
                let esc = self.next_byte().ok_or_else(|| {
                    AgentError::PeripheralIoFailed("Escape JSON terpotong.".to_owned())
                })?;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    _ => {
                        return Err(AgentError::PeripheralIoFailed(
                            "Karakter escape JSON tidak didukung.".to_owned(),
                        ))
                    }
                }
            } else {
                out.push(ch);
            }
        }
    }

    fn parse_scalar_or_skip(&mut self) -> Result<JsonVal, AgentError> {
        match self.peek_byte() {
            Some(b'"') => Ok(JsonVal::Str(self.parse_string()?)),
            Some(b't') => {
                if self.remaining().starts_with("true") {
                    self.pos = self.pos.saturating_add(4);
                    Ok(JsonVal::Bool(true))
                } else {
                    Err(AgentError::PeripheralIoFailed(
                        "Literal boolean JSON tidak valid.".to_owned(),
                    ))
                }
            }
            Some(b'f') => {
                if self.remaining().starts_with("false") {
                    self.pos = self.pos.saturating_add(5);
                    Ok(JsonVal::Bool(false))
                } else {
                    Err(AgentError::PeripheralIoFailed(
                        "Literal boolean JSON tidak valid.".to_owned(),
                    ))
                }
            }
            Some(b'n') => {
                if self.remaining().starts_with("null") {
                    self.pos = self.pos.saturating_add(4);
                    Ok(JsonVal::Null)
                } else {
                    Err(AgentError::PeripheralIoFailed(
                        "Literal null JSON tidak valid.".to_owned(),
                    ))
                }
            }
            Some(b'-' | b'0'..=b'9') => self.parse_integer(),
            Some(b'{' | b'[') => {
                self.skip_nested_container()?;
                Ok(JsonVal::Null)
            }
            _ => Err(AgentError::PeripheralIoFailed(
                "Nilai JSON tidak dikenali.".to_owned(),
            )),
        }
    }

    fn parse_integer(&mut self) -> Result<JsonVal, AgentError> {
        let start = self.pos;
        if self.peek_byte() == Some(b'-') {
            self.pos = self.pos.saturating_add(1);
        }
        let digits_start = self.pos;
        while let Some(b'0'..=b'9') = self.peek_byte() {
            self.pos = self.pos.saturating_add(1);
        }
        if self.pos == digits_start {
            return Err(AgentError::PeripheralIoFailed(
                "Angka JSON tidak valid.".to_owned(),
            ));
        }
        if matches!(self.peek_byte(), Some(b'.' | b'e' | b'E')) {
            return Err(AgentError::PeripheralIoFailed(
                "Angka desimal/float dilarang pada kontrak IPC kasir.".to_owned(),
            ));
        }
        let slice = self
            .src
            .get(start..self.pos)
            .ok_or_else(|| AgentError::PeripheralIoFailed("Angka JSON terpotong.".to_owned()))?;
        if slice.starts_with('-') {
            let v: i64 = slice.parse().map_err(|_| {
                AgentError::PeripheralIoFailed(
                    "Angka bertanda JSON di luar rentang i64.".to_owned(),
                )
            })?;
            Ok(JsonVal::Int(v))
        } else if let Ok(u) = slice.parse::<u64>() {
            Ok(JsonVal::Uint(u))
        } else {
            Err(AgentError::PeripheralIoFailed(
                "Angka JSON di luar rentang u64.".to_owned(),
            ))
        }
    }

    fn skip_nested_container(&mut self) -> Result<(), AgentError> {
        let mut depth: usize = 0;
        loop {
            match self.peek_byte() {
                Some(b'{' | b'[') => {
                    depth = depth.saturating_add(1);
                    self.pos = self.pos.saturating_add(1);
                }
                Some(b'}' | b']') => {
                    depth = depth.saturating_sub(1);
                    self.pos = self.pos.saturating_add(1);
                    if depth == 0 {
                        return Ok(());
                    }
                }
                Some(b'"') => {
                    let _ = self.parse_string()?;
                }
                Some(_) => {
                    self.pos = self.pos.saturating_add(1);
                }
                None => {
                    return Err(AgentError::PeripheralIoFailed(
                        "Kontainer JSON tidak tertutup.".to_owned(),
                    ))
                }
            }
        }
    }
}

pub(crate) fn opt_string(map: &BTreeMap<String, JsonVal>, key: &str) -> Option<String> {
    match map.get(key) {
        Some(JsonVal::Str(s)) => Some(s.clone()),
        _ => None,
    }
}

pub(crate) fn opt_bool(map: &BTreeMap<String, JsonVal>, key: &str) -> Option<bool> {
    match map.get(key) {
        Some(JsonVal::Bool(b)) => Some(*b),
        _ => None,
    }
}

pub(crate) fn opt_i64(
    map: &BTreeMap<String, JsonVal>,
    key: &str,
) -> Result<Option<i64>, AgentError> {
    match map.get(key) {
        None | Some(JsonVal::Null) => Ok(None),
        Some(JsonVal::Int(v)) => Ok(Some(*v)),
        Some(JsonVal::Uint(u)) => i64::try_from(*u)
            .map(Some)
            .map_err(|_| AgentError::PeripheralIoFailed("Nilai melebihi batas i64.".to_owned())),
        _ => Err(AgentError::PeripheralIoFailed(
            "Tipe field bilangan bulat tidak sesuai.".to_owned(),
        )),
    }
}

pub(crate) fn req_u64(map: &BTreeMap<String, JsonVal>, key: &str) -> Result<u64, AgentError> {
    match map.get(key) {
        Some(JsonVal::Uint(u)) => Ok(*u),
        Some(JsonVal::Int(v)) if *v >= 0 => u64::try_from(*v)
            .map_err(|_| AgentError::PeripheralIoFailed("Nilai u64 tidak valid.".to_owned())),
        _ => Err(AgentError::PeripheralIoFailed(format!(
            "Field wajib '{key}' tidak valid atau hilang."
        ))),
    }
}

fn req_item_id(map: &BTreeMap<String, JsonVal>, key: &str) -> Result<ItemId, AgentError> {
    match map.get(key) {
        Some(JsonVal::Str(s)) => parse_hex_uuid(s).map(ItemId::from_bytes),
        _ => Err(AgentError::PeripheralIoFailed(format!(
            "Field '{key}' wajib berupa UUID hex 32 karakter."
        ))),
    }
}

fn req_event_id(map: &BTreeMap<String, JsonVal>, key: &str) -> Result<EventId, AgentError> {
    match map.get(key) {
        Some(JsonVal::Str(s)) => parse_hex_uuid(s).map(EventId::from_bytes),
        _ => Err(AgentError::PeripheralIoFailed(format!(
            "Field '{key}' wajib berupa UUID hex 32 karakter."
        ))),
    }
}

fn current_unix_micros() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_micros()).ok())
        .unwrap_or(0)
}

pub(crate) fn parse_hex_uuid(raw: &str) -> Result<[u8; 16], AgentError> {
    let compact: String = raw.trim().chars().filter(|c| *c != '-').collect();
    if compact.len() != 32 {
        return Err(AgentError::PeripheralIoFailed(
            "Format UUID hex wajib 32 digit heksadesimal.".to_owned(),
        ));
    }
    let bytes = compact.as_bytes();
    let mut out = [0u8; 16];
    for (idx, dst) in out.iter_mut().enumerate() {
        let hi_b = bytes
            .get(idx * 2)
            .copied()
            .ok_or_else(|| AgentError::PeripheralIoFailed("UUID hex terpotong.".to_owned()))?;
        let lo_b = bytes
            .get(idx * 2 + 1)
            .copied()
            .ok_or_else(|| AgentError::PeripheralIoFailed("UUID hex terpotong.".to_owned()))?;
        let hi = hex_nibble(hi_b).ok_or_else(|| {
            AgentError::PeripheralIoFailed("Digit hex UUID tidak valid.".to_owned())
        })?;
        let lo = hex_nibble(lo_b).ok_or_else(|| {
            AgentError::PeripheralIoFailed("Digit hex UUID tidak valid.".to_owned())
        })?;
        *dst = (hi << 4) | lo;
    }
    Ok(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

// --- Sanitized JSON serialization of AppViewState (never leaks PIN, DEK, or signing seeds) ---

pub(crate) fn serialize_app_view_state(state: &AppViewState) -> String {
    let vault_status = match state.vault_status {
        VaultUiStatus::NotProvisioned => "NOT_PROVISIONED",
        VaultUiStatus::Locked => "LOCKED",
        VaultUiStatus::Unlocked => "UNLOCKED",
        VaultUiStatus::WipedLocked => "WIPED_LOCKED",
        VaultUiStatus::RecoveryDrainOnly => "RECOVERY_DRAIN_ONLY",
        VaultUiStatus::ReEnrollRequired => "RE_ENROLL_REQUIRED",
    };
    let lock_reason = match state.lock_reason {
        None => "null".to_owned(),
        Some(SessionLockReason::IdleTimeout) => "\"IDLE_TIMEOUT\"".to_owned(),
        Some(SessionLockReason::ClockRollback) => "\"CLOCK_ROLLBACK\"".to_owned(),
        Some(SessionLockReason::ShiftChange) => "\"SHIFT_CHANGE\"".to_owned(),
        Some(SessionLockReason::PinWipe) => "\"PIN_WIPE\"".to_owned(),
        Some(SessionLockReason::RecoveryWipe) => "\"RECOVERY_WIPE\"".to_owned(),
    };
    let protection_level = match state.protection_level {
        None => "null".to_owned(),
        Some(ProtectionLevel::Hardware) => "\"HARDWARE\"".to_owned(),
        Some(ProtectionLevel::Software) => "\"SOFTWARE\"".to_owned(),
        Some(ProtectionLevel::Unavailable) => "\"UNAVAILABLE\"".to_owned(),
        Some(_) => "\"UNKNOWN\"".to_owned(),
    };
    let protection_label = state
        .protection_label
        .as_deref()
        .map_or_else(|| "null".to_owned(), json_quote);
    let active_actor_id = state
        .active_actor_id
        .as_ref()
        .map_or_else(|| "null".to_owned(), |id| json_quote(&hex16(id.as_bytes())));
    let catalog_json = serialize_catalog(&state.catalog);
    let cart_json = serialize_cart(
        &state.cart.lines,
        state.cart.total_minor,
        state.cart.total_lines,
    );
    let ppob_intent_json =
        crate::ppob_ipc::serialize_opt_ppob_intent(state.active_ppob_intent.as_ref());
    let receipt_json = state
        .last_receipt
        .as_ref()
        .map_or_else(|| "null".to_owned(), serialize_receipt);
    let outbox_json = serialize_outbox(&state.outbox);
    let sync_err_json = state
        .last_sync_error
        .as_deref()
        .map_or_else(|| "null".to_owned(), json_quote);

    format!(
        "{{\
        \"session_epoch\":{},\
        \"vault_status\":{},\
        \"lock_reason\":{},\
        \"protection_level\":{},\
        \"protection_label\":{},\
        \"active_actor_id\":{},\
        \"store_name\":{},\
        \"device_id\":{},\
        \"catalog\":{},\
        \"cart\":{},\
        \"active_ppob_intent\":{},\
        \"last_receipt\":{},\
        \"outbox\":{},\
        \"last_sync_error\":{}\
        }}",
        state.session_epoch,
        json_quote(vault_status),
        lock_reason,
        protection_level,
        protection_label,
        active_actor_id,
        json_quote(&state.store_name),
        json_quote(&hex16(state.device_id.as_bytes())),
        catalog_json,
        cart_json,
        ppob_intent_json,
        receipt_json,
        outbox_json,
        sync_err_json,
    )
}

fn serialize_catalog(items: &[CatalogItemView]) -> String {
    let mut parts = Vec::with_capacity(items.len());
    for item in items {
        let sku = item
            .sku
            .as_deref()
            .map_or_else(|| "null".to_owned(), json_quote);
        let name = item
            .item_name
            .as_deref()
            .map_or_else(|| "null".to_owned(), json_quote);
        parts.push(format!(
            "{{\"item_id\":{},\"base_uom_code\":{},\"sku\":{},\"item_name\":{},\"selling_price_minor\":{},\"stock_qty_scaled\":{},\"available_stock_scaled\":{},\"oversell_flag\":{},\"is_active\":{}}}",
            json_quote(&hex16(item.item_id.as_bytes())),
            json_quote(&item.base_uom_code),
            sku,
            name,
            item.selling_price_minor,
            item.stock_qty_scaled,
            item.available_stock_scaled,
            item.oversell_flag,
            item.is_active
        ));
    }
    format!("[{}]", parts.join(","))
}

fn serialize_cart(lines: &[CartLineView], total_minor: i64, total_lines: usize) -> String {
    let mut parts = Vec::with_capacity(lines.len());
    for l in lines {
        let sku = l
            .sku
            .as_deref()
            .map_or_else(|| "null".to_owned(), json_quote);
        parts.push(format!(
            "{{\"item_id\":{},\"sku\":{},\"uom_code\":{},\"item_name\":{},\"qty_scaled\":{},\"unit_price_minor\":{},\"subtotal_minor\":{}}}",
            json_quote(&hex16(l.item_id.as_bytes())),
            sku,
            json_quote(&l.uom_code),
            json_quote(&l.item_name),
            l.qty_scaled,
            l.unit_price_minor,
            l.subtotal_minor
        ));
    }
    format!(
        "{{\"lines\":[{}],\"total_minor\":{},\"total_lines\":{}}}",
        parts.join(","),
        total_minor,
        total_lines
    )
}

pub(crate) fn serialize_receipt(r: &ReceiptViewState) -> String {
    let kind = match r.kind {
        ReceiptKind::Sale => "SALE",
        ReceiptKind::SaleReversal => "SALE_REVERSAL",
        ReceiptKind::SalesReturn => "SALES_RETURN",
        ReceiptKind::CustomerDeposit => "CUSTOMER_DEPOSIT",
        ReceiptKind::DebtSettlement => "DEBT_SETTLEMENT",
        ReceiptKind::ContainerLoanReturn => "CONTAINER_LOAN_RETURN",
        ReceiptKind::ContainerDepositRefund => "CONTAINER_DEPOSIT_REFUND",
        ReceiptKind::SupplierContainerExchange => "SUPPLIER_CONTAINER_EXCHANGE",
        ReceiptKind::PpobReceipt => "PPOB_RECEIPT",
    };
    let approver = r
        .approver_actor_id
        .as_ref()
        .map_or_else(|| "null".to_owned(), |id| json_quote(&hex16(id.as_bytes())));
    let reversal_of = r
        .reversal_of
        .as_ref()
        .map_or_else(|| "null".to_owned(), |id| json_quote(&hex16(id.as_bytes())));
    let cash = r
        .cash_received_minor
        .map_or_else(|| "null".to_owned(), |v| v.to_string());
    let change = r
        .change_minor
        .map_or_else(|| "null".to_owned(), |v| v.to_string());
    let ppob_details_json = crate::ppob_ipc::serialize_opt_ppob_details(r.ppob_details.as_ref());
    let lines_json: Vec<String> = r.escpos_lines.iter().map(|l| json_quote(l)).collect();

    format!(
        "{{\"receipt_id\":{},\"kind\":{},\"store_name\":{},\"occurred_at_micros\":{},\"cashier_actor_id\":{},\"approver_actor_id\":{},\"reversal_of\":{},\"total_minor\":{},\"cash_received_minor\":{},\"change_minor\":{},\"ppob_details\":{},\"escpos_lines\":[{}],\"escpos_text\":{}}}",
        json_quote(&hex16(r.receipt_id.as_bytes())),
        json_quote(kind),
        json_quote(&r.store_name),
        r.occurred_at_micros,
        json_quote(&hex16(r.cashier_actor_id.as_bytes())),
        approver,
        reversal_of,
        r.total_minor,
        cash,
        change,
        ppob_details_json,
        lines_json.join(","),
        json_quote(&r.escpos_text)
    )
}

fn serialize_outbox(outbox: &OutboxSummaryView) -> String {
    format!(
        "{{\"pending_count\":{},\"sent_count\":{},\"acked_count\":{},\"rejected_count\":{},\"superseded_count\":{},\"needs_recovery_count\":{},\"chain_blocked\":{}}}",
        outbox.pending_count,
        outbox.sent_count,
        outbox.acked_count,
        outbox.rejected_count,
        outbox.superseded_count,
        outbox.needs_recovery_count,
        outbox.chain_blocked
    )
}

pub(crate) fn hex16(bytes: &[u8; 16]) -> String {
    const HEX: [u8; 16] = *b"0123456789abcdef";
    let mut out = String::with_capacity(32);
    for b in bytes {
        if let Some(hi) = HEX.get(usize::from(b >> 4)) {
            out.push(char::from(*hi));
        }
        if let Some(lo) = HEX.get(usize::from(b & 0x0f)) {
            out.push(char::from(*lo));
        }
    }
    out
}

pub(crate) fn json_quote(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().saturating_add(2));
    out.push('"');
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                out.push_str(&format!("\\u{:04x}", u32::from(c)));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}
