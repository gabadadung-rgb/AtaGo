//! Zero-HPP, zero-PII loopback TLS 1.3 IPC routes for fulfillment tickets, zone-split picking
//! slips, Sandbox Training Mode, and 90-Second Phone Rescue (`12B-5γ5`, `ADR-0174`, `ADR-0171`).
//!
//! Strictly Cashier-facing: exposes zero Owner unlock routes, zero cost/margin fields,
//! and zero raw customer PII. Fails closed on external/monetary side effects while sandbox
//! training mode is active.

use atago_client_engine::sandbox::{SandboxBlockedSideEffect, SANDBOX_WATERMARK};
use atago_client_engine::{
    ClientEngineError, OwnedPhoneRescueRequest, OwnedPrintPickingSlipRequest,
    OwnedSandboxPickingSlipRequest, PrintCopyCounter,
};
use atago_core::constants::{ED25519_PUBKEY_LEN, ED25519_SIG_LEN};
use atago_core::ids::ItemId;
use atago_vault_sql::fulfillment_types::NewHandoverEvent;
use atago_vault_sql::peer_roster::StoreRosterSnapshot;

use crate::config::AgentError;
use crate::fulfillment_sandbox_codec::{
    decode_hex_bytes, decode_hex_fixed, parse_qr_commitment, parse_single_slip_item, parse_status,
    req_i64, req_str, req_u64, req_uuid, serialize_handover_outcome, serialize_rescue_report,
    serialize_slips, serialize_ticket, MAX_HEX_PAYLOAD_BYTES,
};
use crate::ipc_router::{
    agent_err_to_http, engine_err_to_http, json_error_response, json_ok_response, json_quote,
    opt_bool, opt_string, parse_json_object_bounded, serialize_receipt, HttpRawResponse,
    LocalAgentRuntime,
};
use crate::pin_dialog::ActorCredentialResolver;

pub(crate) fn sandbox_blocked_response(effect: SandboxBlockedSideEffect) -> HttpRawResponse {
    let msg = format!(
        "Aksi {} diblokir saat mode latihan aktif.",
        effect.label_id()
    );
    json_error_response(409, "SANDBOX_SIDE_EFFECT_BLOCKED", &msg)
}

pub(crate) fn map_gamma5_engine_error(err: &ClientEngineError) -> Option<HttpRawResponse> {
    match err {
        ClientEngineError::SandboxSideEffectBlocked(effect) => {
            Some(sandbox_blocked_response(*effect))
        }
        ClientEngineError::SandboxNotActive => Some(json_error_response(
            409,
            "SANDBOX_NOT_ACTIVE",
            &err.to_string(),
        )),
        ClientEngineError::PhoneRescueTenantMismatch => Some(json_error_response(
            403,
            "PHONE_RESCUE_TENANT_MISMATCH",
            &err.to_string(),
        )),
        ClientEngineError::PhoneRescueRosterRejected => Some(json_error_response(
            422,
            "PHONE_RESCUE_ROSTER_REJECTED",
            &err.to_string(),
        )),
        ClientEngineError::PhoneRescueSnapshotCorrupt => Some(json_error_response(
            422,
            "PHONE_RESCUE_SNAPSHOT_CORRUPT",
            &err.to_string(),
        )),
        _ => None,
    }
}

impl<P, R> LocalAgentRuntime<P, R>
where
    R: ActorCredentialResolver + 'static,
{
    pub(crate) async fn route_fulfillment_ticket_get(&self, body: &[u8]) -> HttpRawResponse {
        let map = match parse_json_object_bounded(body) {
            Ok(m) => m,
            Err(err) => return agent_err_to_http(&err),
        };
        let ticket_id = match req_uuid(&map, "ticket_id") {
            Ok(id) => id,
            Err(err) => return agent_err_to_http(&err),
        };
        match self.engine.load_fulfillment_ticket(ticket_id).await {
            Ok(Some(t)) => json_ok_response(serialize_ticket(&t), None),
            Ok(None) => json_error_response(404, "TICKET_NOT_FOUND", "Tiket tidak ditemukan."),
            Err(err) => engine_err_to_http(&err),
        }
    }

    pub(crate) async fn route_fulfillment_handover(&self, body: &[u8]) -> HttpRawResponse {
        let map = match parse_json_object_bounded(body) {
            Ok(m) => m,
            Err(err) => return agent_err_to_http(&err),
        };
        let device_id = *self.engine.device_id().as_bytes();
        let parsed = (|| -> Result<NewHandoverEvent, AgentError> {
            let sig_ed25519 = decode_hex_fixed::<ED25519_SIG_LEN>(&req_str(&map, "sig_hex")?)?;
            Ok(NewHandoverEvent {
                tenant_id: req_uuid(&map, "tenant_id")?,
                ticket_id: req_uuid(&map, "ticket_id")?,
                handover_id: req_uuid(&map, "handover_id")?,
                line_item_id: req_uuid(&map, "line_item_id")?,
                qty_delta_scaled: req_i64(&map, "qty_delta_scaled")?,
                actor_id: req_uuid(&map, "actor_id")?,
                device_id,
                occurred_at_us: req_i64(&map, "occurred_at_us")?,
                sig_ed25519,
            })
        })();
        let event = match parsed {
            Ok(ev) => ev,
            Err(err) => return agent_err_to_http(&err),
        };
        match self.engine.record_fulfillment_handover(event).await {
            Ok(out) => json_ok_response(serialize_handover_outcome(&out), None),
            Err(err) => engine_err_to_http(&err),
        }
    }

    pub(crate) async fn route_fulfillment_picking_slip(&self, body: &[u8]) -> HttpRawResponse {
        let map = match parse_json_object_bounded(body) {
            Ok(m) => m,
            Err(err) => return agent_err_to_http(&err),
        };
        let parsed = (|| -> Result<OwnedPrintPickingSlipRequest, AgentError> {
            let ticket_id = req_uuid(&map, "ticket_id")?;
            let sale_id = req_uuid(&map, "sale_id")?;
            let store_name = req_str(&map, "store_name")?;
            let item = parse_single_slip_item(&map)?;
            let qr_commitment = parse_qr_commitment(&map, sale_id)?;
            Ok(OwnedPrintPickingSlipRequest {
                ticket_id,
                sale_id,
                store_name,
                items: vec![item],
                qr_commitment,
            })
        })();
        let req = match parsed {
            Ok(r) => r,
            Err(err) => return agent_err_to_http(&err),
        };
        match self.engine.print_fulfillment_picking_slip(req).await {
            Ok(slips) => json_ok_response(
                format!("{{\"ok\":true,\"slips\":{}}}", serialize_slips(&slips)),
                None,
            ),
            Err(err) => engine_err_to_http(&err),
        }
    }

    pub(crate) async fn route_sandbox_status(&self) -> HttpRawResponse {
        match self.engine.sandbox_active().await {
            Ok(active) => {
                let wm = if active {
                    json_quote(SANDBOX_WATERMARK)
                } else {
                    "null".to_owned()
                };
                json_ok_response(
                    format!("{{\"ok\":true,\"active\":{active},\"watermark\":{wm}}}"),
                    None,
                )
            }
            Err(err) => engine_err_to_http(&err),
        }
    }

    pub(crate) async fn route_sandbox_enter(&self) -> HttpRawResponse {
        match self.engine.enter_sandbox_mode().await {
            Ok(loaded) => json_ok_response(
                format!(
                    "{{\"ok\":true,\"active\":true,\"catalog_items_loaded\":{loaded},\"watermark\":{}}}",
                    json_quote(SANDBOX_WATERMARK)
                ),
                None,
            ),
            Err(err) => engine_err_to_http(&err),
        }
    }

    pub(crate) async fn route_sandbox_exit(&self) -> HttpRawResponse {
        match self.engine.exit_sandbox_mode().await {
            Ok(cleaned) => json_ok_response(
                format!("{{\"ok\":true,\"active\":false,\"cleaned\":{cleaned}}}"),
                None,
            ),
            Err(err) => engine_err_to_http(&err),
        }
    }

    pub(crate) async fn route_sandbox_sale(&self, body: &[u8]) -> HttpRawResponse {
        let map = match parse_json_object_bounded(body) {
            Ok(m) => m,
            Err(err) => return agent_err_to_http(&err),
        };
        let item_id = match req_uuid(&map, "item_id") {
            Ok(id) => ItemId::from_bytes(id),
            Err(err) => return agent_err_to_http(&err),
        };
        let qty_scaled = match req_u64(&map, "qty_scaled") {
            Ok(q) => q,
            Err(err) => return agent_err_to_http(&err),
        };
        let cash_received_minor = match req_i64(&map, "cash_received_minor") {
            Ok(c) => c,
            Err(err) => return agent_err_to_http(&err),
        };
        match self
            .engine
            .sandbox_record_training_sale(vec![(item_id, qty_scaled)], cash_received_minor)
            .await
        {
            Ok(receipt) => json_ok_response(
                format!(
                    "{{\"ok\":true,\"watermark\":{},\"receipt\":{}}}",
                    json_quote(SANDBOX_WATERMARK),
                    serialize_receipt(&receipt)
                ),
                None,
            ),
            Err(err) => engine_err_to_http(&err),
        }
    }

    pub(crate) async fn route_sandbox_picking_slip(&self, body: &[u8]) -> HttpRawResponse {
        let map = match parse_json_object_bounded(body) {
            Ok(m) => m,
            Err(err) => return agent_err_to_http(&err),
        };
        let parsed = (|| -> Result<OwnedSandboxPickingSlipRequest, AgentError> {
            let ticket_id = req_uuid(&map, "ticket_id")?;
            let sale_id = req_uuid(&map, "sale_id")?;
            let store_name = req_str(&map, "store_name")?;
            let status_raw =
                opt_string(&map, "status").unwrap_or_else(|| "PENDING_PICKUP".to_owned());
            let status = parse_status(&status_raw)?;
            let item = parse_single_slip_item(&map)?;
            let qr_commitment = parse_qr_commitment(&map, sale_id)?;
            Ok(OwnedSandboxPickingSlipRequest {
                ticket_id,
                sale_id,
                store_name,
                status,
                items: vec![item],
                qr_commitment,
                print_copy_counts: PrintCopyCounter::new(),
            })
        })();
        let req = match parsed {
            Ok(r) => r,
            Err(err) => return agent_err_to_http(&err),
        };
        match self.engine.sandbox_build_picking_slips(req).await {
            Ok(slips) => json_ok_response(
                format!(
                    "{{\"ok\":true,\"watermark\":{},\"slips\":{}}}",
                    json_quote(SANDBOX_WATERMARK),
                    serialize_slips(&slips)
                ),
                None,
            ),
            Err(err) => engine_err_to_http(&err),
        }
    }

    pub(crate) async fn route_phone_rescue(&self, body: &[u8]) -> HttpRawResponse {
        let map = match parse_json_object_bounded(body) {
            Ok(m) => m,
            Err(err) => return agent_err_to_http(&err),
        };
        let parsed = (|| -> Result<OwnedPhoneRescueRequest, AgentError> {
            let catalog_snapshot_rkyv = decode_hex_bytes(
                &req_str(&map, "catalog_snapshot_hex")?,
                MAX_HEX_PAYLOAD_BYTES,
            )?;
            let roster_bytes = decode_hex_bytes(
                &req_str(&map, "roster_snapshot_cbor_hex")?,
                MAX_HEX_PAYLOAD_BYTES,
            )?;
            let roster_snapshot =
                StoreRosterSnapshot::from_wire_cbor(&roster_bytes).map_err(|_| {
                    AgentError::PeripheralIoFailed("CBOR roster tidak valid.".to_owned())
                })?;
            let trusted_server_roster_pub = decode_hex_fixed::<ED25519_PUBKEY_LEN>(&req_str(
                &map,
                "trusted_server_roster_pub_hex",
            )?)?;
            let expected_tenant_id = req_uuid(&map, "expected_tenant_id")?;
            let has_unsynced_local_parked_carts_hint =
                opt_bool(&map, "has_unsynced_local_parked_carts_hint").unwrap_or(false);
            Ok(OwnedPhoneRescueRequest {
                catalog_snapshot_rkyv,
                roster_snapshot,
                trusted_server_roster_pub,
                expected_tenant_id,
                has_unsynced_local_parked_carts_hint,
            })
        })();
        let req = match parsed {
            Ok(r) => r,
            Err(err) => return agent_err_to_http(&err),
        };
        match self.engine.execute_phone_rescue(req).await {
            Ok(report) => json_ok_response(serialize_rescue_report(&report), None),
            Err(err) => engine_err_to_http(&err),
        }
    }
}
