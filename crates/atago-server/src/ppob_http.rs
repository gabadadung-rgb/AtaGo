//! Axum HTTP handlers for PPOB Non-Custodial Owner, POS, and Webhook routes
//! (RFC 12B-4 §5, §8.1; ADR-0170 §15; errata E-250, E-267).

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use atago_core::ppob_common::{compute_ppob_target_hash, PpobProductKind};
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::header::{CONTENT_ENCODING, CONTENT_TYPE};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;

use crate::api_error::ServerError;
use crate::digital_payment_db::generate_external_ref;
use crate::http_transport::{
    cbor_response, error_response, extract_api_session, ApiDbConnector, ServerAppState,
    MEDIA_TYPE_CBOR,
};
use crate::lane_b_session::{AuthDbConnector, LaneBSession};
use crate::payment_gateway_types::{
    GatewayWebhookHeader, GatewayWebhookRequest, ProfileLifecycleStatus, ProviderRoutingMode,
    WebhookSourceKind, MAX_WEBHOOK_PAYLOAD_BYTES,
};
use crate::ppob_biller_error::PpobBillerError;
use crate::ppob_biller_types::{
    PpobBillerStatus, PpobInquiryRequest, PpobProfileSpec, PpobQueryStatusRequest,
};
use crate::ppob_db::{
    build_ppob_active_pull_key_and_hash, get_ppob_intent, persist_ppob_intent, prepare_ppob_intent,
    upsert_ppob_profile, upsert_ppob_sku_map, PersistPpobIntentInput, PreparedPpobIntent,
};
use crate::ppob_db_reconcile::resolve_ppob_intent_by_external_ref;
use crate::ppob_http_exec::execute_ppob_blocking;
use crate::ppob_settler::{reconcile_ppob_delivery, ReconcilePpobDeliveryInput};
use crate::ppob_wire::{
    decode_ppob_execute_request, decode_ppob_inquiry_request, decode_ppob_profile_upsert_request,
    decode_ppob_sku_map_upsert_request, decode_ppob_status_lookup_request,
    encode_ppob_intent_reply, encode_ppob_profile_upsert_reply, encode_ppob_sku_map_upsert_reply,
    encode_ppob_webhook_ack_reply,
};
use crate::session::ApiSession;
use crate::vt_signer::VirtualTerminalSigner;

const CONTENT_ENCODING_IDENTITY: &str = "identity";

fn prepare_cbor_envelope<C: ApiDbConnector>(
    state: &ServerAppState<C>,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<ApiSession, ServerError> {
    if !state.tls_enabled {
        return Err(ServerError::TlsRequiredForLaneB);
    }
    let raw_ct = headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .ok_or(ServerError::UnsupportedMediaType)?;
    if !raw_ct
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .eq_ignore_ascii_case(MEDIA_TYPE_CBOR)
    {
        return Err(ServerError::UnsupportedMediaType);
    }
    if let Some(raw_ce) = headers.get(CONTENT_ENCODING) {
        let ce = raw_ce
            .to_str()
            .map_err(|_| ServerError::UnsupportedLaneBContentEncoding)?
            .trim();
        if !ce.eq_ignore_ascii_case(CONTENT_ENCODING_IDENTITY) {
            return Err(ServerError::UnsupportedLaneBContentEncoding);
        }
    }
    if body.len() > state.max_lane_b_body_bytes {
        return Err(ServerError::LaneBPayloadTooLarge {
            actual: body.len(),
            max: state.max_lane_b_body_bytes,
        });
    }
    extract_api_session(headers)
}

fn prepare_owner_call<C: ApiDbConnector>(
    state: &ServerAppState<C>,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<(LaneBSession, Arc<dyn AuthDbConnector>), ServerError> {
    let api = prepare_cbor_envelope(state, headers, body)?;
    let auth = state
        .auth_connector
        .as_ref()
        .map(Arc::clone)
        .ok_or(ServerError::LaneBAuthConnectorUnavailable)?;
    Ok((
        LaneBSession {
            session_id: api.session_id,
            tenant_id: api.tenant_id,
            device_id: api.device_id,
        },
        auth,
    ))
}

fn resolve_settler_signer<C: ApiDbConnector>(
    state: &ServerAppState<C>,
) -> Option<Arc<dyn VirtualTerminalSigner>> {
    state
        .settler_signer
        .as_ref()
        .or(state.vt_signer.as_ref())
        .map(Arc::clone)
}

fn current_unix_micros() -> Result<i64, ServerError> {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| ServerError::InternalServerError)?;
    i64::try_from(elapsed.as_micros()).map_err(|_| ServerError::InternalServerError)
}

async fn finish_blocking_cbor(
    handle: tokio::task::JoinHandle<Result<Vec<u8>, ServerError>>,
) -> Response {
    match handle.await {
        Ok(Ok(encoded)) => cbor_response(StatusCode::OK, encoded),
        Ok(Err(err)) => error_response(&err),
        Err(_) => error_response(&ServerError::InternalServerError),
    }
}

/// Handles `POST /v1/b/ppob/profiles/upsert` (Owner Jalur B session).
pub(crate) async fn handle_ppob_profile_upsert<C: ApiDbConnector>(
    State(state): State<ServerAppState<C>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (session, auth) = match prepare_owner_call(&state, &headers, &body) {
        Ok(ctx) => ctx,
        Err(err) => return error_response(&err),
    };
    let req = match decode_ppob_profile_upsert_request(&body) {
        Ok(r) => r,
        Err(err) => return error_response(&err),
    };
    let task = tokio::task::spawn_blocking(move || {
        auth.run_in_lane_b_session(&session, |tx| {
            let reply = upsert_ppob_profile(tx, &req)?;
            encode_ppob_profile_upsert_reply(&reply)
        })
    });
    finish_blocking_cbor(task).await
}

/// Handles `POST /v1/b/ppob/sku-map/upsert` (Owner Jalur B session).
pub(crate) async fn handle_ppob_sku_map_upsert<C: ApiDbConnector>(
    State(state): State<ServerAppState<C>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (session, auth) = match prepare_owner_call(&state, &headers, &body) {
        Ok(ctx) => ctx,
        Err(err) => return error_response(&err),
    };
    let req = match decode_ppob_sku_map_upsert_request(&body) {
        Ok(r) => r,
        Err(err) => return error_response(&err),
    };
    let task = tokio::task::spawn_blocking(move || {
        auth.run_in_lane_b_session(&session, |tx| {
            let reply = upsert_ppob_sku_map(tx, &req)?;
            encode_ppob_sku_map_upsert_reply(&reply)
        })
    });
    finish_blocking_cbor(task).await
}

/// Handles `POST /v1/ppob/inquiry` (device `API` session, POSTPAID, 0% HPP).
pub(crate) async fn handle_ppob_inquiry<C: ApiDbConnector>(
    State(state): State<ServerAppState<C>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let session = match prepare_cbor_envelope(&state, &headers, &body) {
        Ok(s) => s,
        Err(err) => return error_response(&err),
    };
    let req = match decode_ppob_inquiry_request(&body) {
        Ok(r) => r,
        Err(err) => return error_response(&err),
    };
    let connector = Arc::clone(&state.connector);
    let registry = Arc::clone(&state.ppob_registry);
    let task = tokio::task::spawn_blocking(move || {
        let prepared = connector.run_in_session(&session, |tx| {
            prepare_ppob_intent(
                tx,
                req.intent_id,
                req.profile_id,
                req.location_id,
                &req.product_code,
                PpobProductKind::Postpaid,
            )
        })?;
        let (provider_code, sub_agent, vendor_sku, admin_minor, now_us) = match prepared {
            PreparedPpobIntent::Existing(reply) => return encode_ppob_intent_reply(&reply),
            PreparedPpobIntent::Ready {
                biller_provider_code,
                provider_sub_agent_id,
                vendor_sku_code,
                customer_admin_minor,
                server_now_us,
                ..
            } => (
                biller_provider_code,
                provider_sub_agent_id,
                vendor_sku_code,
                customer_admin_minor,
                server_now_us,
            ),
        };
        let adapter = registry
            .resolve(&provider_code)
            .map_err(ServerError::PpobBiller)?;
        let external_ref = generate_external_ref()?;
        let profile = PpobProfileSpec {
            tenant_id: session.tenant_id,
            profile_id: req.profile_id,
            location_id: Some(req.location_id),
            routing_mode: ProviderRoutingMode::PlatformSubAccount,
            biller_provider_code: provider_code.clone(),
            provider_sub_agent_id: sub_agent.clone(),
            topup_va_display: String::new(),
            lifecycle_status: ProfileLifecycleStatus::Active,
        };
        let inq = adapter
            .inquiry(&PpobInquiryRequest {
                profile,
                intent_id: req.intent_id,
                location_id: req.location_id,
                external_ref: external_ref.clone(),
                product_code: req.product_code.clone(),
                vendor_sku_code: vendor_sku,
                raw_customer_target: req.raw_customer_target.clone(),
                ttl_us: req.ttl_us,
                now_us,
            })
            .map_err(ServerError::PpobBiller)?;
        if inq.biller_provider_code != provider_code || inq.external_ref != external_ref {
            return Err(ServerError::PpobBiller(PpobBillerError::ProviderMismatch));
        }
        let sell_price = inq
            .bill_amount_minor
            .checked_add(admin_minor)
            .ok_or(ServerError::DomainRuleRejected)?;
        if inq.quoted_biller_cost_minor > sell_price {
            return Err(ServerError::PpobBiller(PpobBillerError::BelowCostBlocked));
        }
        let target_hash = compute_ppob_target_hash(
            &session.tenant_id,
            &req.product_code,
            &req.raw_customer_target,
        )
        .map_err(|_| ServerError::DomainRuleRejected)?;
        let persisted = connector.run_in_session(&session, |tx| {
            persist_ppob_intent(
                tx,
                &PersistPpobIntentInput {
                    intent_id: req.intent_id,
                    profile_id: req.profile_id,
                    location_id: req.location_id,
                    biller_provider_code: &provider_code,
                    provider_sub_agent_id: &sub_agent,
                    external_ref: &external_ref,
                    product_code: &req.product_code,
                    product_kind: PpobProductKind::Postpaid,
                    customer_target_masked: &inq.customer_target_masked,
                    target_hash,
                    bill_amount_minor: inq.bill_amount_minor,
                    customer_admin_minor: admin_minor,
                    sell_price_minor: sell_price,
                    quoted_biller_cost_minor: Some(inq.quoted_biller_cost_minor),
                    inquiry_ref: Some(&inq.inquiry_ref),
                    expires_at_us: inq.expires_at_us,
                },
                now_us,
            )
        })?;
        encode_ppob_intent_reply(&persisted)
    });
    finish_blocking_cbor(task).await
}

/// Handles `POST /v1/ppob/execute` (device `API` session, PREPAID & POSTPAID, 0% HPP).
pub(crate) async fn handle_ppob_execute<C: ApiDbConnector>(
    State(state): State<ServerAppState<C>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let session = match prepare_cbor_envelope(&state, &headers, &body) {
        Ok(s) => s,
        Err(err) => return error_response(&err),
    };
    let req = match decode_ppob_execute_request(&body) {
        Ok(r) => r,
        Err(err) => return error_response(&err),
    };
    let connector = Arc::clone(&state.connector);
    let registry = Arc::clone(&state.ppob_registry);
    let auth_opt = state.auth_connector.as_ref().map(Arc::clone);
    let signer_opt = resolve_settler_signer(&state);
    let task = tokio::task::spawn_blocking(move || {
        execute_ppob_blocking(
            connector.as_ref(),
            registry.as_ref(),
            auth_opt.as_deref(),
            signer_opt.as_deref(),
            &session,
            &req,
        )
    });
    finish_blocking_cbor(task).await
}

/// Handles `POST /v1/ppob/status` (device `API` session + Active Pull, 0% HPP).
pub(crate) async fn handle_ppob_status<C: ApiDbConnector>(
    State(state): State<ServerAppState<C>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let session = match prepare_cbor_envelope(&state, &headers, &body) {
        Ok(s) => s,
        Err(err) => return error_response(&err),
    };
    let req = match decode_ppob_status_lookup_request(&body) {
        Ok(r) => r,
        Err(err) => return error_response(&err),
    };
    let connector = Arc::clone(&state.connector);
    let registry = Arc::clone(&state.ppob_registry);
    let auth_opt = state.auth_connector.as_ref().map(Arc::clone);
    let signer_opt = resolve_settler_signer(&state);
    let task = tokio::task::spawn_blocking(move || {
        let loaded = connector.run_in_session(&session, |tx| get_ppob_intent(tx, req.intent_id))?;
        if loaded.reply.settled_event_id.is_some()
            || !loaded.profile.lifecycle_status.allows_reconciliation()
        {
            return encode_ppob_intent_reply(&loaded.reply);
        }
        let adapter = registry
            .resolve(&loaded.profile.biller_provider_code)
            .map_err(ServerError::PpobBiller)?;
        let report = adapter
            .query_status(&PpobQueryStatusRequest {
                profile: loaded.profile.clone(),
                external_ref: loaded.reply.external_ref.clone(),
                now_us: loaded.reply.server_now_micros,
            })
            .map_err(ServerError::PpobBiller)?;
        if report.status == PpobBillerStatus::Pending && !loaded.reply.needs_review {
            return encode_ppob_intent_reply(&loaded.reply);
        }
        let auth = auth_opt.ok_or(ServerError::LaneBAuthConnectorUnavailable)?;
        let (delivery_key, payload_sha256) = build_ppob_active_pull_key_and_hash(&report);
        let _ = reconcile_ppob_delivery(
            auth.as_ref(),
            signer_opt.as_deref(),
            &ReconcilePpobDeliveryInput {
                tenant_id: session.tenant_id,
                intent_id: req.intent_id,
                biller_provider_code: &report.biller_provider_code,
                delivery_key: &delivery_key,
                payload_sha256,
                source_kind: WebhookSourceKind::ActivePull,
                reported_status: report.status,
                observed_at_us: report.observed_at_us,
                biller_cost_minor: report.biller_cost_minor,
                serial_or_token: report.serial_or_token.as_deref(),
            },
        )?;
        let refreshed =
            connector.run_in_session(&session, |tx| get_ppob_intent(tx, req.intent_id))?;
        encode_ppob_intent_reply(&refreshed.reply)
    });
    finish_blocking_cbor(task).await
}

/// Handles `POST /v1/webhooks/ppob/{provider}` (64 KiB cap + pre-tx constant-time crypto).
pub(crate) async fn handle_ppob_webhook<C: ApiDbConnector>(
    State(state): State<ServerAppState<C>>,
    Path(provider): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !state.tls_enabled {
        return error_response(&ServerError::TlsRequiredForLaneB);
    }
    if body.len() > MAX_WEBHOOK_PAYLOAD_BYTES {
        return error_response(&ServerError::PpobBiller(
            PpobBillerError::WebhookPayloadTooLarge {
                actual: body.len(),
                max: MAX_WEBHOOK_PAYLOAD_BYTES,
            },
        ));
    }
    let adapter = match state.ppob_registry.resolve(&provider) {
        Ok(a) => a,
        Err(err) => return error_response(&ServerError::PpobBiller(err)),
    };
    let mut webhook_headers = Vec::with_capacity(headers.len());
    for (name, val) in &headers {
        let Ok(value) = val.to_str() else {
            return error_response(&ServerError::PpobBiller(
                PpobBillerError::WebhookMalformedPayload,
            ));
        };
        webhook_headers.push(GatewayWebhookHeader {
            name: name.as_str().to_owned(),
            value: value.to_owned(),
        });
    }
    let received_at_us = match current_unix_micros() {
        Ok(ts) => ts,
        Err(err) => return error_response(&err),
    };
    let verified = match adapter.verify_and_parse_webhook(&GatewayWebhookRequest {
        provider_code: &provider,
        headers: &webhook_headers,
        raw_body: &body,
        received_at_us,
    }) {
        Ok(ev) => ev,
        Err(err) => return error_response(&ServerError::PpobBiller(err)),
    };
    let Some(auth) = state.auth_connector.as_ref().map(Arc::clone) else {
        return error_response(&ServerError::LaneBAuthConnectorUnavailable);
    };
    let signer_opt = resolve_settler_signer(&state);
    let task = tokio::task::spawn_blocking(move || {
        let resolved = resolve_ppob_intent_by_external_ref(
            auth.as_ref(),
            &verified.biller_provider_code,
            &verified.external_ref,
            Some(&verified.provider_sub_agent_id),
        )?;
        let ack = reconcile_ppob_delivery(
            auth.as_ref(),
            signer_opt.as_deref(),
            &ReconcilePpobDeliveryInput {
                tenant_id: resolved.tenant_id,
                intent_id: resolved.intent_id,
                biller_provider_code: &verified.biller_provider_code,
                delivery_key: &verified.delivery_key,
                payload_sha256: verified.payload_sha256,
                source_kind: WebhookSourceKind::Webhook,
                reported_status: verified.status,
                observed_at_us: verified.observed_at_us,
                biller_cost_minor: verified.biller_cost_minor,
                serial_or_token: verified.serial_or_token.as_deref(),
            },
        )?;
        encode_ppob_webhook_ack_reply(&ack)
    });
    finish_blocking_cbor(task).await
}
