//! Axum HTTP handlers for digital payment profiles, settler configuration,
//! payment intents (`create`/`status`/`cancel`), and verified vendor webhooks
//! (RFC 12B-4 §3–§4, §8.1; errata E-250..E-257; ADR-0170).

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::header::{CONTENT_ENCODING, CONTENT_TYPE};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;

use crate::api_error::ServerError;
use crate::digital_payment_db::{
    build_active_pull_delivery_key_and_hash, cancel_payment_intent, configure_gateway_settler,
    generate_external_ref, get_payment_intent, persist_payment_intent, prepare_payment_intent,
    resolve_intent_by_external_ref, upsert_payment_profile, PersistIntentInput, PreparedIntent,
};
use crate::digital_payment_settler::{reconcile_gateway_delivery, ReconcileDeliveryInput};
use crate::digital_payment_wire::{
    decode_dp_create_intent_request, decode_dp_intent_lookup_request,
    decode_dp_profile_upsert_request, decode_dp_settler_configure_request, encode_dp_intent_reply,
    encode_dp_profile_upsert_reply, encode_dp_settler_configure_reply, encode_dp_webhook_ack_reply,
    MAX_PERSISTED_PAYMENT_INSTRUCTION_BYTES,
};
use crate::http_transport::{
    cbor_response, error_response, extract_api_session, ApiDbConnector, ServerAppState,
    MEDIA_TYPE_CBOR,
};
use crate::lane_b_session::{AuthDbConnector, LaneBSession};
use crate::payment_gateway_error::PaymentGatewayError;
use crate::payment_gateway_types::{
    GatewayCancelIntentRequest, GatewayCreateIntentRequest, GatewayQueryStatusRequest,
    GatewayWebhookHeader, GatewayWebhookRequest, PaymentIntentStatus, WebhookSourceKind,
    MAX_WEBHOOK_PAYLOAD_BYTES,
};
use crate::session::ApiSession;
use crate::vt_signer::VirtualTerminalSigner;

const CONTENT_ENCODING_IDENTITY: &str = "identity";

fn validate_cbor_identity_headers(headers: &HeaderMap) -> Result<(), ServerError> {
    let raw_ct = headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .ok_or(ServerError::UnsupportedMediaType)?;
    let media_type = raw_ct.split(';').next().unwrap_or("").trim();
    if !media_type.eq_ignore_ascii_case(MEDIA_TYPE_CBOR) {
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
    Ok(())
}

fn prepare_cbor_envelope<C: ApiDbConnector>(
    state: &ServerAppState<C>,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<ApiSession, ServerError> {
    if !state.tls_enabled {
        return Err(ServerError::TlsRequiredForLaneB);
    }
    validate_cbor_identity_headers(headers)?;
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
    let session = LaneBSession {
        session_id: api.session_id,
        tenant_id: api.tenant_id,
        device_id: api.device_id,
    };
    let auth = state
        .auth_connector
        .as_ref()
        .map(Arc::clone)
        .ok_or(ServerError::LaneBAuthConnectorUnavailable)?;
    Ok((session, auth))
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

fn extract_webhook_headers(headers: &HeaderMap) -> Result<Vec<GatewayWebhookHeader>, ServerError> {
    let mut out = Vec::with_capacity(headers.len());
    for (name, val) in headers {
        let value = val.to_str().map_err(|_| {
            ServerError::PaymentGateway(PaymentGatewayError::WebhookMalformedPayload)
        })?;
        out.push(GatewayWebhookHeader {
            name: name.as_str().to_owned(),
            value: value.to_owned(),
        });
    }
    Ok(out)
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

/// Handles `POST /v1/b/digital-payments/profiles/upsert` (Owner Jalur B session).
pub(crate) async fn handle_dp_profile_upsert<C: ApiDbConnector>(
    State(state): State<ServerAppState<C>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (session, auth) = match prepare_owner_call(&state, &headers, &body) {
        Ok(ctx) => ctx,
        Err(err) => return error_response(&err),
    };
    let req = match decode_dp_profile_upsert_request(&body) {
        Ok(r) => r,
        Err(err) => return error_response(&err),
    };
    let task = tokio::task::spawn_blocking(move || {
        auth.run_in_lane_b_session(&session, |tx| {
            let reply = upsert_payment_profile(tx, &req)?;
            encode_dp_profile_upsert_reply(&reply)
        })
    });
    finish_blocking_cbor(task).await
}

/// Handles `POST /v1/b/digital-payments/settler/configure` (Owner Jalur B session, `D1`).
pub(crate) async fn handle_dp_settler_configure<C: ApiDbConnector>(
    State(state): State<ServerAppState<C>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (session, auth) = match prepare_owner_call(&state, &headers, &body) {
        Ok(ctx) => ctx,
        Err(err) => return error_response(&err),
    };
    let req = match decode_dp_settler_configure_request(&body) {
        Ok(r) => r,
        Err(err) => return error_response(&err),
    };
    let task = tokio::task::spawn_blocking(move || {
        auth.run_in_lane_b_session(&session, |tx| {
            let reply = configure_gateway_settler(tx, &req)?;
            encode_dp_settler_configure_reply(&reply)
        })
    });
    finish_blocking_cbor(task).await
}

/// Handles `POST /v1/digital-payments/intents/create` (device `API` session, `E-250`, `D4`, `D5`).
pub(crate) async fn handle_dp_intent_create<C: ApiDbConnector>(
    State(state): State<ServerAppState<C>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let session = match prepare_cbor_envelope(&state, &headers, &body) {
        Ok(s) => s,
        Err(err) => return error_response(&err),
    };
    let req = match decode_dp_create_intent_request(&body) {
        Ok(r) => r,
        Err(err) => return error_response(&err),
    };
    let connector = Arc::clone(&state.connector);
    let registry = Arc::clone(&state.gateway_registry);
    let task = tokio::task::spawn_blocking(move || {
        let prepared = connector.run_in_session(&session, |tx| prepare_payment_intent(tx, &req))?;
        let (profile, method_code, now_us) = match prepared {
            PreparedIntent::Existing(reply) => return encode_dp_intent_reply(&reply),
            PreparedIntent::Ready {
                profile,
                method_code,
                server_now_us,
            } => (profile, method_code, server_now_us),
        };
        let adapter = registry
            .resolve(&profile.provider_code)
            .map_err(ServerError::PaymentGateway)?;
        let external_ref = generate_external_ref()?;
        let created = adapter
            .create_intent(&GatewayCreateIntentRequest {
                profile: profile.clone(),
                intent_id: req.intent_id,
                location_id: req.location_id,
                channel: req.channel,
                external_ref: external_ref.clone(),
                gross_minor: req.gross_minor,
                ttl_us: req.ttl_us,
                now_us,
            })
            .map_err(ServerError::PaymentGateway)?;
        if created.provider_code != profile.provider_code || created.external_ref != external_ref {
            return Err(ServerError::PaymentGateway(
                PaymentGatewayError::ProviderMismatch,
            ));
        }
        if created.payment_instruction.is_empty()
            || created.payment_instruction.len() > MAX_PERSISTED_PAYMENT_INSTRUCTION_BYTES
        {
            return Err(ServerError::PaymentGateway(
                PaymentGatewayError::InvalidField {
                    field: "payment_instruction",
                },
            ));
        }
        let persisted = connector.run_in_session(&session, |tx| {
            persist_payment_intent(
                tx,
                &PersistIntentInput {
                    intent_id: req.intent_id,
                    profile_id: req.profile_id,
                    location_id: req.location_id,
                    provider_code: &created.provider_code,
                    external_ref: &created.external_ref,
                    channel: req.channel,
                    method_code: &method_code,
                    gross_minor: req.gross_minor,
                    provider_sub_account_id: &created.provider_sub_account_id,
                    payment_instruction: &created.payment_instruction,
                    expires_at_us: created.expires_at_us,
                },
            )
        })?;
        encode_dp_intent_reply(&persisted)
    });
    finish_blocking_cbor(task).await
}

/// Handles `POST /v1/digital-payments/intents/status` (device `API` session + Active Pull).
pub(crate) async fn handle_dp_intent_status<C: ApiDbConnector>(
    State(state): State<ServerAppState<C>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let session = match prepare_cbor_envelope(&state, &headers, &body) {
        Ok(s) => s,
        Err(err) => return error_response(&err),
    };
    let req = match decode_dp_intent_lookup_request(&body) {
        Ok(r) => r,
        Err(err) => return error_response(&err),
    };
    let connector = Arc::clone(&state.connector);
    let registry = Arc::clone(&state.gateway_registry);
    let auth_opt = state.auth_connector.as_ref().map(Arc::clone);
    let signer_opt = resolve_settler_signer(&state);
    let task = tokio::task::spawn_blocking(move || {
        let loaded =
            connector.run_in_session(&session, |tx| get_payment_intent(tx, req.intent_id))?;
        if loaded.reply.settled_event_id.is_some()
            || !loaded.profile.lifecycle_status.allows_reconciliation()
        {
            return encode_dp_intent_reply(&loaded.reply);
        }
        let adapter = registry
            .resolve(&loaded.profile.provider_code)
            .map_err(ServerError::PaymentGateway)?;
        let report = adapter
            .query_status(&GatewayQueryStatusRequest {
                profile: loaded.profile.clone(),
                external_ref: loaded.reply.external_ref.clone(),
                now_us: loaded.reply.server_now_micros,
            })
            .map_err(ServerError::PaymentGateway)?;
        if report.status == PaymentIntentStatus::Pending && !loaded.reply.needs_review {
            return encode_dp_intent_reply(&loaded.reply);
        }
        let auth = auth_opt.ok_or(ServerError::LaneBAuthConnectorUnavailable)?;
        let (delivery_key, payload_sha256) = build_active_pull_delivery_key_and_hash(&report);
        let observed_at_us = report
            .settlement
            .as_ref()
            .map(|s| s.settled_at_us)
            .or(report.paid_at_us)
            .unwrap_or(loaded.reply.server_now_micros);
        let _ = reconcile_gateway_delivery(
            auth.as_ref(),
            signer_opt.as_deref(),
            &ReconcileDeliveryInput {
                tenant_id: session.tenant_id,
                intent_id: req.intent_id,
                provider_code: &report.provider_code,
                delivery_key: &delivery_key,
                payload_sha256,
                source_kind: WebhookSourceKind::ActivePull,
                reported_status: report.status,
                observed_at_us,
                settlement: report.settlement.as_ref(),
            },
        )?;
        let refreshed =
            connector.run_in_session(&session, |tx| get_payment_intent(tx, req.intent_id))?;
        encode_dp_intent_reply(&refreshed.reply)
    });
    finish_blocking_cbor(task).await
}

/// Handles `POST /v1/digital-payments/intents/cancel` (device `API` session, `E-252`).
pub(crate) async fn handle_dp_intent_cancel<C: ApiDbConnector>(
    State(state): State<ServerAppState<C>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let session = match prepare_cbor_envelope(&state, &headers, &body) {
        Ok(s) => s,
        Err(err) => return error_response(&err),
    };
    let req = match decode_dp_intent_lookup_request(&body) {
        Ok(r) => r,
        Err(err) => return error_response(&err),
    };
    let connector = Arc::clone(&state.connector);
    let registry = Arc::clone(&state.gateway_registry);
    let task = tokio::task::spawn_blocking(move || {
        let loaded =
            connector.run_in_session(&session, |tx| get_payment_intent(tx, req.intent_id))?;
        if loaded.reply.status == PaymentIntentStatus::Cancelled {
            return encode_dp_intent_reply(&loaded.reply);
        }
        if !loaded.reply.status.is_cancellable() {
            return Err(ServerError::PaymentGateway(
                PaymentGatewayError::IntentNotCancellable {
                    current_status: loaded.reply.status,
                },
            ));
        }
        let adapter = registry
            .resolve(&loaded.profile.provider_code)
            .map_err(ServerError::PaymentGateway)?;
        let _ = adapter
            .cancel_intent(&GatewayCancelIntentRequest {
                profile: loaded.profile.clone(),
                external_ref: loaded.reply.external_ref.clone(),
                now_us: loaded.reply.server_now_micros,
            })
            .map_err(ServerError::PaymentGateway)?;
        let cancelled = connector.run_in_session(&session, |tx| {
            cancel_payment_intent(tx, req.intent_id, loaded.reply)
        })?;
        encode_dp_intent_reply(&cancelled)
    });
    finish_blocking_cbor(task).await
}

/// Handles `POST /v1/webhooks/payment/{provider}` (64 KiB cap + pre-tx constant-time crypto).
pub(crate) async fn handle_dp_webhook<C: ApiDbConnector>(
    State(state): State<ServerAppState<C>>,
    Path(provider): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !state.tls_enabled {
        return error_response(&ServerError::TlsRequiredForLaneB);
    }
    if body.len() > MAX_WEBHOOK_PAYLOAD_BYTES {
        return error_response(&ServerError::PaymentGateway(
            PaymentGatewayError::WebhookPayloadTooLarge {
                actual: body.len(),
                max: MAX_WEBHOOK_PAYLOAD_BYTES,
            },
        ));
    }
    let adapter = match state.gateway_registry.resolve(&provider) {
        Ok(a) => a,
        Err(err) => return error_response(&ServerError::PaymentGateway(err)),
    };
    let webhook_headers = match extract_webhook_headers(&headers) {
        Ok(h) => h,
        Err(err) => return error_response(&err),
    };
    let received_at_us = match current_unix_micros() {
        Ok(ts) => ts,
        Err(err) => return error_response(&err),
    };
    // Constant-time cryptographic verification strictly BEFORE opening any DB transaction.
    let verified = match adapter.verify_and_parse_webhook(&GatewayWebhookRequest {
        provider_code: &provider,
        headers: &webhook_headers,
        raw_body: &body,
        received_at_us,
    }) {
        Ok(ev) => ev,
        Err(err) => return error_response(&ServerError::PaymentGateway(err)),
    };
    let auth = match state.auth_connector.as_ref() {
        Some(a) => Arc::clone(a),
        None => return error_response(&ServerError::LaneBAuthConnectorUnavailable),
    };
    let signer_opt = resolve_settler_signer(&state);
    let task = tokio::task::spawn_blocking(move || {
        let resolved = resolve_intent_by_external_ref(
            auth.as_ref(),
            &verified.provider_code,
            &verified.external_ref,
            Some(&verified.provider_sub_account_id),
        )?;
        let observed_at_us = verified
            .settlement
            .as_ref()
            .map(|s| s.settled_at_us)
            .or(verified.paid_at_us)
            .unwrap_or(received_at_us);
        let ack = reconcile_gateway_delivery(
            auth.as_ref(),
            signer_opt.as_deref(),
            &ReconcileDeliveryInput {
                tenant_id: resolved.tenant_id,
                intent_id: resolved.intent_id,
                provider_code: &verified.provider_code,
                delivery_key: &verified.delivery_key,
                payload_sha256: verified.payload_sha256,
                source_kind: WebhookSourceKind::Webhook,
                reported_status: verified.status,
                observed_at_us,
                settlement: verified.settlement.as_ref(),
            },
        )?;
        encode_dp_webhook_ack_reply(&ack)
    });
    finish_blocking_cbor(task).await
}
