//! Execution, Active Pull, and Webhook helpers for `ppob_http`.

use atago_core::ppob_common::{compute_ppob_target_hash, PpobProductKind};

use crate::api_error::ServerError;
use crate::digital_payment_db::generate_external_ref;
use crate::http_transport::ApiDbConnector;
use crate::lane_b_session::AuthDbConnector;
use crate::payment_gateway_types::{ProfileLifecycleStatus, WebhookSourceKind};
use crate::ppob_biller_error::PpobBillerError;
use crate::ppob_biller_port::PpobBillerRegistry;
use crate::ppob_biller_types::{
    mask_customer_target, PpobBillerStatus, PpobExecuteRequest, PpobStatusReport,
};
use crate::ppob_db::{
    build_ppob_active_pull_key_and_hash, get_ppob_intent, persist_ppob_intent, prepare_ppob_intent,
    verify_ppob_intent_target_hash, LoadedPpobIntent, PersistPpobIntentInput, PreparedPpobIntent,
};
use crate::ppob_settler::{reconcile_ppob_delivery, ReconcilePpobDeliveryInput};
use crate::ppob_wire::{encode_ppob_intent_reply, PpobExecuteWireRequest};
use crate::session::ApiSession;
use crate::vt_signer::VirtualTerminalSigner;

pub(crate) fn execute_ppob_blocking<C: ApiDbConnector>(
    connector: &C,
    registry: &PpobBillerRegistry,
    auth_opt: Option<&dyn AuthDbConnector>,
    signer_opt: Option<&dyn VirtualTerminalSigner>,
    session: &ApiSession,
    req: &PpobExecuteWireRequest,
) -> Result<Vec<u8>, ServerError> {
    if req.product_kind == PpobProductKind::Prepaid {
        ensure_prepaid_intent_persisted(connector, session, req)?;
    }
    let loaded = connector.run_in_session(session, |tx| get_ppob_intent(tx, req.intent_id))?;
    if loaded.reply.product_kind != req.product_kind {
        return Err(ServerError::DomainRuleRejected);
    }
    if req.product_kind == PpobProductKind::Postpaid {
        if let Some(ref raw_target) = req.raw_customer_target {
            let expected_hash = compute_ppob_target_hash(
                &session.tenant_id,
                &loaded.reply.product_code,
                raw_target,
            )
            .map_err(|_| ServerError::DomainRuleRejected)?;
            let matched = connector.run_in_session(session, |tx| {
                verify_ppob_intent_target_hash(tx, req.intent_id, expected_hash)
            })?;
            if !matched {
                return Err(ServerError::PpobBiller(PpobBillerError::TargetHashMismatch));
            }
        }
    }
    if loaded.reply.settled_event_id.is_some() || loaded.reply.biller_status.is_terminal() {
        return encode_ppob_intent_reply(&loaded.reply);
    }
    if loaded.profile.lifecycle_status != ProfileLifecycleStatus::Active {
        return Err(ServerError::PpobBiller(PpobBillerError::ProfileNotActive {
            status: loaded.profile.lifecycle_status,
        }));
    }
    if loaded.below_cost_blocked {
        return Err(ServerError::PpobBiller(PpobBillerError::BelowCostBlocked));
    }
    if loaded.reply.server_now_micros > loaded.reply.expires_at_us {
        return Err(ServerError::PpobBiller(PpobBillerError::IntentExpired));
    }
    dispatch_biller_execute(
        connector, registry, auth_opt, signer_opt, session, req, &loaded,
    )
}

fn ensure_prepaid_intent_persisted<C: ApiDbConnector>(
    connector: &C,
    session: &ApiSession,
    req: &PpobExecuteWireRequest,
) -> Result<(), ServerError> {
    let profile_id = req.profile_id.ok_or(ServerError::MalformedWirePayload)?;
    let location_id = req.location_id.ok_or(ServerError::MalformedWirePayload)?;
    let product_code = req
        .product_code
        .as_deref()
        .ok_or(ServerError::MalformedWirePayload)?;
    let raw_target = req
        .raw_customer_target
        .as_deref()
        .ok_or(ServerError::MalformedWirePayload)?;
    let prepared = connector.run_in_session(session, |tx| {
        prepare_ppob_intent(
            tx,
            req.intent_id,
            profile_id,
            location_id,
            product_code,
            PpobProductKind::Prepaid,
        )
    })?;
    let PreparedPpobIntent::Ready {
        biller_provider_code,
        provider_sub_agent_id,
        bill_amount_minor,
        customer_admin_minor,
        sell_price_minor,
        server_now_us,
        ..
    } = prepared
    else {
        return Ok(());
    };
    let external_ref = generate_external_ref()?;
    let target_hash = compute_ppob_target_hash(&session.tenant_id, product_code, raw_target)
        .map_err(|_| ServerError::DomainRuleRejected)?;
    let masked = mask_customer_target(raw_target);
    let expires_at_us = server_now_us
        .checked_add(req.ttl_us)
        .ok_or(ServerError::DomainRuleRejected)?;
    let _ = connector.run_in_session(session, |tx| {
        persist_ppob_intent(
            tx,
            &PersistPpobIntentInput {
                intent_id: req.intent_id,
                profile_id,
                location_id,
                biller_provider_code: &biller_provider_code,
                provider_sub_agent_id: &provider_sub_agent_id,
                external_ref: &external_ref,
                product_code,
                product_kind: PpobProductKind::Prepaid,
                customer_target_masked: &masked,
                target_hash,
                bill_amount_minor: bill_amount_minor.ok_or(ServerError::InvalidDatabaseValue)?,
                customer_admin_minor,
                sell_price_minor: sell_price_minor.ok_or(ServerError::InvalidDatabaseValue)?,
                quoted_biller_cost_minor: None,
                inquiry_ref: None,
                expires_at_us,
            },
            server_now_us,
        )
    })?;
    Ok(())
}

fn dispatch_biller_execute<C: ApiDbConnector>(
    connector: &C,
    registry: &PpobBillerRegistry,
    auth_opt: Option<&dyn AuthDbConnector>,
    signer_opt: Option<&dyn VirtualTerminalSigner>,
    session: &ApiSession,
    req: &PpobExecuteWireRequest,
    loaded: &LoadedPpobIntent,
) -> Result<Vec<u8>, ServerError> {
    let vendor_sku = loaded
        .vendor_sku_code
        .clone()
        .ok_or(ServerError::ResourceNotFound)?;
    let adapter = registry
        .resolve(&loaded.profile.biller_provider_code)
        .map_err(ServerError::PpobBiller)?;
    let exec = adapter
        .execute(&PpobExecuteRequest {
            profile: loaded.profile.clone(),
            intent_id: req.intent_id,
            location_id: loaded.reply.location_id,
            external_ref: loaded.reply.external_ref.clone(),
            product_code: loaded.reply.product_code.clone(),
            product_kind: loaded.reply.product_kind,
            vendor_sku_code: vendor_sku,
            raw_customer_target: req.raw_customer_target.clone(),
            inquiry_ref: loaded.reply.inquiry_ref.clone(),
            sell_price_minor: loaded.reply.sell_price_minor,
            now_us: loaded.reply.server_now_micros,
        })
        .map_err(ServerError::PpobBiller)?;
    if exec.biller_status == PpobBillerStatus::Pending {
        return encode_ppob_intent_reply(&loaded.reply);
    }
    let auth = auth_opt.ok_or(ServerError::LaneBAuthConnectorUnavailable)?;
    let report = PpobStatusReport {
        biller_provider_code: exec.biller_provider_code,
        provider_sub_agent_id: loaded.profile.provider_sub_agent_id.clone(),
        external_ref: exec.external_ref,
        status: exec.biller_status,
        biller_cost_minor: exec.biller_cost_minor,
        serial_or_token: exec.serial_or_token,
        observed_at_us: exec.observed_at_us,
    };
    let (delivery_key, payload_sha256) = build_ppob_active_pull_key_and_hash(&report);
    let _ = reconcile_ppob_delivery(
        auth,
        signer_opt,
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
    let refreshed = connector.run_in_session(session, |tx| get_ppob_intent(tx, req.intent_id))?;
    encode_ppob_intent_reply(&refreshed.reply)
}
