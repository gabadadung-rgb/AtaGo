//! Deterministic `MockSimPpobBiller`, production guards, webhook, Active Pull, and settler flows.

use std::sync::Arc;

use atago_core::constants::UUID_LEN;
use atago_core::ppob_common::{compute_ppob_sn_hash, PpobProductKind, EVENT_TYPE_PPOB_SETTLED};
use atago_core::ppob_settled::{encode_ppob_settled, PpobSettled};
use atago_server::payment_gateway_types::{
    GatewayWebhookRequest, ProfileLifecycleStatus, ProviderRoutingMode, ServerRuntimeProfile,
    MOCK_SIM_SIGNATURE_HEADER,
};
use atago_server::ppob_biller_error::PpobBillerError;
use atago_server::ppob_biller_mock::{MockPpobWebhookInput, MockSimPpobBiller};
use atago_server::ppob_biller_port::{PpobBillerPort, PpobBillerRegistry};
use atago_server::ppob_biller_types::{
    PpobBillerStatus, PpobExecuteRequest, PpobInquiryRequest, PpobProfileSpec,
    PpobQueryStatusRequest, DEFAULT_PPOB_INTENT_TTL_US, MOCK_PPOB_PROVIDER_CODE,
};
use atago_sim::error::SimError;
use atago_sim::types::{EnvelopeData, SimOutcome};

use crate::envelope_codec::extract_body_cbor;
use crate::harness::S31Harness;

pub const PREPAID_COST_MINOR: u64 = 49_800;
pub const POSTPAID_BILL_MINOR: u64 = 150_000;
pub const POSTPAID_COST_MINOR: u64 = 148_500;
pub const PREPAID_TOKEN: &str = "PLN-TOKEN-1234-5678-9012-3456-7890-9988-7766";
pub const POSTPAID_SN: &str = "SN-POSTPAID-20261217-0002";

pub struct BillerFlowResult {
    pub prepaid_token: String,
    pub postpaid_sn: String,
    pub settled_count: u64,
    pub replay_detected: bool,
    pub sample_settled_env: EnvelopeData,
}

fn map_biller(err: PpobBillerError) -> SimError {
    SimError::Invariant(format!("ppob biller error: {err:?}"))
}

pub fn build_profile(
    h: &S31Harness,
    lifecycle: ProfileLifecycleStatus,
    routing_mode: ProviderRoutingMode,
) -> PpobProfileSpec {
    PpobProfileSpec {
        tenant_id: h.world.tenant_id(),
        profile_id: h.profile_id,
        location_id: Some(h.location_id),
        routing_mode,
        biller_provider_code: MOCK_PPOB_PROVIDER_CODE.to_owned(),
        provider_sub_agent_id: "sub_agent_s31".to_owned(),
        topup_va_display: "BCA ****9901".to_owned(),
        lifecycle_status: lifecycle,
    }
}

fn verify_production_and_profile_guards(
    h: &S31Harness,
    secret: [u8; 32],
) -> Result<Arc<MockSimPpobBiller>, SimError> {
    if !matches!(
        MockSimPpobBiller::new(ServerRuntimeProfile::Production, secret),
        Err(PpobBillerError::MockAdapterForbiddenInProduction)
    ) {
        return Err(SimError::Invariant(
            "mock_ppob must fail in Production".into(),
        ));
    }
    let adapter = Arc::new(
        MockSimPpobBiller::new(ServerRuntimeProfile::TestSimulation, secret).map_err(map_biller)?,
    );
    let mut prod_reg = PpobBillerRegistry::new(ServerRuntimeProfile::Production);
    if prod_reg.register(Arc::clone(&adapter) as Arc<dyn PpobBillerPort>)
        != Err(PpobBillerError::MockAdapterForbiddenInProduction)
    {
        return Err(SimError::Invariant(
            "registry must reject mock in Production".into(),
        ));
    }
    let mut sim_reg = PpobBillerRegistry::new(ServerRuntimeProfile::TestSimulation);
    sim_reg
        .register(Arc::clone(&adapter) as Arc<dyn PpobBillerPort>)
        .map_err(map_biller)?;
    let bad_prof = build_profile(
        h,
        ProfileLifecycleStatus::Active,
        ProviderRoutingMode::TenantOwnedCredentials,
    );
    let err = adapter.query_status(&PpobQueryStatusRequest {
        profile: bad_prof,
        external_ref: "atg_bad_prof".to_owned(),
        now_us: h.time.unix(),
    });
    if err != Err(PpobBillerError::TenantOwnedCredentialsUnsupported) {
        return Err(SimError::Invariant(
            "TENANT_OWNED_CREDENTIALS must fail".into(),
        ));
    }
    let below_msg = PpobBillerError::BelowCostBlocked.to_string().to_lowercase();
    if below_msg.contains("cost") || below_msg.contains("hpp") || below_msg.contains("modal") {
        return Err(SimError::Invariant("below-cost message leaked HPP".into()));
    }
    Ok(adapter)
}

fn verify_webhook_negative_guards(
    adapter: &MockSimPpobBiller,
    now_us: i64,
    valid: &atago_server::ppob_biller_mock::SignedMockPpobWebhook,
) -> Result<(), SimError> {
    let mut bad_headers = valid.headers.clone();
    for hdr in &mut bad_headers {
        if hdr.name == MOCK_SIM_SIGNATURE_HEADER {
            hdr.value = "00".repeat(32);
        }
    }
    let bad_sig = adapter.verify_and_parse_webhook(&GatewayWebhookRequest {
        provider_code: MOCK_PPOB_PROVIDER_CODE,
        headers: &bad_headers,
        raw_body: &valid.raw_body,
        received_at_us: now_us,
    });
    if bad_sig != Err(PpobBillerError::WebhookInvalidSignature) {
        return Err(SimError::Invariant(
            "tampered webhook signature must fail".into(),
        ));
    }
    let stale = adapter.verify_and_parse_webhook(&GatewayWebhookRequest {
        provider_code: MOCK_PPOB_PROVIDER_CODE,
        headers: &valid.headers,
        raw_body: &valid.raw_body,
        received_at_us: now_us + 400_000_000,
    });
    if stale != Err(PpobBillerError::WebhookTimestampOutOfWindow) {
        return Err(SimError::Invariant(
            "stale webhook timestamp must fail".into(),
        ));
    }
    let huge = vec![b'x'; 65 * 1024];
    let big = adapter.verify_and_parse_webhook(&GatewayWebhookRequest {
        provider_code: MOCK_PPOB_PROVIDER_CODE,
        headers: &valid.headers,
        raw_body: &huge,
        received_at_us: now_us,
    });
    if !matches!(big, Err(PpobBillerError::WebhookPayloadTooLarge { .. })) {
        return Err(SimError::Invariant(
            "oversized webhook payload must fail".into(),
        ));
    }
    let no_sn = adapter
        .build_signed_webhook(
            &MockPpobWebhookInput {
                provider_sub_agent_id: "sub_agent_s31".to_owned(),
                external_ref: "atg_ppob_pre_01".to_owned(),
                delivery_key: "deliv_no_sn".to_owned(),
                status: PpobBillerStatus::Success,
                biller_cost_minor: Some(PREPAID_COST_MINOR),
                serial_or_token: None,
                observed_at_us: now_us,
            },
            now_us,
        )
        .map_err(map_biller)?;
    let missing_sn = adapter.verify_and_parse_webhook(&GatewayWebhookRequest {
        provider_code: MOCK_PPOB_PROVIDER_CODE,
        headers: &no_sn.headers,
        raw_body: &no_sn.raw_body,
        received_at_us: now_us,
    });
    if missing_sn != Err(PpobBillerError::MissingSerialOrToken) {
        return Err(SimError::Invariant(
            "SUCCESS without serial_or_token must fail".into(),
        ));
    }
    Ok(())
}

fn admit_ppob_settled(
    h: &mut S31Harness,
    sale_event_id: [u8; UUID_LEN],
    intent_id: [u8; UUID_LEN],
    product_code: &str,
    biller_ref: &str,
    biller_cost_minor: u64,
    raw_sn: &str,
) -> Result<EnvelopeData, SimError> {
    let sn_hash = compute_ppob_sn_hash(&h.world.tenant_id(), &intent_id, raw_sn)?;
    let spec = PpobSettled {
        location_id: h.location_id,
        sale_event_id,
        intent_id,
        product_code: product_code.to_owned(),
        biller_ref: biller_ref.to_owned(),
        biller_cost_minor,
        sn_hash,
    };
    let debit_id = h.rng.derive_uuid(b"s31_settled_dr");
    let credit_id = h.rng.derive_uuid(b"s31_settled_cr");
    let full = encode_ppob_settled(
        *h.settler_client.actor_id().as_bytes(),
        &spec,
        debit_id,
        credit_id,
    )?;
    let body = extract_body_cbor(&full)?;
    // Sign server-only `ppob_settled` directly without passing through client `vault.db`.
    h.time.advance_seconds(1);
    let occurred_at = h.time.unix();
    let event_id = atago_core::ids::EventId::from_bytes(h.rng.derive_uuid(b"s31_sim_event"));
    let prev_hash = h
        .world
        .device_head(&h.settler_client.device_id())
        .unwrap_or_else(|| {
            atago_core::ids::Hash32::from_bytes(atago_core::constants::GENESIS_DEVICE_HEAD)
        });
    let env = h.settler_client.sign_bypassing_local_hlc(
        event_id,
        EVENT_TYPE_PPOB_SETTLED,
        &body,
        occurred_at,
        prev_hash,
    )?;
    h.world.set_clock_now(env.occurred_at_us);
    let idx = h.world.submit_to_inbox(env.clone())?;
    let outcome = h.world.process_inbox_item(idx)?;
    if outcome != SimOutcome::Admitted {
        return Err(SimError::Invariant(format!(
            "ppob_settled must admit, got {outcome:?}"
        )));
    }
    Ok(env)
}

pub fn run_biller_and_settler_flows(
    h: &mut S31Harness,
    prepaid_sale_id: [u8; UUID_LEN],
    prepaid_intent_id: [u8; UUID_LEN],
    postpaid_sale_id: [u8; UUID_LEN],
    postpaid_intent_id: [u8; UUID_LEN],
    failed_intent_id: [u8; UUID_LEN],
) -> Result<BillerFlowResult, SimError> {
    let secret = h.rng.derive_32(b"s31_webhook_secret");
    let adapter = verify_production_and_profile_guards(h, secret)?;
    let active_prof = build_profile(
        h,
        ProfileLifecycleStatus::Active,
        ProviderRoutingMode::PlatformSubAccount,
    );

    // 1. Prepaid execute -> webhook SUCCESS -> ppob_settled + replay check.
    let now1 = h.time.unix();
    let _ = adapter
        .execute(&PpobExecuteRequest {
            profile: active_prof.clone(),
            intent_id: prepaid_intent_id,
            location_id: h.location_id,
            external_ref: "atg_ppob_pre_01".to_owned(),
            product_code: "PLN_TOKEN_50K".to_owned(),
            product_kind: PpobProductKind::Prepaid,
            vendor_sku_code: "V_PLN50".to_owned(),
            raw_customer_target: Some("081234567890".to_owned()),
            inquiry_ref: None,
            sell_price_minor: 52_500,
            now_us: now1,
        })
        .map_err(map_biller)?;
    adapter
        .simulate_mark_success(
            "sub_agent_s31",
            "atg_ppob_pre_01",
            PREPAID_COST_MINOR,
            PREPAID_TOKEN,
            now1 + 5_000_000,
        )
        .map_err(map_biller)?;
    let signed_wh = adapter
        .build_signed_webhook(
            &MockPpobWebhookInput {
                provider_sub_agent_id: "sub_agent_s31".to_owned(),
                external_ref: "atg_ppob_pre_01".to_owned(),
                delivery_key: "deliv_pre_01".to_owned(),
                status: PpobBillerStatus::Success,
                biller_cost_minor: Some(PREPAID_COST_MINOR),
                serial_or_token: Some(PREPAID_TOKEN.to_owned()),
                observed_at_us: now1 + 5_000_000,
            },
            now1 + 5_000_000,
        )
        .map_err(map_biller)?;
    verify_webhook_negative_guards(&adapter, now1 + 5_000_000, &signed_wh)?;
    let verified = adapter
        .verify_and_parse_webhook(&GatewayWebhookRequest {
            provider_code: MOCK_PPOB_PROVIDER_CODE,
            headers: &signed_wh.headers,
            raw_body: &signed_wh.raw_body,
            received_at_us: now1 + 5_000_000,
        })
        .map_err(map_biller)?;
    let prepaid_token = verified
        .serial_or_token
        .clone()
        .ok_or_else(|| SimError::Invariant("verified webhook missing token".into()))?;
    let cost_1 = verified
        .biller_cost_minor
        .ok_or_else(|| SimError::Invariant("verified webhook missing biller cost".into()))?;
    let settled_env_1 = admit_ppob_settled(
        h,
        prepaid_sale_id,
        prepaid_intent_id,
        "PLN_TOKEN_50K",
        "atg_ppob_pre_01",
        cost_1,
        &prepaid_token,
    )?;
    let replay_idx = h.world.submit_to_inbox(settled_env_1.clone())?;
    let replay_out = h.world.process_inbox_item(replay_idx)?;
    let replay_detected = replay_out == SimOutcome::AlreadyApplied;
    if !replay_detected {
        return Err(SimError::Invariant(format!(
            "expected AlreadyApplied on ppob_settled replay, got {replay_out:?}"
        )));
    }

    // 2. Postpaid inquiry -> execute -> DRAINING_ONLY Active Pull -> ppob_settled.
    adapter.seed_postpaid_bill(
        "V_PLN_POST",
        "530012345678",
        POSTPAID_BILL_MINOR,
        POSTPAID_COST_MINOR,
    );
    let now2 = h.time.unix();
    let inq = adapter
        .inquiry(&PpobInquiryRequest {
            profile: active_prof.clone(),
            intent_id: postpaid_intent_id,
            location_id: h.location_id,
            external_ref: "atg_ppob_post_02".to_owned(),
            product_code: "PLN_POSTPAID".to_owned(),
            vendor_sku_code: "V_PLN_POST".to_owned(),
            raw_customer_target: "530012345678".to_owned(),
            ttl_us: DEFAULT_PPOB_INTENT_TTL_US,
            now_us: now2,
        })
        .map_err(map_biller)?;
    if inq.bill_amount_minor != POSTPAID_BILL_MINOR || inq.customer_target_masked != "5300****5678"
    {
        return Err(SimError::Invariant("postpaid inquiry mismatch".into()));
    }
    let _ = adapter
        .execute(&PpobExecuteRequest {
            profile: active_prof.clone(),
            intent_id: postpaid_intent_id,
            location_id: h.location_id,
            external_ref: "atg_ppob_post_02".to_owned(),
            product_code: "PLN_POSTPAID".to_owned(),
            product_kind: PpobProductKind::Postpaid,
            vendor_sku_code: "V_PLN_POST".to_owned(),
            raw_customer_target: None,
            inquiry_ref: Some(inq.inquiry_ref),
            sell_price_minor: 153_000,
            now_us: now2 + 1_000_000,
        })
        .map_err(map_biller)?;
    adapter
        .simulate_mark_success(
            "sub_agent_s31",
            "atg_ppob_post_02",
            POSTPAID_COST_MINOR,
            POSTPAID_SN,
            now2 + 2_000_000,
        )
        .map_err(map_biller)?;
    let draining = build_profile(
        h,
        ProfileLifecycleStatus::DrainingOnly,
        ProviderRoutingMode::PlatformSubAccount,
    );
    let blocked_exec = adapter.execute(&PpobExecuteRequest {
        profile: draining.clone(),
        intent_id: failed_intent_id,
        location_id: h.location_id,
        external_ref: "atg_ppob_drain_blocked".to_owned(),
        product_code: "PULSA_25K".to_owned(),
        product_kind: PpobProductKind::Prepaid,
        vendor_sku_code: "V_PULSA25".to_owned(),
        raw_customer_target: Some("081200001111".to_owned()),
        inquiry_ref: None,
        sell_price_minor: 26_500,
        now_us: now2 + 3_000_000,
    });
    if !matches!(blocked_exec, Err(PpobBillerError::ProfileNotActive { .. })) {
        return Err(SimError::Invariant(
            "DRAINING_ONLY must block new execute".into(),
        ));
    }
    let pulled = adapter
        .query_status(&PpobQueryStatusRequest {
            profile: draining,
            external_ref: "atg_ppob_post_02".to_owned(),
            now_us: now2 + 3_000_000,
        })
        .map_err(map_biller)?;
    let postpaid_sn = pulled
        .serial_or_token
        .clone()
        .ok_or_else(|| SimError::Invariant("Active Pull missing postpaid SN".into()))?;
    let cost_2 = pulled
        .biller_cost_minor
        .ok_or_else(|| SimError::Invariant("Active Pull missing postpaid cost".into()))?;
    let _ = admit_ppob_settled(
        h,
        postpaid_sale_id,
        postpaid_intent_id,
        "PLN_POSTPAID",
        "atg_ppob_post_02",
        cost_2,
        &postpaid_sn,
    )?;

    // 3. Failed order: biller FAILED -> 0 ppob_settled emitted.
    let _ = adapter
        .execute(&PpobExecuteRequest {
            profile: active_prof,
            intent_id: failed_intent_id,
            location_id: h.location_id,
            external_ref: "atg_ppob_fail_03".to_owned(),
            product_code: "PULSA_25K".to_owned(),
            product_kind: PpobProductKind::Prepaid,
            vendor_sku_code: "V_PULSA25".to_owned(),
            raw_customer_target: Some("081299990000".to_owned()),
            inquiry_ref: None,
            sell_price_minor: 26_500,
            now_us: now2 + 4_000_000,
        })
        .map_err(map_biller)?;
    adapter
        .simulate_mark_failed("sub_agent_s31", "atg_ppob_fail_03", now2 + 5_000_000)
        .map_err(map_biller)?;
    Ok(BillerFlowResult {
        prepaid_token,
        postpaid_sn,
        settled_count: 2,
        replay_detected,
        sample_settled_env: settled_env_1,
    })
}
