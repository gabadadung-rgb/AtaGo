//! Pure unit and contract tests for Fase 12B-4 delta-2:
//! `PpobBillerPort`, `PpobBillerRegistry`, `MockSimPpobBiller`, `mask_customer_target`,
//! Below-Cost Guard Zero-HPP messaging, and deterministic CBOR wire codecs.

#![forbid(unsafe_code)]

use std::sync::Arc;

use atago_core::cbor::{decode_deterministic, CborValue};
use atago_core::ppob_common::PpobProductKind;
use atago_server::payment_gateway_types::{
    GatewayWebhookHeader, GatewayWebhookRequest, ProfileLifecycleStatus, ProviderRoutingMode,
    ServerRuntimeProfile, MAX_WEBHOOK_PAYLOAD_BYTES, MOCK_SIM_SIGNATURE_HEADER,
    MOCK_SIM_TIMESTAMP_HEADER,
};
use atago_server::ppob_biller_error::PpobBillerError;
use atago_server::ppob_biller_mock::{MockPpobWebhookInput, MockSimPpobBiller};
use atago_server::ppob_biller_port::{PpobBillerPort, PpobBillerRegistry};
use atago_server::ppob_biller_types::{
    mask_customer_target, PpobBillerStatus, PpobExecuteRequest, PpobInquiryRequest,
    PpobProfileSpec, PpobQueryStatusRequest, MOCK_PPOB_PROVIDER_CODE,
};
use atago_server::ppob_wire::{
    decode_ppob_execute_request, decode_ppob_inquiry_request, decode_ppob_profile_upsert_request,
    decode_ppob_sku_map_upsert_request, decode_ppob_status_lookup_request,
    encode_ppob_intent_reply, encode_ppob_webhook_ack_reply, PpobIntentReply, PpobWebhookAckReply,
};

const SECRET: [u8; 32] = [0x4B; 32];
const NOW_US: i64 = 1_750_000_000_000_000;
const TENANT_ID: [u8; 16] = [0x11; 16];
const PROFILE_ID: [u8; 16] = [0x22; 16];
const LOCATION_ID: [u8; 16] = [0x33; 16];
const INTENT_ID: [u8; 16] = [0x44; 16];

fn sample_profile(lifecycle: ProfileLifecycleStatus) -> PpobProfileSpec {
    PpobProfileSpec {
        tenant_id: TENANT_ID,
        profile_id: PROFILE_ID,
        location_id: Some(LOCATION_ID),
        routing_mode: ProviderRoutingMode::PlatformSubAccount,
        biller_provider_code: MOCK_PPOB_PROVIDER_CODE.to_owned(),
        provider_sub_agent_id: "sub_agent_01".to_owned(),
        topup_va_display: "88001234567890".to_owned(),
        lifecycle_status: lifecycle,
    }
}

#[test]
fn mock_ppob_adapter_is_forbidden_in_production_at_construction_and_registry() {
    let err = MockSimPpobBiller::new(ServerRuntimeProfile::Production, SECRET).unwrap_err();
    assert_eq!(err, PpobBillerError::MockAdapterForbiddenInProduction);

    let sim = Arc::new(
        MockSimPpobBiller::new(ServerRuntimeProfile::TestSimulation, SECRET)
            .expect("test simulation mock constructs"),
    );
    let mut prod_reg = PpobBillerRegistry::new(ServerRuntimeProfile::Production);
    assert_eq!(
        prod_reg.register(Arc::clone(&sim) as Arc<dyn PpobBillerPort>),
        Err(PpobBillerError::MockAdapterForbiddenInProduction)
    );

    let mut sim_reg = PpobBillerRegistry::new(ServerRuntimeProfile::TestSimulation);
    sim_reg
        .register(sim as Arc<dyn PpobBillerPort>)
        .expect("register succeeds in TestSimulation");
    assert_eq!(
        sim_reg.registered_providers(),
        vec![MOCK_PPOB_PROVIDER_CODE]
    );
}

#[test]
fn mask_customer_target_hides_middle_digits_deterministically() {
    assert_eq!(mask_customer_target("081234567890"), "0812****7890");
    assert_eq!(mask_customer_target("530012345678"), "5300****5678");
    assert_eq!(mask_customer_target("12345678"), "****5678");
    assert_eq!(mask_customer_target("1234"), "****34");
    assert_eq!(mask_customer_target("9"), "****");
}

#[test]
fn below_cost_error_message_never_leaks_cost_or_hpp_numbers() {
    let err = PpobBillerError::BelowCostBlocked;
    assert_eq!(err.error_code(), "PPOB_BELOW_COST_BLOCKED");
    assert_eq!(err.status_code(), http::StatusCode::UNPROCESSABLE_ENTITY);
    let msg = err.to_string().to_lowercase();
    assert!(!msg.contains("hpp"));
    assert!(!msg.contains("modal"));
    assert!(!msg.contains("biller_cost"));
}

#[test]
fn mock_ppob_inquiry_execute_status_and_webhook_enforce_non_empty_sn_and_hmac() {
    let mock = MockSimPpobBiller::new(ServerRuntimeProfile::TestSimulation, SECRET)
        .expect("mock constructs");
    mock.seed_postpaid_bill("PLN_POST_V", "530012345678", 125_000, 124_500);
    let profile = sample_profile(ProfileLifecycleStatus::Active);

    let inq = mock
        .inquiry(&PpobInquiryRequest {
            profile: profile.clone(),
            intent_id: INTENT_ID,
            location_id: LOCATION_ID,
            external_ref: "atg_00000000000000000000000000000001".to_owned(),
            product_code: "PLN_POST".to_owned(),
            vendor_sku_code: "PLN_POST_V".to_owned(),
            raw_customer_target: "530012345678".to_owned(),
            ttl_us: 300_000_000,
            now_us: NOW_US,
        })
        .expect("inquiry succeeds");
    assert_eq!(inq.bill_amount_minor, 125_000);
    assert_eq!(inq.quoted_biller_cost_minor, 124_500);
    assert_eq!(inq.customer_target_masked, "5300****5678");

    let exec = mock
        .execute(&PpobExecuteRequest {
            profile: profile.clone(),
            intent_id: INTENT_ID,
            location_id: LOCATION_ID,
            external_ref: "atg_00000000000000000000000000000001".to_owned(),
            product_code: "PLN_POST".to_owned(),
            product_kind: PpobProductKind::Postpaid,
            vendor_sku_code: "PLN_POST_V".to_owned(),
            raw_customer_target: Some("530012345678".to_owned()),
            inquiry_ref: Some(inq.inquiry_ref.clone()),
            sell_price_minor: 127_500,
            now_us: NOW_US + 1_000,
        })
        .expect("execute succeeds");
    assert_eq!(exec.biller_status, PpobBillerStatus::Pending);

    // Build signed webhook with SUCCESS but empty SN -> must fail closed!
    let bad_wh = mock
        .build_signed_webhook(
            &MockPpobWebhookInput {
                provider_sub_agent_id: "sub_agent_01".to_owned(),
                external_ref: "atg_00000000000000000000000000000001".to_owned(),
                delivery_key: "deliv-no-sn".to_owned(),
                status: PpobBillerStatus::Success,
                biller_cost_minor: Some(124_500),
                serial_or_token: None,
                observed_at_us: NOW_US + 5_000,
            },
            NOW_US + 5_000,
        )
        .expect("fixture builds");
    let err = mock
        .verify_and_parse_webhook(&GatewayWebhookRequest {
            provider_code: MOCK_PPOB_PROVIDER_CODE,
            headers: &bad_wh.headers,
            raw_body: &bad_wh.raw_body,
            received_at_us: NOW_US + 5_000,
        })
        .unwrap_err();
    assert_eq!(err, PpobBillerError::MissingSerialOrToken);

    // Valid SUCCESS webhook with SN passes HMAC + timestamp + SN check.
    let ok_wh = mock
        .build_signed_webhook(
            &MockPpobWebhookInput {
                provider_sub_agent_id: "sub_agent_01".to_owned(),
                external_ref: "atg_00000000000000000000000000000001".to_owned(),
                delivery_key: "deliv-ok-01".to_owned(),
                status: PpobBillerStatus::Success,
                biller_cost_minor: Some(124_500),
                serial_or_token: Some("PLN-TOKEN-1234-5678-9012".to_owned()),
                observed_at_us: NOW_US + 6_000,
            },
            NOW_US + 6_000,
        )
        .expect("fixture builds");
    let parsed = mock
        .verify_and_parse_webhook(&GatewayWebhookRequest {
            provider_code: MOCK_PPOB_PROVIDER_CODE,
            headers: &ok_wh.headers,
            raw_body: &ok_wh.raw_body,
            received_at_us: NOW_US + 6_000,
        })
        .expect("valid webhook verifies");
    assert_eq!(parsed.status, PpobBillerStatus::Success);
    assert_eq!(
        parsed.serial_or_token.as_deref(),
        Some("PLN-TOKEN-1234-5678-9012")
    );

    // Oversized webhook rejected before parsing.
    let huge = vec![b'a'; MAX_WEBHOOK_PAYLOAD_BYTES + 1];
    assert_eq!(
        mock.verify_and_parse_webhook(&GatewayWebhookRequest {
            provider_code: MOCK_PPOB_PROVIDER_CODE,
            headers: &[
                GatewayWebhookHeader {
                    name: MOCK_SIM_TIMESTAMP_HEADER.to_owned(),
                    value: (NOW_US + 6_000).to_string(),
                },
                GatewayWebhookHeader {
                    name: MOCK_SIM_SIGNATURE_HEADER.to_owned(),
                    value: "00".repeat(32),
                },
            ],
            raw_body: &huge,
            received_at_us: NOW_US + 6_000,
        })
        .unwrap_err(),
        PpobBillerError::WebhookPayloadTooLarge {
            actual: MAX_WEBHOOK_PAYLOAD_BYTES + 1,
            max: MAX_WEBHOOK_PAYLOAD_BYTES,
        }
    );

    // Active Pull query_status works under DRAINING_ONLY.
    mock.simulate_mark_success(
        "sub_agent_01",
        "atg_00000000000000000000000000000001",
        124_500,
        "PLN-TOKEN-1234-5678-9012",
        NOW_US + 7_000,
    )
    .expect("mark success");
    let draining = sample_profile(ProfileLifecycleStatus::DrainingOnly);
    let report = mock
        .query_status(&PpobQueryStatusRequest {
            profile: draining,
            external_ref: "atg_00000000000000000000000000000001".to_owned(),
            now_us: NOW_US + 8_000,
        })
        .expect("query_status succeeds in DRAINING_ONLY");
    assert_eq!(report.status, PpobBillerStatus::Success);
    assert_eq!(
        report.serial_or_token.as_deref(),
        Some("PLN-TOKEN-1234-5678-9012")
    );
}

#[test]
fn intent_reply_and_webhook_ack_wire_contain_zero_hpp_fields() {
    let reply = PpobIntentReply {
        intent_id: INTENT_ID,
        profile_id: PROFILE_ID,
        location_id: LOCATION_ID,
        biller_provider_code: MOCK_PPOB_PROVIDER_CODE.to_owned(),
        external_ref: "atg_00000000000000000000000000000001".to_owned(),
        product_code: "PULSA_10K".to_owned(),
        product_kind: PpobProductKind::Prepaid,
        customer_target_masked: "0812****7890".to_owned(),
        bill_amount_minor: 10_000,
        customer_admin_minor: 2_000,
        sell_price_minor: 12_000,
        inquiry_ref: None,
        biller_status: PpobBillerStatus::Pending,
        serial_or_token: None,
        expires_at_us: NOW_US + 300_000_000,
        settled_event_id: None,
        needs_review: false,
        hold_reason: None,
        server_now_micros: NOW_US,
    };
    let encoded = encode_ppob_intent_reply(&reply).expect("encode intent reply");
    let val = decode_deterministic(&encoded).expect("decode deterministic");
    if let CborValue::Map(entries) = val {
        for (name, _) in entries {
            assert!(
                !name.contains("cost"),
                "intent reply leaked cost field: {name}"
            );
            assert!(
                !name.contains("hpp"),
                "intent reply leaked hpp field: {name}"
            );
        }
    } else {
        panic!("expected CBOR map");
    }

    let ack = PpobWebhookAckReply {
        delivery_status: "APPLIED".to_owned(),
        biller_status: PpobBillerStatus::Success,
        settled_event_id: Some(INTENT_ID),
        needs_review: false,
        hold_reason: None,
        server_now_micros: NOW_US,
    };
    let ack_bytes = encode_ppob_webhook_ack_reply(&ack).expect("encode ack");
    assert!(decode_deterministic(&ack_bytes).is_ok());

    // Keep decoder imports exercised so TDD Red verifies full surface.
    assert!(decode_ppob_profile_upsert_request(&[]).is_err());
    assert!(decode_ppob_sku_map_upsert_request(&[]).is_err());
    assert!(decode_ppob_inquiry_request(&[]).is_err());
    assert!(decode_ppob_execute_request(&[]).is_err());
    assert!(decode_ppob_status_lookup_request(&[]).is_err());
}
