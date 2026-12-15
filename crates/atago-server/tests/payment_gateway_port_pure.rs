use std::sync::Arc;

use atago_core::digital_payment_common::{ClearingChannel, SettlementBankAccount};
use atago_server::payment_gateway_error::PaymentGatewayError;
use atago_server::payment_gateway_mock::{MockSimPaymentGateway, MockSimWebhookInput};
use atago_server::payment_gateway_port::{
    constant_time_eq, GatewayAdapterRegistry, PaymentGatewayPort,
};
use atago_server::payment_gateway_types::{
    validate_profile_for_intent_creation, validate_profile_for_status_or_webhook,
    validate_settlement_detail, GatewayCancelIntentRequest, GatewayCreateIntentRequest,
    GatewayQueryStatusRequest, GatewaySettlementDetail, GatewayWebhookHeader,
    GatewayWebhookRequest, PaymentIntentChannel, PaymentIntentStatus, ProfileLifecycleStatus,
    ProviderRoutingMode, ServerRuntimeProfile, TenantPaymentProfileSpec, WebhookSourceKind,
    MAX_WEBHOOK_CLOCK_SKEW_US, MAX_WEBHOOK_PAYLOAD_BYTES, MIN_INTENT_TTL_US,
    MOCK_SIM_PROVIDER_CODE, MOCK_SIM_SIGNATURE_HEADER,
};
use http::StatusCode;

const TENANT_A: [u8; 16] = [0x11; 16];
const PROFILE_A: [u8; 16] = [0x22; 16];
const LOC_A: [u8; 16] = [0x33; 16];
const LOC_B: [u8; 16] = [0x44; 16];
const INTENT_1: [u8; 16] = [0x55; 16];
const INTENT_2: [u8; 16] = [0x66; 16];
const TEST_SECRET: [u8; 32] = [0xA7; 32];
const BASE_NOW_US: i64 = 1_765_800_000_000_000;

fn active_profile(location_id: Option<[u8; 16]>) -> TenantPaymentProfileSpec {
    TenantPaymentProfileSpec {
        tenant_id: TENANT_A,
        profile_id: PROFILE_A,
        location_id,
        routing_mode: ProviderRoutingMode::PlatformSubAccount,
        provider_code: MOCK_SIM_PROVIDER_CODE.to_owned(),
        provider_sub_account_id: "sub_warung_001".to_owned(),
        masked_payout_account: "BCA ****1234".to_owned(),
        lifecycle_status: ProfileLifecycleStatus::Active,
        encrypted_credentials_blob: None,
    }
}

struct FakeSimAdapter;

impl PaymentGatewayPort for FakeSimAdapter {
    fn provider_code(&self) -> &'static str {
        "fake_sim"
    }

    fn is_simulation_adapter(&self) -> bool {
        true
    }

    fn create_intent(
        &self,
        _req: &GatewayCreateIntentRequest,
    ) -> Result<atago_server::payment_gateway_types::GatewayCreateIntentResponse, PaymentGatewayError>
    {
        Err(PaymentGatewayError::MockAdapterForbiddenInProduction)
    }

    fn query_status(
        &self,
        _req: &GatewayQueryStatusRequest,
    ) -> Result<atago_server::payment_gateway_types::GatewayStatusReport, PaymentGatewayError> {
        Err(PaymentGatewayError::MockAdapterForbiddenInProduction)
    }

    fn cancel_intent(
        &self,
        _req: &GatewayCancelIntentRequest,
    ) -> Result<atago_server::payment_gateway_types::GatewayCancelOutcome, PaymentGatewayError>
    {
        Err(PaymentGatewayError::MockAdapterForbiddenInProduction)
    }

    fn verify_and_parse_webhook(
        &self,
        _req: &GatewayWebhookRequest<'_>,
    ) -> Result<atago_server::payment_gateway_types::GatewayWebhookEvent, PaymentGatewayError> {
        Err(PaymentGatewayError::MockAdapterForbiddenInProduction)
    }
}

#[test]
fn mock_sim_rejected_fail_closed_in_production_profile() {
    assert_eq!(
        ServerRuntimeProfile::default(),
        ServerRuntimeProfile::Production
    );
    assert!(ServerRuntimeProfile::Production.is_production());
    assert!(!ServerRuntimeProfile::TestSimulation.is_production());

    let err = MockSimPaymentGateway::new(ServerRuntimeProfile::Production, TEST_SECRET)
        .expect_err("mock_sim must fail closed in Production profile");
    assert_eq!(err, PaymentGatewayError::MockAdapterForbiddenInProduction);
    assert_eq!(err.error_code(), "MOCK_ADAPTER_FORBIDDEN_IN_PRODUCTION");
    assert_eq!(err.status_code(), StatusCode::FORBIDDEN);

    let zero_secret_err = MockSimPaymentGateway::new(ServerRuntimeProfile::TestSimulation, [0; 32])
        .expect_err("all-zero webhook secret must be rejected");
    assert_eq!(
        zero_secret_err,
        PaymentGatewayError::InvalidField {
            field: "webhook_secret"
        }
    );

    let mut prod_registry = GatewayAdapterRegistry::new(ServerRuntimeProfile::Production);
    let mock = Arc::new(
        MockSimPaymentGateway::new(ServerRuntimeProfile::TestSimulation, TEST_SECRET).unwrap(),
    );
    assert_eq!(
        prod_registry.register(mock),
        Err(PaymentGatewayError::MockAdapterForbiddenInProduction)
    );
    assert_eq!(
        prod_registry.register(Arc::new(FakeSimAdapter)),
        Err(PaymentGatewayError::MockAdapterForbiddenInProduction)
    );
    assert!(prod_registry.registered_providers().is_empty());
}

#[test]
fn tenant_owned_credentials_rejected_and_secrets_redacted_in_debug() {
    let mut tenant_owned = active_profile(None);
    tenant_owned.routing_mode = ProviderRoutingMode::TenantOwnedCredentials;
    tenant_owned.encrypted_credentials_blob = Some(b"SUPER_SECRET_API_KEY_999".to_vec());

    assert_eq!(
        validate_profile_for_intent_creation(&tenant_owned, MOCK_SIM_PROVIDER_CODE, LOC_A),
        Err(PaymentGatewayError::TenantOwnedCredentialsUnsupported)
    );
    assert_eq!(
        validate_profile_for_status_or_webhook(&tenant_owned, MOCK_SIM_PROVIDER_CODE),
        Err(PaymentGatewayError::TenantOwnedCredentialsUnsupported)
    );

    let debug_profile = format!("{tenant_owned:?}");
    assert!(!debug_profile.contains("SUPER_SECRET_API_KEY_999"));
    assert!(debug_profile.contains("REDACTED"));

    let mock =
        MockSimPaymentGateway::new(ServerRuntimeProfile::TestSimulation, TEST_SECRET).unwrap();
    let debug_mock = format!("{mock:?}");
    assert!(!debug_mock.contains("167, 167, 167"));
    assert!(debug_mock.contains("REDACTED"));

    let mut sub_with_blob = active_profile(None);
    sub_with_blob.encrypted_credentials_blob = Some(vec![1, 2, 3]);
    assert_eq!(
        validate_profile_for_intent_creation(&sub_with_blob, MOCK_SIM_PROVIDER_CODE, LOC_A),
        Err(PaymentGatewayError::UnexpectedCredentialsBlob)
    );

    let req = GatewayCreateIntentRequest {
        profile: tenant_owned,
        intent_id: INTENT_1,
        location_id: LOC_A,
        channel: PaymentIntentChannel::DynamicQris,
        external_ref: "EXT-TENANT-OWNED-001".to_owned(),
        gross_minor: 25_000,
        ttl_us: MIN_INTENT_TTL_US * 5,
        now_us: BASE_NOW_US,
    };
    assert_eq!(
        mock.create_intent(&req),
        Err(PaymentGatewayError::TenantOwnedCredentialsUnsupported)
    );
}

#[test]
fn draining_only_blocks_new_intents_but_allows_status_reconciliation() {
    let mock =
        MockSimPaymentGateway::new(ServerRuntimeProfile::TestSimulation, TEST_SECRET).unwrap();
    let active = active_profile(Some(LOC_A));

    let created = mock
        .create_intent(&GatewayCreateIntentRequest {
            profile: active.clone(),
            intent_id: INTENT_1,
            location_id: LOC_A,
            channel: PaymentIntentChannel::DynamicQris,
            external_ref: "EXT-DRAIN-001".to_owned(),
            gross_minor: 50_000,
            ttl_us: MIN_INTENT_TTL_US * 10,
            now_us: BASE_NOW_US,
        })
        .unwrap();
    assert_eq!(created.status, PaymentIntentStatus::Pending);

    let mut draining = active;
    draining.lifecycle_status = ProfileLifecycleStatus::DrainingOnly;

    let blocked = mock.create_intent(&GatewayCreateIntentRequest {
        profile: draining.clone(),
        intent_id: INTENT_2,
        location_id: LOC_A,
        channel: PaymentIntentChannel::DynamicQris,
        external_ref: "EXT-DRAIN-002".to_owned(),
        gross_minor: 15_000,
        ttl_us: MIN_INTENT_TTL_US * 10,
        now_us: BASE_NOW_US + 1_000,
    });
    assert_eq!(
        blocked,
        Err(PaymentGatewayError::ProfileNotActiveForIntent {
            status: ProfileLifecycleStatus::DrainingOnly
        })
    );

    let status = mock
        .query_status(&GatewayQueryStatusRequest {
            profile: draining,
            external_ref: "EXT-DRAIN-001".to_owned(),
            now_us: BASE_NOW_US + 5_000,
        })
        .unwrap();
    assert_eq!(status.status, PaymentIntentStatus::Pending);
    assert_eq!(status.source_kind, WebhookSourceKind::ActivePull);

    for disallowed in [
        ProfileLifecycleStatus::PendingKyc,
        ProfileLifecycleStatus::Suspended,
    ] {
        let mut p = active_profile(None);
        p.lifecycle_status = disallowed;
        assert_eq!(
            validate_profile_for_status_or_webhook(&p, MOCK_SIM_PROVIDER_CODE),
            Err(PaymentGatewayError::ProfileNotAllowedForReconciliation { status: disallowed })
        );
    }
}

#[test]
fn dynamic_qris_and_virtual_account_full_lifecycle_and_branch_scope() {
    let mock =
        MockSimPaymentGateway::new(ServerRuntimeProfile::TestSimulation, TEST_SECRET).unwrap();
    let branch_profile = active_profile(Some(LOC_A));

    let wrong_branch = mock.create_intent(&GatewayCreateIntentRequest {
        profile: branch_profile.clone(),
        intent_id: INTENT_1,
        location_id: LOC_B,
        channel: PaymentIntentChannel::VirtualAccount,
        external_ref: "EXT-BRANCH-MISMATCH".to_owned(),
        gross_minor: 100_000,
        ttl_us: MIN_INTENT_TTL_US * 15,
        now_us: BASE_NOW_US,
    });
    assert_eq!(
        wrong_branch,
        Err(PaymentGatewayError::ProfileLocationMismatch)
    );

    let qris = mock
        .create_intent(&GatewayCreateIntentRequest {
            profile: branch_profile.clone(),
            intent_id: INTENT_1,
            location_id: LOC_A,
            channel: PaymentIntentChannel::DynamicQris,
            external_ref: "EXT-QRIS-001".to_owned(),
            gross_minor: 50_000,
            ttl_us: MIN_INTENT_TTL_US * 15,
            now_us: BASE_NOW_US,
        })
        .unwrap();
    assert_eq!(qris.provider_code, MOCK_SIM_PROVIDER_CODE);
    assert_eq!(qris.expires_at_us, BASE_NOW_US + MIN_INTENT_TTL_US * 15);
    assert!(!qris.payment_instruction.is_empty());

    let dup = mock.create_intent(&GatewayCreateIntentRequest {
        profile: branch_profile.clone(),
        intent_id: INTENT_2,
        location_id: LOC_A,
        channel: PaymentIntentChannel::DynamicQris,
        external_ref: "EXT-QRIS-001".to_owned(),
        gross_minor: 50_000,
        ttl_us: MIN_INTENT_TTL_US * 15,
        now_us: BASE_NOW_US + 10,
    });
    assert_eq!(dup, Err(PaymentGatewayError::DuplicateExternalRef));

    let tenant_wide = active_profile(None);
    let va = mock
        .create_intent(&GatewayCreateIntentRequest {
            profile: tenant_wide.clone(),
            intent_id: INTENT_2,
            location_id: LOC_B,
            channel: PaymentIntentChannel::VirtualAccount,
            external_ref: "EXT-VA-001".to_owned(),
            gross_minor: 200_000,
            ttl_us: MIN_INTENT_TTL_US * 30,
            now_us: BASE_NOW_US,
        })
        .unwrap();
    assert_eq!(va.status, PaymentIntentStatus::Pending);

    mock.simulate_mark_paid("sub_warung_001", "EXT-QRIS-001", BASE_NOW_US + 5_000_000)
        .unwrap();
    let paid_report = mock
        .query_status(&GatewayQueryStatusRequest {
            profile: branch_profile.clone(),
            external_ref: "EXT-QRIS-001".to_owned(),
            now_us: BASE_NOW_US + 6_000_000,
        })
        .unwrap();
    assert_eq!(paid_report.status, PaymentIntentStatus::Paid);
    assert_eq!(paid_report.paid_at_us, Some(BASE_NOW_US + 5_000_000));
    assert!(paid_report.settlement.is_none());

    let detail = GatewaySettlementDetail {
        clearing_channel: ClearingChannel::QrisDynamic,
        settlement_bank_account: SettlementBankAccount::BankQris,
        gross_minor: 50_000,
        mdr_fee_minor: 350,
        net_settled_minor: 49_650,
        settled_at_us: BASE_NOW_US + 3_600_000_000,
        settlement_ref: "SETTLE-BATCH-001".to_owned(),
    };
    mock.simulate_mark_settled("sub_warung_001", "EXT-QRIS-001", detail.clone())
        .unwrap();

    let settled_report = mock
        .query_status(&GatewayQueryStatusRequest {
            profile: branch_profile,
            external_ref: "EXT-QRIS-001".to_owned(),
            now_us: BASE_NOW_US + 3_700_000_000,
        })
        .unwrap();
    assert_eq!(settled_report.status, PaymentIntentStatus::Settled);
    assert_eq!(settled_report.settlement, Some(detail));
    assert_eq!(settled_report.source_kind, WebhookSourceKind::ActivePull);
}

#[test]
fn cancel_intent_enforces_e252_and_expiry_rules() {
    let mock =
        MockSimPaymentGateway::new(ServerRuntimeProfile::TestSimulation, TEST_SECRET).unwrap();
    let profile = active_profile(None);

    mock.create_intent(&GatewayCreateIntentRequest {
        profile: profile.clone(),
        intent_id: INTENT_1,
        location_id: LOC_A,
        channel: PaymentIntentChannel::DynamicQris,
        external_ref: "EXT-CANCEL-OK".to_owned(),
        gross_minor: 30_000,
        ttl_us: MIN_INTENT_TTL_US * 10,
        now_us: BASE_NOW_US,
    })
    .unwrap();

    let cancelled = mock
        .cancel_intent(&GatewayCancelIntentRequest {
            profile: profile.clone(),
            external_ref: "EXT-CANCEL-OK".to_owned(),
            now_us: BASE_NOW_US + 10_000_000,
        })
        .unwrap();
    assert_eq!(cancelled.status, PaymentIntentStatus::Cancelled);

    let cancel_again = mock.cancel_intent(&GatewayCancelIntentRequest {
        profile: profile.clone(),
        external_ref: "EXT-CANCEL-OK".to_owned(),
        now_us: BASE_NOW_US + 20_000_000,
    });
    assert_eq!(
        cancel_again,
        Err(PaymentGatewayError::IntentNotCancellable {
            current_status: PaymentIntentStatus::Cancelled
        })
    );

    mock.create_intent(&GatewayCreateIntentRequest {
        profile: profile.clone(),
        intent_id: INTENT_2,
        location_id: LOC_A,
        channel: PaymentIntentChannel::VirtualAccount,
        external_ref: "EXT-CANCEL-PAID".to_owned(),
        gross_minor: 75_000,
        ttl_us: MIN_INTENT_TTL_US * 10,
        now_us: BASE_NOW_US,
    })
    .unwrap();
    mock.simulate_mark_paid("sub_warung_001", "EXT-CANCEL-PAID", BASE_NOW_US + 1_000_000)
        .unwrap();

    let cancel_paid = mock.cancel_intent(&GatewayCancelIntentRequest {
        profile: profile.clone(),
        external_ref: "EXT-CANCEL-PAID".to_owned(),
        now_us: BASE_NOW_US + 2_000_000,
    });
    assert_eq!(
        cancel_paid,
        Err(PaymentGatewayError::IntentNotCancellable {
            current_status: PaymentIntentStatus::Paid
        })
    );

    mock.create_intent(&GatewayCreateIntentRequest {
        profile: profile.clone(),
        intent_id: [0x77; 16],
        location_id: LOC_A,
        channel: PaymentIntentChannel::DynamicQris,
        external_ref: "EXT-EXPIRE-001".to_owned(),
        gross_minor: 40_000,
        ttl_us: MIN_INTENT_TTL_US,
        now_us: BASE_NOW_US,
    })
    .unwrap();

    let expired_report = mock
        .query_status(&GatewayQueryStatusRequest {
            profile: profile.clone(),
            external_ref: "EXT-EXPIRE-001".to_owned(),
            now_us: BASE_NOW_US + MIN_INTENT_TTL_US,
        })
        .unwrap();
    assert_eq!(expired_report.status, PaymentIntentStatus::Expired);
}

#[test]
fn webhook_signature_window_size_settlement_math_and_late_orphan_event() {
    let mock =
        MockSimPaymentGateway::new(ServerRuntimeProfile::TestSimulation, TEST_SECRET).unwrap();

    let settlement = GatewaySettlementDetail {
        clearing_channel: ClearingChannel::VirtualAccount,
        settlement_bank_account: SettlementBankAccount::BankTransfer,
        gross_minor: 120_000,
        mdr_fee_minor: 4_000,
        net_settled_minor: 116_000,
        settled_at_us: BASE_NOW_US,
        settlement_ref: "VA-SET-001".to_owned(),
    };
    let input = MockSimWebhookInput {
        provider_sub_account_id: "sub_warung_001".to_owned(),
        external_ref: "EXT-LATE-CANCELLED-001".to_owned(),
        delivery_key: "deliv_0001".to_owned(),
        status: PaymentIntentStatus::Settled,
        paid_at_us: Some(BASE_NOW_US - 60_000_000),
        settlement: Some(settlement.clone()),
    };

    let (headers, body) = mock.build_signed_webhook(&input, BASE_NOW_US).unwrap();
    let parsed = mock
        .verify_and_parse_webhook(&GatewayWebhookRequest {
            provider_code: MOCK_SIM_PROVIDER_CODE,
            headers: &headers,
            raw_body: &body,
            received_at_us: BASE_NOW_US + 10_000_000,
        })
        .unwrap();
    assert_eq!(parsed.source_kind, WebhookSourceKind::Webhook);
    assert_eq!(parsed.external_ref, "EXT-LATE-CANCELLED-001");
    assert_eq!(parsed.settlement, Some(settlement));
    assert_ne!(parsed.payload_sha256, [0u8; 32]);

    // Tampered body must fail constant-time MAC check.
    let mut tampered = body.clone();
    if let Some(last) = tampered.last_mut() {
        *last ^= 0x01;
    }
    assert_eq!(
        mock.verify_and_parse_webhook(&GatewayWebhookRequest {
            provider_code: MOCK_SIM_PROVIDER_CODE,
            headers: &headers,
            raw_body: &tampered,
            received_at_us: BASE_NOW_US,
        }),
        Err(PaymentGatewayError::WebhookInvalidSignature)
    );

    // Tampered signature header must fail.
    let bad_headers: Vec<GatewayWebhookHeader> = headers
        .iter()
        .map(|h| {
            if h.name.eq_ignore_ascii_case(MOCK_SIM_SIGNATURE_HEADER) {
                GatewayWebhookHeader {
                    name: h.name.clone(),
                    value: "0".repeat(64),
                }
            } else {
                h.clone()
            }
        })
        .collect();
    assert_eq!(
        mock.verify_and_parse_webhook(&GatewayWebhookRequest {
            provider_code: MOCK_SIM_PROVIDER_CODE,
            headers: &bad_headers,
            raw_body: &body,
            received_at_us: BASE_NOW_US,
        }),
        Err(PaymentGatewayError::WebhookInvalidSignature)
    );

    // Replay outside +/- 300s window must fail.
    assert_eq!(
        mock.verify_and_parse_webhook(&GatewayWebhookRequest {
            provider_code: MOCK_SIM_PROVIDER_CODE,
            headers: &headers,
            raw_body: &body,
            received_at_us: BASE_NOW_US + MAX_WEBHOOK_CLOCK_SKEW_US + 1,
        }),
        Err(PaymentGatewayError::WebhookTimestampOutOfWindow)
    );

    // Oversized payload (> 64 KiB) must fail closed before parsing.
    let oversized = vec![0x42u8; MAX_WEBHOOK_PAYLOAD_BYTES + 1];
    assert_eq!(
        mock.verify_and_parse_webhook(&GatewayWebhookRequest {
            provider_code: MOCK_SIM_PROVIDER_CODE,
            headers: &headers,
            raw_body: &oversized,
            received_at_us: BASE_NOW_US,
        }),
        Err(PaymentGatewayError::WebhookPayloadTooLarge {
            actual: MAX_WEBHOOK_PAYLOAD_BYTES + 1,
            max: MAX_WEBHOOK_PAYLOAD_BYTES,
        })
    );

    // Invalid settlement math (E-255) & invalid channel-bank combo (RFC §4.2).
    let bad_math = GatewaySettlementDetail {
        clearing_channel: ClearingChannel::QrisDynamic,
        settlement_bank_account: SettlementBankAccount::BankQris,
        gross_minor: 50_000,
        mdr_fee_minor: 500,
        net_settled_minor: 49_000,
        settled_at_us: BASE_NOW_US,
        settlement_ref: "BAD-MATH".to_owned(),
    };
    assert_eq!(
        validate_settlement_detail(&bad_math),
        Err(PaymentGatewayError::InvalidSettlementMath)
    );

    let bad_bank = GatewaySettlementDetail {
        clearing_channel: ClearingChannel::VirtualAccount,
        settlement_bank_account: SettlementBankAccount::BankQris,
        gross_minor: 50_000,
        mdr_fee_minor: 0,
        net_settled_minor: 50_000,
        settled_at_us: BASE_NOW_US,
        settlement_ref: "BAD-BANK".to_owned(),
    };
    assert_eq!(
        validate_settlement_detail(&bad_bank),
        Err(PaymentGatewayError::InvalidChannelBankCombination)
    );

    let static_in_gateway = GatewaySettlementDetail {
        clearing_channel: ClearingChannel::QrisStatic,
        settlement_bank_account: SettlementBankAccount::BankQris,
        gross_minor: 50_000,
        mdr_fee_minor: 500,
        net_settled_minor: 49_500,
        settled_at_us: BASE_NOW_US,
        settlement_ref: "BAD-CHAN".to_owned(),
    };
    assert_eq!(
        validate_settlement_detail(&static_in_gateway),
        Err(PaymentGatewayError::InvalidChannelBankCombination)
    );
}

#[test]
fn constant_time_eq_and_test_registry_behavior() {
    assert!(constant_time_eq(b"", b""));
    assert!(constant_time_eq(b"abcdef0123", b"abcdef0123"));
    assert!(!constant_time_eq(b"abcdef0123", b"abcdef0122"));
    assert!(!constant_time_eq(b"abcdef0123", b"bbcdef0123"));
    assert!(!constant_time_eq(b"abc", b"abcd"));

    let mut reg = GatewayAdapterRegistry::new(ServerRuntimeProfile::TestSimulation);
    let mock = Arc::new(
        MockSimPaymentGateway::new(ServerRuntimeProfile::TestSimulation, TEST_SECRET).unwrap(),
    );
    reg.register(Arc::clone(&mock) as Arc<dyn PaymentGatewayPort>)
        .unwrap();
    assert_eq!(
        reg.register(mock as Arc<dyn PaymentGatewayPort>),
        Err(PaymentGatewayError::DuplicateProviderRegistration)
    );
    assert_eq!(reg.registered_providers(), vec![MOCK_SIM_PROVIDER_CODE]);
    assert!(reg.resolve(MOCK_SIM_PROVIDER_CODE).is_ok());
    assert_eq!(
        reg.resolve("bi_snap").err(),
        Some(PaymentGatewayError::UnknownProvider)
    );

    let msg = PaymentGatewayError::TenantOwnedCredentialsUnsupported.to_string();
    assert!(!msg.is_empty());
    assert_eq!(
        PaymentGatewayError::TenantOwnedCredentialsUnsupported.error_code(),
        "TENANT_OWNED_CREDENTIALS_UNSUPPORTED"
    );
}

#[test]
fn adversarial_input_bounds_isolation_and_state_machine_guards() {
    use atago_server::payment_gateway_types::{
        MAX_INTENT_TTL_US, MOCK_SIM_TIMESTAMP_HEADER, NIL_UUID,
    };

    let mock =
        MockSimPaymentGateway::new(ServerRuntimeProfile::TestSimulation, TEST_SECRET).unwrap();
    let profile_a = active_profile(None);

    // Nil UUIDs, blank/control strings, zero gross, and out-of-range TTL must fail closed.
    let mut nil_tenant = profile_a.clone();
    nil_tenant.tenant_id = NIL_UUID;
    assert_eq!(
        validate_profile_for_intent_creation(&nil_tenant, MOCK_SIM_PROVIDER_CODE, LOC_A),
        Err(PaymentGatewayError::InvalidField { field: "tenant_id" })
    );

    let mut ctrl_sub = profile_a.clone();
    ctrl_sub.provider_sub_account_id = "sub_01\nstatus=SETTLED".to_owned();
    assert_eq!(
        validate_profile_for_intent_creation(&ctrl_sub, MOCK_SIM_PROVIDER_CODE, LOC_A),
        Err(PaymentGatewayError::InvalidField {
            field: "provider_sub_account_id"
        })
    );

    assert_eq!(
        mock.create_intent(&GatewayCreateIntentRequest {
            profile: profile_a.clone(),
            intent_id: INTENT_1,
            location_id: LOC_A,
            channel: PaymentIntentChannel::DynamicQris,
            external_ref: "EXT-TTL-TOO-SHORT".to_owned(),
            gross_minor: 10_000,
            ttl_us: MIN_INTENT_TTL_US - 1,
            now_us: BASE_NOW_US,
        }),
        Err(PaymentGatewayError::InvalidField { field: "ttl_us" })
    );

    assert_eq!(
        mock.create_intent(&GatewayCreateIntentRequest {
            profile: profile_a.clone(),
            intent_id: INTENT_1,
            location_id: LOC_A,
            channel: PaymentIntentChannel::DynamicQris,
            external_ref: "EXT-TTL-TOO-LONG".to_owned(),
            gross_minor: 10_000,
            ttl_us: MAX_INTENT_TTL_US + 1,
            now_us: BASE_NOW_US,
        }),
        Err(PaymentGatewayError::InvalidField { field: "ttl_us" })
    );

    assert_eq!(
        mock.create_intent(&GatewayCreateIntentRequest {
            profile: profile_a.clone(),
            intent_id: INTENT_1,
            location_id: LOC_A,
            channel: PaymentIntentChannel::DynamicQris,
            external_ref: "EXT-TTL-OVERFLOW".to_owned(),
            gross_minor: 10_000,
            ttl_us: MIN_INTENT_TTL_US,
            now_us: i64::MAX - 10,
        }),
        Err(PaymentGatewayError::InvalidField { field: "ttl_us" })
    );

    // Cross-sub-account isolation: Tenant B cannot query or cancel Tenant A's external_ref.
    mock.create_intent(&GatewayCreateIntentRequest {
        profile: profile_a.clone(),
        intent_id: INTENT_1,
        location_id: LOC_A,
        channel: PaymentIntentChannel::DynamicQris,
        external_ref: "EXT-ISO-001".to_owned(),
        gross_minor: 20_000,
        ttl_us: MIN_INTENT_TTL_US * 5,
        now_us: BASE_NOW_US,
    })
    .unwrap();

    let mut profile_b = active_profile(None);
    profile_b.tenant_id = [0x99; 16];
    profile_b.provider_sub_account_id = "sub_warung_other".to_owned();

    assert_eq!(
        mock.query_status(&GatewayQueryStatusRequest {
            profile: profile_b.clone(),
            external_ref: "EXT-ISO-001".to_owned(),
            now_us: BASE_NOW_US + 1_000,
        }),
        Err(PaymentGatewayError::IntentNotFound)
    );
    assert_eq!(
        mock.cancel_intent(&GatewayCancelIntentRequest {
            profile: profile_b,
            external_ref: "EXT-ISO-001".to_owned(),
            now_us: BASE_NOW_US + 1_000,
        }),
        Err(PaymentGatewayError::IntentNotFound)
    );

    // Mismatched gross or channel on simulate_mark_settled must fail closed.
    assert_eq!(
        mock.simulate_mark_settled(
            "sub_warung_001",
            "EXT-ISO-001",
            GatewaySettlementDetail {
                clearing_channel: ClearingChannel::VirtualAccount,
                settlement_bank_account: SettlementBankAccount::BankTransfer,
                gross_minor: 20_000,
                mdr_fee_minor: 0,
                net_settled_minor: 20_000,
                settled_at_us: BASE_NOW_US + 1_000,
                settlement_ref: "WRONG-CHAN".to_owned(),
            }
        ),
        Err(PaymentGatewayError::InvalidChannelBankCombination)
    );
    assert_eq!(
        mock.simulate_mark_settled(
            "sub_warung_001",
            "EXT-ISO-001",
            GatewaySettlementDetail {
                clearing_channel: ClearingChannel::QrisDynamic,
                settlement_bank_account: SettlementBankAccount::BankQris,
                gross_minor: 21_000,
                mdr_fee_minor: 100,
                net_settled_minor: 20_900,
                settled_at_us: BASE_NOW_US + 1_000,
                settlement_ref: "WRONG-GROSS".to_owned(),
            }
        ),
        Err(PaymentGatewayError::InvalidSettlementMath)
    );

    // Contradictory PAID webhook carrying settlement detail must fail closed (E-255).
    assert_eq!(
        mock.build_signed_webhook(
            &MockSimWebhookInput {
                provider_sub_account_id: "sub_warung_001".to_owned(),
                external_ref: "EXT-ISO-001".to_owned(),
                delivery_key: "deliv_bad_paid".to_owned(),
                status: PaymentIntentStatus::Paid,
                paid_at_us: Some(BASE_NOW_US),
                settlement: Some(GatewaySettlementDetail {
                    clearing_channel: ClearingChannel::QrisDynamic,
                    settlement_bank_account: SettlementBankAccount::BankQris,
                    gross_minor: 20_000,
                    mdr_fee_minor: 0,
                    net_settled_minor: 20_000,
                    settled_at_us: BASE_NOW_US,
                    settlement_ref: "NO-SETTLE-ON-PAID".to_owned(),
                }),
            },
            BASE_NOW_US,
        ),
        Err(PaymentGatewayError::WebhookMalformedPayload)
    );

    // Exact +/- 300s timestamp window boundaries and duplicate header rejection.
    let paid_input = MockSimWebhookInput {
        provider_sub_account_id: "sub_warung_001".to_owned(),
        external_ref: "EXT-ISO-001".to_owned(),
        delivery_key: "deliv_paid_ok".to_owned(),
        status: PaymentIntentStatus::Paid,
        paid_at_us: Some(BASE_NOW_US),
        settlement: None,
    };
    let (headers, body) = mock.build_signed_webhook(&paid_input, BASE_NOW_US).unwrap();
    assert!(mock
        .verify_and_parse_webhook(&GatewayWebhookRequest {
            provider_code: MOCK_SIM_PROVIDER_CODE,
            headers: &headers,
            raw_body: &body,
            received_at_us: BASE_NOW_US + MAX_WEBHOOK_CLOCK_SKEW_US,
        })
        .is_ok());
    assert!(mock
        .verify_and_parse_webhook(&GatewayWebhookRequest {
            provider_code: MOCK_SIM_PROVIDER_CODE,
            headers: &headers,
            raw_body: &body,
            received_at_us: BASE_NOW_US - MAX_WEBHOOK_CLOCK_SKEW_US,
        })
        .is_ok());
    assert_eq!(
        mock.verify_and_parse_webhook(&GatewayWebhookRequest {
            provider_code: MOCK_SIM_PROVIDER_CODE,
            headers: &headers,
            raw_body: &body,
            received_at_us: BASE_NOW_US - MAX_WEBHOOK_CLOCK_SKEW_US - 1,
        }),
        Err(PaymentGatewayError::WebhookTimestampOutOfWindow)
    );

    let mut dup_headers = headers.clone();
    dup_headers.push(GatewayWebhookHeader {
        name: MOCK_SIM_TIMESTAMP_HEADER.to_owned(),
        value: BASE_NOW_US.to_string(),
    });
    assert_eq!(
        mock.verify_and_parse_webhook(&GatewayWebhookRequest {
            provider_code: MOCK_SIM_PROVIDER_CODE,
            headers: &dup_headers,
            raw_body: &body,
            received_at_us: BASE_NOW_US,
        }),
        Err(PaymentGatewayError::WebhookMalformedPayload)
    );
}

#[test]
fn deterministic_instructions_and_enum_code_roundtrips() {
    let mock1 =
        MockSimPaymentGateway::new(ServerRuntimeProfile::TestSimulation, TEST_SECRET).unwrap();
    let mock2 =
        MockSimPaymentGateway::new(ServerRuntimeProfile::TestSimulation, TEST_SECRET).unwrap();
    let req = GatewayCreateIntentRequest {
        profile: active_profile(Some(LOC_A)),
        intent_id: INTENT_1,
        location_id: LOC_A,
        channel: PaymentIntentChannel::VirtualAccount,
        external_ref: "EXT-DET-001".to_owned(),
        gross_minor: 88_000,
        ttl_us: MIN_INTENT_TTL_US * 2,
        now_us: BASE_NOW_US,
    };
    let r1 = mock1.create_intent(&req).unwrap();
    let r2 = mock2.create_intent(&req).unwrap();
    assert_eq!(r1, r2);
    assert_eq!(r1.payment_instruction.len(), 16);
    assert!(r1.payment_instruction.chars().all(|c| c.is_ascii_digit()));

    for mode in [
        ProviderRoutingMode::PlatformSubAccount,
        ProviderRoutingMode::TenantOwnedCredentials,
    ] {
        assert_eq!(ProviderRoutingMode::parse_code(mode.as_code()), Ok(mode));
    }
    for st in [
        ProfileLifecycleStatus::PendingKyc,
        ProfileLifecycleStatus::Active,
        ProfileLifecycleStatus::DrainingOnly,
        ProfileLifecycleStatus::Suspended,
    ] {
        assert_eq!(ProfileLifecycleStatus::parse_code(st.as_code()), Ok(st));
    }
    for ch in [
        PaymentIntentChannel::DynamicQris,
        PaymentIntentChannel::VirtualAccount,
    ] {
        assert_eq!(PaymentIntentChannel::parse_code(ch.as_code()), Ok(ch));
    }
    for status in [
        PaymentIntentStatus::Pending,
        PaymentIntentStatus::Paid,
        PaymentIntentStatus::Settled,
        PaymentIntentStatus::Expired,
        PaymentIntentStatus::Cancelled,
        PaymentIntentStatus::OrphanOverpaid,
    ] {
        assert_eq!(
            PaymentIntentStatus::parse_code(status.as_code()),
            Ok(status)
        );
    }
}
