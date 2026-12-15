//! Pure unit and Axum router tests for Fase 12B-4γ3 digital payment endpoints
//! (no PostgreSQL required: wire CBOR, TLS gate, 64 KiB cap, pre-tx crypto, Production guard).

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::constants::UUID_LEN;
use atago_core::digital_payment_common::{ClearingChannel, SettlementBankAccount};
use atago_server::api_error::ServerError;
use atago_server::digital_payment_db::{
    build_active_pull_delivery_key_and_hash, generate_external_ref, EXTERNAL_REF_LEN,
    EXTERNAL_REF_PREFIX,
};
use atago_server::digital_payment_wire::{
    decode_dp_create_intent_request, decode_dp_intent_lookup_request,
    decode_dp_profile_upsert_request, decode_dp_settler_configure_request, encode_dp_intent_reply,
    encode_dp_profile_upsert_reply, encode_dp_settler_configure_reply, encode_dp_webhook_ack_reply,
    DpIntentReply, DpProfileUpsertReply, DpSettlerConfigureReply, DpWebhookAckReply,
    DEFAULT_INTENT_TTL_US, DELIVERY_STATUS_HELD, MAX_PERSISTED_PAYMENT_INSTRUCTION_BYTES,
    SETTLER_STATUS_ACTIVE,
};
use atago_server::http_transport::{
    build_jalur_a_router, ApiDbConnector, ServerAppState, HEADER_DEVICE_ID, HEADER_TENANT_ID,
    MEDIA_TYPE_CBOR, ROUTE_DP_INTENTS_CANCEL, ROUTE_DP_INTENTS_CREATE, ROUTE_DP_INTENTS_STATUS,
    ROUTE_LANE_B_DP_PROFILE_UPSERT, ROUTE_LANE_B_DP_SETTLER_CONFIGURE,
};
use atago_server::lane_b_session::{AuthDbConnector, LaneBSession, VerifiedLaneBTx};
use atago_server::payment_gateway_error::PaymentGatewayError;
use atago_server::payment_gateway_mock::{MockSimPaymentGateway, MockSimWebhookInput};
use atago_server::payment_gateway_port::GatewayAdapterRegistry;
use atago_server::payment_gateway_types::{
    GatewaySettlementDetail, GatewayStatusReport, PaymentIntentChannel, PaymentIntentStatus,
    ProfileLifecycleStatus, ProviderRoutingMode, ServerRuntimeProfile, WebhookSourceKind,
    MAX_WEBHOOK_PAYLOAD_BYTES, MOCK_SIM_PROVIDER_CODE, MOCK_SIM_SIGNATURE_HEADER,
    MOCK_SIM_TIMESTAMP_HEADER,
};
use atago_server::session::{ApiSession, VerifiedApiTx};
use atago_server::wire_cbor::WIRE_SCHEMA_V1;
use axum::body::Body;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use postgres::Transaction;
use tower::ServiceExt;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const T1: [u8; UUID_LEN] = [0x11; UUID_LEN];
const DEV1: [u8; UUID_LEN] = [0x22; UUID_LEN];
const ACT1: [u8; UUID_LEN] = [0x33; UUID_LEN];
const SESS1: [u8; UUID_LEN] = [0x44; UUID_LEN];
const PROF1: [u8; UUID_LEN] = [0x55; UUID_LEN];
const LOC1: [u8; UUID_LEN] = [0x66; UUID_LEN];
const INT1: [u8; UUID_LEN] = [0x77; UUID_LEN];
const WEBHOOK_SECRET: [u8; 32] = [0xab; 32];

struct CountingApi {
    calls: Arc<AtomicUsize>,
}

impl ApiDbConnector for CountingApi {
    fn run_in_session<F, T>(&self, _session: &ApiSession, _op: F) -> Result<T, ServerError>
    where
        F: FnOnce(&mut VerifiedApiTx<'_>) -> Result<T, ServerError> + Send,
        T: Send,
    {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Err(ServerError::SessionNotActive)
    }
}

struct CountingAuth {
    calls: Arc<AtomicUsize>,
}

impl AuthDbConnector for CountingAuth {
    fn run_in_lane_b_session_dyn(
        &self,
        _session: &LaneBSession,
        _op: &mut (dyn FnMut(&mut VerifiedLaneBTx<'_>) -> Result<(), ServerError> + Send),
    ) -> Result<(), ServerError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Err(ServerError::SessionNotActive)
    }

    fn run_lane_b_auth_tx_dyn(
        &self,
        _op: &mut (dyn FnMut(&mut Transaction<'_>) -> Result<(), ServerError> + Send),
    ) -> Result<(), ServerError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Err(ServerError::DatabaseUnavailable)
    }
}

fn hex_uuid(id: &[u8; UUID_LEN]) -> String {
    id.iter().map(|b| format!("{b:02x}")).collect()
}

fn now_us() -> Result<i64, Box<dyn std::error::Error>> {
    let dur = SystemTime::now().duration_since(UNIX_EPOCH)?;
    Ok(i64::try_from(dur.as_micros())?)
}

fn cbor_req(uri: &str, body: Vec<u8>) -> Result<Request<Body>, Box<dyn std::error::Error>> {
    Ok(Request::builder()
        .method("POST")
        .uri(uri)
        .header(CONTENT_TYPE, MEDIA_TYPE_CBOR)
        .header(AUTHORIZATION, format!("Bearer {}", hex_uuid(&SESS1)))
        .header(HEADER_TENANT_ID, hex_uuid(&T1))
        .header(HEADER_DEVICE_ID, hex_uuid(&DEV1))
        .body(Body::from(body))?)
}

async fn read_error_code(
    resp: axum::response::Response,
) -> Result<String, Box<dyn std::error::Error>> {
    let bytes = resp.into_body().collect().await?.to_bytes();
    let val = decode_deterministic(&bytes)?;
    let CborValue::Map(entries) = val else {
        return Err("expected CBOR map".into());
    };
    for (k, v) in entries {
        if k == "error_code" {
            if let CborValue::Text(code) = v {
                return Ok(code.to_owned());
            }
        }
    }
    Err("missing error_code".into())
}

#[test]
fn external_ref_generator_is_prefixed_36_ascii_and_unique() -> TestResult {
    let mut seen = BTreeSet::new();
    for _ in 0..256 {
        let r = generate_external_ref()?;
        assert_eq!(r.len(), EXTERNAL_REF_LEN);
        assert!(r.starts_with(EXTERNAL_REF_PREFIX));
        let suffix = r
            .strip_prefix(EXTERNAL_REF_PREFIX)
            .ok_or("missing prefix")?;
        assert!(suffix
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        assert!(seen.insert(r));
    }
    Ok(())
}

#[test]
fn wire_codecs_roundtrip_and_reject_tenant_owned_credentials_and_unknown_keys() -> TestResult {
    let profile_bytes = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("profile_id", CborValue::Bytes(&PROF1)),
        ("location_id", CborValue::Bytes(&LOC1)),
        ("routing_mode", CborValue::Text("PLATFORM_SUB_ACCOUNT")),
        ("provider_code", CborValue::Text("mock_sim")),
        ("provider_sub_account_id", CborValue::Text("sub_acc_01")),
        ("masked_payout_account", CborValue::Text("BCA ****8899")),
        ("settlement_bank_account", CborValue::Text("BANK_QRIS")),
        ("lifecycle_status", CborValue::Text("ACTIVE")),
    ]))?;
    let parsed = decode_dp_profile_upsert_request(&profile_bytes)?;
    assert_eq!(parsed.profile_id, PROF1);
    assert_eq!(parsed.location_id, Some(LOC1));
    assert_eq!(
        parsed.settlement_bank_account,
        SettlementBankAccount::BankQris
    );

    let tenant_owned = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("profile_id", CborValue::Bytes(&PROF1)),
        ("routing_mode", CborValue::Text("TENANT_OWNED_CREDENTIALS")),
        ("provider_code", CborValue::Text("mock_sim")),
        ("provider_sub_account_id", CborValue::Text("sub_acc_01")),
        ("masked_payout_account", CborValue::Text("BCA ****8899")),
        ("settlement_bank_account", CborValue::Text("BANK_QRIS")),
        ("lifecycle_status", CborValue::Text("ACTIVE")),
    ]))?;
    assert_eq!(
        decode_dp_profile_upsert_request(&tenant_owned),
        Err(ServerError::PaymentGateway(
            PaymentGatewayError::TenantOwnedCredentialsUnsupported
        ))
    );

    let with_blob = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("profile_id", CborValue::Bytes(&PROF1)),
        ("routing_mode", CborValue::Text("PLATFORM_SUB_ACCOUNT")),
        ("provider_code", CborValue::Text("mock_sim")),
        ("provider_sub_account_id", CborValue::Text("sub_acc_01")),
        ("masked_payout_account", CborValue::Text("BCA ****8899")),
        ("settlement_bank_account", CborValue::Text("BANK_QRIS")),
        ("lifecycle_status", CborValue::Text("ACTIVE")),
        ("encrypted_credentials_blob", CborValue::Bytes(&[1, 2, 3])),
    ]))?;
    assert_eq!(
        decode_dp_profile_upsert_request(&with_blob),
        Err(ServerError::PaymentGateway(
            PaymentGatewayError::UnexpectedCredentialsBlob
        ))
    );

    let settler_bytes = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("device_id", CborValue::Bytes(&DEV1)),
        ("actor_id", CborValue::Bytes(&ACT1)),
        ("status", CborValue::Text(SETTLER_STATUS_ACTIVE)),
    ]))?;
    let settler = decode_dp_settler_configure_request(&settler_bytes)?;
    assert_eq!(settler.device_id, DEV1);
    assert_eq!(settler.actor_id, ACT1);

    let create_bytes = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("intent_id", CborValue::Bytes(&INT1)),
        ("profile_id", CborValue::Bytes(&PROF1)),
        ("location_id", CborValue::Bytes(&LOC1)),
        ("channel", CborValue::Text("DYNAMIC_QRIS")),
        ("gross_minor", CborValue::Uint(50_000)),
    ]))?;
    let create = decode_dp_create_intent_request(&create_bytes)?;
    assert_eq!(create.ttl_us, DEFAULT_INTENT_TTL_US);
    assert_eq!(create.channel, PaymentIntentChannel::DynamicQris);

    let lookup_bytes = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("intent_id", CborValue::Bytes(&INT1)),
    ]))?;
    assert_eq!(
        decode_dp_intent_lookup_request(&lookup_bytes)?.intent_id,
        INT1
    );

    // Reply encoders produce valid deterministic CBOR.
    assert!(!encode_dp_profile_upsert_reply(&DpProfileUpsertReply {
        tenant_id: T1,
        profile_id: PROF1,
        location_id: Some(LOC1),
        routing_mode: ProviderRoutingMode::PlatformSubAccount,
        provider_code: "mock_sim".to_owned(),
        provider_sub_account_id: "sub_01".to_owned(),
        masked_payout_account: "BCA ****1234".to_owned(),
        settlement_bank_account: SettlementBankAccount::BankQris,
        lifecycle_status: ProfileLifecycleStatus::Active,
        server_now_micros: 1_000,
    })?
    .is_empty());
    assert!(
        !encode_dp_settler_configure_reply(&DpSettlerConfigureReply {
            tenant_id: T1,
            device_id: DEV1,
            actor_id: ACT1,
            status: SETTLER_STATUS_ACTIVE.to_owned(),
            server_now_micros: 1_000,
        })?
        .is_empty()
    );
    assert!(!encode_dp_intent_reply(&DpIntentReply {
        intent_id: INT1,
        profile_id: PROF1,
        location_id: LOC1,
        provider_code: "mock_sim".to_owned(),
        external_ref: "atg_0123456789abcdef0123456789abcdef".to_owned(),
        channel: PaymentIntentChannel::DynamicQris,
        method_code: "BANK_QRIS".to_owned(),
        gross_minor: 50_000,
        provider_sub_account_id: Some("sub_01".to_owned()),
        payment_instruction: "QR_DATA".to_owned(),
        status: PaymentIntentStatus::Pending,
        expires_at_us: 2_000,
        paid_at_us: None,
        settled_event_id: None,
        needs_review: false,
        hold_reason: None,
        server_now_micros: 1_000,
    })?
    .is_empty());
    assert!(!encode_dp_webhook_ack_reply(&DpWebhookAckReply {
        delivery_status: DELIVERY_STATUS_HELD.to_owned(),
        intent_status: PaymentIntentStatus::Paid,
        settled_event_id: None,
        needs_review: true,
        hold_reason: Some("PENDING_SALE".to_owned()),
        server_now_micros: 1_000,
    })?
    .is_empty());
    assert_eq!(MAX_PERSISTED_PAYMENT_INSTRUCTION_BYTES, 1_024);
    Ok(())
}

#[test]
fn active_pull_delivery_key_is_deterministic_and_distinct_per_status() {
    let base = GatewayStatusReport {
        provider_code: "mock_sim".to_owned(),
        provider_sub_account_id: "sub_01".to_owned(),
        external_ref: "atg_0123456789abcdef0123456789abcdef".to_owned(),
        status: PaymentIntentStatus::Settled,
        source_kind: WebhookSourceKind::ActivePull,
        paid_at_us: Some(1_000_000),
        settlement: Some(GatewaySettlementDetail {
            clearing_channel: ClearingChannel::QrisDynamic,
            settlement_bank_account: SettlementBankAccount::BankQris,
            gross_minor: 50_000,
            mdr_fee_minor: 350,
            net_settled_minor: 49_650,
            settled_at_us: 1_500_000,
            settlement_ref: "stl-001".to_owned(),
        }),
    };
    let (k1, h1) = build_active_pull_delivery_key_and_hash(&base);
    let (k2, h2) = build_active_pull_delivery_key_and_hash(&base);
    assert_eq!(k1, k2);
    assert_eq!(h1, h2);
    assert!(k1.starts_with("ap:SETTLED:"));
    assert!(k1.len() <= 128);

    let paid = GatewayStatusReport {
        status: PaymentIntentStatus::Paid,
        settlement: None,
        ..base
    };
    let (k3, h3) = build_active_pull_delivery_key_and_hash(&paid);
    assert_ne!(k1, k3);
    assert_ne!(h1, h3);
}

#[tokio::test]
async fn all_six_digital_payment_routes_require_tls_and_hit_zero_db_when_disabled() -> TestResult {
    let api_calls = Arc::new(AtomicUsize::new(0));
    let auth_calls = Arc::new(AtomicUsize::new(0));
    let state = ServerAppState::new(Arc::new(CountingApi {
        calls: Arc::clone(&api_calls),
    }))
    .with_auth_connector(Arc::new(CountingAuth {
        calls: Arc::clone(&auth_calls),
    }))
    .with_tls_enabled(false);
    let app = build_jalur_a_router(state);

    let routes = [
        ROUTE_LANE_B_DP_PROFILE_UPSERT,
        ROUTE_LANE_B_DP_SETTLER_CONFIGURE,
        ROUTE_DP_INTENTS_CREATE,
        ROUTE_DP_INTENTS_STATUS,
        ROUTE_DP_INTENTS_CANCEL,
        "/v1/webhooks/payment/mock_sim",
    ];
    for uri in routes {
        let resp = app.clone().oneshot(cbor_req(uri, vec![0xa0])?).await?;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "route {uri}");
        assert_eq!(read_error_code(resp).await?, "TLS_REQUIRED_FOR_LANE_B");
    }
    assert_eq!(api_calls.load(Ordering::SeqCst), 0);
    assert_eq!(auth_calls.load(Ordering::SeqCst), 0);
    Ok(())
}

#[tokio::test]
async fn webhook_enforces_64kib_cap_production_guard_and_pre_tx_crypto_with_zero_db_calls(
) -> TestResult {
    let api_calls = Arc::new(AtomicUsize::new(0));
    let auth_calls = Arc::new(AtomicUsize::new(0));

    // 1) Default ServerAppState is locked to Production (unknown provider -> 404, 0 DB calls).
    let prod_state = ServerAppState::new(Arc::new(CountingApi {
        calls: Arc::clone(&api_calls),
    }))
    .with_auth_connector(Arc::new(CountingAuth {
        calls: Arc::clone(&auth_calls),
    }))
    .with_tls_enabled(true);
    let prod_app = build_jalur_a_router(prod_state);
    let req_unknown = Request::builder()
        .method("POST")
        .uri("/v1/webhooks/payment/mock_sim")
        .body(Body::from("x=1"))?;
    let resp_unknown = prod_app.clone().oneshot(req_unknown).await?;
    assert_eq!(resp_unknown.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        read_error_code(resp_unknown).await?,
        "UNKNOWN_PAYMENT_PROVIDER"
    );

    // 2) Payload > 64 KiB rejected 413 before adapter or DB.
    let oversized = vec![b'a'; MAX_WEBHOOK_PAYLOAD_BYTES + 1];
    let req_big = Request::builder()
        .method("POST")
        .uri("/v1/webhooks/payment/mock_sim")
        .body(Body::from(oversized))?;
    let resp_big = prod_app.oneshot(req_big).await?;
    assert_eq!(resp_big.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        read_error_code(resp_big).await?,
        "WEBHOOK_PAYLOAD_TOO_LARGE"
    );

    // 3) TestSimulation with MockSimPaymentGateway: invalid HMAC rejected 401 with 0 DB calls!
    let mock = Arc::new(MockSimPaymentGateway::new(
        ServerRuntimeProfile::TestSimulation,
        WEBHOOK_SECRET,
    )?);
    let mut reg = GatewayAdapterRegistry::new(ServerRuntimeProfile::TestSimulation);
    reg.register(mock.clone())?;
    let sim_state = ServerAppState::new(Arc::new(CountingApi {
        calls: Arc::clone(&api_calls),
    }))
    .with_auth_connector(Arc::new(CountingAuth {
        calls: Arc::clone(&auth_calls),
    }))
    .with_gateway_registry(Arc::new(reg))
    .with_tls_enabled(true);
    let sim_app = build_jalur_a_router(sim_state);

    let ts = now_us()?;
    let signed = mock.build_signed_webhook(
        &MockSimWebhookInput {
            provider_sub_account_id: "sub_01".to_owned(),
            external_ref: "atg_0123456789abcdef0123456789abcdef".to_owned(),
            delivery_key: "deliv-bad-sig".to_owned(),
            status: PaymentIntentStatus::Paid,
            paid_at_us: Some(ts),
            settlement: None,
        },
        ts,
    )?;
    let bad_req = Request::builder()
        .method("POST")
        .uri(format!("/v1/webhooks/payment/{MOCK_SIM_PROVIDER_CODE}"))
        .header(MOCK_SIM_TIMESTAMP_HEADER, ts.to_string())
        .header(MOCK_SIM_SIGNATURE_HEADER, "00".repeat(32))
        .body(Body::from(signed.1.clone()))?;
    let bad_resp = sim_app.clone().oneshot(bad_req).await?;
    assert_eq!(bad_resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        read_error_code(bad_resp).await?,
        "WEBHOOK_INVALID_SIGNATURE"
    );
    assert_eq!(api_calls.load(Ordering::SeqCst), 0);
    assert_eq!(auth_calls.load(Ordering::SeqCst), 0);

    // 4) Valid signature reaches DB (auth_calls increments from 0 to 1, StubAuth returns 503).
    let mut good_builder = Request::builder()
        .method("POST")
        .uri(format!("/v1/webhooks/payment/{MOCK_SIM_PROVIDER_CODE}"));
    for hdr in &signed.0 {
        good_builder = good_builder.header(hdr.name.as_str(), hdr.value.as_str());
    }
    let good_resp = sim_app
        .oneshot(good_builder.body(Body::from(signed.1))?)
        .await?;
    assert_eq!(good_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(auth_calls.load(Ordering::SeqCst), 1);
    Ok(())
}
