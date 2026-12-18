//! End-to-end TLS 1.3 + SPKI-pinned digital payment tests for Fase 12B-4γ4 (`RFC 12B-4 §2.4, §3;
//! ADR-0170 D2, D4; E-252, E-264`).
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented,
    clippy::indexing_slicing,
    clippy::float_arithmetic,
    clippy::fallible_impl_from
)]

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use atago_client_engine::constants::{
    ROUTE_DP_INTENTS_CANCEL, ROUTE_DP_INTENTS_CREATE, ROUTE_DP_INTENTS_STATUS,
};
use atago_client_engine::digital_payment_wire::{
    decode_client_dp_intent_reply, encode_client_dp_create_request, encode_client_dp_lookup_request,
};
use atago_client_engine::{
    compute_leaf_spki_sha256_from_cert_pem, ActorCredentials, BeginTenderSagaRequest,
    ClientCreateDpIntentInput, ClientDpChannel, ClientDpIntentStatus, ClientEngineError,
    ClientEngineHandle, EcrCardKind, EnabledCapabilities, EngineEvent, EngineRuntimeConfig, Intent,
    JalurASyncConfig, PaymentMethodKind, ProvisionVaultRequest, RecordCompensationRequest,
    SpkiPinSet, StandaloneEdcSlipInput, TenderCompensationKind, TenderLegStatus, TenderSagaStatus,
    TimeSource, UnlockVaultRequest, MAX_CLIENT_PAYMENT_INSTRUCTION_BYTES,
};
use atago_core::cbor::{encode, CborValue};
use atago_core::clock_drift_check::CertValidityWindow;
use atago_core::constants::{KDF_SECRET_LEN, UUID_LEN};
use atago_core::error::DomainError;
use atago_core::ids::{ActorId, DeviceId, ItemId};
use atago_core::ports::{DeviceSecretPort, DeviceSecurityPort, EntropyPort};
use atago_core::pos_m1::QTY_SCALE;
use atago_core::sale_pricing::{RoundingDirection, TaxMode};
use atago_core::sale_v2::PriceBookCode;
use atago_core::signer::{SoftwareEd25519ActorSigner, SoftwareEd25519DeviceSigner};
use atago_core::vault_policy::{
    DeviceMemoryMib, DevicePasscodeStatus, ProtectionLevel, VaultPlatform,
};
use atago_server::digital_payment_db::generate_external_ref;
use atago_server::digital_payment_wire::{
    decode_dp_create_intent_request, decode_dp_intent_lookup_request, encode_dp_intent_reply,
    DpIntentReply,
};
use atago_server::http_transport::{extract_api_session, MEDIA_TYPE_CBOR};
use atago_server::payment_gateway_types::{PaymentIntentChannel, PaymentIntentStatus};
use atago_server::tls_server::{bind_jalur_a_listener, serve_on_listener, ServerTlsMode};
use axum::body::Bytes;
use axum::extract::State;
use axum::http::header::{CONTENT_ENCODING, CONTENT_TYPE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::Router;
use openssl::asn1::Asn1Time;
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::PKey;
use openssl::x509::extension::{BasicConstraints, SubjectAlternativeName};
use openssl::x509::{X509Builder, X509NameBuilder};
use tokio::sync::oneshot;
use zeroize::Zeroizing;

static DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard(PathBuf);
impl TempDirGuard {
    fn new(name: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let id = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "atago_12b4_g4_dp_e2e_{name}_{}_{id}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path)?;
        Ok(Self(path))
    }
}
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[derive(Clone)]
struct FixedClock(i64);
impl TimeSource for FixedClock {
    fn now_monotonic_micros(&self) -> u64 {
        2_000_000
    }
    fn now_unix_micros(&self) -> i64 {
        self.0
    }
}

struct TestSecret;
impl DeviceSecretPort for TestSecret {
    fn device_secret(&self) -> Result<Zeroizing<[u8; KDF_SECRET_LEN]>, DomainError> {
        Ok(Zeroizing::new([0x55; KDF_SECRET_LEN]))
    }
}

struct HwSecurity;
impl DeviceSecurityPort for HwSecurity {
    fn platform(&self) -> VaultPlatform {
        VaultPlatform::Linux
    }
    fn protection_level(&self) -> ProtectionLevel {
        ProtectionLevel::Hardware
    }
    fn passcode_status(&self) -> DevicePasscodeStatus {
        DevicePasscodeStatus::Enabled
    }
    fn memory_stats(&self) -> Option<DeviceMemoryMib> {
        Some(DeviceMemoryMib {
            total_mib: 4096,
            available_mib: 2048,
        })
    }
}

struct DetEntropy(u8);
impl EntropyPort for DetEntropy {
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), DomainError> {
        for slot in buf.iter_mut() {
            self.0 = self.0.wrapping_add(19);
            *slot = self.0;
        }
        Ok(())
    }
}

struct GeneratedCert {
    cert_pem: Vec<u8>,
    key_pem: Vec<u8>,
    spki_sha256: [u8; 32],
}

fn generate_localhost_cert() -> Result<GeneratedCert, Box<dyn std::error::Error>> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
    let ec_key = EcKey::generate(&group)?;
    let pkey = PKey::from_ec_key(ec_key)?;
    let mut name_builder = X509NameBuilder::new()?;
    name_builder.append_entry_by_text("CN", "localhost")?;
    let name = name_builder.build();
    let mut x509 = X509Builder::new()?;
    x509.set_version(2)?;
    x509.set_subject_name(&name)?;
    x509.set_issuer_name(&name)?;
    x509.set_pubkey(&pkey)?;
    x509.set_not_before(Asn1Time::days_from_now(0)?.as_ref())?;
    x509.set_not_after(Asn1Time::days_from_now(30)?.as_ref())?;
    let bc = BasicConstraints::new().critical().ca().build()?;
    x509.append_extension(bc)?;
    let san = SubjectAlternativeName::new()
        .dns("localhost")
        .ip("127.0.0.1")
        .build(&x509.x509v3_context(None, None))?;
    x509.append_extension(san)?;
    x509.sign(&pkey, MessageDigest::sha256())?;
    let cert_pem = x509.build().to_pem()?;
    let spki_sha256 = compute_leaf_spki_sha256_from_cert_pem(&cert_pem)?;
    let key_pem = pkey.private_key_to_pem_pkcs8()?;
    Ok(GeneratedCert {
        cert_pem,
        key_pem,
        spki_sha256,
    })
}

#[derive(Clone)]
struct MockDpServerState {
    server_now_us: i64,
    intents: Arc<Mutex<BTreeMap<[u8; UUID_LEN], DpIntentReply>>>,
}

impl MockDpServerState {
    fn mark_paid(&self, intent_id: &[u8; UUID_LEN]) {
        if let Ok(mut map) = self.intents.lock() {
            if let Some(intent) = map.get_mut(intent_id) {
                intent.status = PaymentIntentStatus::Paid;
                intent.paid_at_us = Some(self.server_now_us + 5_000_000);
            }
        }
    }
}

fn validate_plain_cbor_headers(headers: &HeaderMap) -> Result<(), StatusCode> {
    let ct = headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !ct.eq_ignore_ascii_case(MEDIA_TYPE_CBOR) {
        return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    if let Some(ce) = headers.get(CONTENT_ENCODING) {
        let ce_s = ce.to_str().unwrap_or("");
        if !ce_s.eq_ignore_ascii_case("identity") {
            return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
        }
    }
    extract_api_session(headers).map_err(|_| StatusCode::UNAUTHORIZED)?;
    Ok(())
}

fn cbor_ok(bytes: Vec<u8>) -> Response {
    let mut r = (StatusCode::OK, bytes).into_response();
    r.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(MEDIA_TYPE_CBOR));
    r
}

async fn handle_create(
    State(st): State<MockDpServerState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(code) = validate_plain_cbor_headers(&headers) {
        return code.into_response();
    }
    let Ok(req) = decode_dp_create_intent_request(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let Ok(mut map) = st.intents.lock() else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    if let Some(existing) = map.get(&req.intent_id) {
        if existing.gross_minor != req.gross_minor || existing.channel != req.channel {
            return StatusCode::CONFLICT.into_response();
        }
        return match encode_dp_intent_reply(existing) {
            Ok(b) => cbor_ok(b),
            Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        };
    }
    let Ok(ext_ref) = generate_external_ref() else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let instruction = match req.channel {
        PaymentIntentChannel::DynamicQris => format!("00020101021226370016ID.ATAGO.MOCK{ext_ref}"),
        PaymentIntentChannel::VirtualAccount => format!("880812340000{}", req.gross_minor),
    };
    let reply = DpIntentReply {
        intent_id: req.intent_id,
        profile_id: req.profile_id,
        location_id: req.location_id,
        provider_code: "mock_sim".to_owned(),
        external_ref: ext_ref,
        channel: req.channel,
        method_code: "DIGITAL_CLEARING".to_owned(),
        gross_minor: req.gross_minor,
        provider_sub_account_id: Some("sub-mock-01".to_owned()),
        payment_instruction: instruction,
        status: PaymentIntentStatus::Pending,
        expires_at_us: st.server_now_us + req.ttl_us,
        paid_at_us: None,
        settled_event_id: None,
        needs_review: false,
        hold_reason: None,
        server_now_micros: st.server_now_us,
    };
    map.insert(req.intent_id, reply.clone());
    match encode_dp_intent_reply(&reply) {
        Ok(b) => cbor_ok(b),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn handle_status(
    State(st): State<MockDpServerState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(code) = validate_plain_cbor_headers(&headers) {
        return code.into_response();
    }
    let Ok(req) = decode_dp_intent_lookup_request(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let Ok(map) = st.intents.lock() else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let Some(reply) = map.get(&req.intent_id) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    match encode_dp_intent_reply(reply) {
        Ok(b) => cbor_ok(b),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn handle_cancel(
    State(st): State<MockDpServerState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(code) = validate_plain_cbor_headers(&headers) {
        return code.into_response();
    }
    let Ok(req) = decode_dp_intent_lookup_request(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let Ok(mut map) = st.intents.lock() else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let Some(reply) = map.get_mut(&req.intent_id) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    // E-252: if already PAID/SETTLED, server rejects cancel with CBOR 409 Conflict!
    if matches!(
        reply.status,
        PaymentIntentStatus::Paid
            | PaymentIntentStatus::Settled
            | PaymentIntentStatus::OrphanOverpaid
    ) {
        let body = encode(&CborValue::Map(vec![
            ("error_code", CborValue::Text("INTENT_ALREADY_PAID")),
            ("message", CborValue::Text("Pembayaran sudah diterima.")),
        ]))
        .unwrap_or_default();
        let mut r = (StatusCode::CONFLICT, body).into_response();
        r.headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static(MEDIA_TYPE_CBOR));
        return r;
    }
    reply.status = PaymentIntentStatus::Cancelled;
    match encode_dp_intent_reply(reply) {
        Ok(b) => cbor_ok(b),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn spawn_dp_tls_server(
    dir: &TempDirGuard,
    server_now_us: i64,
) -> Result<
    (
        SocketAddr,
        Vec<u8>,
        [u8; 32],
        MockDpServerState,
        oneshot::Sender<()>,
    ),
    Box<dyn std::error::Error>,
> {
    let cert = generate_localhost_cert()?;
    let cert_path = dir.0.join("dp_srv.crt");
    let key_path = dir.0.join("dp_srv.key");
    std::fs::write(&cert_path, &cert.cert_pem)?;
    std::fs::write(&key_path, &cert.key_pem)?;

    let (listener, acceptor) = bind_jalur_a_listener(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        &ServerTlsMode::Tls {
            cert_path,
            key_path,
        },
    )
    .await?;
    let addr = listener.local_addr()?;
    let st = MockDpServerState {
        server_now_us,
        intents: Arc::new(Mutex::new(BTreeMap::new())),
    };
    let app = Router::new()
        .route(ROUTE_DP_INTENTS_CREATE, post(handle_create))
        .route(ROUTE_DP_INTENTS_STATUS, post(handle_status))
        .route(ROUTE_DP_INTENTS_CANCEL, post(handle_cancel))
        .with_state(st.clone());
    let (tx_stop, rx_stop) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = serve_on_listener(listener, acceptor, app, async {
            let _ = rx_stop.await;
        })
        .await;
    });
    Ok((addr, cert.cert_pem, cert.spki_sha256, st, tx_stop))
}

async fn spawn_client_handle(
    dir: &TempDirGuard,
    addr: SocketAddr,
    ca_pem: Vec<u8>,
    spki_pin: [u8; 32],
    now_us: i64,
) -> Result<(ClientEngineHandle, ItemId), Box<dyn std::error::Error>> {
    let tenant_id = [0x20; UUID_LEN];
    let device_id = DeviceId::from_bytes([0x10; UUID_LEN]);
    let location_id = [0x30; UUID_LEN];
    let cfg = EngineRuntimeConfig::new(
        "Warung Digital QRIS",
        device_id,
        tenant_id,
        dir.0.join("pin.bin"),
        dir.0.join("dek.blob"),
        dir.0.join("vault.db"),
    )
    .with_location_id(location_id)
    .with_capabilities(EnabledCapabilities {
        uom_packaging: true,
        fractional_scale_qty: true,
        wholesale_price_tiers: true,
        split_and_credit_payments: true,
        returnable_containers: true,
        ..EnabledCapabilities::default()
    })
    .with_jalur_a(JalurASyncConfig {
        endpoint_url: format!("https://127.0.0.1:{}", addr.port()),
        spki_pins: SpkiPinSet::new(vec![spki_pin, [0x99u8; 32]])?,
        bearer_session_id: Zeroizing::new("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned()),
        ca_pem_path: None,
        ca_pem_bytes: Some(ca_pem),
    });

    let handle = ClientEngineHandle::spawn(
        cfg,
        TestSecret,
        HwSecurity,
        SoftwareEd25519DeviceSigner::new(device_id, Zeroizing::new([0x66; 32])),
        DetEntropy(7),
        FixedClock(now_us),
    )?;
    let _ = handle
        .dispatch(Intent::ProvisionVault(ProvisionVaultRequest {
            pin: Zeroizing::new(b"123456".to_vec()),
        }))
        .await?;
    let cert_win = CertValidityWindow::new(now_us - 1_000_000, now_us + 86_400_000_000)?;
    let _ = handle
        .dispatch(Intent::UnlockVault(UnlockVaultRequest {
            pin: Zeroizing::new(b"123456".to_vec()),
            actor: ActorCredentials {
                signer: SoftwareEd25519ActorSigner::new(
                    ActorId::from_bytes([0x41; UUID_LEN]),
                    Zeroizing::new([0x72; 32]),
                ),
                cert_validity: cert_win,
            },
        }))
        .await?;
    let item_id = ItemId::from_bytes([0x81; UUID_LEN]);
    let _ = handle
        .dispatch(Intent::UpsertCatalogItem {
            item_id,
            sku: Some("KOP-01".to_owned()),
            item_name: Some("Kopi Susu Gula Aren".to_owned()),
            selling_price_minor: Some(50_000),
            is_active: Some(true),
        })
        .await?;
    Ok((handle, item_id))
}

fn begin_req(saga_id: [u8; UUID_LEN]) -> BeginTenderSagaRequest {
    BeginTenderSagaRequest {
        saga_id,
        order_label: "QRIS-01".to_owned(),
        price_book_code: PriceBookCode::WalkIn,
        customer_id: None,
        tax_mode: TaxMode::None,
        service_charge_bps: 0,
        tax_bps: 0,
        manual_discount_minor: 0,
        rounding_direction: RoundingDirection::None,
        rounding_minor: 0,
        containers: Vec::new(),
        container_sales_minor: 0,
        container_deposit_minor: 0,
    }
}

#[test]
fn wire_codec_roundtrip_1_to_1_with_server_gamma3_contract(
) -> Result<(), Box<dyn std::error::Error>> {
    let intent_id = [0x11; UUID_LEN];
    let profile_id = [0x22; UUID_LEN];
    let location_id = [0x33; UUID_LEN];

    let create_bytes = encode_client_dp_create_request(&ClientCreateDpIntentInput {
        intent_id,
        profile_id,
        location_id,
        channel: ClientDpChannel::DynamicQris,
        gross_minor: 25_000,
        ttl_us: Some(600_000_000),
    })?;
    let decoded_req = decode_dp_create_intent_request(&create_bytes)?;
    assert_eq!(decoded_req.intent_id, intent_id);
    assert_eq!(decoded_req.gross_minor, 25_000);
    assert_eq!(decoded_req.ttl_us, 600_000_000);

    let lookup_bytes = encode_client_dp_lookup_request(&intent_id)?;
    let decoded_lookup = decode_dp_intent_lookup_request(&lookup_bytes)?;
    assert_eq!(decoded_lookup.intent_id, intent_id);

    // 1024-byte payment_instruction (E-264 upper bound) + needs_review=true (Uint(1)).
    let max_instr = "Q".repeat(MAX_CLIENT_PAYMENT_INSTRUCTION_BYTES);
    let server_reply = DpIntentReply {
        intent_id,
        profile_id,
        location_id,
        provider_code: "mock_sim".to_owned(),
        external_ref: generate_external_ref()?,
        channel: PaymentIntentChannel::DynamicQris,
        method_code: "DIGITAL_CLEARING".to_owned(),
        gross_minor: 25_000,
        provider_sub_account_id: Some("sub-1".to_owned()),
        payment_instruction: max_instr.clone(),
        status: PaymentIntentStatus::Pending,
        expires_at_us: 1_800_000_900_000_000,
        paid_at_us: None,
        settled_event_id: None,
        needs_review: true,
        hold_reason: Some("OVERPAID_TEST".to_owned()),
        server_now_micros: 1_800_000_000_000_000,
    };
    let wire_reply = encode_dp_intent_reply(&server_reply)?;
    let parsed = decode_client_dp_intent_reply(&wire_reply)?;
    assert_eq!(parsed.status, ClientDpIntentStatus::Pending);
    assert!(parsed.needs_review);
    assert_eq!(
        parsed.payment_instruction.len(),
        MAX_CLIENT_PAYMENT_INSTRUCTION_BYTES
    );
    assert!(parsed.external_ref.starts_with("atg_"));

    // 1025-byte payment_instruction MUST be rejected by client decoder (E-264).
    let mut bad_reply = server_reply;
    bad_reply.payment_instruction = "Q".repeat(MAX_CLIENT_PAYMENT_INSTRUCTION_BYTES + 1);
    let bad_wire = encode_dp_intent_reply(&bad_reply)?;
    assert_eq!(
        decode_client_dp_intent_reply(&bad_wire).err(),
        Some(ClientEngineError::InvalidServerResponse)
    );
    Ok(())
}

#[tokio::test]
async fn e2e_qris_create_idempotent_pending_poll_paid_split_cash_and_seal(
) -> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDirGuard::new("qris_happy")?;
    let now_us = 1_800_000_000_000_000i64;
    let (addr, ca_pem, spki_pin, srv_state, tx_stop) = spawn_dp_tls_server(&dir, now_us).await?;
    let (handle, item_id) = spawn_client_handle(&dir, addr, ca_pem, spki_pin, now_us).await?;

    handle
        .dispatch(Intent::AddCartItem {
            item_id,
            qty_scaled: QTY_SCALE,
        })
        .await?;
    handle
        .dispatch(Intent::BeginTenderSaga(Box::new(begin_req(
            [0x51; UUID_LEN],
        ))))
        .await?;

    let intent_id = [0x61; UUID_LEN];
    let profile_id = [0x71; UUID_LEN];
    // Create QRIS leg 30_000 (out of 50_000).
    let st1 = handle
        .dispatch(Intent::CreateDigitalPaymentLeg {
            intent_id,
            profile_id,
            channel: ClientDpChannel::DynamicQris,
            amount_minor: 30_000,
            ttl_us: Some(900_000_000),
        })
        .await?;
    let saga1 = st1.active_tender_saga.as_ref().ok_or("missing saga")?;
    let leg1 = saga1.legs.first().ok_or("missing leg")?;
    assert_eq!(leg1.status, TenderLegStatus::PendingGatewayPayment);
    assert!(leg1.external_ref.starts_with("atg_"));
    assert!(leg1.payment_instruction.is_some());

    // Idempotent retry with exact same intent_id returns same external_ref cleanly.
    let st_retry = handle
        .dispatch(Intent::CreateDigitalPaymentLeg {
            intent_id,
            profile_id,
            channel: ClientDpChannel::DynamicQris,
            amount_minor: 30_000,
            ttl_us: Some(900_000_000),
        })
        .await?;
    assert_eq!(
        st_retry
            .active_tender_saga
            .as_ref()
            .and_then(|s| s.legs.first())
            .map(|l| l.external_ref.as_str()),
        Some(leg1.external_ref.as_str())
    );

    // AbortTenderSaga while PENDING MUST fail (Catatan #1 / D2).
    let err_abort = handle.dispatch(Intent::AbortTenderSaga).await.err();
    assert_eq!(
        err_abort,
        Some(ClientEngineError::TenderSagaPendingLegMustResolve)
    );

    // Simulate payment on server -> poll -> CAPTURED!
    srv_state.mark_paid(&intent_id);
    let st_paid = handle
        .dispatch(Intent::PollDigitalPaymentLeg { intent_id })
        .await?;
    assert_eq!(
        st_paid
            .active_tender_saga
            .as_ref()
            .and_then(|s| s.legs.first())
            .map(|l| l.status),
        Some(TenderLegStatus::Captured)
    );

    // Add residual CASH 20_000 and Seal!
    let st_ready = handle
        .dispatch(Intent::AddResidualTenderLeg {
            method: PaymentMethodKind::Cash,
            amount_minor: 20_000,
            external_ref: String::new(),
        })
        .await?;
    assert_eq!(
        st_ready.active_tender_saga.as_ref().map(|s| s.status),
        Some(TenderSagaStatus::ReadyToSeal)
    );

    let st_sealed = handle
        .dispatch(Intent::SealTenderSaga {
            cash_received_minor: Some(20_000),
            step_up: None,
        })
        .await?;
    assert!(st_sealed.active_tender_saga.is_none());
    assert!(st_sealed.last_receipt.is_some());

    handle.shutdown().await;
    let _ = tx_stop.send(());
    Ok(())
}

#[tokio::test]
async fn e2e_cancel_pending_allows_edc_and_cancel_after_paid_enters_compensation(
) -> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDirGuard::new("qris_cancel_comp")?;
    let now_us = 1_800_000_000_000_000i64;
    let (addr, ca_pem, spki_pin, srv_state, tx_stop) = spawn_dp_tls_server(&dir, now_us).await?;
    let (handle, item_id) = spawn_client_handle(&dir, addr, ca_pem, spki_pin, now_us).await?;

    // Part A: Create QRIS PENDING -> Cancel -> switch to Standalone EDC + Seal.
    handle
        .dispatch(Intent::AddCartItem {
            item_id,
            qty_scaled: QTY_SCALE,
        })
        .await?;
    handle
        .dispatch(Intent::BeginTenderSaga(Box::new(begin_req(
            [0x52; UUID_LEN],
        ))))
        .await?;
    let qris_1 = [0x62; UUID_LEN];
    handle
        .dispatch(Intent::CreateDigitalPaymentLeg {
            intent_id: qris_1,
            profile_id: [0x71; UUID_LEN],
            channel: ClientDpChannel::DynamicQris,
            amount_minor: 50_000,
            ttl_us: None,
        })
        .await?;
    let st_cancelled = handle
        .dispatch(Intent::CancelDigitalPaymentLeg { intent_id: qris_1 })
        .await?;
    assert_eq!(
        st_cancelled
            .active_tender_saga
            .as_ref()
            .and_then(|s| s.legs.first())
            .map(|l| l.status),
        Some(TenderLegStatus::Cancelled)
    );
    handle
        .dispatch(Intent::CaptureStandaloneEdcLeg {
            amount_minor: 50_000,
            slip: StandaloneEdcSlipInput {
                card_kind: EcrCardKind::Debit,
                card_network: "GPN".to_owned(),
                rrn: "333444555666".to_owned(),
                approval_code: "654321".to_owned(),
                batch_no: None,
                trace_no: Some("000111".to_owned()),
            },
        })
        .await?;
    handle
        .dispatch(Intent::SealTenderSaga {
            cash_received_minor: None,
            step_up: None,
        })
        .await?;

    // Part B (E-252 / Catatan #1): Create QRIS PENDING, customer pays on server before cancel
    // arrives -> server rejects cancel with 409 -> client fetches PAID -> upgrades to CAPTURED
    // and enters COMPENSATING_REQUIRED!
    handle
        .dispatch(Intent::AddCartItem {
            item_id,
            qty_scaled: QTY_SCALE,
        })
        .await?;
    handle
        .dispatch(Intent::BeginTenderSaga(Box::new(begin_req(
            [0x53; UUID_LEN],
        ))))
        .await?;
    let qris_2 = [0x63; UUID_LEN];
    handle
        .dispatch(Intent::CreateDigitalPaymentLeg {
            intent_id: qris_2,
            profile_id: [0x71; UUID_LEN],
            channel: ClientDpChannel::DynamicQris,
            amount_minor: 50_000,
            ttl_us: None,
        })
        .await?;
    srv_state.mark_paid(&qris_2);

    let st_comp = handle
        .dispatch(Intent::CancelDigitalPaymentLeg { intent_id: qris_2 })
        .await?;
    let comp_saga = st_comp
        .active_tender_saga
        .as_ref()
        .ok_or("missing compensating saga")?;
    assert_eq!(comp_saga.status, TenderSagaStatus::CompensatingRequired);
    assert_eq!(
        comp_saga.legs.first().map(|l| l.status),
        Some(TenderLegStatus::Captured)
    );

    // Complete compensation -> AbortedCompensated.
    let st_done = handle
        .dispatch(Intent::RecordTenderLegCompensation(
            RecordCompensationRequest {
                leg_id: qris_2,
                kind: TenderCompensationKind::ManualRefund,
                reference: "REFUND-TUNAI-KASIR-01".to_owned(),
            },
        ))
        .await?;
    assert!(st_done.active_tender_saga.is_none());

    handle.shutdown().await;
    let _ = tx_stop.send(());
    Ok(())
}

#[tokio::test]
async fn e2e_virtual_account_explicit_authorize_and_receipt_note(
) -> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDirGuard::new("va_authorize")?;
    let now_us = 1_800_000_000_000_000i64;
    let (addr, ca_pem, spki_pin, _srv_state, tx_stop) = spawn_dp_tls_server(&dir, now_us).await?;
    let (handle, item_id) = spawn_client_handle(&dir, addr, ca_pem, spki_pin, now_us).await?;
    let mut evt_rx = handle.subscribe();

    handle
        .dispatch(Intent::AddCartItem {
            item_id,
            qty_scaled: QTY_SCALE,
        })
        .await?;
    handle
        .dispatch(Intent::BeginTenderSaga(Box::new(begin_req(
            [0x54; UUID_LEN],
        ))))
        .await?;

    // QRIS cannot use AuthorizeVirtualAccountInvoice!
    let qris_id = [0x64; UUID_LEN];
    handle
        .dispatch(Intent::CreateDigitalPaymentLeg {
            intent_id: qris_id,
            profile_id: [0x71; UUID_LEN],
            channel: ClientDpChannel::DynamicQris,
            amount_minor: 20_000,
            ttl_us: None,
        })
        .await?;
    let err_va_on_qris = handle
        .dispatch(Intent::AuthorizeVirtualAccountInvoice { intent_id: qris_id })
        .await
        .err();
    assert_eq!(
        err_va_on_qris,
        Some(ClientEngineError::TenderSagaInvalidState)
    );
    handle
        .dispatch(Intent::CancelDigitalPaymentLeg { intent_id: qris_id })
        .await?;

    // VIRTUAL_ACCOUNT succeeds with AuthorizeVirtualAccountInvoice and seals with VA note.
    let va_id = [0x65; UUID_LEN];
    handle
        .dispatch(Intent::CreateDigitalPaymentLeg {
            intent_id: va_id,
            profile_id: [0x71; UUID_LEN],
            channel: ClientDpChannel::VirtualAccount,
            amount_minor: 50_000,
            ttl_us: None,
        })
        .await?;
    let st_auth = handle
        .dispatch(Intent::AuthorizeVirtualAccountInvoice { intent_id: va_id })
        .await?;
    assert_eq!(
        st_auth.active_tender_saga.as_ref().map(|s| s.status),
        Some(TenderSagaStatus::ReadyToSeal)
    );
    let st_sealed = handle
        .dispatch(Intent::SealTenderSaga {
            cash_received_minor: None,
            step_up: None,
        })
        .await?;
    let receipt = st_sealed
        .last_receipt
        .as_ref()
        .ok_or("missing VA receipt")?;
    assert!(
        receipt.escpos_text.contains("MENUNGGU PEMBAYARAN VA"),
        "expected VA pending note in receipt, got: {}",
        receipt.escpos_text
    );
    let mut saw_receipt_event = false;
    while let Ok(evt) = evt_rx.try_recv() {
        if matches!(evt, EngineEvent::ReceiptIssued { .. }) {
            saw_receipt_event = true;
        }
    }
    assert!(saw_receipt_event);

    handle.shutdown().await;
    let _ = tx_stop.send(());
    Ok(())
}
