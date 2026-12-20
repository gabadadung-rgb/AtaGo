//! Fase 10A unit, router, and live PostgreSQL E2E tests for Jalur A Option A step-up gating
//! and Jalur B `POST /v1/b/quarantine/dismiss` (ADR-0023, ADR-0135).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use atago_admit::batch_ports::{RejectLog, ServerClock};
use atago_admit::constants::{DEFAULT_MAX_PENDING_PER_TENANT, DEFAULT_STUCK_ALARM_MAX_AGE_SECS};
use atago_admit::error::WorkerError;
use atago_admit::owner_keys::TrustedOwnerKeys;
use atago_admit::process_batch::{process_batch, BatchDeps};
use atago_admit::process_event::{Completion, EventResult};
use atago_admit::quarantine_release::{
    process_quarantine_dismiss_queue, EventDismissOutcome, QueueDismissOutcomeReport,
    QueueRequestStatus,
};
use atago_admit::session::WorkerSession;
use atago_admit::signer::SealSigner;
use atago_admit::worker_config::StuckAlarmThresholds;
use atago_core::catalog_lww::{
    encode_catalog_item_upsert_payload, encode_catalog_price_update_payload, CatalogItemUpsertSpec,
    CatalogPriceUpdateSpec, EVENT_TYPE_CATALOG_PRICE_UPDATE,
};
use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::clock_drift_check::OfflinePolicy;
use atago_core::constants::{
    DIRECTION_CREDIT, DIRECTION_DEBIT, DISMISS_QUARANTINE_ACTION, ED25519_PUBKEY_LEN,
    ED25519_SIG_LEN, HASH_LEN, KEY_ACCOUNT_CODE, KEY_ACTOR_ID, KEY_AMOUNT_MINOR, KEY_DIRECTION,
    KEY_ENTRIES, KEY_ENTRY_ID, KEY_REVERSAL_OF, MIN_SCHEMA_VERSION, MLDSA65_RND_LEN,
    MLDSA65_SIG_LEN, RELEASE_QUARANTINE_ACTION, UUID_LEN,
};
use atago_core::decision::RejectCode;
use atago_core::device_head::next_device_head;
use atago_core::error::DomainError;
use atago_core::ids::{ActorId, DeviceId, EventId, Hash32, ItemId};
use atago_core::payload::encode_validated_payload;
use atago_core::ports::EntropyPort;
use atago_core::preimage::device_preimage;
use atago_core::quarantine_release::{quarantine_dismiss_preimage, QuarantineDismissCommand};
use atago_core::signer::{DeviceMldsaSignerPort, SoftwareMldsa65DeviceSigner};
use atago_core::type_registry::{JournalPolicy, StepUpPolicy, TimePolicy, TypeRegistry};
use atago_server::api_error::ServerError;
use atago_server::http_transport::{
    build_jalur_a_router, ApiDbConnector, ServerAppState, CONTENT_ENCODING_ZSTD, HEADER_DEVICE_ID,
    HEADER_TENANT_ID, MEDIA_TYPE_CBOR, ROUTE_LANE_B_QUARANTINE_DISMISS,
};
use atago_server::lane_b_protocol::{
    build_quarantine_dismiss_request, verify_quarantine_dismiss_request,
    QuarantineDismissItemReply, QuarantineDismissReply, DISMISS_REASON_DUPLICATE_REVERSAL,
    MAX_QUARANTINE_DISMISS_EVENT_IDS,
};
use atago_server::lane_b_session::{AuthDbConnector, LaneBSession, VerifiedLaneBTx};
use atago_server::lane_b_wire::{
    decode_quarantine_dismiss_request, encode_quarantine_dismiss_reply, MAX_LANE_B_BODY_BYTES,
};
use atago_server::owner_keys::OwnerPubResolver;
use atago_server::protocol::{
    default_step_up_types, validate_submission_step_up, InboxEventSubmission,
};
use atago_server::session::{ApiSession, VerifiedApiTx};
use atago_server::sync_ingest::ingest_sync_batch;
use atago_server::tls_server::{
    DbSslMode, PostgresApiConnector, PostgresAuthConnector, ServerDbConfig,
};
use atago_server::wire_cbor::WIRE_SCHEMA_V1;
use axum::body::Body;
use axum::http::header::{
    AUTHORIZATION, CONTENT_ENCODING, CONTENT_TYPE, STRICT_TRANSPORT_SECURITY,
};
use axum::http::{Request, StatusCode};
use axum::Router;
use ed25519_dalek::{Signer, SigningKey};
use http_body_util::BodyExt;
use postgres::{Client, NoTls, Transaction};
use tower::ServiceExt;
use zeroize::Zeroizing;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const CAP_CERT_PREFIX: &[u8] = b"ATAGO_CAP_CERT_V1:";
const T0_US: i64 = 1_760_000_000_000_000;
const HOUR_US: i64 = 3_600 * 1_000_000;
const SEAL_KEY_ID: &str = "test-seal-10a-srv";
const SEAL_SEED: [u8; 32] = [0x94; 32];

struct StubApi;

impl ApiDbConnector for StubApi {
    fn run_in_session<F, T>(&self, _session: &ApiSession, _op: F) -> Result<T, ServerError>
    where
        F: FnOnce(&mut VerifiedApiTx<'_>) -> Result<T, ServerError> + Send,
        T: Send,
    {
        Err(ServerError::SessionNotActive)
    }
}

struct StubAuth {
    calls: Mutex<usize>,
}

impl AuthDbConnector for StubAuth {
    fn run_in_lane_b_session_dyn(
        &self,
        _session: &LaneBSession,
        _op: &mut (dyn FnMut(&mut VerifiedLaneBTx<'_>) -> Result<(), ServerError> + Send),
    ) -> Result<(), ServerError> {
        if let Ok(mut guard) = self.calls.lock() {
            *guard += 1;
        }
        Err(ServerError::SessionNotActive)
    }

    fn run_lane_b_auth_tx_dyn(
        &self,
        _op: &mut (dyn FnMut(&mut Transaction<'_>) -> Result<(), ServerError> + Send),
    ) -> Result<(), ServerError> {
        if let Ok(mut guard) = self.calls.lock() {
            *guard += 1;
        }
        Err(ServerError::DatabaseUnavailable)
    }
}

struct FixedOwnerMap([u8; UUID_LEN], [u8; ED25519_PUBKEY_LEN]);

impl OwnerPubResolver for FixedOwnerMap {
    fn owner_pub(
        &self,
        tenant_id: &[u8; UUID_LEN],
    ) -> Result<Option<[u8; ED25519_PUBKEY_LEN]>, ServerError> {
        Ok((*tenant_id == self.0).then_some(self.1))
    }
}

struct WorkerOwnerMap(BTreeMap<[u8; 16], [u8; 32]>);

impl TrustedOwnerKeys for WorkerOwnerMap {
    fn owner_pub(&self, tenant_id: &[u8; 16]) -> Result<Option<[u8; 32]>, WorkerError> {
        Ok(self.0.get(tenant_id).copied())
    }
}

struct TestClock(i64);

impl ServerClock for TestClock {
    fn now_micros(&self) -> Result<i64, WorkerError> {
        Ok(self.0)
    }
}

struct DiscardRejectLog;

impl RejectLog for DiscardRejectLog {
    fn record_reject(
        &self,
        _tenant_id: &[u8; 16],
        _event_id: &[u8; 16],
        _code: RejectCode,
    ) -> Result<(), WorkerError> {
        Ok(())
    }
}

struct TestSealSigner(SigningKey);

impl TestSealSigner {
    fn new() -> Self {
        Self(SigningKey::from_bytes(&SEAL_SEED))
    }
}

impl SealSigner for TestSealSigner {
    fn key_id(&self) -> &str {
        SEAL_KEY_ID
    }

    fn sign_seal(&self, preimage: &[u8]) -> Result<[u8; 64], WorkerError> {
        Ok(self.0.sign(preimage).to_bytes())
    }
}

struct FixedEntropy([u8; MLDSA65_RND_LEN]);

impl EntropyPort for FixedEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), DomainError> {
        if out.len() != self.0.len() {
            return Err(DomainError::EntropyUnavailable);
        }
        out.copy_from_slice(&self.0);
        Ok(())
    }
}

fn id(kind: u8, tag: u8, n: u8, k: u8) -> [u8; UUID_LEN] {
    let mut b = [tag; UUID_LEN];
    if let Some(slot) = b.first_mut() {
        *slot = kind;
    }
    if let Some(slot) = b.get_mut(14) {
        *slot = n;
    }
    if let Some(slot) = b.get_mut(15) {
        *slot = k;
    }
    b
}

fn hex_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn decode_map<'a>(
    val: &'a CborValue<'a>,
) -> Result<&'a [(&'a str, CborValue<'a>)], Box<dyn std::error::Error>> {
    match val {
        CborValue::Map(items) => Ok(items.as_slice()),
        other => Err(format!("expected CBOR map, got {other:?}").into()),
    }
}

fn map_text(
    entries: &[(&str, CborValue<'_>)],
    key: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    match entries.iter().find(|(k, _)| *k == key).map(|(_, v)| v) {
        Some(CborValue::Text(s)) => Ok((*s).to_owned()),
        other => Err(format!("missing text for {key}: {other:?}").into()),
    }
}

fn map_bytes(
    entries: &[(&str, CborValue<'_>)],
    key: &str,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    match entries.iter().find(|(k, _)| *k == key).map(|(_, v)| v) {
        Some(CborValue::Bytes(b)) => Ok(b.to_vec()),
        other => Err(format!("missing bytes for {key}: {other:?}").into()),
    }
}

fn map_u64(
    entries: &[(&str, CborValue<'_>)],
    key: &str,
) -> Result<u64, Box<dyn std::error::Error>> {
    match entries.iter().find(|(k, _)| *k == key).map(|(_, v)| v) {
        Some(CborValue::Uint(v)) => Ok(*v),
        other => Err(format!("missing uint for {key}: {other:?}").into()),
    }
}

fn sign_cap_cert(
    owner_key: &SigningKey,
    tid: &[u8; UUID_LEN],
    actor_id: &[u8; UUID_LEN],
    actions: &[&str],
    not_before_us: i64,
    not_after_us: i64,
) -> Result<(Vec<u8>, [u8; ED25519_SIG_LEN]), Box<dyn std::error::Error>> {
    let cert = CborValue::Map(vec![
        ("schema", CborValue::Uint(1)),
        ("tenant_id", CborValue::Bytes(tid)),
        ("actor_id", CborValue::Bytes(actor_id)),
        ("actions", CborValue::TextList(actions.to_vec())),
        ("not_before", CborValue::Uint(u64::try_from(not_before_us)?)),
        ("not_after", CborValue::Uint(u64::try_from(not_after_us)?)),
    ]);
    let cert_cbor = encode(&cert)?;
    let mut preimage = Vec::with_capacity(CAP_CERT_PREFIX.len() + cert_cbor.len());
    preimage.extend_from_slice(CAP_CERT_PREFIX);
    preimage.extend_from_slice(&cert_cbor);
    let sig = owner_key.sign(&preimage).to_bytes();
    Ok((cert_cbor, sig))
}

fn sign_dismiss_cmd(
    actor_key: &SigningKey,
    tid: &[u8; UUID_LEN],
    dismiss_id: &[u8; UUID_LEN],
    actor_id: &[u8; UUID_LEN],
    issued_at_us: i64,
    reason: &str,
    event_ids: &[[u8; UUID_LEN]],
) -> Result<[u8; ED25519_SIG_LEN], Box<dyn std::error::Error>> {
    let eids: Vec<EventId> = event_ids.iter().copied().map(EventId::from_bytes).collect();
    let aid = ActorId::from_bytes(*actor_id);
    let cmd = QuarantineDismissCommand {
        tenant_id: tid,
        dismiss_id,
        actor_id: &aid,
        issued_at_micros: issued_at_us,
        reason,
        event_ids: &eids,
    };
    let preimage = quarantine_dismiss_preimage(&cmd)?;
    Ok(actor_key.sign(&preimage).to_bytes())
}

fn db_config_from_env(user: &str) -> Result<ServerDbConfig, Box<dyn std::error::Error>> {
    let url = std::env::var("ATAGO_TEST_DATABASE_URL")?;
    let mut host = String::new();
    let mut port = 5432u16;
    let mut dbname = String::new();
    for part in url.split_whitespace() {
        if let Some(v) = part.strip_prefix("host=") {
            host = v.to_owned();
        } else if let Some(v) = part.strip_prefix("port=") {
            port = v.parse()?;
        } else if let Some(v) = part.strip_prefix("dbname=") {
            dbname = v.to_owned();
        }
    }
    Ok(ServerDbConfig {
        host,
        port,
        dbname,
        user: user.to_owned(),
        password_file: None,
        ssl_mode: DbSslMode::Disable,
        ssl_root_cert: None,
    })
}

fn connect_superuser() -> Result<Client, Box<dyn std::error::Error>> {
    let url = std::env::var("ATAGO_TEST_DATABASE_URL")?;
    Ok(Client::connect(&url, NoTls)?)
}

fn make_inbox_submission(
    ev_id: [u8; UUID_LEN],
    dev_id: [u8; UUID_LEN],
    payload: Vec<u8>,
    with_approver: Option<[u8; UUID_LEN]>,
) -> InboxEventSubmission {
    InboxEventSubmission {
        event_id: ev_id,
        device_id: dev_id,
        device_prev_hash: [0u8; HASH_LEN],
        occurred_at_us: T0_US,
        payload,
        sig_ed25519: [0x12; ED25519_SIG_LEN],
        sig_mldsa65: vec![0x34; MLDSA65_SIG_LEN],
        sig_actor_ed25519: [0x56; ED25519_SIG_LEN],
        approver_actor_id: with_approver,
        sig_approver_ed25519: with_approver.map(|_| [0x78; ED25519_SIG_LEN]),
    }
}

#[test]
fn validate_submission_step_up_enforces_option_a_and_custom_types() -> TestResult {
    let aid = ActorId::from_bytes([0xAA; UUID_LEN]);
    let item_id = ItemId::from_bytes([0x1B; UUID_LEN]);
    let approver_id = [0xAB; UUID_LEN];
    let upsert_payload = encode_catalog_item_upsert_payload(&CatalogItemUpsertSpec {
        actor_id: aid,
        item_id,
        sku: Some("SKU-10A".to_owned()),
        item_name: Some("Teh Botol".to_owned()),
        selling_price_minor: Some(5_000),
        cost_price_minor: Some(3_000),
        payout_minor: None,
        is_active: Some(true),
    })?;
    let price_payload = encode_catalog_price_update_payload(&CatalogPriceUpdateSpec {
        actor_id: aid,
        item_id,
        selling_price_minor: Some(5_500),
        cost_price_minor: None,
        payout_minor: None,
        is_active: None,
    })?;

    let defaults = default_step_up_types();
    let upsert_with_app = make_inbox_submission(
        id(0xE1, 0x01, 0, 1),
        id(0xDD, 0x01, 0, 1),
        upsert_payload,
        Some(approver_id),
    );
    assert_eq!(
        validate_submission_step_up(&upsert_with_app, &defaults),
        Err(ServerError::UnexpectedApproverFields)
    );

    let custom_types = BTreeSet::from(["catalog_item_upsert".to_owned()]);
    assert_eq!(
        validate_submission_step_up(&upsert_with_app, &custom_types),
        Ok(())
    );

    let price_without_app = make_inbox_submission(
        id(0xE1, 0x01, 0, 2),
        id(0xDD, 0x01, 0, 1),
        price_payload.clone(),
        None,
    );
    assert_eq!(
        validate_submission_step_up(&price_without_app, &defaults),
        Ok(())
    );

    let price_with_app = make_inbox_submission(
        id(0xE1, 0x01, 0, 3),
        id(0xDD, 0x01, 0, 1),
        price_payload,
        Some(approver_id),
    );
    assert_eq!(
        validate_submission_step_up(&price_with_app, &defaults),
        Ok(())
    );
    Ok(())
}

fn assert_dismiss_request_bounds(
    d_id: &[u8; UUID_LEN],
    act: &[u8; UUID_LEN],
    ev1: &[u8; UUID_LEN],
    sig: &[u8; ED25519_SIG_LEN],
) -> TestResult {
    assert_eq!(
        build_quarantine_dismiss_request(
            &[0u8; 15],
            act,
            100,
            DISMISS_REASON_DUPLICATE_REVERSAL,
            ev1,
            sig
        ),
        Err(ServerError::InvalidFieldLength {
            field: "dismiss_id"
        })
    );
    assert_eq!(
        build_quarantine_dismiss_request(d_id, act, 100, "OFFLINE_WINDOW_EXCEEDED", ev1, sig),
        Err(ServerError::InvalidQuarantineDismiss)
    );
    assert_eq!(
        build_quarantine_dismiss_request(
            d_id,
            act,
            100,
            DISMISS_REASON_DUPLICATE_REVERSAL,
            &[],
            sig
        ),
        Err(ServerError::InvalidQuarantineDismiss)
    );
    let mut dup = Vec::with_capacity(UUID_LEN * 2);
    dup.extend_from_slice(ev1);
    dup.extend_from_slice(ev1);
    assert_eq!(
        build_quarantine_dismiss_request(
            d_id,
            act,
            100,
            DISMISS_REASON_DUPLICATE_REVERSAL,
            &dup,
            sig
        ),
        Err(ServerError::InvalidQuarantineDismiss)
    );
    let mut over = Vec::with_capacity(UUID_LEN * (MAX_QUARANTINE_DISMISS_EVENT_IDS + 1));
    for idx in 0u8..=64 {
        over.extend_from_slice(&id(0xE1, 0x02, 0, idx));
    }
    assert_eq!(
        build_quarantine_dismiss_request(
            d_id,
            act,
            100,
            DISMISS_REASON_DUPLICATE_REVERSAL,
            &over,
            sig
        ),
        Err(ServerError::InvalidQuarantineDismiss)
    );
    Ok(())
}

#[test]
fn quarantine_dismiss_request_validation_and_wire_roundtrip() -> TestResult {
    let tid = [0x11u8; UUID_LEN];
    let d_id = id(0x92, 0x02, 0, 1);
    let act = id(0xAA, 0x02, 0, 1);
    let ev1 = id(0xE1, 0x02, 0, 1);
    let ev2 = id(0xE1, 0x02, 0, 2);
    let sig = [0x77u8; ED25519_SIG_LEN];
    assert_dismiss_request_bounds(&d_id, &act, &ev1, &sig)?;

    let mut packed = Vec::with_capacity(UUID_LEN * 2);
    packed.extend_from_slice(&ev1);
    packed.extend_from_slice(&ev2);
    let req_bytes = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("dismiss_id", CborValue::Bytes(&d_id)),
        ("actor_id", CborValue::Bytes(&act)),
        ("issued_at_us", CborValue::Uint(u64::try_from(T0_US)?)),
        ("reason", CborValue::Text(DISMISS_REASON_DUPLICATE_REVERSAL)),
        ("event_ids", CborValue::Bytes(&packed)),
        ("owner_sig_ed25519", CborValue::Bytes(&sig)),
    ]))?;
    let decoded = decode_quarantine_dismiss_request(&req_bytes)?;
    assert_eq!(decoded.dismiss_id, d_id);
    assert_eq!(decoded.reason, DISMISS_REASON_DUPLICATE_REVERSAL);
    assert_eq!(decoded.event_ids, vec![ev1, ev2]);

    let reply_bytes = encode_quarantine_dismiss_reply(&QuarantineDismissReply {
        tenant_id: tid,
        dismiss_id: d_id,
        actor_id: act,
        reason: DISMISS_REASON_DUPLICATE_REVERSAL.to_owned(),
        status: "COMPLETED".to_owned(),
        auth_error: None,
        enqueued_at_us: T0_US,
        items: vec![QuarantineDismissItemReply {
            ord: 0,
            event_id: ev1,
            status: "DISMISSED".to_owned(),
        }],
        server_now_micros: T0_US + 5,
    })?;
    let val = decode_deterministic(&reply_bytes)?;
    let entries = decode_map(&val)?;
    assert_eq!(map_text(entries, "status")?, "COMPLETED");
    assert_eq!(
        map_text(entries, "reason")?,
        DISMISS_REASON_DUPLICATE_REVERSAL
    );
    assert_eq!(map_bytes(entries, "dismiss_id")?, d_id.as_slice());
    assert_eq!(map_u64(entries, "enqueued_at_us")?, u64::try_from(T0_US)?);
    Ok(())
}

#[test]
fn verify_quarantine_dismiss_request_checks_cert_action_drift_and_sig() -> TestResult {
    let tid = [0x15u8; UUID_LEN];
    let d_id = id(0x92, 0x03, 0, 1);
    let act = id(0xAA, 0x03, 0, 1);
    let ev1 = id(0xE1, 0x03, 0, 1);
    let owner_sk = SigningKey::from_bytes(&[0x21u8; 32]);
    let owner_pub = owner_sk.verifying_key().to_bytes();
    let actor_sk = SigningKey::from_bytes(&[0x22u8; 32]);
    let actor_pub = actor_sk.verifying_key().to_bytes();

    let (good_cert, good_sig) = sign_cap_cert(
        &owner_sk,
        &tid,
        &act,
        &[DISMISS_QUARANTINE_ACTION],
        T0_US - HOUR_US,
        T0_US + HOUR_US,
    )?;
    let (rel_only_cert, rel_only_sig) = sign_cap_cert(
        &owner_sk,
        &tid,
        &act,
        &[RELEASE_QUARANTINE_ACTION],
        T0_US - HOUR_US,
        T0_US + HOUR_US,
    )?;

    let sig = sign_dismiss_cmd(
        &actor_sk,
        &tid,
        &d_id,
        &act,
        T0_US,
        DISMISS_REASON_DUPLICATE_REVERSAL,
        &[ev1],
    )?;
    let req = build_quarantine_dismiss_request(
        &d_id,
        &act,
        T0_US,
        DISMISS_REASON_DUPLICATE_REVERSAL,
        &ev1,
        &sig,
    )?;
    verify_quarantine_dismiss_request(
        &req,
        &tid,
        &owner_pub,
        &actor_pub,
        &[(&good_cert, &good_sig)],
        T0_US + 1_000,
    )?;
    assert_eq!(
        verify_quarantine_dismiss_request(
            &req,
            &tid,
            &owner_pub,
            &actor_pub,
            &[(&rel_only_cert, &rel_only_sig)],
            T0_US + 1_000,
        ),
        Err(ServerError::InvalidQuarantineDismiss)
    );
    let mut bad_req = req.clone();
    if let Some(first) = bad_req.owner_sig_ed25519.first_mut() {
        *first ^= 0xFF;
    }
    assert_eq!(
        verify_quarantine_dismiss_request(
            &bad_req,
            &tid,
            &owner_pub,
            &actor_pub,
            &[(&good_cert, &good_sig)],
            T0_US + 1_000,
        ),
        Err(ServerError::InvalidQuarantineDismiss)
    );
    Ok(())
}

async fn send_dismiss_raw(
    app: &Router,
    with_headers: bool,
    encoding: Option<&str>,
    body: Vec<u8>,
) -> Result<(StatusCode, Vec<u8>), Box<dyn std::error::Error>> {
    let mut req = Request::builder()
        .method("POST")
        .uri(ROUTE_LANE_B_QUARANTINE_DISMISS)
        .header(CONTENT_TYPE, MEDIA_TYPE_CBOR);
    if let Some(enc) = encoding {
        req = req.header(CONTENT_ENCODING, enc);
    }
    if with_headers {
        req = req
            .header(AUTHORIZATION, format!("Bearer {}", hex_bytes(&[0x11; 16])))
            .header(HEADER_TENANT_ID, hex_bytes(&[0x22; 16]))
            .header(HEADER_DEVICE_ID, hex_bytes(&[0x33; 16]));
    }
    let resp = app.clone().oneshot(req.body(Body::from(body))?).await?;
    let st = resp.status();
    let raw = resp.into_body().collect().await?.to_bytes().to_vec();
    Ok((st, raw))
}

#[tokio::test]
async fn router_enforces_tls_zstd_headers_bounds_and_missing_auth_for_quarantine_dismiss(
) -> TestResult {
    let auth = Arc::new(StubAuth {
        calls: Mutex::new(0),
    });
    let insecure_app = build_jalur_a_router(
        ServerAppState::new(Arc::new(StubApi))
            .with_auth_connector(Arc::clone(&auth) as Arc<dyn AuthDbConnector>),
    );
    let (st_plain, plain_raw) =
        send_dismiss_raw(&insecure_app, false, None, vec![0xa1, 0x01, 0x01]).await?;
    assert_eq!(st_plain, StatusCode::FORBIDDEN);
    assert_eq!(
        map_text(
            decode_map(&decode_deterministic(&plain_raw)?)?,
            "error_code"
        )?,
        "TLS_REQUIRED_FOR_LANE_B"
    );

    let no_auth_app =
        build_jalur_a_router(ServerAppState::new(Arc::new(StubApi)).with_tls_enabled(true));
    let (st_no_auth, _) =
        send_dismiss_raw(&no_auth_app, true, None, vec![0xa1, 0x01, 0x01]).await?;
    assert_eq!(st_no_auth, StatusCode::SERVICE_UNAVAILABLE);

    let tls_app = build_jalur_a_router(
        ServerAppState::new(Arc::new(StubApi))
            .with_tls_enabled(true)
            .with_auth_connector(Arc::clone(&auth) as Arc<dyn AuthDbConnector>),
    );
    let (st_zstd, _) =
        send_dismiss_raw(&tls_app, false, Some(CONTENT_ENCODING_ZSTD), vec![0u8; 8]).await?;
    assert_eq!(st_zstd, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    let (st_no_hdr, _) = send_dismiss_raw(&tls_app, false, None, vec![0xa1, 0x01, 0x01]).await?;
    assert_eq!(st_no_hdr, StatusCode::BAD_REQUEST);
    let (st_big, _) =
        send_dismiss_raw(&tls_app, true, None, vec![0u8; MAX_LANE_B_BODY_BYTES + 1]).await?;
    assert_eq!(st_big, StatusCode::PAYLOAD_TOO_LARGE);

    let call_cnt = auth.calls.lock().map(|g| *g).unwrap_or(usize::MAX);
    assert_eq!(call_cnt, 0);
    Ok(())
}

fn enroll_test_device(
    admin: &mut Client,
    tid: &[u8; UUID_LEN],
    did: &[u8; UUID_LEN],
    seed: u8,
) -> Result<(SigningKey, SoftwareMldsa65DeviceSigner), Box<dyn std::error::Error>> {
    let dev_sk = SigningKey::from_bytes(&[seed; 32]);
    let dev_ed = dev_sk.verifying_key().to_bytes();
    let dev_mldsa =
        SoftwareMldsa65DeviceSigner::new(DeviceId::from_bytes(*did), Zeroizing::new([seed; 32]))?;
    let dev_mldsa_pub = dev_mldsa.public_key_bytes().to_vec();
    let (tb, db, deb, dmb): (&[u8], &[u8], &[u8], &[u8]) =
        (tid, did, &dev_ed, dev_mldsa_pub.as_slice());
    admin.execute(
        "INSERT INTO atago.tenant_devices (tenant_id, device_id, ed25519_pub, mldsa65_pub, status, lease_expires_at)
         VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, $4, 'ACTIVE', now() + interval '30 days')
         ON CONFLICT (tenant_id, device_id) DO NOTHING",
        &[&tb, &db, &deb, &dmb],
    )?;
    Ok((dev_sk, dev_mldsa))
}

fn insert_session_row(
    admin: &mut Client,
    sid: &[u8; UUID_LEN],
    tid: &[u8; UUID_LEN],
    did: &[u8; UUID_LEN],
    aid: &[u8; UUID_LEN],
    role: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let (sb, tb, db, ab): (&[u8], &[u8], &[u8], &[u8]) = (sid, tid, did, aid);
    admin.execute(
        "INSERT INTO atago.sessions (session_id, tenant_id, device_id, actor_id, role_name, expires_at)
         VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, encode($3::bytea, 'hex')::uuid, encode($4::bytea, 'hex')::uuid, $5, now() + interval '1 hour')
         ON CONFLICT (session_id) DO NOTHING",
        &[&sb, &tb, &db, &ab, &role],
    )?;
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn live_postgres_jalur_a_option_a_step_up_ingest_gating() -> TestResult {
    let mut admin = connect_superuser()?;
    let tag = 0xD1u8;
    let tid = [tag; UUID_LEN];
    let did = id(0xDD, tag, 0, 1);
    let aid = id(0xAA, tag, 0, 1);
    let sid = id(0x5E, tag, 0, 1);
    let tb: &[u8] = &tid;
    admin.execute(
        "INSERT INTO atago.tenants (tenant_id, name) VALUES (encode($1::bytea, 'hex')::uuid, 'fase10a-opt-a') ON CONFLICT (tenant_id) DO NOTHING",
        &[&tb],
    )?;
    let _ = enroll_test_device(&mut admin, &tid, &did, 0x61)?;
    let actor_pub = SigningKey::from_bytes(&[0x62u8; 32])
        .verifying_key()
        .to_bytes();
    let (ab, apb): (&[u8], &[u8]) = (&aid, &actor_pub);
    admin.execute(
        "INSERT INTO atago.actors (tenant_id, actor_id, ed25519_pub, status, role_name)
         VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, 'ACTIVE', 'CASHIER')
         ON CONFLICT (tenant_id, actor_id) DO NOTHING",
        &[&tb, &ab, &apb],
    )?;
    insert_session_row(&mut admin, &sid, &tid, &did, &aid, "API")?;

    let api_conn = PostgresApiConnector::from_config(db_config_from_env("atago_api_user")?)?;
    let api_sess = ApiSession {
        session_id: sid,
        tenant_id: tid,
        device_id: did,
    };
    let item_id = ItemId::from_bytes([0x4C; UUID_LEN]);
    let upsert_bytes = encode_catalog_item_upsert_payload(&CatalogItemUpsertSpec {
        actor_id: ActorId::from_bytes(aid),
        item_id,
        sku: Some("SKU-OPT-A".to_owned()),
        item_name: Some("Air Mineral".to_owned()),
        selling_price_minor: Some(3_500),
        cost_price_minor: Some(2_000),
        payout_minor: None,
        is_active: Some(true),
    })?;
    let price_bytes = encode_catalog_price_update_payload(&CatalogPriceUpdateSpec {
        actor_id: ActorId::from_bytes(aid),
        item_id,
        selling_price_minor: Some(4_000),
        cost_price_minor: None,
        payout_minor: None,
        is_active: None,
    })?;

    let rejected_upsert = make_inbox_submission(id(0xE1, tag, 0, 1), did, upsert_bytes, Some(aid));
    let res_bad =
        api_conn.run_in_session(&api_sess, |tx| ingest_sync_batch(tx, &[rejected_upsert]));
    assert_eq!(res_bad, Err(ServerError::UnexpectedApproverFields));

    let rejected_cbor =
        make_inbox_submission(id(0xE1, tag, 0, 2), did, vec![0xff, 0x00], Some(aid));
    let res_mal = api_conn.run_in_session(&api_sess, |tx| ingest_sync_batch(tx, &[rejected_cbor]));
    assert_eq!(res_mal, Err(ServerError::MalformedWirePayload));

    let inbox_zero: i64 = admin
        .query_one("SELECT count(*) FROM atago.sync_inbox WHERE tenant_id = encode($1::bytea, 'hex')::uuid", &[&tb])?
        .get(0);
    assert_eq!(inbox_zero, 0);

    let accepted_price = make_inbox_submission(id(0xE1, tag, 0, 3), did, price_bytes, Some(aid));
    let out1 = api_conn.run_in_session(&api_sess, |tx| {
        ingest_sync_batch(tx, std::slice::from_ref(&accepted_price))
    })?;
    assert_eq!(out1.newly_inserted_count, 1);
    let out2 = api_conn.run_in_session(&api_sess, |tx| ingest_sync_batch(tx, &[accepted_price]))?;
    assert_eq!(out2.newly_inserted_count, 0);
    assert_eq!(EVENT_TYPE_CATALOG_PRICE_UPDATE, "catalog_price_update");
    Ok(())
}

struct SignedInboxSpec<'a> {
    tid: &'a [u8; UUID_LEN],
    did: &'a [u8; UUID_LEN],
    dev_ed: &'a SigningKey,
    dev_mldsa: &'a SoftwareMldsa65DeviceSigner,
    actor_id: &'a [u8; UUID_LEN],
    actor_sk: &'a SigningKey,
    event_id: &'a [u8; UUID_LEN],
    prev_hash: &'a Hash32,
    occurred_at_us: i64,
    depends_on: Option<&'a [u8; UUID_LEN]>,
}

fn insert_signed_sale_inbox(
    admin: &mut Client,
    s: &SignedInboxSpec<'_>,
) -> Result<Hash32, Box<dyn std::error::Error>> {
    let suffix = *s.event_id.last().unwrap_or(&0);
    let e_deb = id(0x11, 0xD2, suffix, 1);
    let e_cre = id(0x12, 0xD2, suffix, 2);
    let mut body_items = vec![
        (KEY_ACTOR_ID, CborValue::Bytes(s.actor_id)),
        (
            KEY_ENTRIES,
            CborValue::MapList(vec![
                vec![
                    (KEY_ENTRY_ID, CborValue::Bytes(&e_deb)),
                    (KEY_ACCOUNT_CODE, CborValue::Text("CASH")),
                    (KEY_DIRECTION, CborValue::Text(DIRECTION_DEBIT)),
                    (KEY_AMOUNT_MINOR, CborValue::Uint(1_000)),
                ],
                vec![
                    (KEY_ENTRY_ID, CborValue::Bytes(&e_cre)),
                    (KEY_ACCOUNT_CODE, CborValue::Text("SALES")),
                    (KEY_DIRECTION, CborValue::Text(DIRECTION_CREDIT)),
                    (KEY_AMOUNT_MINOR, CborValue::Uint(1_000)),
                ],
            ]),
        ),
    ];
    if let Some(parent) = s.depends_on {
        body_items.push((KEY_REVERSAL_OF, CborValue::Bytes(parent)));
    }
    let body_cbor = encode(&CborValue::Map(body_items))?;
    let payload = encode_validated_payload(
        MIN_SCHEMA_VERSION,
        "sale",
        &body_cbor,
        &ActorId::from_bytes(*s.actor_id),
    )?;
    let preimage = device_preimage(
        &DeviceId::from_bytes(*s.did),
        &EventId::from_bytes(*s.event_id),
        s.prev_hash,
        s.occurred_at_us,
        &payload,
    );
    let sig_ed = s.dev_ed.sign(&preimage).to_bytes();
    let mut entropy = FixedEntropy([0x5Bu8; MLDSA65_RND_LEN]);
    let sig_mldsa = s
        .dev_mldsa
        .sign_device_preimage_mldsa65(&preimage, &mut entropy)?;
    let sig_act = s.actor_sk.sign(&preimage).to_bytes();

    let (tb, eb, db): (&[u8], &[u8], &[u8]) = (s.tid, s.event_id, s.did);
    let pb: &[u8] = s.prev_hash.as_bytes();
    let pl: &[u8] = &payload;
    let sb: &[u8] = &sig_ed;
    let mb: &[u8] = &sig_mldsa;
    let ab: &[u8] = &sig_act;
    admin.execute(
        "INSERT INTO atago.sync_inbox (
            tenant_id, event_id, device_id, device_prev_hash, occurred_at_us,
            payload, sig_ed25519, sig_mldsa65, sig_actor_ed25519, received_at
         ) VALUES (
            encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid,
            encode($3::bytea, 'hex')::uuid, $4, $5, $6, $7, $8, $9,
            timestamptz 'epoch' + $10::bigint * interval '1 microsecond')",
        &[
            &tb,
            &eb,
            &db,
            &pb,
            &s.occurred_at_us,
            &pl,
            &sb,
            &mb,
            &ab,
            &(s.occurred_at_us + 1),
        ],
    )?;
    Ok(next_device_head(&preimage)?)
}

fn post_qdism_http(
    rt: &tokio::runtime::Runtime,
    app: &Router,
    tid_hdr: &str,
    did_hdr: &str,
    auth_hdr: &str,
    req_cbor: Vec<u8>,
) -> Result<(StatusCode, Vec<u8>), Box<dyn std::error::Error>> {
    let resp = rt.block_on(
        app.clone().oneshot(
            Request::builder()
                .method("POST")
                .uri(ROUTE_LANE_B_QUARANTINE_DISMISS)
                .header(CONTENT_TYPE, MEDIA_TYPE_CBOR)
                .header(AUTHORIZATION, auth_hdr)
                .header(HEADER_TENANT_ID, tid_hdr)
                .header(HEADER_DEVICE_ID, did_hdr)
                .body(Body::from(req_cbor))?,
        ),
    )?;
    assert!(resp.headers().contains_key(STRICT_TRANSPORT_SECURITY));
    let st = resp.status();
    let bytes = rt.block_on(resp.into_body().collect())?.to_bytes().to_vec();
    Ok((st, bytes))
}

struct DismissFixture {
    tid: [u8; UUID_LEN],
    did_main: [u8; UUID_LEN],
    owner_sk: SigningKey,
    owner_pub: [u8; ED25519_PUBKEY_LEN],
    owner_actor_id: [u8; UUID_LEN],
    owner_actor_sk: SigningKey,
    cashier_actor_id: [u8; UUID_LEN],
    owner_session_id: [u8; UUID_LEN],
    cashier_session_id: [u8; UUID_LEN],
    worker_session_id: [u8; UUID_LEN],
    ev_dup: [u8; UUID_LEN],
    ev_off: [u8; UUID_LEN],
    db_now_us: i64,
}

fn setup_dismiss_fixture(admin: &mut Client) -> Result<DismissFixture, Box<dyn std::error::Error>> {
    let tag = 0xD2u8;
    let tid = [tag; UUID_LEN];
    let tb: &[u8] = &tid;
    let owner_sk = SigningKey::from_bytes(&[0x81u8; 32]);
    let owner_pub = owner_sk.verifying_key().to_bytes();
    let did_main = id(0xDD, tag, 0, 1);
    let did_dup = id(0xDD, tag, 0, 2);
    let did_off = id(0xDD, tag, 0, 3);
    let owner_actor_id = id(0xAA, tag, 0, 1);
    let owner_actor_sk = SigningKey::from_bytes(&[0x83u8; 32]);
    let owner_actor_ed = owner_actor_sk.verifying_key().to_bytes();
    let cashier_actor_id = id(0xAA, tag, 0, 2);
    let cashier_actor_ed = SigningKey::from_bytes(&[0x84u8; 32])
        .verifying_key()
        .to_bytes();
    let owner_session_id = id(0x5E, tag, 0, 1);
    let cashier_session_id = id(0x5E, tag, 0, 2);
    let worker_session_id = id(0x5E, tag, 0, 3);
    let seal_pub = SigningKey::from_bytes(&SEAL_SEED)
        .verifying_key()
        .to_bytes();
    let spb: &[u8] = &seal_pub;
    admin.execute(
        "INSERT INTO atago.server_seal_keys (key_id, ed25519_pub) VALUES ($1, $2) ON CONFLICT (key_id) DO NOTHING",
        &[&SEAL_KEY_ID, &spb],
    )?;
    admin.execute(
        "INSERT INTO atago.tenants (tenant_id, name) VALUES (encode($1::bytea, 'hex')::uuid, 'lane-b-qdism') ON CONFLICT (tenant_id) DO NOTHING",
        &[&tb],
    )?;
    let (sk1, m1) = enroll_test_device(admin, &tid, &did_main, 0x82)?;
    let (sk2, m2) = enroll_test_device(admin, &tid, &did_dup, 0x85)?;
    let (sk3, m3) = enroll_test_device(admin, &tid, &did_off, 0x86)?;
    for (aid, pk, role) in [
        (owner_actor_id, &owner_actor_ed, "OWNER"),
        (cashier_actor_id, &cashier_actor_ed, "CASHIER"),
    ] {
        let (ab, pb): (&[u8], &[u8]) = (&aid, pk);
        admin.execute(
            "INSERT INTO atago.actors (tenant_id, actor_id, ed25519_pub, status, role_name)
             VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, 'ACTIVE', $4)
             ON CONFLICT (tenant_id, actor_id) DO NOTHING",
            &[&tb, &ab, &pb, &role],
        )?;
    }
    let db_now_us: i64 = admin
        .query_one(
            "SELECT (extract(epoch FROM clock_timestamp()) * 1000000)::bigint",
            &[],
        )?
        .get(0);
    let (cert_cbor, cert_sig) = sign_cap_cert(
        &owner_sk,
        &tid,
        &owner_actor_id,
        &["sale", RELEASE_QUARANTINE_ACTION],
        db_now_us - 100 * HOUR_US,
        db_now_us + 100 * HOUR_US,
    )?;
    let cert_id = id(0xCC, tag, 0, 1);
    let (cb, oab, ccb, csb): (&[u8], &[u8], &[u8], &[u8]) =
        (&cert_id, &owner_actor_id, &cert_cbor, &cert_sig);
    admin.execute(
        "INSERT INTO atago.capability_certs (tenant_id, cert_id, subject_actor_id, cert_cbor, owner_sig_ed25519, issued_at)
         VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, encode($3::bytea, 'hex')::uuid, $4, $5, now())
         ON CONFLICT (tenant_id, cert_id) DO NOTHING",
        &[&tb, &cb, &oab, &ccb, &csb],
    )?;
    insert_session_row(
        admin,
        &owner_session_id,
        &tid,
        &did_main,
        &owner_actor_id,
        "OWNER",
    )?;
    insert_session_row(
        admin,
        &cashier_session_id,
        &tid,
        &did_main,
        &cashier_actor_id,
        "OWNER",
    )?;
    insert_session_row(
        admin,
        &worker_session_id,
        &tid,
        &did_main,
        &owner_actor_id,
        "WORKER",
    )?;

    let ev_parent = id(0xE1, tag, 0, 1);
    let ev_rev1 = id(0xE1, tag, 0, 2);
    let ev_dup = id(0xE1, tag, 0, 3);
    let ev_off = id(0xE1, tag, 0, 4);
    let h_parent = insert_signed_sale_inbox(
        admin,
        &SignedInboxSpec {
            tid: &tid,
            did: &did_main,
            dev_ed: &sk1,
            dev_mldsa: &m1,
            actor_id: &owner_actor_id,
            actor_sk: &owner_actor_sk,
            event_id: &ev_parent,
            prev_hash: &Hash32::ZERO,
            occurred_at_us: db_now_us,
            depends_on: None,
        },
    )?;
    let _ = insert_signed_sale_inbox(
        admin,
        &SignedInboxSpec {
            tid: &tid,
            did: &did_main,
            dev_ed: &sk1,
            dev_mldsa: &m1,
            actor_id: &owner_actor_id,
            actor_sk: &owner_actor_sk,
            event_id: &ev_rev1,
            prev_hash: &h_parent,
            occurred_at_us: db_now_us + 1,
            depends_on: Some(&ev_parent),
        },
    )?;
    let _ = insert_signed_sale_inbox(
        admin,
        &SignedInboxSpec {
            tid: &tid,
            did: &did_dup,
            dev_ed: &sk2,
            dev_mldsa: &m2,
            actor_id: &owner_actor_id,
            actor_sk: &owner_actor_sk,
            event_id: &ev_dup,
            prev_hash: &Hash32::ZERO,
            occurred_at_us: db_now_us + 2,
            depends_on: Some(&ev_parent),
        },
    )?;
    let _ = insert_signed_sale_inbox(
        admin,
        &SignedInboxSpec {
            tid: &tid,
            did: &did_off,
            dev_ed: &sk3,
            dev_mldsa: &m3,
            actor_id: &owner_actor_id,
            actor_sk: &owner_actor_sk,
            event_id: &ev_off,
            prev_hash: &Hash32::ZERO,
            occurred_at_us: db_now_us - 48 * HOUR_US,
            depends_on: None,
        },
    )?;
    Ok(DismissFixture {
        tid,
        did_main,
        owner_sk,
        owner_pub,
        owner_actor_id,
        owner_actor_sk,
        cashier_actor_id,
        owner_session_id,
        cashier_session_id,
        worker_session_id,
        ev_dup,
        ev_off,
        db_now_us,
    })
}

fn build_dismiss_cbor(
    f: &DismissFixture,
    dismiss_id: &[u8; UUID_LEN],
    actor_id: &[u8; UUID_LEN],
    reason: &str,
    ev_ids: &[[u8; UUID_LEN]],
    sig: &[u8; ED25519_SIG_LEN],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut packed = Vec::with_capacity(ev_ids.len() * UUID_LEN);
    for ev in ev_ids {
        packed.extend_from_slice(ev);
    }
    Ok(encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("dismiss_id", CborValue::Bytes(dismiss_id)),
        ("actor_id", CborValue::Bytes(actor_id)),
        ("issued_at_us", CborValue::Uint(u64::try_from(f.db_now_us)?)),
        ("reason", CborValue::Text(reason)),
        ("event_ids", CborValue::Bytes(&packed)),
        ("owner_sig_ed25519", CborValue::Bytes(sig)),
    ]))?)
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn live_postgres_lane_b_quarantine_dismiss_http_to_admit_e2e() -> TestResult {
    let mut admin = connect_superuser()?;
    let f = setup_dismiss_fixture(&mut admin)?;
    let mut reg = TypeRegistry::new();
    reg.register_with_all_policies(
        "sale",
        &[1],
        StepUpPolicy::NotRequired,
        TimePolicy::OfflinePos,
        JournalPolicy::Required,
    )?;

    let worker_url = std::env::var("ATAGO_TEST_DATABASE_URL")?;
    let mut worker_client = Client::connect(&worker_url, NoTls)?;
    worker_client.execute("SET ROLE atago_admit", &[])?;
    let worker_session = WorkerSession {
        session_id: f.worker_session_id,
        tenant_id: f.tid,
    };
    let worker_owner_keys = WorkerOwnerMap(BTreeMap::from([(f.tid, f.owner_pub)]));
    let worker_clock = TestClock(f.db_now_us);
    let seal_signer = TestSealSigner::new();
    let worker_deps = BatchDeps {
        owner_keys: &worker_owner_keys,
        signer: &seal_signer,
        registry: &reg,
        clock: &worker_clock,
        log: &DiscardRejectLog,
        offline_policy: OfflinePolicy::default(),
        max_pending_per_tenant: DEFAULT_MAX_PENDING_PER_TENANT,
        stuck_alarm: StuckAlarmThresholds {
            max_age_secs: DEFAULT_STUCK_ALARM_MAX_AGE_SECS,
        },
    };
    let batch = process_batch(
        &mut worker_client,
        &worker_session,
        "w-dismiss-srv-1",
        &worker_deps,
    )?;
    assert_eq!(batch.claimed, 4);
    assert!(batch.events.iter().any(|e| {
        e.event_id == f.ev_dup
            && matches!(
                e.result,
                EventResult::Done {
                    completion: Completion::Quarantined,
                    ..
                }
            )
    }));
    assert!(batch.events.iter().any(|e| {
        e.event_id == f.ev_off
            && matches!(
                e.result,
                EventResult::Done {
                    completion: Completion::Quarantined,
                    ..
                }
            )
    }));

    let api_conn = Arc::new(PostgresApiConnector::from_config(db_config_from_env(
        "atago_api_user",
    )?)?);
    let auth_conn: Arc<dyn AuthDbConnector> = Arc::new(PostgresAuthConnector::from_config(
        db_config_from_env("atago_auth_user")?,
    )?);
    let app = build_jalur_a_router(
        ServerAppState::new(api_conn)
            .with_tls_enabled(true)
            .with_auth_connector(auth_conn)
            .with_owner_keys(Arc::new(FixedOwnerMap(f.tid, f.owner_pub))),
    );
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let tid_hdr = hex_bytes(&f.tid);
    let did_hdr = hex_bytes(&f.did_main);
    let owner_auth = format!("Bearer {}", hex_bytes(&f.owner_session_id));
    let cashier_auth = format!("Bearer {}", hex_bytes(&f.cashier_session_id));

    let did1 = id(0x92, 0xD2, 0, 1);
    let sig_valid = sign_dismiss_cmd(
        &f.owner_actor_sk,
        &f.tid,
        &did1,
        &f.owner_actor_id,
        f.db_now_us,
        DISMISS_REASON_DUPLICATE_REVERSAL,
        &[f.ev_dup],
    )?;
    let cbor_valid = build_dismiss_cbor(
        &f,
        &did1,
        &f.owner_actor_id,
        DISMISS_REASON_DUPLICATE_REVERSAL,
        &[f.ev_dup],
        &sig_valid,
    )?;

    // 1. Cashier session rejected (401) & missing DISMISS_QUARANTINE_ACTION cert rejected (422).
    let (st_cash, _) = post_qdism_http(
        &rt,
        &app,
        &tid_hdr,
        &did_hdr,
        &cashier_auth,
        build_dismiss_cbor(
            &f,
            &did1,
            &f.cashier_actor_id,
            DISMISS_REASON_DUPLICATE_REVERSAL,
            &[f.ev_dup],
            &sig_valid,
        )?,
    )?;
    assert_eq!(st_cash, StatusCode::UNAUTHORIZED);
    let (st_nocert, nocert_raw) = post_qdism_http(
        &rt,
        &app,
        &tid_hdr,
        &did_hdr,
        &owner_auth,
        cbor_valid.clone(),
    )?;
    assert_eq!(st_nocert, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        map_text(
            decode_map(&decode_deterministic(&nocert_raw)?)?,
            "error_code"
        )?,
        "INVALID_QUARANTINE_DISMISS"
    );

    // 2. Grant DISMISS_QUARANTINE_ACTION cert, verify non-dismissible OFFLINE_WINDOW_EXCEEDED event -> 422 DOMAIN_RULE_REJECTED.
    let (dcert_cbor, dcert_sig) = sign_cap_cert(
        &f.owner_sk,
        &f.tid,
        &f.owner_actor_id,
        &[DISMISS_QUARANTINE_ACTION],
        f.db_now_us - 100 * HOUR_US,
        f.db_now_us + 100 * HOUR_US,
    )?;
    let cert2_id = id(0xCC, 0xD2, 0, 2);
    let tb: &[u8] = &f.tid;
    let cb2: &[u8] = &cert2_id;
    let oab: &[u8] = &f.owner_actor_id;
    let dcc: &[u8] = &dcert_cbor;
    let dcs: &[u8] = &dcert_sig;
    admin.execute("INSERT INTO atago.capability_certs (tenant_id, cert_id, subject_actor_id, cert_cbor, owner_sig_ed25519, issued_at) VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, encode($3::bytea, 'hex')::uuid, $4, $5, now())", &[&tb, &cb2, &oab, &dcc, &dcs])?;

    let did_off = id(0x92, 0xD2, 0, 2);
    let sig_off = sign_dismiss_cmd(
        &f.owner_actor_sk,
        &f.tid,
        &did_off,
        &f.owner_actor_id,
        f.db_now_us,
        DISMISS_REASON_DUPLICATE_REVERSAL,
        &[f.ev_off],
    )?;
    let (st_off, off_raw) = post_qdism_http(
        &rt,
        &app,
        &tid_hdr,
        &did_hdr,
        &owner_auth,
        build_dismiss_cbor(
            &f,
            &did_off,
            &f.owner_actor_id,
            DISMISS_REASON_DUPLICATE_REVERSAL,
            &[f.ev_off],
            &sig_off,
        )?,
    )?;
    assert_eq!(st_off, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        map_text(decode_map(&decode_deterministic(&off_raw)?)?, "error_code")?,
        "DOMAIN_RULE_REJECTED"
    );

    // 3. Valid enqueue -> 200 PENDING, idempotent replay -> exact enqueued_at_us, conflict -> 409.
    let (st_ok, raw_ok) = post_qdism_http(
        &rt,
        &app,
        &tid_hdr,
        &did_hdr,
        &owner_auth,
        cbor_valid.clone(),
    )?;
    assert_eq!(st_ok, StatusCode::OK);
    let ok_val = decode_deterministic(&raw_ok)?;
    let ok_entries = decode_map(&ok_val)?;
    assert_eq!(map_text(ok_entries, "status")?, "PENDING");
    let enq_ts = map_u64(ok_entries, "enqueued_at_us")?;
    let (st_rep, raw_rep) = post_qdism_http(
        &rt,
        &app,
        &tid_hdr,
        &did_hdr,
        &owner_auth,
        cbor_valid.clone(),
    )?;
    assert_eq!(st_rep, StatusCode::OK);
    assert_eq!(
        map_u64(
            decode_map(&decode_deterministic(&raw_rep)?)?,
            "enqueued_at_us"
        )?,
        enq_ts
    );
    let sig_conf = sign_dismiss_cmd(
        &f.owner_actor_sk,
        &f.tid,
        &did1,
        &f.owner_actor_id,
        f.db_now_us + 1,
        DISMISS_REASON_DUPLICATE_REVERSAL,
        &[f.ev_dup],
    )?;
    let conf_cbor = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("dismiss_id", CborValue::Bytes(&did1)),
        ("actor_id", CborValue::Bytes(&f.owner_actor_id)),
        (
            "issued_at_us",
            CborValue::Uint(u64::try_from(f.db_now_us + 1)?),
        ),
        ("reason", CborValue::Text(DISMISS_REASON_DUPLICATE_REVERSAL)),
        ("event_ids", CborValue::Bytes(&f.ev_dup)),
        ("owner_sig_ed25519", CborValue::Bytes(&sig_conf)),
    ]))?;
    let (st_conf, _) = post_qdism_http(&rt, &app, &tid_hdr, &did_hdr, &owner_auth, conf_cbor)?;
    assert_eq!(st_conf, StatusCode::CONFLICT);

    // 4. Worker drains dismiss queue -> COMPLETED, ledger stays at 2 rows, HTTP replay sees COMPLETED.
    let q_done = process_quarantine_dismiss_queue(
        &mut worker_client,
        &worker_session,
        "w-dismiss-srv-q",
        &worker_deps,
    )?;
    assert_eq!(q_done.claimed, 1);
    assert!(matches!(
        q_done.outcomes.first(),
        Some(QueueDismissOutcomeReport::Processed {
            final_status: QueueRequestStatus::Completed,
            results,
            ..
        }) if results.first().map(|r| &r.outcome) == Some(&EventDismissOutcome::Dismissed)
    ));
    let ledger_cnt: i64 = admin.query_one("SELECT count(*) FROM atago.append_only_ledger WHERE tenant_id = encode($1::bytea, 'hex')::uuid", &[&tb])?.get(0);
    assert_eq!(ledger_cnt, 2);
    let res_mode: String = admin.query_one("SELECT resolution FROM atago.quarantine_resolutions WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND event_id = encode($2::bytea, 'hex')::uuid", &[&tb, &f.ev_dup.as_slice()])?.get(0);
    assert_eq!(res_mode, "DISMISSED");

    let (st_done, raw_done) =
        post_qdism_http(&rt, &app, &tid_hdr, &did_hdr, &owner_auth, cbor_valid)?;
    assert_eq!(st_done, StatusCode::OK);
    assert_eq!(
        map_text(decode_map(&decode_deterministic(&raw_done)?)?, "status")?,
        "COMPLETED"
    );
    Ok(())
}

#[test]
fn quick_sku_create_step_up_gating_accepts_plain_and_rejects_approver() -> TestResult {
    use atago_core::quick_sku_create::{
        encode_quick_sku_create_payload, format_quick_sku_code, QuickSkuCreateSpec,
    };

    let item = ItemId::from_bytes([0x5a; UUID_LEN]);
    let payload = encode_quick_sku_create_payload(&QuickSkuCreateSpec {
        actor_id: ActorId::from_bytes([0x41; UUID_LEN]),
        item_id: item,
        sku: format_quick_sku_code(&item),
        item_name: "Kopi Hitam".to_owned(),
        selling_price_minor: 5_000,
    })?;
    let types = default_step_up_types();
    let plain = InboxEventSubmission {
        event_id: [0x11; UUID_LEN],
        device_id: [0x22; UUID_LEN],
        device_prev_hash: [0x33; HASH_LEN],
        occurred_at_us: T0_US,
        payload: payload.clone(),
        sig_ed25519: [0x44; ED25519_SIG_LEN],
        sig_mldsa65: vec![0x55; MLDSA65_SIG_LEN],
        sig_actor_ed25519: [0x66; ED25519_SIG_LEN],
        approver_actor_id: None,
        sig_approver_ed25519: None,
    };
    assert_eq!(validate_submission_step_up(&plain, &types), Ok(()));

    let with_approver = InboxEventSubmission {
        approver_actor_id: Some([0x77; UUID_LEN]),
        sig_approver_ed25519: Some([0x88; ED25519_SIG_LEN]),
        ..plain
    };
    assert_eq!(
        validate_submission_step_up(&with_approver, &types),
        Err(ServerError::UnexpectedApproverFields)
    );
    Ok(())
}
