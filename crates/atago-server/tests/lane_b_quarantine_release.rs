//! Unit and live PostgreSQL HTTP-to-admit E2E tests for Jalur B quarantine release (ADR-0127).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use atago_admit::batch_ports::{RejectLog, ServerClock};
use atago_admit::constants::{DEFAULT_MAX_PENDING_PER_TENANT, DEFAULT_STUCK_ALARM_MAX_AGE_SECS};
use atago_admit::error::WorkerError;
use atago_admit::owner_keys::TrustedOwnerKeys;
use atago_admit::process_batch::{process_batch, BatchDeps};
use atago_admit::process_event::{Completion, EventResult};
use atago_admit::quarantine_release::{
    process_quarantine_release_queue, QueueReleaseOutcomeReport, QueueRequestStatus,
};
use atago_admit::session::WorkerSession;
use atago_admit::signer::SealSigner;
use atago_admit::worker_config::StuckAlarmThresholds;
use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::clock_drift_check::OfflinePolicy;
use atago_core::constants::{
    DIRECTION_CREDIT, DIRECTION_DEBIT, ED25519_PUBKEY_LEN, ED25519_SIG_LEN, KEY_ACCOUNT_CODE,
    KEY_ACTOR_ID, KEY_AMOUNT_MINOR, KEY_DIRECTION, KEY_ENTRIES, KEY_ENTRY_ID, KEY_REVERSAL_OF,
    MIN_SCHEMA_VERSION, MLDSA65_RND_LEN, RELEASE_QUARANTINE_ACTION, UUID_LEN,
};
use atago_core::decision::RejectCode;
use atago_core::error::DomainError;
use atago_core::ids::{ActorId, DeviceId, EventId, Hash32};
use atago_core::payload::encode_validated_payload;
use atago_core::ports::EntropyPort;
use atago_core::preimage::device_preimage;
use atago_core::quarantine_release::{quarantine_release_preimage, QuarantineReleaseCommand};
use atago_core::signer::{DeviceMldsaSignerPort, SoftwareMldsa65DeviceSigner};
use atago_core::type_registry::{JournalPolicy, StepUpPolicy, TimePolicy, TypeRegistry};
use atago_server::api_error::ServerError;
use atago_server::http_transport::{
    build_jalur_a_router, ApiDbConnector, ServerAppState, CONTENT_ENCODING_ZSTD, HEADER_DEVICE_ID,
    HEADER_TENANT_ID, MEDIA_TYPE_CBOR, ROUTE_LANE_B_QUARANTINE_RELEASE,
};
use atago_server::lane_b_protocol::{
    build_quarantine_release_request, verify_quarantine_release_request,
    QuarantineReleaseItemReply, QuarantineReleaseReply, MAX_QUARANTINE_RELEASE_EVENT_IDS,
};
use atago_server::lane_b_session::{AuthDbConnector, LaneBSession, VerifiedLaneBTx};
use atago_server::lane_b_wire::{
    decode_quarantine_release_request, encode_quarantine_release_reply, MAX_LANE_B_BODY_BYTES,
};
use atago_server::owner_keys::OwnerPubResolver;
use atago_server::session::{ApiSession, VerifiedApiTx};
use atago_server::tls_server::{
    DbSslMode, PostgresApiConnector, PostgresAuthConnector, ServerDbConfig,
};
use atago_server::wire_cbor::WIRE_SCHEMA_V1;
use axum::body::Body;
use axum::http::header::{
    AUTHORIZATION, CONTENT_ENCODING, CONTENT_TYPE, STRICT_TRANSPORT_SECURITY,
};
use axum::http::{Request, StatusCode};
use ed25519_dalek::{Signer, SigningKey};
use http_body_util::BodyExt;
use postgres::{Client, NoTls, Transaction};
use tower::ServiceExt;
use zeroize::Zeroizing;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const CAP_CERT_PREFIX: &[u8] = b"ATAGO_CAP_CERT_V1:";
const T0_US: i64 = 1_760_000_000_000_000;
const HOUR_US: i64 = 3_600 * 1_000_000;
const SEAL_KEY_ID: &str = "test-seal-9a3";
const SEAL_SEED: [u8; 32] = [0x93; 32];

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
        if *tenant_id == self.0 {
            Ok(Some(self.1))
        } else {
            Ok(None)
        }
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
    b[0] = kind;
    b[14] = n;
    b[15] = k;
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

fn sign_release_cmd(
    actor_key: &SigningKey,
    tid: &[u8; UUID_LEN],
    release_id: &[u8; UUID_LEN],
    actor_id: &[u8; UUID_LEN],
    issued_at_us: i64,
    event_ids: &[[u8; UUID_LEN]],
) -> Result<[u8; ED25519_SIG_LEN], Box<dyn std::error::Error>> {
    let eids: Vec<EventId> = event_ids.iter().copied().map(EventId::from_bytes).collect();
    let aid = ActorId::from_bytes(*actor_id);
    let cmd = QuarantineReleaseCommand {
        tenant_id: tid,
        release_id,
        actor_id: &aid,
        issued_at_micros: issued_at_us,
        event_ids: &eids,
    };
    let preimage = quarantine_release_preimage(&cmd)?;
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

#[test]
fn build_quarantine_release_request_enforces_lengths_uniqueness_and_bounds() -> TestResult {
    let rel = id(0x91, 0x01, 0, 1);
    let act = id(0xAA, 0x01, 0, 1);
    let sig = [0x44u8; ED25519_SIG_LEN];
    let ev1 = id(0xE1, 0x01, 0, 1);
    let ev2 = id(0xE1, 0x01, 0, 2);

    assert_eq!(
        build_quarantine_release_request(&[0u8; 15], &act, 100, &ev1, &sig),
        Err(ServerError::InvalidFieldLength {
            field: "release_id"
        })
    );
    assert_eq!(
        build_quarantine_release_request(&rel, &[0u8; 17], 100, &ev1, &sig),
        Err(ServerError::InvalidFieldLength { field: "actor_id" })
    );
    assert_eq!(
        build_quarantine_release_request(&rel, &act, 100, &ev1, &[0u8; 63]),
        Err(ServerError::InvalidFieldLength {
            field: "owner_sig_ed25519"
        })
    );
    assert_eq!(
        build_quarantine_release_request(&rel, &act, -1, &ev1, &sig),
        Err(ServerError::InvalidQuarantineRelease)
    );
    assert_eq!(
        build_quarantine_release_request(&rel, &act, 100, &[0u8; 15], &sig),
        Err(ServerError::InvalidFieldLength { field: "event_ids" })
    );
    assert_eq!(
        build_quarantine_release_request(&rel, &act, 100, &[], &sig),
        Err(ServerError::InvalidQuarantineRelease)
    );

    let mut dup = Vec::with_capacity(UUID_LEN * 2);
    dup.extend_from_slice(&ev1);
    dup.extend_from_slice(&ev1);
    assert_eq!(
        build_quarantine_release_request(&rel, &act, 100, &dup, &sig),
        Err(ServerError::InvalidQuarantineRelease)
    );

    let mut over = Vec::with_capacity(UUID_LEN * (MAX_QUARANTINE_RELEASE_EVENT_IDS + 1));
    for i in 0..=MAX_QUARANTINE_RELEASE_EVENT_IDS {
        over.extend_from_slice(&id(0xE1, 0x02, 0, i as u8));
    }
    assert_eq!(
        build_quarantine_release_request(&rel, &act, 100, &over, &sig),
        Err(ServerError::InvalidQuarantineRelease)
    );

    let mut ok_packed = Vec::with_capacity(UUID_LEN * 2);
    ok_packed.extend_from_slice(&ev1);
    ok_packed.extend_from_slice(&ev2);
    let req = build_quarantine_release_request(&rel, &act, 100, &ok_packed, &sig)?;
    assert_eq!(req.event_ids, vec![ev1, ev2]);
    Ok(())
}

#[test]
fn wire_quarantine_release_request_and_reply_roundtrip() -> TestResult {
    let tid = [0x11u8; UUID_LEN];
    let rel = id(0x91, 0x02, 0, 1);
    let act = id(0xAA, 0x02, 0, 1);
    let ev1 = id(0xE1, 0x02, 0, 1);
    let ev2 = id(0xE1, 0x02, 0, 2);
    let sig = [0x77u8; ED25519_SIG_LEN];
    let mut packed = Vec::with_capacity(UUID_LEN * 2);
    packed.extend_from_slice(&ev1);
    packed.extend_from_slice(&ev2);

    let req_bytes = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("release_id", CborValue::Bytes(&rel)),
        ("actor_id", CborValue::Bytes(&act)),
        ("issued_at_us", CborValue::Uint(T0_US as u64)),
        ("event_ids", CborValue::Bytes(&packed)),
        ("owner_sig_ed25519", CborValue::Bytes(&sig)),
    ]))?;
    let decoded = decode_quarantine_release_request(&req_bytes)?;
    assert_eq!(decoded.release_id, rel);
    assert_eq!(decoded.actor_id, act);
    assert_eq!(decoded.event_ids, vec![ev1, ev2]);

    let reply_bytes = encode_quarantine_release_reply(&QuarantineReleaseReply {
        tenant_id: tid,
        release_id: rel,
        actor_id: act,
        status: "COMPLETED".to_owned(),
        auth_error: None,
        enqueued_at_us: T0_US,
        items: vec![
            QuarantineReleaseItemReply {
                ord: 0,
                event_id: ev1,
                status: "RELEASED".to_owned(),
                reject_code: None,
            },
            QuarantineReleaseItemReply {
                ord: 1,
                event_id: ev2,
                status: "REVALIDATION_REJECTED".to_owned(),
                reject_code: Some("FORBIDDEN_CAPABILITY".to_owned()),
            },
        ],
        server_now_micros: T0_US + 5,
    })?;
    let val = decode_deterministic(&reply_bytes)?;
    let entries = decode_map(&val)?;
    assert_eq!(map_text(entries, "status")?, "COMPLETED");
    assert_eq!(map_bytes(entries, "release_id")?, rel.as_slice());
    assert_eq!(map_u64(entries, "enqueued_at_us")?, T0_US as u64);
    Ok(())
}

#[test]
fn verify_quarantine_release_request_checks_cert_drift_and_sig() -> TestResult {
    let tid = [0x15u8; UUID_LEN];
    let rel = id(0x91, 0x03, 0, 1);
    let act = id(0xAA, 0x03, 0, 1);
    let ev1 = id(0xE1, 0x03, 0, 1);

    let owner_sk = SigningKey::from_bytes(&[0x21u8; 32]);
    let owner_pub = owner_sk.verifying_key().to_bytes();
    let actor_sk = SigningKey::from_bytes(&[0x22u8; 32]);
    let actor_pub = actor_sk.verifying_key().to_bytes();

    let (good_cert, good_cert_sig) = sign_cap_cert(
        &owner_sk,
        &tid,
        &act,
        &[RELEASE_QUARANTINE_ACTION],
        T0_US - HOUR_US,
        T0_US + HOUR_US,
    )?;
    let (wrong_action_cert, wrong_action_sig) = sign_cap_cert(
        &owner_sk,
        &tid,
        &act,
        &["sale"],
        T0_US - HOUR_US,
        T0_US + HOUR_US,
    )?;

    let sig = sign_release_cmd(&actor_sk, &tid, &rel, &act, T0_US, &[ev1])?;
    let req = build_quarantine_release_request(&rel, &act, T0_US, &ev1, &sig)?;

    verify_quarantine_release_request(
        &req,
        &tid,
        &owner_pub,
        &actor_pub,
        &[(&good_cert, &good_cert_sig)],
        T0_US + 1_000,
    )?;

    // Wrong capability action rejected
    assert_eq!(
        verify_quarantine_release_request(
            &req,
            &tid,
            &owner_pub,
            &actor_pub,
            &[(&wrong_action_cert, &wrong_action_sig)],
            T0_US + 1_000,
        ),
        Err(ServerError::InvalidQuarantineRelease)
    );

    // Tampered signature rejected
    let mut bad_req = req.clone();
    bad_req.owner_sig_ed25519[0] ^= 0xFF;
    assert_eq!(
        verify_quarantine_release_request(
            &bad_req,
            &tid,
            &owner_pub,
            &actor_pub,
            &[(&good_cert, &good_cert_sig)],
            T0_US + 1_000,
        ),
        Err(ServerError::InvalidQuarantineRelease)
    );

    // Excessive future issued_at rejected (> 15m drift)
    assert_eq!(
        verify_quarantine_release_request(
            &req,
            &tid,
            &owner_pub,
            &actor_pub,
            &[(&good_cert, &good_cert_sig)],
            T0_US - 1_000 * 1_000_000,
        ),
        Err(ServerError::InvalidQuarantineRelease)
    );
    Ok(())
}

#[tokio::test]
async fn router_enforces_tls_zstd_headers_bounds_and_missing_auth_for_quarantine_release(
) -> TestResult {
    let auth = Arc::new(StubAuth {
        calls: Mutex::new(0),
    });

    // 1. Plaintext rejected
    let insecure_app = build_jalur_a_router(
        ServerAppState::new(Arc::new(StubApi))
            .with_auth_connector(Arc::clone(&auth) as Arc<dyn AuthDbConnector>),
    );
    let plain_resp = insecure_app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(ROUTE_LANE_B_QUARANTINE_RELEASE)
                .header(CONTENT_TYPE, MEDIA_TYPE_CBOR)
                .body(Body::from(vec![0xa1, 0x01, 0x01]))?,
        )
        .await?;
    assert_eq!(plain_resp.status(), StatusCode::FORBIDDEN);
    let plain_body = plain_resp.into_body().collect().await?.to_bytes();
    assert_eq!(
        map_text(
            decode_map(&decode_deterministic(&plain_body)?)?,
            "error_code"
        )?,
        "TLS_REQUIRED_FOR_LANE_B"
    );

    // 2. TLS without auth_connector (with valid session headers) -> 503
    let no_auth_app =
        build_jalur_a_router(ServerAppState::new(Arc::new(StubApi)).with_tls_enabled(true));
    let no_auth_resp = no_auth_app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(ROUTE_LANE_B_QUARANTINE_RELEASE)
                .header(CONTENT_TYPE, MEDIA_TYPE_CBOR)
                .header(AUTHORIZATION, format!("Bearer {}", hex_bytes(&[0x11; 16])))
                .header(HEADER_TENANT_ID, hex_bytes(&[0x22; 16]))
                .header(HEADER_DEVICE_ID, hex_bytes(&[0x33; 16]))
                .body(Body::from(vec![0xa1, 0x01, 0x01]))?,
        )
        .await?;
    assert_eq!(no_auth_resp.status(), StatusCode::SERVICE_UNAVAILABLE);

    // 3. TLS + auth_connector enforces no zstd, auth header, body limit, and field validation
    let tls_app = build_jalur_a_router(
        ServerAppState::new(Arc::new(StubApi))
            .with_tls_enabled(true)
            .with_auth_connector(Arc::clone(&auth) as Arc<dyn AuthDbConnector>),
    );

    let zstd_resp = tls_app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(ROUTE_LANE_B_QUARANTINE_RELEASE)
                .header(CONTENT_TYPE, MEDIA_TYPE_CBOR)
                .header(CONTENT_ENCODING, CONTENT_ENCODING_ZSTD)
                .body(Body::from(vec![0u8; 8]))?,
        )
        .await?;
    assert_eq!(zstd_resp.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

    let no_hdr_resp = tls_app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(ROUTE_LANE_B_QUARANTINE_RELEASE)
                .header(CONTENT_TYPE, MEDIA_TYPE_CBOR)
                .body(Body::from(vec![0xa1, 0x01, 0x01]))?,
        )
        .await?;
    assert_eq!(no_hdr_resp.status(), StatusCode::BAD_REQUEST);

    let big_resp = tls_app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(ROUTE_LANE_B_QUARANTINE_RELEASE)
                .header(CONTENT_TYPE, MEDIA_TYPE_CBOR)
                .header(AUTHORIZATION, format!("Bearer {}", hex_bytes(&[0x11; 16])))
                .header(HEADER_TENANT_ID, hex_bytes(&[0x22; 16]))
                .header(HEADER_DEVICE_ID, hex_bytes(&[0x33; 16]))
                .body(Body::from(vec![0u8; MAX_LANE_B_BODY_BYTES + 1]))?,
        )
        .await?;
    assert_eq!(big_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);

    let bad_cbor = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("release_id", CborValue::Bytes(&[0x01; 15])),
        ("actor_id", CborValue::Bytes(&[0x02; 16])),
        ("issued_at_us", CborValue::Uint(1_000)),
        ("event_ids", CborValue::Bytes(&[0x03; 16])),
        ("owner_sig_ed25519", CborValue::Bytes(&[0x04; 64])),
    ]))?;
    let bad_len_resp = tls_app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(ROUTE_LANE_B_QUARANTINE_RELEASE)
                .header(CONTENT_TYPE, MEDIA_TYPE_CBOR)
                .header(AUTHORIZATION, format!("Bearer {}", hex_bytes(&[0x11; 16])))
                .header(HEADER_TENANT_ID, hex_bytes(&[0x22; 16]))
                .header(HEADER_DEVICE_ID, hex_bytes(&[0x33; 16]))
                .body(Body::from(bad_cbor))?,
        )
        .await?;
    assert_eq!(bad_len_resp.status(), StatusCode::BAD_REQUEST);
    let call_cnt = auth.calls.lock().map(|g| *g).unwrap_or(usize::MAX);
    assert_eq!(call_cnt, 0);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn insert_signed_inbox_event(
    admin: &mut Client,
    tid: &[u8; UUID_LEN],
    did: &[u8; UUID_LEN],
    dev_ed: &SigningKey,
    dev_mldsa: &SoftwareMldsa65DeviceSigner,
    actor_id: &[u8; UUID_LEN],
    actor_sk: &SigningKey,
    event_id: &[u8; UUID_LEN],
    prev_hash: &Hash32,
    occurred_at_us: i64,
    event_type: &str,
    with_journal: bool,
    depends_on: Option<&[u8; UUID_LEN]>,
) -> Result<Hash32, Box<dyn std::error::Error>> {
    let mut body_items = vec![(KEY_ACTOR_ID, CborValue::Bytes(actor_id))];
    let e_deb = id(0x11, 0xC7, event_id[15], 1);
    let e_cre = id(0x12, 0xC7, event_id[15], 2);
    if with_journal {
        body_items.push((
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
        ));
    }
    if let Some(parent) = depends_on {
        body_items.push((KEY_REVERSAL_OF, CborValue::Bytes(parent)));
    }
    let body_cbor = encode(&CborValue::Map(body_items))?;
    let payload = encode_validated_payload(
        MIN_SCHEMA_VERSION,
        event_type,
        &body_cbor,
        &ActorId::from_bytes(*actor_id),
    )?;
    let dev_id_typed = DeviceId::from_bytes(*did);
    let ev_id_typed = EventId::from_bytes(*event_id);
    let preimage = device_preimage(
        &dev_id_typed,
        &ev_id_typed,
        prev_hash,
        occurred_at_us,
        &payload,
    );
    let sig_ed = dev_ed.sign(&preimage).to_bytes();
    let mut entropy = FixedEntropy([0x5Au8; MLDSA65_RND_LEN]);
    let sig_mldsa = dev_mldsa.sign_device_preimage_mldsa65(&preimage, &mut entropy)?;
    let sig_act = actor_sk.sign(&preimage).to_bytes();

    let (tb, eb, db): (&[u8], &[u8], &[u8]) = (tid, event_id, did);
    let pb: &[u8] = prev_hash.as_bytes();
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
            &occurred_at_us,
            &pl,
            &sb,
            &mb,
            &ab,
            &(occurred_at_us + 1),
        ],
    )?;
    let next_head = atago_core::device_head::next_device_head(&preimage)?;
    Ok(next_head)
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_lane_b.sh"]
fn live_postgres_lane_b_quarantine_release_http_to_admit_e2e() -> TestResult {
    let mut admin = connect_superuser()?;
    let tag = 0xC7u8;
    let tid = [tag; UUID_LEN];
    let tb: &[u8] = &tid;

    let owner_sk = SigningKey::from_bytes(&[0x71u8; 32]);
    let owner_pub = owner_sk.verifying_key().to_bytes();

    let did = id(0xDD, tag, 0, 1);
    let dev_sk = SigningKey::from_bytes(&[0x72u8; 32]);
    let dev_ed = dev_sk.verifying_key().to_bytes();
    let dev_mldsa_signer =
        SoftwareMldsa65DeviceSigner::new(DeviceId::from_bytes(did), Zeroizing::new([0x72u8; 32]))?;
    let dev_mldsa_pub = dev_mldsa_signer.public_key_bytes().to_vec();

    let owner_actor_id = id(0xAA, tag, 0, 1);
    let owner_actor_sk = SigningKey::from_bytes(&[0x73u8; 32]);
    let owner_actor_ed = owner_actor_sk.verifying_key().to_bytes();

    let cashier_actor_id = id(0xAA, tag, 0, 2);
    let cashier_actor_sk = SigningKey::from_bytes(&[0x74u8; 32]);
    let cashier_actor_ed = cashier_actor_sk.verifying_key().to_bytes();

    let owner_session_id = id(0x5E, tag, 0, 1);
    let cashier_session_id = id(0x5E, tag, 0, 2);
    let worker_session_id = id(0x5E, tag, 0, 3);
    let cert_id = id(0xCC, tag, 0, 1);

    let seal_signer = TestSealSigner::new();
    let seal_pub = SigningKey::from_bytes(&SEAL_SEED)
        .verifying_key()
        .to_bytes();
    let spb: &[u8] = &seal_pub;
    admin.execute(
        "INSERT INTO atago.server_seal_keys (key_id, ed25519_pub) VALUES ($1, $2) ON CONFLICT (key_id) DO NOTHING",
        &[&SEAL_KEY_ID, &spb],
    )?;
    admin.execute(
        "INSERT INTO atago.tenants (tenant_id, name) VALUES (encode($1::bytea, 'hex')::uuid, 'lane-b-qrel') ON CONFLICT (tenant_id) DO NOTHING",
        &[&tb],
    )?;
    let (db, deb, dmb): (&[u8], &[u8], &[u8]) = (&did, &dev_ed, dev_mldsa_pub.as_slice());
    admin.execute(
        "INSERT INTO atago.tenant_devices (tenant_id, device_id, ed25519_pub, mldsa65_pub, status, lease_expires_at)
         VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, $4, 'ACTIVE', now() + interval '30 days')
         ON CONFLICT (tenant_id, device_id) DO NOTHING",
        &[&tb, &db, &deb, &dmb],
    )?;
    for (aid, pub_k, role) in [
        (owner_actor_id, &owner_actor_ed, "OWNER"),
        (cashier_actor_id, &cashier_actor_ed, "CASHIER"),
    ] {
        let (ab, pb): (&[u8], &[u8]) = (&aid, pub_k);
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
        &["sale", "catalog_item", RELEASE_QUARANTINE_ACTION],
        db_now_us - 100 * HOUR_US,
        db_now_us + 100 * HOUR_US,
    )?;
    let (cb, oab, ccb, csb): (&[u8], &[u8], &[u8], &[u8]) =
        (&cert_id, &owner_actor_id, &cert_cbor, &cert_sig);
    admin.execute(
        "INSERT INTO atago.capability_certs (tenant_id, cert_id, subject_actor_id, cert_cbor, owner_sig_ed25519, issued_at)
         VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, encode($3::bytea, 'hex')::uuid, $4, $5, now())
         ON CONFLICT (tenant_id, cert_id) DO NOTHING",
        &[&tb, &cb, &oab, &ccb, &csb],
    )?;

    for (sid, aid, role) in [
        (owner_session_id, owner_actor_id, "OWNER"),
        (cashier_session_id, cashier_actor_id, "OWNER"),
        (worker_session_id, owner_actor_id, "WORKER"),
    ] {
        let (sb, ab): (&[u8], &[u8]) = (&sid, &aid);
        admin.execute(
            "INSERT INTO atago.sessions (session_id, tenant_id, device_id, actor_id, role_name, expires_at)
             VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, encode($3::bytea, 'hex')::uuid, encode($4::bytea, 'hex')::uuid, $5, now() + interval '1 hour')
             ON CONFLICT (session_id) DO NOTHING",
            &[&sb, &tb, &db, &ab, &role],
        )?;
    }

    // Submit ev_req (sale, 48h old -> OFFLINE_WINDOW_EXCEEDED), ev_forb (catalog_item, 48h old -> OFFLINE_WINDOW_EXCEEDED),
    // and ev_child (sale, depends on ev_req -> PENDING_CAUSAL)
    let ev_req = id(0xE1, tag, 0, 1);
    let ev_forb = id(0xE1, tag, 0, 2);
    let ev_child = id(0xE1, tag, 0, 3);
    let h1 = insert_signed_inbox_event(
        &mut admin,
        &tid,
        &did,
        &dev_sk,
        &dev_mldsa_signer,
        &owner_actor_id,
        &owner_actor_sk,
        &ev_req,
        &Hash32::ZERO,
        db_now_us - 48 * HOUR_US,
        "sale",
        true,
        None,
    )?;
    let h2 = insert_signed_inbox_event(
        &mut admin,
        &tid,
        &did,
        &dev_sk,
        &dev_mldsa_signer,
        &owner_actor_id,
        &owner_actor_sk,
        &ev_forb,
        &h1,
        db_now_us - 48 * HOUR_US + 1,
        "catalog_item",
        false,
        None,
    )?;
    let _h3 = insert_signed_inbox_event(
        &mut admin,
        &tid,
        &did,
        &dev_sk,
        &dev_mldsa_signer,
        &owner_actor_id,
        &owner_actor_sk,
        &ev_child,
        &h2,
        db_now_us,
        "sale",
        true,
        Some(&ev_req),
    )?;

    let mut reg = TypeRegistry::new();
    reg.register_with_all_policies(
        "sale",
        &[1],
        StepUpPolicy::NotRequired,
        TimePolicy::OfflinePos,
        JournalPolicy::Required,
    )?;
    reg.register_with_all_policies(
        "catalog_item",
        &[1],
        StepUpPolicy::NotRequired,
        TimePolicy::OfflinePos,
        JournalPolicy::Forbidden,
    )?;

    let worker_url = std::env::var("ATAGO_TEST_DATABASE_URL")?;
    let mut worker_client = Client::connect(&worker_url, NoTls)?;
    worker_client.execute("SET ROLE atago_admit", &[])?;
    let worker_session = WorkerSession {
        session_id: worker_session_id,
        tenant_id: tid,
    };
    let mut keys_map = BTreeMap::new();
    keys_map.insert(tid, owner_pub);
    let worker_owner_keys = WorkerOwnerMap(keys_map);
    let worker_clock = TestClock(db_now_us);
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
        "w-lane-b-9a3",
        &worker_deps,
    )?;
    assert_eq!(batch.claimed, 3);
    assert!(matches!(
        batch.events.first().map(|e| &e.result),
        Some(EventResult::Done {
            completion: Completion::Quarantined,
            ..
        })
    ));
    assert!(matches!(
        batch.events.get(1).map(|e| &e.result),
        Some(EventResult::Done {
            completion: Completion::Quarantined,
            ..
        })
    ));
    assert!(matches!(
        batch.events.get(2).map(|e| &e.result),
        Some(EventResult::Done {
            completion: Completion::PendingRecorded,
            ..
        })
    ));

    // Build router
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
            .with_owner_keys(Arc::new(FixedOwnerMap(tid, owner_pub))),
    );
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;

    let tid_hdr = hex_bytes(&tid);
    let did_hdr = hex_bytes(&did);
    let owner_auth = format!("Bearer {}", hex_bytes(&owner_session_id));
    let cashier_auth = format!("Bearer {}", hex_bytes(&cashier_session_id));

    let post_qrel = |auth_hdr: &str,
                     rel_id: &[u8; UUID_LEN],
                     act_id: &[u8; UUID_LEN],
                     issued_at: i64,
                     ev_ids: &[[u8; UUID_LEN]],
                     sig: &[u8; ED25519_SIG_LEN]|
     -> Result<(StatusCode, Vec<u8>), Box<dyn std::error::Error>> {
        let mut packed = Vec::with_capacity(ev_ids.len() * UUID_LEN);
        for ev in ev_ids {
            packed.extend_from_slice(ev);
        }
        let body = encode(&CborValue::Map(vec![
            ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
            ("release_id", CborValue::Bytes(rel_id)),
            ("actor_id", CborValue::Bytes(act_id)),
            ("issued_at_us", CborValue::Uint(u64::try_from(issued_at)?)),
            ("event_ids", CborValue::Bytes(&packed)),
            ("owner_sig_ed25519", CborValue::Bytes(sig)),
        ]))?;
        let resp = rt.block_on(
            app.clone().oneshot(
                Request::builder()
                    .method("POST")
                    .uri(ROUTE_LANE_B_QUARANTINE_RELEASE)
                    .header(CONTENT_TYPE, MEDIA_TYPE_CBOR)
                    .header(AUTHORIZATION, auth_hdr)
                    .header(HEADER_TENANT_ID, &tid_hdr)
                    .header(HEADER_DEVICE_ID, &did_hdr)
                    .body(Body::from(body))?,
            ),
        )?;
        assert!(resp.headers().contains_key(STRICT_TRANSPORT_SECURITY));
        let st = resp.status();
        let bytes = rt.block_on(resp.into_body().collect())?.to_bytes().to_vec();
        Ok((st, bytes))
    };

    let rel1 = id(0x91, tag, 0, 1);
    let issued_at = db_now_us;
    let sig_valid = sign_release_cmd(
        &owner_actor_sk,
        &tid,
        &rel1,
        &owner_actor_id,
        issued_at,
        &[ev_req, ev_forb],
    )?;

    // Rejections:
    // a) CASHIER role_name session -> 401
    let (st_cash, _) = post_qrel(
        &cashier_auth,
        &rel1,
        &cashier_actor_id,
        issued_at,
        &[ev_req],
        &sig_valid,
    )?;
    assert_eq!(st_cash, StatusCode::UNAUTHORIZED);

    // b) Actor mismatch (claiming cashier actor under owner session) -> 422 INVALID_QUARANTINE_RELEASE
    let (st_mismatch, mismatch_raw) = post_qrel(
        &owner_auth,
        &rel1,
        &cashier_actor_id,
        issued_at,
        &[ev_req],
        &sig_valid,
    )?;
    assert_eq!(st_mismatch, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        map_text(
            decode_map(&decode_deterministic(&mismatch_raw)?)?,
            "error_code"
        )?,
        "INVALID_QUARANTINE_RELEASE"
    );

    // c) Bad signature -> 422 INVALID_QUARANTINE_RELEASE
    let mut bad_sig = sig_valid;
    bad_sig[0] ^= 0xFF;
    let (st_badsig, _) = post_qrel(
        &owner_auth,
        &rel1,
        &owner_actor_id,
        issued_at,
        &[ev_req, ev_forb],
        &bad_sig,
    )?;
    assert_eq!(st_badsig, StatusCode::UNPROCESSABLE_ENTITY);

    // d) Unknown event -> 404 RESOURCE_NOT_FOUND
    let unknown_ev = id(0xE1, tag, 0, 99);
    let rel_unk = id(0x91, tag, 0, 99);
    let sig_unk = sign_release_cmd(
        &owner_actor_sk,
        &tid,
        &rel_unk,
        &owner_actor_id,
        issued_at,
        &[unknown_ev],
    )?;
    let (st_unk, _) = post_qrel(
        &owner_auth,
        &rel_unk,
        &owner_actor_id,
        issued_at,
        &[unknown_ev],
        &sig_unk,
    )?;
    assert_eq!(st_unk, StatusCode::NOT_FOUND);

    // 1. Valid enqueue over HTTP -> 200 PENDING
    let (st_ok, raw_ok) = post_qrel(
        &owner_auth,
        &rel1,
        &owner_actor_id,
        issued_at,
        &[ev_req, ev_forb],
        &sig_valid,
    )?;
    assert_eq!(st_ok, StatusCode::OK);
    let val_ok = decode_deterministic(&raw_ok)?;
    let entries_ok = decode_map(&val_ok)?;
    assert_eq!(map_text(entries_ok, "status")?, "PENDING");
    let enq_ts = map_u64(entries_ok, "enqueued_at_us")?;

    // 2. Idempotent replay -> 200 with exact same enqueued_at_us
    let (st_rep, raw_rep) = post_qrel(
        &owner_auth,
        &rel1,
        &owner_actor_id,
        issued_at,
        &[ev_req, ev_forb],
        &sig_valid,
    )?;
    assert_eq!(st_rep, StatusCode::OK);
    let val_rep = decode_deterministic(&raw_rep)?;
    assert_eq!(map_u64(decode_map(&val_rep)?, "enqueued_at_us")?, enq_ts);

    // 3. Conflicting reuse of same release_id -> 409 CONFLICT
    let sig_conflict = sign_release_cmd(
        &owner_actor_sk,
        &tid,
        &rel1,
        &owner_actor_id,
        issued_at,
        &[ev_req],
    )?;
    let (st_conf, _) = post_qrel(
        &owner_auth,
        &rel1,
        &owner_actor_id,
        issued_at,
        &[ev_req],
        &sig_conflict,
    )?;
    assert_eq!(st_conf, StatusCode::CONFLICT);

    // 4. Tenant freeze blocks both HTTP & worker queue claim while keeping request PENDING
    admin.execute(
        "UPDATE atago.tenants SET lane_b_frozen_at = now() WHERE tenant_id = encode($1::bytea, 'hex')::uuid",
        &[&tb],
    )?;
    let (st_frozen, _) = post_qrel(
        &owner_auth,
        &rel1,
        &owner_actor_id,
        issued_at,
        &[ev_req, ev_forb],
        &sig_valid,
    )?;
    assert_eq!(st_frozen, StatusCode::UNAUTHORIZED);
    let q_frozen = process_quarantine_release_queue(
        &mut worker_client,
        &worker_session,
        "w-lane-b-9a3",
        &worker_deps,
    )?;
    assert_eq!(q_frozen.claimed, 0);

    // Unfreeze and drain queue via atago-admit
    admin.execute(
        "UPDATE atago.tenants SET lane_b_frozen_at = NULL WHERE tenant_id = encode($1::bytea, 'hex')::uuid",
        &[&tb],
    )?;
    let q_done = process_quarantine_release_queue(
        &mut worker_client,
        &worker_session,
        "w-lane-b-9a3",
        &worker_deps,
    )?;
    assert_eq!(q_done.claimed, 1);
    assert!(matches!(
        q_done.outcomes.first(),
        Some(QueueReleaseOutcomeReport::Processed {
            final_status: QueueRequestStatus::Completed,
            ..
        })
    ));

    // Verify ledger contains ev_req (REQUIRED), ev_forb (FORBIDDEN, 0 entries), and cascaded ev_child!
    let ledger_count: i64 = admin
        .query_one(
            "SELECT count(*) FROM atago.append_only_ledger WHERE tenant_id = encode($1::bytea, 'hex')::uuid",
            &[&tb],
        )?
        .get(0);
    assert_eq!(ledger_count, 3);
    let forb_entries: i64 = admin
        .query_one(
            "SELECT count(*) FROM atago.ledger_entries WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND event_id = encode($2::bytea, 'hex')::uuid",
            &[&tb, &ev_forb.as_slice()],
        )?
        .get(0);
    assert_eq!(forb_entries, 0);
    let forb_policy: String = admin
        .query_one(
            "SELECT journal_policy FROM atago.append_only_ledger WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND event_id = encode($2::bytea, 'hex')::uuid",
            &[&tb, &ev_forb.as_slice()],
        )?
        .get(0);
    assert_eq!(forb_policy, "FORBIDDEN");

    // 5. Idempotent poll over HTTP now sees COMPLETED!
    let (st_done, raw_done) = post_qrel(
        &owner_auth,
        &rel1,
        &owner_actor_id,
        issued_at,
        &[ev_req, ev_forb],
        &sig_valid,
    )?;
    assert_eq!(st_done, StatusCode::OK);
    let val_done = decode_deterministic(&raw_done)?;
    let entries_done = decode_map(&val_done)?;
    assert_eq!(map_text(entries_done, "status")?, "COMPLETED");

    // 6. Enqueue already-released event under new release_id -> immediate COMPLETED + ALREADY_APPLIED
    let rel2 = id(0x91, tag, 0, 2);
    let sig2 = sign_release_cmd(
        &owner_actor_sk,
        &tid,
        &rel2,
        &owner_actor_id,
        issued_at,
        &[ev_req],
    )?;
    let (st_aa, raw_aa) = post_qrel(
        &owner_auth,
        &rel2,
        &owner_actor_id,
        issued_at,
        &[ev_req],
        &sig2,
    )?;
    assert_eq!(st_aa, StatusCode::OK);
    let val_aa = decode_deterministic(&raw_aa)?;
    assert_eq!(map_text(decode_map(&val_aa)?, "status")?, "COMPLETED");
    Ok(())
}
