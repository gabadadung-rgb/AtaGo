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

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use atago_client_engine::constants::MAX_PEER_DICT_IDS;
use atago_client_engine::wire_client::JalurASyncClient;
use atago_client_engine::{
    compute_leaf_spki_sha256_from_cert_pem, ClientEngineError, JalurASyncConfig, SpkiPinSet,
};
use atago_core::cbor::{encode, CborValue};
use atago_core::constants::{
    ED25519_SIG_LEN, GENESIS_DEVICE_HEAD, HASH_LEN, KEY_DEVICE_ID, KEY_DEVICE_PREV_HASH,
    KEY_EVENT_ID, KEY_OCCURRED_AT, KEY_PAYLOAD, KEY_SIG_ACTOR_ED25519, KEY_SIG_ED25519,
    KEY_SIG_MLDSA65, MLDSA65_SIG_LEN, UUID_LEN,
};
use atago_core::ids::{DeviceId, EventId};
use atago_server::api_error::ServerError;
use atago_server::http_transport::{
    extract_api_session, MEDIA_TYPE_CBOR, ROUTE_SYNC_INGEST, ROUTE_SYNC_STATUS,
};
use atago_server::protocol::{DeviceHorizon, SyncStatusReply};
use atago_server::sync_ingest::IngestOutcome;
use atago_server::tls_server::{bind_jalur_a_listener, serve_on_listener, ServerTlsMode};
use atago_server::wire_cbor::{
    decode_ingest_request, decode_status_request, encode_error_response, encode_ingest_response,
    encode_status_response, WIRE_SCHEMA_V1,
};
use atago_server::zstd_codec::{
    decompress_zstd_bounded, MAX_ZSTD_COMPRESSED_BYTES, MAX_ZSTD_DECOMPRESSED_BYTES,
};
use atago_vault_sql::recovery::{OutboxEntry, OutboxStatus, StoredOutboxEnvelope};
use atago_zstd_frame::{DICT_ID_V1, FRAME_MAGIC};
use axum::body::Bytes;
use axum::extract::State;
use axum::http::header::CONTENT_TYPE;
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

type TestResult = Result<(), Box<dyn std::error::Error>>;

static DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard(PathBuf);
impl TempDirGuard {
    fn new(name: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let id = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("{name}_{}_{id}", std::process::id()));
        std::fs::create_dir_all(&path)?;
        Ok(Self(path))
    }
}
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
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
enum StatusDictMode {
    ServerDefault,
    OmitSupportedDictIds,
    CustomRawBytes(Vec<u8>),
    WrongCborTypeUint,
}

#[derive(Clone)]
struct WireMockState {
    seen_ingest_dict_frames: Arc<Mutex<Vec<bool>>>,
    seen_status_dict_frames: Arc<Mutex<Vec<bool>>>,
    seen_raw_payloads: Arc<Mutex<Vec<Vec<u8>>>>,
    status_mode: Arc<Mutex<StatusDictMode>>,
    server_accepts_dict: Arc<Mutex<bool>>,
}

impl WireMockState {
    fn new(mode: StatusDictMode) -> Self {
        Self {
            seen_ingest_dict_frames: Arc::new(Mutex::new(Vec::new())),
            seen_status_dict_frames: Arc::new(Mutex::new(Vec::new())),
            seen_raw_payloads: Arc::new(Mutex::new(Vec::new())),
            status_mode: Arc::new(Mutex::new(mode)),
            server_accepts_dict: Arc::new(Mutex::new(true)),
        }
    }
}

fn decompress_for_mock(body: &[u8], accept_dict: bool) -> Result<Vec<u8>, Box<Response>> {
    if body.starts_with(&FRAME_MAGIC) && !accept_dict {
        let mut r = (
            StatusCode::BAD_REQUEST,
            encode_error_response(&ServerError::InvalidCompression),
        )
            .into_response();
        r.headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static(MEDIA_TYPE_CBOR));
        return Err(Box::new(r));
    }
    decompress_zstd_bounded(body, MAX_ZSTD_COMPRESSED_BYTES, MAX_ZSTD_DECOMPRESSED_BYTES)
        .map_err(|_| Box::new(StatusCode::BAD_REQUEST.into_response()))
}

async fn mock_ingest(State(st): State<WireMockState>, headers: HeaderMap, body: Bytes) -> Response {
    if extract_api_session(&headers).is_err() {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let is_dict = body.starts_with(&FRAME_MAGIC);
    if let Ok(mut guard) = st.seen_ingest_dict_frames.lock() {
        guard.push(is_dict);
    }
    let accept_dict = st.server_accepts_dict.lock().map(|g| *g).unwrap_or(false);
    let raw = match decompress_for_mock(&body, accept_dict) {
        Ok(raw) => raw,
        Err(resp) => return *resp,
    };
    let Ok(events) = decode_ingest_request(&raw) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    if let Ok(mut guard) = st.seen_raw_payloads.lock() {
        for ev in &events {
            guard.push(ev.payload.clone());
        }
    }
    let outcome = IngestOutcome {
        accepted_ids: events.iter().map(|e| e.event_id).collect(),
        newly_inserted_count: events.len(),
        server_now_micros: 1_732_752_005_000_000,
    };
    let Ok(out) = encode_ingest_response(&outcome) else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let mut r = (StatusCode::OK, out).into_response();
    r.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(MEDIA_TYPE_CBOR));
    r
}

async fn mock_status(State(st): State<WireMockState>, headers: HeaderMap, body: Bytes) -> Response {
    if extract_api_session(&headers).is_err() {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let is_dict = body.starts_with(&FRAME_MAGIC);
    if let Ok(mut guard) = st.seen_status_dict_frames.lock() {
        guard.push(is_dict);
    }
    let accept_dict = st.server_accepts_dict.lock().map(|g| *g).unwrap_or(false);
    let raw = match decompress_for_mock(&body, accept_dict) {
        Ok(raw) => raw,
        Err(resp) => return *resp,
    };
    if decode_status_request(&raw).is_err() {
        return StatusCode::BAD_REQUEST.into_response();
    }

    let mode = st
        .status_mode
        .lock()
        .map(|g| g.clone())
        .unwrap_or(StatusDictMode::ServerDefault);

    let out = match mode {
        StatusDictMode::ServerDefault => {
            let reply = SyncStatusReply {
                horizon: DeviceHorizon {
                    device_head_hash: GENESIS_DEVICE_HEAD,
                    last_accepted_occurred_at: None,
                },
                statuses: Vec::new(),
                server_now_micros: 1_732_752_005_000_000,
            };
            encode_status_response(&reply).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
        }
        StatusDictMode::OmitSupportedDictIds => encode(&CborValue::Map(vec![
            ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
            ("device_head_hash", CborValue::Bytes(&GENESIS_DEVICE_HEAD)),
            ("statuses", CborValue::MapList(Vec::new())),
            ("server_now_micros", CborValue::Uint(1_732_752_005_000_000)),
        ]))
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR),
        StatusDictMode::CustomRawBytes(raw_dicts) => encode(&CborValue::Map(vec![
            ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
            ("device_head_hash", CborValue::Bytes(&GENESIS_DEVICE_HEAD)),
            ("statuses", CborValue::MapList(Vec::new())),
            ("server_now_micros", CborValue::Uint(1_732_752_005_000_000)),
            ("supported_dict_ids", CborValue::Bytes(&raw_dicts)),
        ]))
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR),
        StatusDictMode::WrongCborTypeUint => encode(&CborValue::Map(vec![
            ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
            ("device_head_hash", CborValue::Bytes(&GENESIS_DEVICE_HEAD)),
            ("statuses", CborValue::MapList(Vec::new())),
            ("server_now_micros", CborValue::Uint(1_732_752_005_000_000)),
            ("supported_dict_ids", CborValue::Uint(1)),
        ]))
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR),
    };
    let Ok(body_bytes) = out else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let mut r = (StatusCode::OK, body_bytes).into_response();
    r.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(MEDIA_TYPE_CBOR));
    r
}

async fn spawn_wire_server(
    dir: &TempDirGuard,
    st: WireMockState,
) -> Result<(SocketAddr, Vec<u8>, [u8; 32], oneshot::Sender<()>), Box<dyn std::error::Error>> {
    let cert = generate_localhost_cert()?;
    let cert_path = dir.0.join("srv.crt");
    let key_path = dir.0.join("srv.key");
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
    let app = Router::new()
        .route(ROUTE_SYNC_INGEST, post(mock_ingest))
        .route(ROUTE_SYNC_STATUS, post(mock_status))
        .with_state(st);
    let (tx_stop, rx_stop) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = serve_on_listener(listener, acceptor, app, async {
            let _ = rx_stop.await;
        })
        .await;
    });
    Ok((addr, cert.cert_pem, cert.spki_sha256, tx_stop))
}

fn build_client(
    addr: SocketAddr,
    ca_pem: Vec<u8>,
    spki_pin: [u8; 32],
    tenant_id: [u8; UUID_LEN],
    device_id: DeviceId,
) -> Result<JalurASyncClient, Box<dyn std::error::Error>> {
    let cfg = JalurASyncConfig {
        endpoint_url: format!("https://localhost:{}", addr.port()),
        spki_pins: SpkiPinSet::new(vec![spki_pin, [0x77; 32]])?,
        bearer_session_id: Zeroizing::new("11111111111111111111111111111111".to_owned()),
        ca_pem_path: None,
        ca_pem_bytes: Some(ca_pem),
    };
    Ok(JalurASyncClient::from_config(&cfg, &tenant_id, &device_id)?)
}

fn sample_stored_envelope(
    event_seed: u8,
    device_id: DeviceId,
) -> Result<(StoredOutboxEnvelope, Vec<u8>), Box<dyn std::error::Error>> {
    let event_id_bytes = [event_seed; UUID_LEN];
    let event_id = EventId::from_bytes(event_id_bytes);
    let device_prev_hash = [0x33; HASH_LEN];
    let payload_cbor = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(1)),
        ("type", CborValue::Text("sale")),
        (
            "body",
            CborValue::Map(vec![("actor_id", CborValue::Bytes(&[0x44; UUID_LEN]))]),
        ),
    ]))?;
    let sig_ed = [0x55; ED25519_SIG_LEN];
    let sig_ml = vec![0x66; MLDSA65_SIG_LEN];
    let sig_act = [0x77; ED25519_SIG_LEN];
    let envelope_cbor = encode(&CborValue::Map(vec![
        (KEY_EVENT_ID, CborValue::Bytes(&event_id_bytes)),
        (KEY_DEVICE_ID, CborValue::Bytes(device_id.as_bytes())),
        (KEY_DEVICE_PREV_HASH, CborValue::Bytes(&device_prev_hash)),
        (KEY_OCCURRED_AT, CborValue::Uint(1_732_752_000_000_000)),
        (KEY_PAYLOAD, CborValue::Bytes(&payload_cbor)),
        (KEY_SIG_ED25519, CborValue::Bytes(&sig_ed)),
        (KEY_SIG_MLDSA65, CborValue::Bytes(&sig_ml)),
        (KEY_SIG_ACTOR_ED25519, CborValue::Bytes(&sig_act)),
    ]))?;
    let stored = StoredOutboxEnvelope {
        event_id,
        outbox: OutboxEntry {
            event_id,
            status: OutboxStatus::Pending,
            retry_count: 0,
            reject_code: None,
            superseded_by: None,
        },
        occurred_at_micros: 1_732_752_000_000_000,
        envelope_cbor,
    };
    Ok((stored, payload_cbor))
}

fn pack_u32_le(ids: &[u32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(ids.len() * 4);
    for id in ids {
        out.extend_from_slice(&id.to_le_bytes());
    }
    out
}

#[tokio::test]
async fn client_negotiates_dict_v1_from_status_and_preserves_raw_payload() -> TestResult {
    let dir = TempDirGuard::new("k2b3_neg")?;
    let st = WireMockState::new(StatusDictMode::ServerDefault);
    let (addr, ca_pem, pin, tx_stop) = spawn_wire_server(&dir, st.clone()).await?;

    let tenant_id = [0x22; UUID_LEN];
    let device_id = DeviceId::from_bytes([0x33; UUID_LEN]);
    let client = build_client(addr, ca_pem, pin, tenant_id, device_id)?;
    assert_eq!(client.negotiated_dict_id(), None);

    let (env1, raw_payload_1) = sample_stored_envelope(0x10, device_id)?;
    let (env2, raw_payload_2) = sample_stored_envelope(0x11, device_id)?;

    client.post_ingest(&[env1]).await?;
    client.post_status(&[]).await?;
    assert_eq!(client.negotiated_dict_id(), Some(DICT_ID_V1));

    let cloned = client.clone();
    assert_eq!(cloned.negotiated_dict_id(), Some(DICT_ID_V1));
    cloned.post_ingest(&[env2]).await?;
    cloned.post_status(&[]).await?;

    let _ = tx_stop.send(());

    let ingests = st
        .seen_ingest_dict_frames
        .lock()
        .map_err(|_| "poison")?
        .clone();
    let statuses = st
        .seen_status_dict_frames
        .lock()
        .map_err(|_| "poison")?
        .clone();
    assert_eq!(ingests, vec![false, true]);
    assert_eq!(statuses, vec![false, true]);

    let payloads = st.seen_raw_payloads.lock().map_err(|_| "poison")?.clone();
    assert_eq!(payloads, vec![raw_payload_1, raw_payload_2]);
    Ok(())
}

#[tokio::test]
async fn client_falls_back_to_plain_zstd_on_old_server_unknown_dicts_or_rollback() -> TestResult {
    let dir_old = TempDirGuard::new("k2b3_old_srv")?;
    let st_old = WireMockState::new(StatusDictMode::OmitSupportedDictIds);
    if let Ok(mut g) = st_old.server_accepts_dict.lock() {
        *g = false;
    }
    let (addr_old, ca_old, pin_old, tx_stop_old) =
        spawn_wire_server(&dir_old, st_old.clone()).await?;
    let tenant_id = [0x22; UUID_LEN];
    let device_id = DeviceId::from_bytes([0x33; UUID_LEN]);
    let old_client = build_client(addr_old, ca_old, pin_old, tenant_id, device_id)?;

    let (env_old, _) = sample_stored_envelope(0x34, device_id)?;
    old_client.post_status(&[]).await?;
    assert_eq!(old_client.negotiated_dict_id(), None);
    old_client.post_ingest(&[env_old]).await?;

    if let Ok(mut g) = st_old.status_mode.lock() {
        *g = StatusDictMode::CustomRawBytes(pack_u32_le(&[99]));
    }
    let (env_future, _) = sample_stored_envelope(0x35, device_id)?;
    old_client.post_status(&[]).await?;
    assert_eq!(old_client.negotiated_dict_id(), None);
    old_client.post_ingest(&[env_future]).await?;
    let _ = tx_stop_old.send(());

    let old_ingests = st_old
        .seen_ingest_dict_frames
        .lock()
        .map_err(|_| "poison")?
        .clone();
    assert_eq!(old_ingests, vec![false, false]);

    // Mid-session server rollback: client negotiated dict 1, server stops accepting dict frames ->
    // client falls back once on 400 INVALID_COMPRESSION and stays on plain zstd.
    let dir_rb = TempDirGuard::new("k2b3_rollback")?;
    let st_rb = WireMockState::new(StatusDictMode::ServerDefault);
    let (addr_rb, ca_rb, pin_rb, tx_stop_rb) = spawn_wire_server(&dir_rb, st_rb.clone()).await?;
    let rb_client = build_client(addr_rb, ca_rb, pin_rb, tenant_id, device_id)?;
    rb_client.post_status(&[]).await?;
    assert_eq!(rb_client.negotiated_dict_id(), Some(DICT_ID_V1));

    if let Ok(mut g) = st_rb.status_mode.lock() {
        *g = StatusDictMode::OmitSupportedDictIds;
    }
    if let Ok(mut g) = st_rb.server_accepts_dict.lock() {
        *g = false;
    }
    let (env_rb, _) = sample_stored_envelope(0x36, device_id)?;
    rb_client.post_ingest(&[env_rb]).await?;
    assert_eq!(rb_client.negotiated_dict_id(), None);
    let _ = tx_stop_rb.send(());

    let rb_ingests = st_rb
        .seen_ingest_dict_frames
        .lock()
        .map_err(|_| "poison")?
        .clone();
    assert_eq!(rb_ingests, vec![true, false]);
    Ok(())
}

#[tokio::test]
async fn client_rejects_reserved_dict_zero_malformed_and_oversized_peer_list() -> TestResult {
    let dir = TempDirGuard::new("k2b3_reject")?;
    let st = WireMockState::new(StatusDictMode::CustomRawBytes(pack_u32_le(&[1, 0])));
    let (addr, ca_pem, pin, tx_stop) = spawn_wire_server(&dir, st.clone()).await?;

    let tenant_id = [0x22; UUID_LEN];
    let device_id = DeviceId::from_bytes([0x33; UUID_LEN]);
    let client = build_client(addr, ca_pem, pin, tenant_id, device_id)?;

    assert_eq!(
        client.post_status(&[]).await,
        Err(ClientEngineError::InvalidServerResponse)
    );
    assert_eq!(client.negotiated_dict_id(), None);

    if let Ok(mut g) = st.status_mode.lock() {
        *g = StatusDictMode::CustomRawBytes(vec![1, 0, 0]);
    }
    assert_eq!(
        client.post_status(&[]).await,
        Err(ClientEngineError::InvalidServerResponse)
    );

    let max_valid: Vec<u32> = (1..=u32::try_from(MAX_PEER_DICT_IDS)?).collect();
    if let Ok(mut g) = st.status_mode.lock() {
        *g = StatusDictMode::CustomRawBytes(pack_u32_le(&max_valid));
    }
    client.post_status(&[]).await?;
    assert_eq!(client.negotiated_dict_id(), Some(DICT_ID_V1));

    let too_many: Vec<u32> = (1..=u32::try_from(MAX_PEER_DICT_IDS + 1)?).collect();
    if let Ok(mut g) = st.status_mode.lock() {
        *g = StatusDictMode::CustomRawBytes(pack_u32_le(&too_many));
    }
    assert_eq!(
        client.post_status(&[]).await,
        Err(ClientEngineError::InvalidServerResponse)
    );
    assert_eq!(client.negotiated_dict_id(), Some(DICT_ID_V1));

    if let Ok(mut g) = st.status_mode.lock() {
        *g = StatusDictMode::WrongCborTypeUint;
    }
    assert_eq!(
        client.post_status(&[]).await,
        Err(ClientEngineError::InvalidServerResponse)
    );

    let (env, _) = sample_stored_envelope(0x41, device_id)?;
    client.post_ingest(&[env]).await?;
    let _ = tx_stop.send(());

    let ingests = st
        .seen_ingest_dict_frames
        .lock()
        .map_err(|_| "poison")?
        .clone();
    assert_eq!(ingests, vec![true]);
    Ok(())
}
