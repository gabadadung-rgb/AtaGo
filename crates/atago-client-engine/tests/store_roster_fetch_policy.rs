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

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use atago_client_engine::constants::MICROS_PER_DAY;
use atago_client_engine::{
    compute_leaf_spki_sha256_from_cert_pem, ActorCredentials, ClientEngineHandle,
    EngineRuntimeConfig, Intent, JalurASyncConfig, ProvisionVaultRequest, SpkiPinSet, TimeSource,
    UnlockVaultRequest,
};
use atago_core::actor_record::ActorStatus;
use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::clock_drift_check::CertValidityWindow;
use atago_core::constants::{GENESIS_DEVICE_HEAD, KDF_SECRET_LEN, MLDSA65_PUBKEY_LEN, UUID_LEN};
use atago_core::device_record::DeviceStatus;
use atago_core::error::DomainError;
use atago_core::ids::{ActorId, DeviceId, Hash32};
use atago_core::ports::{DeviceSecretPort, DeviceSecurityPort, EntropyPort};
use atago_core::signer::{SoftwareEd25519ActorSigner, SoftwareEd25519DeviceSigner};
use atago_core::vault_policy::{
    DeviceMemoryMib, DevicePasscodeStatus, ProtectionLevel, VaultPlatform,
};
use atago_server::http_transport::{
    extract_api_session, MEDIA_TYPE_CBOR, ROUTE_SYNC_INGEST, ROUTE_SYNC_ROSTER, ROUTE_SYNC_STATUS,
};
use atago_server::protocol::{DeviceHorizon, SyncStatusReply};
use atago_server::sync_ingest::IngestOutcome;
use atago_server::tls_server::{bind_jalur_a_listener, serve_on_listener, ServerTlsMode};
use atago_server::wire_cbor::{
    decode_ingest_request, decode_status_request, encode_ingest_response, encode_status_response,
};
use atago_server::zstd_codec::{
    decompress_zstd_bounded, MAX_ZSTD_COMPRESSED_BYTES, MAX_ZSTD_DECOMPRESSED_BYTES,
};
use atago_vault_sql::peer_roster::{
    RosterActorEntry, RosterDeviceEntry, RosterOwnerKey, RosterOwnerKeyStatus, StoreRiskTier,
    StoreRosterSnapshot, STORE_ROSTER_SCHEMA_V1,
};
use axum::body::Bytes;
use axum::extract::State;
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::Router;
use ed25519_dalek::{Signer, SigningKey};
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

#[derive(Clone)]
struct SharedClock(Arc<AtomicI64>);
impl TimeSource for SharedClock {
    fn now_monotonic_micros(&self) -> u64 {
        2_000_000
    }
    fn now_unix_micros(&self) -> i64 {
        self.0.load(Ordering::Relaxed)
    }
}

struct TestSecret([u8; KDF_SECRET_LEN]);
impl DeviceSecretPort for TestSecret {
    fn device_secret(&self) -> Result<Zeroizing<[u8; KDF_SECRET_LEN]>, DomainError> {
        Ok(Zeroizing::new(self.0))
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
struct PolicyMockState {
    roster_cbor: Arc<Mutex<Vec<u8>>>,
    roster_calls: Arc<AtomicUsize>,
    return_503: Arc<AtomicBool>,
    server_now_us: Arc<AtomicI64>,
}

async fn mock_ingest(
    State(st): State<PolicyMockState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if extract_api_session(&headers).is_err() {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let Ok(raw) = decompress_zstd_bounded(
        &body,
        MAX_ZSTD_COMPRESSED_BYTES,
        MAX_ZSTD_DECOMPRESSED_BYTES,
    ) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let Ok(events) = decode_ingest_request(&raw) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let outcome = IngestOutcome {
        accepted_ids: events.iter().map(|e| e.event_id).collect(),
        newly_inserted_count: events.len(),
        server_now_micros: st.server_now_us.load(Ordering::Relaxed),
    };
    let Ok(out) = encode_ingest_response(&outcome) else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let mut r = (StatusCode::OK, out).into_response();
    r.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(MEDIA_TYPE_CBOR));
    r
}

async fn mock_status(
    State(st): State<PolicyMockState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if extract_api_session(&headers).is_err() {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let Ok(raw) = decompress_zstd_bounded(
        &body,
        MAX_ZSTD_COMPRESSED_BYTES,
        MAX_ZSTD_DECOMPRESSED_BYTES,
    ) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    if decode_status_request(&raw).is_err() {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let reply = SyncStatusReply {
        horizon: DeviceHorizon {
            device_head_hash: GENESIS_DEVICE_HEAD,
            last_accepted_occurred_at: None,
        },
        statuses: Vec::new(),
        server_now_micros: st.server_now_us.load(Ordering::Relaxed),
    };
    let Ok(out) = encode_status_response(&reply) else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let mut r = (StatusCode::OK, out).into_response();
    r.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(MEDIA_TYPE_CBOR));
    r
}

async fn mock_roster(
    State(st): State<PolicyMockState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if extract_api_session(&headers).is_err() {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let Ok(raw) = decompress_zstd_bounded(
        &body,
        MAX_ZSTD_COMPRESSED_BYTES,
        MAX_ZSTD_DECOMPRESSED_BYTES,
    ) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let Ok(CborValue::Map(entries)) = decode_deterministic(&raw) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    if entries.as_slice() != [("schema", CborValue::Uint(1))] {
        return StatusCode::BAD_REQUEST.into_response();
    }
    st.roster_calls.fetch_add(1, Ordering::Relaxed);
    if st.return_503.load(Ordering::Relaxed) {
        let Ok(err_cbor) = encode(&CborValue::Map(vec![
            ("error_code", CborValue::Text("ROSTER_SIGNER_UNAVAILABLE")),
            (
                "message",
                CborValue::Text("Penandatangan roster belum tersedia."),
            ),
        ])) else {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        };
        let mut r = (StatusCode::SERVICE_UNAVAILABLE, err_cbor).into_response();
        r.headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static(MEDIA_TYPE_CBOR));
        return r;
    }
    let Ok(bytes) = st.roster_cbor.lock().map(|g| g.clone()) else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let mut r = (StatusCode::OK, bytes).into_response();
    r.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(MEDIA_TYPE_CBOR));
    r
}

fn signed_roster_cbor(
    tenant_id: [u8; UUID_LEN],
    device_id: DeviceId,
    seq: u64,
    issued_at_micros: i64,
    signing_key: &SigningKey,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut snap = StoreRosterSnapshot {
        schema: STORE_ROSTER_SCHEMA_V1,
        tenant_id,
        roster_seq: seq,
        issued_at_micros,
        store_tier: StoreRiskTier::Standard,
        owner_keys: vec![RosterOwnerKey {
            key_id: [0x91; 16],
            ed25519_pub: [0x92; 32],
            status: RosterOwnerKeyStatus::Active,
        }],
        devices: vec![RosterDeviceEntry {
            device_id,
            ed25519_pub: [0x51; 32],
            mldsa65_pub: [0x52; MLDSA65_PUBKEY_LEN],
            status: DeviceStatus::Active,
            server_device_head_hash: Hash32::from_bytes(GENESIS_DEVICE_HEAD),
        }],
        actors: vec![RosterActorEntry {
            actor_id: ActorId::from_bytes([0x41; 16]),
            ed25519_pub: [0x42; 32],
            status: ActorStatus::Active,
        }],
        certs: Vec::new(),
        revoked_cert_ids: BTreeSet::new(),
        server_roster_sig: None,
    };
    let preimage = snap.signature_preimage()?;
    snap.server_roster_sig = Some(signing_key.sign(&preimage).to_bytes());
    Ok(snap.to_wire_cbor()?)
}

async fn spawn_policy_server(
    dir: &TempDirGuard,
    st: PolicyMockState,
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
        .route(ROUTE_SYNC_ROSTER, post(mock_roster))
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

struct EngineEndpointSpec {
    addr: SocketAddr,
    ca_pem: Vec<u8>,
    spki_pin: [u8; 32],
    trusted_pub: Option<[u8; 32]>,
}

async fn spawn_unlocked_engine(
    dir: &TempDirGuard,
    device_id: DeviceId,
    tenant_id: [u8; 16],
    endpoint: EngineEndpointSpec,
    clock_us: Arc<AtomicI64>,
) -> Result<ClientEngineHandle, Box<dyn std::error::Error>> {
    let now_us = clock_us.load(Ordering::Relaxed);
    let mut cfg = EngineRuntimeConfig::new(
        "Warung Uji Kebijakan Roster",
        device_id,
        tenant_id,
        dir.0.join("pin.bin"),
        dir.0.join("dek.blob"),
        dir.0.join("vault.db"),
    )
    .with_jalur_a(JalurASyncConfig {
        endpoint_url: format!("https://127.0.0.1:{}", endpoint.addr.port()),
        spki_pins: SpkiPinSet::new(vec![endpoint.spki_pin, [0x99u8; 32]])?,
        bearer_session_id: Zeroizing::new("cccccccccccccccccccccccccccccccc".to_owned()),
        ca_pem_path: None,
        ca_pem_bytes: Some(endpoint.ca_pem),
    });
    if let Some(pk) = endpoint.trusted_pub {
        cfg = cfg.with_trusted_server_roster_pub(pk);
    }
    let handle = ClientEngineHandle::spawn(
        cfg,
        TestSecret([0x55; KDF_SECRET_LEN]),
        HwSecurity,
        SoftwareEd25519DeviceSigner::new(device_id, Zeroizing::new([0x66; 32])),
        DetEntropy(7),
        SharedClock(clock_us),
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
                    ActorId::from_bytes([0x41; 16]),
                    Zeroizing::new([0x72; 32]),
                ),
                cert_validity: cert_win,
            },
        }))
        .await?;
    Ok(handle)
}

#[tokio::test]
async fn roster_fetch_respects_24h_interval_and_refreshes_after_elapsed(
) -> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDirGuard::new("atago_roster_interval")?;
    let tenant_id = [0x14u8; 16];
    let device_id = DeviceId::from_bytes([0x25u8; 16]);
    let base_us = 1_800_000_000_000_000i64;
    let clock = Arc::new(AtomicI64::new(base_us));
    let sk = SigningKey::from_bytes(&[0x75u8; 32]);
    let pk = sk.verifying_key().to_bytes();
    let cbor_seq3 = signed_roster_cbor(tenant_id, device_id, 3, base_us, &sk)?;
    let calls = Arc::new(AtomicUsize::new(0));
    let state = PolicyMockState {
        roster_cbor: Arc::new(Mutex::new(cbor_seq3)),
        roster_calls: calls.clone(),
        return_503: Arc::new(AtomicBool::new(false)),
        server_now_us: clock.clone(),
    };
    let (addr, ca_pem, spki_pin, tx_stop) = spawn_policy_server(&dir, state.clone()).await?;
    let handle = spawn_unlocked_engine(
        &dir,
        device_id,
        tenant_id,
        EngineEndpointSpec {
            addr,
            ca_pem,
            spki_pin,
            trusted_pub: Some(pk),
        },
        clock.clone(),
    )
    .await?;

    let s1 = handle.dispatch(Intent::SyncNow).await?;
    assert_eq!(s1.roster_status.roster_seq, Some(3));
    assert_eq!(calls.load(Ordering::Relaxed), 1);

    clock.store(base_us + MICROS_PER_DAY - 1, Ordering::Relaxed);
    let s2 = handle.dispatch(Intent::SyncNow).await?;
    assert_eq!(s2.roster_status.roster_seq, Some(3));
    assert_eq!(calls.load(Ordering::Relaxed), 1);

    let later_us = base_us + MICROS_PER_DAY + 1_000_000;
    clock.store(later_us, Ordering::Relaxed);
    let cbor_seq5 = signed_roster_cbor(tenant_id, device_id, 5, later_us, &sk)?;
    if let Ok(mut guard) = state.roster_cbor.lock() {
        *guard = cbor_seq5;
    }
    let s3 = handle.dispatch(Intent::SyncNow).await?;
    assert_eq!(s3.roster_status.roster_seq, Some(5));
    assert_eq!(calls.load(Ordering::Relaxed), 2);

    let _ = tx_stop.send(());
    handle.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn roster_503_is_soft_unavailable_without_failing_sync_now(
) -> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDirGuard::new("atago_roster_503")?;
    let tenant_id = [0x15u8; 16];
    let device_id = DeviceId::from_bytes([0x26u8; 16]);
    let base_us = 1_800_000_000_000_000i64;
    let clock = Arc::new(AtomicI64::new(base_us));
    let sk = SigningKey::from_bytes(&[0x76u8; 32]);
    let pk = sk.verifying_key().to_bytes();
    let calls = Arc::new(AtomicUsize::new(0));
    let state = PolicyMockState {
        roster_cbor: Arc::new(Mutex::new(Vec::new())),
        roster_calls: calls.clone(),
        return_503: Arc::new(AtomicBool::new(true)),
        server_now_us: clock.clone(),
    };
    let (addr, ca_pem, spki_pin, tx_stop) = spawn_policy_server(&dir, state).await?;
    let handle = spawn_unlocked_engine(
        &dir,
        device_id,
        tenant_id,
        EngineEndpointSpec {
            addr,
            ca_pem,
            spki_pin,
            trusted_pub: Some(pk),
        },
        clock,
    )
    .await?;

    let st = handle.dispatch(Intent::SyncNow).await?;
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    assert!(!st.roster_status.loaded);
    assert!(st.last_sync_error.is_none());

    let _ = tx_stop.send(());
    handle.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn missing_trusted_roster_pub_skips_roster_fetch_fail_closed(
) -> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDirGuard::new("atago_roster_no_pub")?;
    let tenant_id = [0x16u8; 16];
    let device_id = DeviceId::from_bytes([0x27u8; 16]);
    let base_us = 1_800_000_000_000_000i64;
    let clock = Arc::new(AtomicI64::new(base_us));
    let calls = Arc::new(AtomicUsize::new(0));
    let state = PolicyMockState {
        roster_cbor: Arc::new(Mutex::new(Vec::new())),
        roster_calls: calls.clone(),
        return_503: Arc::new(AtomicBool::new(false)),
        server_now_us: clock.clone(),
    };
    let (addr, ca_pem, spki_pin, tx_stop) = spawn_policy_server(&dir, state).await?;
    let handle = spawn_unlocked_engine(
        &dir,
        device_id,
        tenant_id,
        EngineEndpointSpec {
            addr,
            ca_pem,
            spki_pin,
            trusted_pub: None,
        },
        clock,
    )
    .await?;

    let st = handle.dispatch(Intent::SyncNow).await?;
    assert_eq!(calls.load(Ordering::Relaxed), 0);
    assert!(!st.roster_status.loaded);
    assert!(st.last_sync_error.is_none());

    let _ = tx_stop.send(());
    handle.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn roster_rollback_seq_after_interval_keeps_higher_stored_seq(
) -> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDirGuard::new("atago_roster_rollback")?;
    let tenant_id = [0x17u8; 16];
    let device_id = DeviceId::from_bytes([0x28u8; 16]);
    let base_us = 1_800_000_000_000_000i64;
    let clock = Arc::new(AtomicI64::new(base_us));
    let sk = SigningKey::from_bytes(&[0x77u8; 32]);
    let pk = sk.verifying_key().to_bytes();
    let cbor_seq10 = signed_roster_cbor(tenant_id, device_id, 10, base_us, &sk)?;
    let calls = Arc::new(AtomicUsize::new(0));
    let state = PolicyMockState {
        roster_cbor: Arc::new(Mutex::new(cbor_seq10)),
        roster_calls: calls.clone(),
        return_503: Arc::new(AtomicBool::new(false)),
        server_now_us: clock.clone(),
    };
    let (addr, ca_pem, spki_pin, tx_stop) = spawn_policy_server(&dir, state.clone()).await?;
    let handle = spawn_unlocked_engine(
        &dir,
        device_id,
        tenant_id,
        EngineEndpointSpec {
            addr,
            ca_pem,
            spki_pin,
            trusted_pub: Some(pk),
        },
        clock.clone(),
    )
    .await?;

    let s1 = handle.dispatch(Intent::SyncNow).await?;
    assert_eq!(s1.roster_status.roster_seq, Some(10));

    let later_us = base_us + MICROS_PER_DAY + 1_000_000;
    clock.store(later_us, Ordering::Relaxed);
    let cbor_seq4 = signed_roster_cbor(tenant_id, device_id, 4, later_us, &sk)?;
    if let Ok(mut guard) = state.roster_cbor.lock() {
        *guard = cbor_seq4;
    }
    let s2 = handle.dispatch(Intent::SyncNow).await?;
    assert_eq!(calls.load(Ordering::Relaxed), 2);
    assert_eq!(s2.roster_status.roster_seq, Some(10));
    assert!(s2.last_sync_error.is_none());

    let _ = tx_stop.send(());
    handle.shutdown().await;
    Ok(())
}
