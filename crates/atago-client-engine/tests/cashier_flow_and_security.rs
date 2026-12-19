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

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use atago_client_engine::{
    compute_leaf_spki_sha256_from_cert_pem, ActorCredentials, ClientEngineError,
    ClientEngineHandle, EngineEvent, EngineRuntimeConfig, Intent, JalurASyncConfig,
    ProvisionVaultRequest, ReceiptKind, SessionLockReason, SpkiPinSet, StepUpApproverCredentials,
    TimeSource, UnlockVaultRequest, VaultUiStatus,
};
use atago_core::catalog_lww::LwwWatermark;
use atago_core::clock_drift_check::CertValidityWindow;
use atago_core::constants::{KDF_SECRET_LEN, UUID_LEN};
use atago_core::decision::RejectCode;
use atago_core::error::DomainError;
use atago_core::ids::{ActorId, DeviceId, ItemId};
use atago_core::ports::{DeviceSecretPort, DeviceSecurityPort, EntropyPort};
use atago_core::pos_m1::QTY_SCALE;
use atago_core::signer::{SoftwareEd25519ActorSigner, SoftwareEd25519DeviceSigner};
use atago_core::vault_policy::{
    DeviceMemoryMib, DevicePasscodeStatus, ProtectionLevel, VaultPlatform,
};
use atago_server::http_transport::{
    extract_api_session, MEDIA_TYPE_CBOR, ROUTE_SYNC_INGEST, ROUTE_SYNC_STATUS,
};
use atago_server::protocol::{
    DeviceHorizon, EventStatusEntry, InboxEventSubmission, ServerEventStatus, SyncStatusReply,
};
use atago_server::sync_ingest::IngestOutcome;
use atago_server::tls_server::{bind_jalur_a_listener, serve_on_listener, ServerTlsMode};
use atago_server::wire_cbor::{
    decode_ingest_request, decode_status_request, encode_error_response, encode_ingest_response,
    encode_status_response,
};
use atago_server::zstd_codec::{
    decompress_zstd_bounded, MAX_ZSTD_COMPRESSED_BYTES, MAX_ZSTD_DECOMPRESSED_BYTES,
};
use atago_vault_sql::projection::{CatalogCacheSnapshotItem, LwwCatalogSnapshotItem};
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
use openssl::ssl::{SslAcceptor, SslMethod, SslVerifyMode, SslVersion};
use openssl::x509::extension::{BasicConstraints, SubjectAlternativeName};
use openssl::x509::{X509Builder, X509NameBuilder};
use tokio::net::TcpListener;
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
struct ControlledTime {
    mono_us: Arc<AtomicU64>,
    unix_us: Arc<AtomicI64>,
}

impl ControlledTime {
    fn new(mono: u64, unix: i64) -> Self {
        Self {
            mono_us: Arc::new(AtomicU64::new(mono)),
            unix_us: Arc::new(AtomicI64::new(unix)),
        }
    }

    fn set_mono(&self, val: u64) {
        self.mono_us.store(val, Ordering::SeqCst);
    }

    fn advance_both(&self, delta_us: u64) {
        self.mono_us.fetch_add(delta_us, Ordering::SeqCst);
        let delta_i64 = i64::try_from(delta_us).unwrap_or(0);
        self.unix_us.fetch_add(delta_i64, Ordering::SeqCst);
    }
}

impl TimeSource for ControlledTime {
    fn now_monotonic_micros(&self) -> u64 {
        self.mono_us.load(Ordering::SeqCst)
    }

    fn now_unix_micros(&self) -> i64 {
        self.unix_us.load(Ordering::SeqCst)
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
            self.0 = self.0.wrapping_add(17);
            *slot = self.0;
        }
        Ok(())
    }
}

#[derive(Default)]
struct MockLedger {
    events: BTreeMap<[u8; UUID_LEN], InboxEventSubmission>,
    rejected_ids: BTreeMap<[u8; UUID_LEN], RejectCode>,
    sticky_missing_ids: BTreeSet<[u8; UUID_LEN]>,
    accepted_head: [u8; 32],
    last_accepted_occurred_at: Option<i64>,
}

#[derive(Clone)]
struct MockServerState {
    expected_session_id: [u8; UUID_LEN],
    expected_tenant_id: [u8; UUID_LEN],
    expected_device_id: [u8; UUID_LEN],
    http_hits: Arc<AtomicUsize>,
    ledger: Arc<Mutex<MockLedger>>,
    server_now_us: Arc<AtomicI64>,
}

fn cbor_resp(status: StatusCode, body: Vec<u8>) -> Response {
    let mut r = (status, body).into_response();
    r.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(MEDIA_TYPE_CBOR));
    r
}

async fn mock_ingest(
    State(st): State<MockServerState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    st.http_hits.fetch_add(1, Ordering::SeqCst);
    let session = match extract_api_session(&headers) {
        Ok(s) => s,
        Err(e) => return cbor_resp(e.status_code(), encode_error_response(&e)),
    };
    if session.session_id != st.expected_session_id
        || session.tenant_id != st.expected_tenant_id
        || session.device_id != st.expected_device_id
    {
        return cbor_resp(StatusCode::UNAUTHORIZED, Vec::new());
    }
    let raw = match decompress_zstd_bounded(
        &body,
        MAX_ZSTD_COMPRESSED_BYTES,
        MAX_ZSTD_DECOMPRESSED_BYTES,
    ) {
        Ok(b) => b,
        Err(e) => return cbor_resp(e.status_code(), encode_error_response(&e)),
    };
    let events = match decode_ingest_request(&raw) {
        Ok(ev) => ev,
        Err(e) => return cbor_resp(e.status_code(), encode_error_response(&e)),
    };
    let mut accepted_ids = Vec::with_capacity(events.len());
    let mut newly = 0usize;
    if let Ok(mut guard) = st.ledger.lock() {
        for ev in events {
            accepted_ids.push(ev.event_id);
            if !guard.sticky_missing_ids.contains(&ev.event_id)
                && !guard.rejected_ids.contains_key(&ev.event_id)
                && !guard.events.contains_key(&ev.event_id)
            {
                newly = newly.saturating_add(1);
                if ev.device_prev_hash == guard.accepted_head {
                    let pre = atago_core::preimage::device_preimage(
                        &DeviceId::from_bytes(ev.device_id),
                        &atago_core::ids::EventId::from_bytes(ev.event_id),
                        &atago_core::ids::Hash32::from_bytes(guard.accepted_head),
                        ev.occurred_at_us,
                        &ev.payload,
                    );
                    if let Ok(next_head) = atago_core::device_head::next_device_head(&pre) {
                        guard.accepted_head = *next_head.as_bytes();
                        guard.last_accepted_occurred_at = Some(ev.occurred_at_us);
                    }
                }
                guard.events.insert(ev.event_id, ev);
            }
        }
    }
    let outcome = IngestOutcome {
        accepted_ids,
        newly_inserted_count: newly,
        server_now_micros: st.server_now_us.load(Ordering::SeqCst),
    };
    match encode_ingest_response(&outcome) {
        Ok(encoded) => cbor_resp(StatusCode::OK, encoded),
        Err(e) => cbor_resp(e.status_code(), encode_error_response(&e)),
    }
}

async fn mock_status(
    State(st): State<MockServerState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    st.http_hits.fetch_add(1, Ordering::SeqCst);
    if extract_api_session(&headers).is_err() {
        return cbor_resp(StatusCode::UNAUTHORIZED, Vec::new());
    }
    let raw = match decompress_zstd_bounded(
        &body,
        MAX_ZSTD_COMPRESSED_BYTES,
        MAX_ZSTD_DECOMPRESSED_BYTES,
    ) {
        Ok(b) => b,
        Err(e) => return cbor_resp(e.status_code(), encode_error_response(&e)),
    };
    let ids = match decode_status_request(&raw) {
        Ok(ids) => ids,
        Err(e) => return cbor_resp(e.status_code(), encode_error_response(&e)),
    };
    let reply = {
        let Ok(guard) = st.ledger.lock() else {
            return cbor_resp(StatusCode::INTERNAL_SERVER_ERROR, Vec::new());
        };
        let mut statuses = Vec::with_capacity(ids.len());
        for id in ids {
            let status = if let Some(code) = guard.rejected_ids.get(&id) {
                ServerEventStatus::Rejected(*code)
            } else if guard.sticky_missing_ids.contains(&id) || !guard.events.contains_key(&id) {
                ServerEventStatus::Missing
            } else {
                ServerEventStatus::Acked
            };
            statuses.push(EventStatusEntry {
                event_id: id,
                status,
            });
        }
        SyncStatusReply {
            horizon: DeviceHorizon {
                device_head_hash: guard.accepted_head,
                last_accepted_occurred_at: guard.last_accepted_occurred_at,
            },
            statuses,
            server_now_micros: st.server_now_us.load(Ordering::SeqCst),
        }
    };
    match encode_status_response(&reply) {
        Ok(encoded) => cbor_resp(StatusCode::OK, encoded),
        Err(e) => cbor_resp(e.status_code(), encode_error_response(&e)),
    }
}

struct GeneratedCert {
    cert_pem: Vec<u8>,
    key_pem: Vec<u8>,
    spki_sha256: [u8; 32],
}

fn generate_self_signed_tls_cert() -> Result<GeneratedCert, Box<dyn std::error::Error>> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
    let ec = EcKey::generate(&group)?;
    let pkey = PKey::from_ec_key(ec)?;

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
    x509.append_extension(BasicConstraints::new().ca().build()?)?;
    let san = SubjectAlternativeName::new()
        .dns("localhost")
        .ip("127.0.0.1")
        .build(&x509.x509v3_context(None, None))?;
    x509.append_extension(san)?;
    x509.sign(&pkey, MessageDigest::sha256())?;

    let cert = x509.build();
    let cert_pem = cert.to_pem()?;
    let key_pem = pkey.private_key_to_pem_pkcs8()?;
    let spki_sha256 = compute_leaf_spki_sha256_from_cert_pem(&cert_pem)?;
    Ok(GeneratedCert {
        cert_pem,
        key_pem,
        spki_sha256,
    })
}

fn base_config(
    dir: &TempDirGuard,
    device_id: DeviceId,
    tenant_id: [u8; 16],
    jalur_a: Option<JalurASyncConfig>,
) -> EngineRuntimeConfig {
    let mut cfg = EngineRuntimeConfig::new(
        "Warung Maju Jaya",
        device_id,
        tenant_id,
        dir.0.join("pin_state.bin"),
        dir.0.join("vault_dek.blob"),
        dir.0.join("pos.sqlite"),
    );
    cfg.worker_tick_millis = 10;
    cfg.jalur_a = jalur_a;
    cfg
}

fn unlock_req(
    pin: &[u8],
    actor_id: ActorId,
    seed: [u8; 32],
    cert: CertValidityWindow,
) -> UnlockVaultRequest {
    UnlockVaultRequest {
        pin: Zeroizing::new(pin.to_vec()),
        actor: ActorCredentials {
            signer: SoftwareEd25519ActorSigner::new(actor_id, Zeroizing::new(seed)),
            cert_validity: cert,
        },
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn full_cashier_flow_sync_recovery_and_idle_lock() -> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDirGuard::new("atago_engine_e2e")?;
    let tls_dir = TempDirGuard::new("atago_engine_tls")?;
    let cert = generate_self_signed_tls_cert()?;
    let backup_pin = [0x9au8; 32];
    let pins = SpkiPinSet::new(vec![cert.spki_sha256, backup_pin])?;

    let cert_path = tls_dir.0.join("server.crt");
    let key_path = tls_dir.0.join("server.key");
    std::fs::write(&cert_path, &cert.cert_pem)?;
    std::fs::write(&key_path, &cert.key_pem)?;

    let device_id = DeviceId::from_bytes([0x10u8; 16]);
    let tenant_id = [0x20u8; 16];
    let session_id = [0x30u8; 16];
    let cashier_id = ActorId::from_bytes([0x40u8; 16]);
    let supervisor_id = ActorId::from_bytes([0x50u8; 16]);
    let http_hits = Arc::new(AtomicUsize::new(0));
    let ledger = Arc::new(Mutex::new(MockLedger::default()));

    let server_state = MockServerState {
        expected_session_id: session_id,
        expected_tenant_id: tenant_id,
        expected_device_id: *device_id.as_bytes(),
        http_hits: Arc::clone(&http_hits),
        ledger: Arc::clone(&ledger),
        server_now_us: Arc::new(AtomicI64::new(50_000_000)),
    };
    let app = Router::new()
        .route(ROUTE_SYNC_INGEST, post(mock_ingest))
        .route(ROUTE_SYNC_STATUS, post(mock_status))
        .with_state(server_state);

    let (listener, acceptor) = bind_jalur_a_listener(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        &ServerTlsMode::Tls {
            cert_path,
            key_path,
        },
    )
    .await?;
    let port = listener.local_addr()?.port();
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let srv_task = tokio::spawn(async move {
        let _ = serve_on_listener(listener, acceptor, app, async {
            let _ = shutdown_rx.await;
        })
        .await;
    });

    let time = ControlledTime::new(10_000_000, 20_000_000);
    let cert_window = CertValidityWindow::new(1_000_000, 1_000_000_000)?;
    let cfg = base_config(
        &dir,
        device_id,
        tenant_id,
        Some(JalurASyncConfig {
            endpoint_url: format!("https://127.0.0.1:{port}"),
            spki_pins: pins,
            bearer_session_id: Zeroizing::new("30303030303030303030303030303030".to_owned()),
            ca_pem_path: None,
            ca_pem_bytes: Some(cert.cert_pem),
        }),
    );

    let handle = ClientEngineHandle::spawn(
        cfg,
        TestSecret([0x77u8; KDF_SECRET_LEN]),
        HwSecurity,
        SoftwareEd25519DeviceSigner::new(device_id, Zeroizing::new([0x88u8; 32])),
        DetEntropy(5),
        time.clone(),
    )?;
    let mut events_rx = handle.subscribe();

    assert_eq!(
        handle.current_state().vault_status,
        VaultUiStatus::NotProvisioned
    );

    let st = handle
        .dispatch(Intent::ProvisionVault(ProvisionVaultRequest {
            pin: Zeroizing::new(b"654321".to_vec()),
        }))
        .await?;
    assert_eq!(st.vault_status, VaultUiStatus::Locked);

    let start = Instant::now();
    let unlock_fut = handle.dispatch(Intent::UnlockVault(unlock_req(
        b"654321",
        cashier_id,
        [0x61u8; 32],
        cert_window,
    )));
    tokio::task::yield_now().await;
    assert!(start.elapsed() < Duration::from_secs(2));
    let st = unlock_fut.await?;
    assert_eq!(st.vault_status, VaultUiStatus::Unlocked);
    assert_eq!(st.protection_level, Some(ProtectionLevel::Hardware));
    assert!(st.protection_label.is_none());

    let item_id = ItemId::from_bytes([0xaa; 16]);
    let st = handle
        .dispatch(Intent::LoadCatalogSnapshot {
            snapshot: vec![LwwCatalogSnapshotItem {
                item: CatalogCacheSnapshotItem {
                    item_id,
                    sku: Some("BERAS-5KG".to_owned()),
                    item_name: Some("Beras Pandan 5kg".to_owned()),
                    selling_price_minor: Some(75_000),
                    stock_qty_scaled: i64::try_from(QTY_SCALE * 10)?,
                    is_active: true,
                },
                sku_wm: LwwWatermark::default(),
                item_name_wm: LwwWatermark::default(),
                price_wm: LwwWatermark::default(),
                is_active_wm: LwwWatermark::default(),
            }],
            quarantined_ids: BTreeSet::new(),
        })
        .await?;
    assert_eq!(st.catalog.len(), 1);
    assert_eq!(
        st.catalog.first().map(|c| c.selling_price_minor),
        Some(75_000)
    );

    time.advance_both(1_000_000);
    let st = handle
        .dispatch(Intent::AddCartItem {
            item_id,
            qty_scaled: QTY_SCALE * 2,
        })
        .await?;
    assert_eq!(st.cart.total_minor, 150_000);
    assert_eq!(
        st.catalog.first().map(|c| c.available_stock_scaled),
        Some(i64::try_from(QTY_SCALE * 8)?)
    );

    time.advance_both(1_000_000);
    let st = handle
        .dispatch(Intent::CheckoutSale {
            cash_received_minor: Some(200_000),
        })
        .await?;
    assert!(st.cart.lines.is_empty());
    let sale_receipt = st.last_receipt.clone().ok_or("missing sale receipt")?;
    assert_eq!(sale_receipt.kind, ReceiptKind::Sale);
    assert_eq!(sale_receipt.total_minor, 150_000);
    assert_eq!(sale_receipt.change_minor, Some(50_000));
    assert!(sale_receipt.escpos_text.contains("Rp150.000"));
    assert!(sale_receipt.escpos_text.contains("KEMBALI"));
    let sale_event_id = sale_receipt.receipt_id;

    time.advance_both(1_000_000);
    let st = handle
        .dispatch(Intent::VoidSale {
            parent_event_id: sale_event_id,
            approver: StepUpApproverCredentials {
                signer: SoftwareEd25519ActorSigner::new(
                    supervisor_id,
                    Zeroizing::new([0x62u8; 32]),
                ),
            },
        })
        .await?;
    let void_receipt = st.last_receipt.clone().ok_or("missing void receipt")?;
    assert_eq!(void_receipt.kind, ReceiptKind::SaleReversal);
    assert_eq!(void_receipt.reversal_of, Some(sale_event_id));
    assert_eq!(
        st.catalog.first().map(|c| c.stock_qty_scaled),
        Some(i64::try_from(QTY_SCALE * 10)?)
    );

    time.advance_both(305_000_000);
    let mut got_idle_lock = false;
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if let Ok(Ok(EngineEvent::SessionLocked { reason, state })) =
            tokio::time::timeout(Duration::from_millis(50), events_rx.recv()).await
        {
            if reason == SessionLockReason::IdleTimeout {
                assert_eq!(state.vault_status, VaultUiStatus::Locked);
                assert!(state.active_actor_id.is_none());
                assert!(state.catalog.is_empty());
                got_idle_lock = true;
                break;
            }
        }
    }
    assert!(
        got_idle_lock,
        "must emit SessionLocked on 5-min idle expiry"
    );

    let locked_err = handle
        .dispatch(Intent::AddCartItem {
            item_id,
            qty_scaled: QTY_SCALE,
        })
        .await;
    assert!(matches!(locked_err, Err(ClientEngineError::VaultLocked)));

    let st = handle
        .dispatch(Intent::UnlockVault(unlock_req(
            b"654321",
            cashier_id,
            [0x61u8; 32],
            cert_window,
        )))
        .await?;
    assert_eq!(st.vault_status, VaultUiStatus::Unlocked);
    assert_eq!(st.outbox.pending_count, 2);

    let st = handle.dispatch(Intent::SyncNow).await?;
    assert_eq!(st.outbox.acked_count, 2);
    assert_eq!(st.outbox.pending_count, 0);
    assert!(http_hits.load(Ordering::SeqCst) >= 2);

    time.advance_both(1_000_000);
    let _ = handle
        .dispatch(Intent::AddCartItem {
            item_id,
            qty_scaled: QTY_SCALE,
        })
        .await?;
    let st1 = handle
        .dispatch(Intent::CheckoutSale {
            cash_received_minor: Some(80_000),
        })
        .await?;
    let rejected_id = st1
        .last_receipt
        .as_ref()
        .ok_or("missing sale 2")?
        .receipt_id;

    time.advance_both(1_000_000);
    let _ = handle
        .dispatch(Intent::AddCartItem {
            item_id,
            qty_scaled: QTY_SCALE,
        })
        .await?;
    let st2 = handle
        .dispatch(Intent::CheckoutSale {
            cash_received_minor: Some(80_000),
        })
        .await?;
    let downstream_id = st2
        .last_receipt
        .as_ref()
        .ok_or("missing sale 3")?
        .receipt_id;

    if let Ok(mut g) = ledger.lock() {
        g.rejected_ids
            .insert(*rejected_id.as_bytes(), RejectCode::Malformed);
        g.sticky_missing_ids.insert(*downstream_id.as_bytes());
    }
    let st_rec = handle.dispatch(Intent::SyncNow).await?;
    assert!(st_rec.outbox.chain_blocked);
    assert_eq!(st_rec.outbox.rejected_count, 1);
    assert_eq!(st_rec.outbox.needs_recovery_count, 1);

    let _ = handle
        .dispatch(Intent::AddCartItem {
            item_id,
            qty_scaled: QTY_SCALE,
        })
        .await?;
    let checkout_blocked = handle
        .dispatch(Intent::CheckoutSale {
            cash_received_minor: Some(80_000),
        })
        .await;
    assert!(matches!(
        checkout_blocked,
        Err(ClientEngineError::ChainRecoveryBlocking)
    ));
    let _ = handle.dispatch(Intent::ClearCart).await?;

    time.advance_both(1_000_000);
    let st_resigned = handle
        .dispatch(Intent::ResignRecoveryEvent {
            original_event_id: downstream_id,
            approver: None,
        })
        .await?;
    assert!(!st_resigned.outbox.chain_blocked);
    assert_eq!(st_resigned.outbox.superseded_count, 1);
    assert_eq!(st_resigned.outbox.pending_count, 1);

    let st_final_sync = handle.dispatch(Intent::SyncNow).await?;
    assert_eq!(st_final_sync.outbox.pending_count, 0);
    assert_eq!(st_final_sync.outbox.acked_count, 3);

    let _ = shutdown_tx.send(());
    let _ = srv_task.await;
    handle.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn negative_security_tests_spki_tls_locks_and_redaction(
) -> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(
        SpkiPinSet::new(vec![[0x11u8; 32]]),
        Err(ClientEngineError::InsufficientSpkiPins)
    );
    assert_eq!(
        SpkiPinSet::new(vec![[0x11u8; 32], [0x11u8; 32]]),
        Err(ClientEngineError::DuplicateOrZeroSpkiPin)
    );
    assert_eq!(
        SpkiPinSet::new(vec![[0u8; 32], [0x22u8; 32]]),
        Err(ClientEngineError::DuplicateOrZeroSpkiPin)
    );

    let dir = TempDirGuard::new("atago_engine_neg")?;
    let device_id = DeviceId::from_bytes([0x12u8; 16]);
    let tenant_id = [0x23u8; 16];
    let http_cfg = base_config(
        &dir,
        device_id,
        tenant_id,
        Some(JalurASyncConfig {
            endpoint_url: "http://127.0.0.1:8080".to_owned(),
            spki_pins: SpkiPinSet::new(vec![[0x11u8; 32], [0x22u8; 32]])?,
            bearer_session_id: Zeroizing::new("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned()),
            ca_pem_path: None,
            ca_pem_bytes: None,
        }),
    );
    let http_res = ClientEngineHandle::spawn(
        http_cfg,
        TestSecret([0x55u8; KDF_SECRET_LEN]),
        HwSecurity,
        SoftwareEd25519DeviceSigner::new(device_id, Zeroizing::new([0x66u8; 32])),
        DetEntropy(9),
        ControlledTime::new(100, 1_000_000),
    );
    assert!(matches!(
        http_res,
        Err(ClientEngineError::PlaintextHttpForbidden)
    ));

    let cert = generate_self_signed_tls_cert()?;
    let cert_path = dir.0.join("srv.crt");
    let key_path = dir.0.join("srv.key");
    std::fs::write(&cert_path, &cert.cert_pem)?;
    std::fs::write(&key_path, &cert.key_pem)?;

    let http_hits = Arc::new(AtomicUsize::new(0));
    let server_state = MockServerState {
        expected_session_id: [0xaa; 16],
        expected_tenant_id: tenant_id,
        expected_device_id: *device_id.as_bytes(),
        http_hits: Arc::clone(&http_hits),
        ledger: Arc::new(Mutex::new(MockLedger::default())),
        server_now_us: Arc::new(AtomicI64::new(10_000_000)),
    };
    let app = Router::new()
        .route(ROUTE_SYNC_INGEST, post(mock_ingest))
        .route(ROUTE_SYNC_STATUS, post(mock_status))
        .with_state(server_state);
    let (listener, acceptor) = bind_jalur_a_listener(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        &ServerTlsMode::Tls {
            cert_path: cert_path.clone(),
            key_path: key_path.clone(),
        },
    )
    .await?;
    let port = listener.local_addr()?.port();
    let (tx_stop, rx_stop) = oneshot::channel::<()>();
    let srv = tokio::spawn(async move {
        let _ = serve_on_listener(listener, acceptor, app, async {
            let _ = rx_stop.await;
        })
        .await;
    });

    let time = ControlledTime::new(1_000_000, 5_000_000);
    let cert_window = CertValidityWindow::new(1_000_000, 100_000_000)?;
    let mut mismatch_cfg = base_config(
        &dir,
        device_id,
        tenant_id,
        Some(JalurASyncConfig {
            endpoint_url: format!("https://127.0.0.1:{port}"),
            spki_pins: SpkiPinSet::new(vec![[0xddu8; 32], [0xeeu8; 32]])?,
            bearer_session_id: Zeroizing::new("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned()),
            ca_pem_path: None,
            ca_pem_bytes: Some(cert.cert_pem.clone()),
        }),
    );
    // Keep background tick from preempting Intent::RecordActivity on ClockRollback assertion.
    mismatch_cfg.worker_tick_millis = 60_000;
    let handle = ClientEngineHandle::spawn(
        mismatch_cfg,
        TestSecret([0x55u8; KDF_SECRET_LEN]),
        HwSecurity,
        SoftwareEd25519DeviceSigner::new(device_id, Zeroizing::new([0x66u8; 32])),
        DetEntropy(9),
        time.clone(),
    )?;

    let pin_str = b"987654";
    let unlock_intent = Intent::UnlockVault(unlock_req(
        pin_str,
        ActorId::from_bytes([0x41u8; 16]),
        [0x71u8; 32],
        cert_window,
    ));
    let debug_dump = format!("{unlock_intent:?}");
    assert!(!debug_dump.contains("987654"));

    let _ = handle
        .dispatch(Intent::ProvisionVault(ProvisionVaultRequest {
            pin: Zeroizing::new(pin_str.to_vec()),
        }))
        .await?;
    let _ = handle.dispatch(unlock_intent).await?;

    let sync_err = handle.dispatch(Intent::SyncNow).await;
    assert_eq!(sync_err, Err(ClientEngineError::SpkiPinMismatch));
    assert_eq!(http_hits.load(Ordering::SeqCst), 0);

    let _ = tx_stop.send(());
    let _ = srv.await;

    let mut rx = handle.subscribe();
    time.set_mono(500_000);
    let rollback_res = handle.dispatch(Intent::RecordActivity).await;
    assert!(matches!(
        rollback_res,
        Err(ClientEngineError::SessionLocked(
            SessionLockReason::ClockRollback
        ))
    ));

    let _ = handle
        .dispatch(Intent::UnlockVault(unlock_req(
            pin_str,
            ActorId::from_bytes([0x41u8; 16]),
            [0x71u8; 32],
            cert_window,
        )))
        .await?;
    let shifted = handle.dispatch(Intent::LockShiftChange).await?;
    assert_eq!(shifted.vault_status, VaultUiStatus::Locked);
    assert_eq!(shifted.lock_reason, Some(SessionLockReason::ShiftChange));

    let dir_tls12 = TempDirGuard::new("atago_tls12")?;
    let mut tls12_acc = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server())?;
    tls12_acc.set_min_proto_version(Some(SslVersion::TLS1_2))?;
    tls12_acc.set_max_proto_version(Some(SslVersion::TLS1_2))?;
    tls12_acc.set_verify(SslVerifyMode::NONE);
    tls12_acc.set_certificate_chain_file(&cert_path)?;
    tls12_acc.set_private_key_file(&key_path, openssl::ssl::SslFiletype::PEM)?;
    let acc12 = Arc::new(tls12_acc.build());
    let tcp12 = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
    let port12 = tcp12.local_addr()?.port();
    let tls12_task = tokio::spawn(async move {
        if let Ok((sock, _)) = tcp12.accept().await {
            if let Ok(ssl) = openssl::ssl::Ssl::new(acc12.context()) {
                if let Ok(mut s) = tokio_openssl::SslStream::new(ssl, sock) {
                    let _ = std::pin::Pin::new(&mut s).accept().await;
                }
            }
        }
    });
    let h12 = ClientEngineHandle::spawn(
        base_config(
            &dir_tls12,
            device_id,
            tenant_id,
            Some(JalurASyncConfig {
                endpoint_url: format!("https://127.0.0.1:{port12}"),
                spki_pins: SpkiPinSet::new(vec![cert.spki_sha256, [0x99u8; 32]])?,
                bearer_session_id: Zeroizing::new("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned()),
                ca_pem_path: None,
                ca_pem_bytes: Some(cert.cert_pem),
            }),
        ),
        TestSecret([0x55u8; KDF_SECRET_LEN]),
        HwSecurity,
        SoftwareEd25519DeviceSigner::new(device_id, Zeroizing::new([0x66u8; 32])),
        DetEntropy(9),
        ControlledTime::new(2_000_000, 10_000_000),
    )?;
    let _ = h12
        .dispatch(Intent::ProvisionVault(ProvisionVaultRequest {
            pin: Zeroizing::new(b"112233".to_vec()),
        }))
        .await?;
    let _ = h12
        .dispatch(Intent::UnlockVault(unlock_req(
            b"112233",
            ActorId::from_bytes([0x42u8; 16]),
            [0x72u8; 32],
            cert_window,
        )))
        .await?;
    let tls12_err = h12.dispatch(Intent::SyncNow).await;
    assert!(matches!(
        tls12_err,
        Err(ClientEngineError::TlsHandshakeFailed | ClientEngineError::TlsVersionRejected)
    ));
    let _ = tls12_task.await;
    h12.shutdown().await;

    for idx in 1u8..=4 {
        let wrong = handle
            .dispatch(Intent::UnlockVault(unlock_req(
                b"000000",
                ActorId::from_bytes([0x41u8; 16]),
                [0x71u8; 32],
                cert_window,
            )))
            .await;
        assert_eq!(
            wrong,
            Err(ClientEngineError::InvalidPin {
                remaining: 5u8.saturating_sub(idx)
            })
        );
    }
    let fifth = handle
        .dispatch(Intent::UnlockVault(unlock_req(
            b"000000",
            ActorId::from_bytes([0x41u8; 16]),
            [0x71u8; 32],
            cert_window,
        )))
        .await;
    assert_eq!(fifth, Err(ClientEngineError::PinWipeRequired));
    assert_eq!(
        handle.current_state().vault_status,
        VaultUiStatus::WipedLocked
    );

    let mut saw_wipe = false;
    while let Ok(evt) = rx.try_recv() {
        if let EngineEvent::SessionLocked {
            reason: SessionLockReason::PinWipe,
            ..
        } = evt
        {
            saw_wipe = true;
        }
    }
    assert!(saw_wipe);
    handle.shutdown().await;
    Ok(())
}
