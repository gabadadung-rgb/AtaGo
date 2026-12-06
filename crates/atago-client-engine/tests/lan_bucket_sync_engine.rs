//! Delta sync through the worker with real Ed25519 + ML-DSA-65 signed events (Fase 12A B4.7).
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
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use atago_client_engine::constants::{LAN_FRAME_SCHEMA_V1, LAN_PROTOCOL_VERSION};
use atago_client_engine::lan_certificate::{
    issue_lan_device_certificate, LanCertificateIssueInput, LanRosterVerifier, StaticRosterVerifier,
};
use atago_client_engine::lan_transport::{
    LanAddressMode, LanFrame, LanFrameKind, LanPeerAddress, LanPeerEndpoint, LanRuntimeConfig,
    LanSession, LanTlsMaterials, LanTransportConfig, OpenSslLanTransport, SoftwareEd25519LanTlsKey,
};
use atago_client_engine::{
    ActorCredentials, ClientEngineHandle, EngineRuntimeConfig, Intent, LanRuntime, LanRuntimeError,
    LanTransportPort, ProvisionVaultRequest, TimeSource, UnlockVaultRequest,
};
use atago_core::actor_record::ActorStatus;
use atago_core::catalog_lww::EVENT_TYPE_CATALOG_ITEM_UPSERT;
use atago_core::cbor::{encode, CborValue};
use atago_core::clock_drift_check::CertValidityWindow;
use atago_core::constants::{
    CAP_CERT_SCHEMA_VERSION, CAP_CERT_SIGNATURE_PREFIX, ED25519_SEED_LEN, GENESIS_DEVICE_HEAD,
    KDF_SECRET_LEN, KEY_ACTIONS, KEY_ACTOR_ID, KEY_NOT_AFTER, KEY_NOT_BEFORE, KEY_SCHEMA,
    KEY_TENANT_ID, MLDSA65_PUBKEY_LEN, UUID_LEN,
};
use atago_core::device_record::DeviceStatus;
use atago_core::error::DomainError;
use atago_core::ids::{ActorId, DeviceId, Hash32, ItemId};
use atago_core::ports::{DeviceSecretPort, DeviceSecurityPort, EntropyPort};
use atago_core::pos_m1::EVENT_TYPE_SALE;
use atago_core::signer::{SoftwareEd25519ActorSigner, SoftwareEd25519DeviceSigner};
use atago_core::vault_policy::{
    DeviceMemoryMib, DevicePasscodeStatus, ProtectionLevel, VaultPlatform,
};
use atago_vault_sql::peer_roster::{
    RosterActorEntry, RosterCertEntry, RosterDeviceEntry, RosterOwnerKey, RosterOwnerKeyStatus,
    StoreRiskTier, StoreRosterSnapshot, StoredStoreRoster, STORE_ROSTER_SCHEMA_V1,
};
use ed25519_dalek::{Signer, SigningKey};
use openssl::pkey::{Id, PKey};
use tokio::net::TcpListener;
use zeroize::Zeroizing;

const NOW_US: i64 = 1_800_000_000_000_000;
const MICROS_PER_MINUTE: i64 = 60_000_000;
const MICROS_PER_DAY: i64 = 86_400_000_000;
const LAN_RUNTIME_REPORT_TIMEOUT_SECS: u64 = 5;
const TENANT_ID: [u8; UUID_LEN] = [0x71; UUID_LEN];
const OTHER_TENANT_ID: [u8; UUID_LEN] = [0x72; UUID_LEN];
const DEVICE_A: [u8; UUID_LEN] = [0xA1; UUID_LEN];
const DEVICE_B: [u8; UUID_LEN] = [0xB2; UUID_LEN];
const DEVICE_A_SEED: [u8; ED25519_SEED_LEN] = [0x5A; ED25519_SEED_LEN];
const DEVICE_B_SEED: [u8; ED25519_SEED_LEN] = [0x5B; ED25519_SEED_LEN];
const SERVER_ROSTER_SEED: [u8; ED25519_SEED_LEN] = [0x71; ED25519_SEED_LEN];
const OWNER_SEED: [u8; ED25519_SEED_LEN] = [0x84; ED25519_SEED_LEN];
const ACTOR_A1: ([u8; UUID_LEN], [u8; ED25519_SEED_LEN]) = ([0xD1; UUID_LEN], [0xD2; 32]);
const ACTOR_A2: ([u8; UUID_LEN], [u8; ED25519_SEED_LEN]) = ([0xD3; UUID_LEN], [0xD4; 32]);
const ACTOR_B1: ([u8; UUID_LEN], [u8; ED25519_SEED_LEN]) = ([0xE1; UUID_LEN], [0xE2; 32]);
const ITEM_A1: [u8; UUID_LEN] = [0x91; UUID_LEN];
const ITEM_A2: [u8; UUID_LEN] = [0x92; UUID_LEN];
const ITEM_B1: [u8; UUID_LEN] = [0x93; UUID_LEN];

static TEMP_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new() -> Result<Self, Box<dyn std::error::Error>> {
        let id = TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "atago_lan_bucket_sync_engine_{}_{}",
            std::process::id(),
            id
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
struct FixedTime;

impl TimeSource for FixedTime {
    fn now_monotonic_micros(&self) -> u64 {
        2_000_000
    }
    fn now_unix_micros(&self) -> i64 {
        NOW_US + MICROS_PER_MINUTE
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

struct TestEntropy(u8);

impl EntropyPort for TestEntropy {
    fn fill(&mut self, bytes: &mut [u8]) -> Result<(), DomainError> {
        for byte in bytes {
            self.0 = self.0.wrapping_add(19);
            *byte = self.0;
        }
        Ok(())
    }
}

struct DeviceMaterial {
    device_id: DeviceId,
    seed: Zeroizing<[u8; ED25519_SEED_LEN]>,
    certificate_pem: Vec<u8>,
    ed25519_pub: [u8; 32],
}

fn device_material(
    device_bytes: [u8; UUID_LEN],
    seed_bytes: [u8; ED25519_SEED_LEN],
) -> Result<DeviceMaterial, Box<dyn std::error::Error>> {
    device_material_for_tenant(TENANT_ID, device_bytes, seed_bytes)
}

fn device_material_for_tenant(
    tenant_id: [u8; UUID_LEN],
    device_bytes: [u8; UUID_LEN],
    seed_bytes: [u8; ED25519_SEED_LEN],
) -> Result<DeviceMaterial, Box<dyn std::error::Error>> {
    let device_id = DeviceId::from_bytes(device_bytes);
    let seed = Zeroizing::new(seed_bytes);
    let key = PKey::private_key_from_raw_bytes(seed.as_slice(), Id::ED25519)?;
    let input = LanCertificateIssueInput {
        tenant_id,
        device_id,
        roster_seq: 1,
        store_tier: StoreRiskTier::Standard,
        not_before_us: NOW_US,
    };
    let (certificate_pem, identity) = issue_lan_device_certificate(&key, &input)?;
    Ok(DeviceMaterial {
        device_id,
        seed,
        certificate_pem,
        ed25519_pub: identity.ed25519_pub,
    })
}

fn tls_materials(material: &DeviceMaterial) -> LanTlsMaterials {
    LanTlsMaterials {
        certificate_pem: material.certificate_pem.clone(),
        device_key: Arc::new(SoftwareEd25519LanTlsKey::new(
            material.device_id,
            material.seed.clone(),
        )),
    }
}

fn spawn_engine(
    dir: &TempDirGuard,
    material: &DeviceMaterial,
    entropy_seed: u8,
    server_roster_pub: [u8; 32],
) -> Result<ClientEngineHandle, Box<dyn std::error::Error>> {
    spawn_engine_with_lan(
        dir,
        material,
        entropy_seed,
        server_roster_pub,
        LanRuntimeConfig::disabled(),
    )
}

fn spawn_engine_with_lan(
    dir: &TempDirGuard,
    material: &DeviceMaterial,
    entropy_seed: u8,
    server_roster_pub: [u8; 32],
    lan: LanRuntimeConfig,
) -> Result<ClientEngineHandle, Box<dyn std::error::Error>> {
    let mut config = EngineRuntimeConfig::new(
        "LAN bucket sync engine test",
        material.device_id,
        TENANT_ID,
        dir.0.join("pin.bin"),
        dir.0.join("dek.blob"),
        dir.0.join("vault.db"),
    )
    .with_trusted_server_roster_pub(server_roster_pub);
    config.lan = lan;
    Ok(ClientEngineHandle::spawn(
        config,
        TestSecret,
        HwSecurity,
        SoftwareEd25519DeviceSigner::new(material.device_id, material.seed.clone()),
        TestEntropy(entropy_seed),
        FixedTime,
    )?)
}

async fn provision(engine: &ClientEngineHandle) -> TestResult {
    engine
        .dispatch(Intent::ProvisionVault(ProvisionVaultRequest {
            pin: Zeroizing::new(b"123456".to_vec()),
        }))
        .await?;
    Ok(())
}

async fn unlock(
    engine: &ClientEngineHandle,
    actor: ([u8; UUID_LEN], [u8; ED25519_SEED_LEN]),
) -> TestResult {
    engine
        .dispatch(Intent::UnlockVault(UnlockVaultRequest {
            pin: Zeroizing::new(b"123456".to_vec()),
            actor: ActorCredentials {
                signer: SoftwareEd25519ActorSigner::new(
                    ActorId::from_bytes(actor.0),
                    Zeroizing::new(actor.1),
                ),
                cert_validity: CertValidityWindow::new(
                    NOW_US - MICROS_PER_MINUTE,
                    NOW_US + 30 * MICROS_PER_MINUTE,
                )?,
            },
        }))
        .await?;
    Ok(())
}

async fn upsert_item(engine: &ClientEngineHandle, item: [u8; UUID_LEN], sku: &str) -> TestResult {
    engine
        .dispatch(Intent::UpsertCatalogItem {
            item_id: ItemId::from_bytes(item),
            sku: Some(sku.to_owned()),
            item_name: Some(format!("Item {sku}")),
            selling_price_minor: Some(10_000),
            is_active: Some(true),
        })
        .await?;
    Ok(())
}

fn sign_cert(
    cert_id: [u8; 16],
    actor_id: [u8; 16],
    revoked: bool,
) -> Result<RosterCertEntry, DomainError> {
    let not_before =
        u64::try_from(NOW_US - MICROS_PER_DAY).map_err(|_| DomainError::InvalidTimestamp)?;
    let not_after =
        u64::try_from(NOW_US + 60 * MICROS_PER_DAY).map_err(|_| DomainError::InvalidTimestamp)?;
    let cert_cbor = encode(&CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(CAP_CERT_SCHEMA_VERSION)),
        (KEY_TENANT_ID, CborValue::Bytes(&TENANT_ID)),
        (KEY_ACTOR_ID, CborValue::Bytes(&actor_id)),
        (
            KEY_ACTIONS,
            CborValue::TextList(vec![EVENT_TYPE_CATALOG_ITEM_UPSERT, EVENT_TYPE_SALE]),
        ),
        (KEY_NOT_BEFORE, CborValue::Uint(not_before)),
        (KEY_NOT_AFTER, CborValue::Uint(not_after)),
    ]))?;
    let mut preimage = Vec::with_capacity(CAP_CERT_SIGNATURE_PREFIX.len() + cert_cbor.len());
    preimage.extend_from_slice(CAP_CERT_SIGNATURE_PREFIX);
    preimage.extend_from_slice(&cert_cbor);
    let sig = SigningKey::from_bytes(&OWNER_SEED)
        .sign(&preimage)
        .to_bytes();
    Ok(RosterCertEntry {
        cert_id,
        subject_actor_id: ActorId::from_bytes(actor_id),
        cert_cbor,
        owner_sig_ed25519: sig,
        revoked,
    })
}

fn actor_entry(actor: ([u8; UUID_LEN], [u8; ED25519_SEED_LEN])) -> RosterActorEntry {
    RosterActorEntry {
        actor_id: ActorId::from_bytes(actor.0),
        ed25519_pub: SigningKey::from_bytes(&actor.1).verifying_key().to_bytes(),
        status: ActorStatus::Active,
    }
}

fn build_roster(
    a: &DeviceMaterial,
    b: &DeviceMaterial,
    a_mldsa: [u8; MLDSA65_PUBKEY_LEN],
    b_mldsa: [u8; MLDSA65_PUBKEY_LEN],
    revoke_actor_a2: bool,
) -> Result<StoreRosterSnapshot, Box<dyn std::error::Error>> {
    let owner_pub = SigningKey::from_bytes(&OWNER_SEED)
        .verifying_key()
        .to_bytes();
    let device = |m: &DeviceMaterial, mldsa: [u8; MLDSA65_PUBKEY_LEN]| RosterDeviceEntry {
        device_id: m.device_id,
        ed25519_pub: m.ed25519_pub,
        mldsa65_pub: mldsa,
        status: DeviceStatus::Active,
        server_device_head_hash: Hash32::from_bytes(GENESIS_DEVICE_HEAD),
    };
    let mut snapshot = StoreRosterSnapshot {
        schema: STORE_ROSTER_SCHEMA_V1,
        tenant_id: TENANT_ID,
        roster_seq: 1,
        issued_at_micros: NOW_US,
        store_tier: StoreRiskTier::Standard,
        owner_keys: vec![RosterOwnerKey {
            key_id: [0x01; 16],
            ed25519_pub: owner_pub,
            status: RosterOwnerKeyStatus::Active,
        }],
        devices: vec![device(a, a_mldsa), device(b, b_mldsa)],
        actors: vec![
            actor_entry(ACTOR_A1),
            actor_entry(ACTOR_A2),
            actor_entry(ACTOR_B1),
        ],
        certs: vec![
            sign_cert([0xC1; 16], ACTOR_A1.0, false)?,
            sign_cert([0xC2; 16], ACTOR_A2.0, revoke_actor_a2)?,
            sign_cert([0xC3; 16], ACTOR_B1.0, false)?,
        ],
        revoked_cert_ids: BTreeSet::new(),
        server_roster_sig: None,
    };
    let preimage = snapshot.signature_preimage()?;
    snapshot.server_roster_sig = Some(
        SigningKey::from_bytes(&SERVER_ROSTER_SEED)
            .sign(&preimage)
            .to_bytes(),
    );
    Ok(snapshot)
}

fn roster_verifier(snapshot: StoreRosterSnapshot) -> Arc<StaticRosterVerifier> {
    Arc::new(StaticRosterVerifier::new(
        StoredStoreRoster {
            snapshot,
            received_at_micros: NOW_US,
        },
        NOW_US + MICROS_PER_MINUTE,
    ))
}

async fn reserve_loopback_port() -> Result<u16, std::io::Error> {
    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await?;
    let port = listener.local_addr()?.port();
    drop(listener);
    Ok(port)
}

async fn connect_pair(
    a: &DeviceMaterial,
    b: &DeviceMaterial,
    verifier_a: Arc<StaticRosterVerifier>,
    verifier_b: Arc<StaticRosterVerifier>,
) -> Result<(LanSession, LanSession), Box<dyn std::error::Error>> {
    let port = reserve_loopback_port().await?;
    let address = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    let listener = OpenSslLanTransport
        .listen(
            LanTransportConfig {
                listen_address: address,
                mode: LanAddressMode::TestLoopback,
            },
            tls_materials(a),
            verifier_a,
        )
        .await?;
    let server = listener.accept();
    let client = OpenSslLanTransport.connect(
        LanPeerAddress {
            host: address.ip(),
            port,
        },
        LanAddressMode::TestLoopback,
        tls_materials(b),
        verifier_b,
    );
    let (server_session, client_session) = tokio::join!(server, client);
    Ok((server_session?, client_session?))
}

fn hello_frame(session: &LanSession) -> LanFrame {
    LanFrame {
        schema: LAN_FRAME_SCHEMA_V1,
        protocol_version: LAN_PROTOCOL_VERSION,
        session_id: session.local_session_id(),
        sequence: 0,
        kind: LanFrameKind::LanHello,
        body_cbor: vec![0xA0],
    }
}

async fn exchange_hello(server: &mut LanSession, client: &mut LanSession) -> TestResult {
    client.send(hello_frame(client)).await?;
    server.receive().await?;
    server.send(hello_frame(server)).await?;
    client.receive().await?;
    Ok(())
}

struct Pair {
    _dir_a: TempDirGuard,
    _dir_b: TempDirGuard,
    engine_a: ClientEngineHandle,
    engine_b: ClientEngineHandle,
    session_a: LanSession,
    session_b: LanSession,
}

/// A creates item(s) (optionally a second one under actor 2), B optionally creates one;
/// rosters (identical on both sides) are loaded afterwards; sessions are roster-exchanged.
async fn setup(
    second_actor_on_a: bool,
    b_creates: bool,
    revoke_actor_a2: bool,
) -> Result<Pair, Box<dyn std::error::Error>> {
    let a = device_material(DEVICE_A, DEVICE_A_SEED)?;
    let b = device_material(DEVICE_B, DEVICE_B_SEED)?;
    let server_pub = SigningKey::from_bytes(&SERVER_ROSTER_SEED)
        .verifying_key()
        .to_bytes();
    let dir_a = TempDirGuard::new()?;
    let dir_b = TempDirGuard::new()?;
    let engine_a = spawn_engine(&dir_a, &a, 7, server_pub)?;
    let engine_b = spawn_engine(&dir_b, &b, 11, server_pub)?;
    provision(&engine_a).await?;
    provision(&engine_b).await?;
    unlock(&engine_a, ACTOR_A1).await?;
    unlock(&engine_b, ACTOR_B1).await?;

    let a_mldsa = engine_a.device_mldsa65_public_key().await?;
    let b_mldsa = engine_b.device_mldsa65_public_key().await?;
    assert_ne!(a_mldsa, b_mldsa, "devices must have distinct ML-DSA keys");

    upsert_item(&engine_a, ITEM_A1, "A1").await?;
    if second_actor_on_a {
        engine_a.dispatch(Intent::LockShiftChange).await?;
        unlock(&engine_a, ACTOR_A2).await?;
        upsert_item(&engine_a, ITEM_A2, "A2").await?;
    }
    if b_creates {
        upsert_item(&engine_b, ITEM_B1, "B1").await?;
    }

    let roster = build_roster(&a, &b, a_mldsa, b_mldsa, revoke_actor_a2)?;
    for engine in [&engine_a, &engine_b] {
        engine
            .dispatch(Intent::LoadStoreRoster {
                snapshot: roster.clone(),
                trusted_server_roster_pub: Some(server_pub),
            })
            .await?;
    }

    let (mut session_a, mut session_b) = connect_pair(
        &a,
        &b,
        roster_verifier(roster.clone()),
        roster_verifier(roster),
    )
    .await?;
    exchange_hello(&mut session_a, &mut session_b).await?;
    let (ra, rb) = tokio::join!(
        engine_a.exchange_lan_roster_snapshot(session_a),
        engine_b.exchange_lan_roster_snapshot(session_b)
    );
    Ok(Pair {
        _dir_a: dir_a,
        _dir_b: dir_b,
        engine_a,
        engine_b,
        session_a: ra?,
        session_b: rb?,
    })
}

fn has_item(engine: &ClientEngineHandle, item: [u8; UUID_LEN]) -> bool {
    let id = ItemId::from_bytes(item);
    engine
        .current_state()
        .catalog
        .iter()
        .any(|row| row.item_id == id)
}

#[tokio::test]
async fn real_signed_events_converge_both_ways_and_second_round_is_idle() -> TestResult {
    let pair = setup(false, true, false).await?;
    let ((sa, report_a), (sb, report_b)) = {
        let (ra, rb) = tokio::join!(
            pair.engine_a.sync_lan_buckets(pair.session_a),
            pair.engine_b.sync_lan_buckets(pair.session_b)
        );
        (ra?, rb?)
    };
    assert_eq!(
        (report_a.inserted, report_a.sent, report_a.rejected),
        (1, 1, 0)
    );
    assert_eq!(
        (report_b.inserted, report_b.sent, report_b.rejected),
        (1, 1, 0)
    );
    assert!(has_item(&pair.engine_a, ITEM_B1));
    assert!(has_item(&pair.engine_b, ITEM_A1));

    // Second round on the same sessions: buckets now equal, nothing moves.
    let (ra, rb) = tokio::join!(
        pair.engine_a.sync_lan_buckets(sa),
        pair.engine_b.sync_lan_buckets(sb)
    );
    let (_, again_a) = ra?;
    let (_, again_b) = rb?;
    assert_eq!((again_a.inserted, again_a.sent), (0, 0));
    assert_eq!((again_b.inserted, again_b.sent), (0, 0));
    pair.engine_a.shutdown().await;
    pair.engine_b.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn revoked_actor_certificate_rejects_only_that_event_with_coarse_error() -> TestResult {
    let pair = setup(true, false, true).await?;
    let (ra, rb) = tokio::join!(
        pair.engine_a.sync_lan_buckets(pair.session_a),
        pair.engine_b.sync_lan_buckets(pair.session_b)
    );
    let (_, report_a) = ra?;
    let (_, report_b) = rb?;
    // `sent` counts events the peer accepted; rejected ones are in `rejected_by_peer`.
    assert_eq!(report_a.sent, 1);
    assert_eq!(report_a.sent + report_a.rejected_by_peer, 2);
    assert_eq!(report_a.rejected_by_peer, 1);
    assert_eq!((report_b.inserted, report_b.rejected), (1, 1));
    assert!(
        has_item(&pair.engine_b, ITEM_A1),
        "valid event must still enter"
    );
    assert!(
        !has_item(&pair.engine_b, ITEM_A2),
        "revoked-actor event must not enter"
    );
    pair.engine_a.shutdown().await;
    pair.engine_b.shutdown().await;
    Ok(())
}

// ---- Butir 2: rejection reasons never reach the peer on the real wire (ADR-0144) ----

use atago_client_engine::lan_frames as wire;

struct Captured {
    summary_body: Vec<u8>,
    envelopes: Vec<Vec<u8>>,
}

/// Plays device B as a raw peer against a real engine A: asks for every bucket of A and
/// rejects every envelope, keeping the genuine signed bytes for the second phase.
async fn capture_from_engine_a(
    session: &mut LanSession,
) -> Result<Captured, Box<dyn std::error::Error>> {
    let empty = wire::encode_bucket_summary(&wire::LanBucketSummary { entries: vec![] })?;
    let frame = session
        .exchange_body(LanFrameKind::LanBucketSummary, empty)
        .await?;
    if frame.kind != LanFrameKind::LanBucketSummary {
        return Err("expected a summary frame from A".into());
    }
    let summary_body = frame.body_cbor.clone();
    let summary = wire::decode_bucket_summary(&frame.body_cbor)?;
    let mut bucket_ids: Vec<i64> = summary.entries.iter().map(|d| d.bucket_id).collect();
    bucket_ids.sort_unstable();
    bucket_ids.dedup();
    let request = wire::encode_bucket_request(&wire::LanBucketRequest { bucket_ids })?;
    let frame = session
        .exchange_body(LanFrameKind::LanBucketRequest, request)
        .await?;
    if frame.kind != LanFrameKind::LanBucketRequest {
        return Err("expected a request frame from A".into());
    }
    let mut envelopes = Vec::new();
    loop {
        let frame = session.receive().await?;
        if frame.kind != LanFrameKind::LanEnvelopeBatch {
            return Err("expected an envelope batch from A".into());
        }
        let batch = wire::decode_envelope_batch(&frame.body_cbor)?;
        let count = batch.envelopes.len();
        envelopes.extend(batch.envelopes);
        let ack = wire::LanAck {
            accepted: vec![],
            rejected_count: u32::try_from(count)?,
        };
        session
            .send_body(LanFrameKind::LanAck, wire::encode_ack(&ack)?)
            .await?;
        for _ in 0..count {
            let rejection = wire::LanError {
                code: wire::LanErrorCode::EnvelopeRejected,
                event_id: None,
            };
            session
                .send_body(LanFrameKind::LanError, wire::encode_error(&rejection)?)
                .await?;
        }
        if batch.is_final {
            break;
        }
    }
    Ok(Captured {
        summary_body,
        envelopes,
    })
}

/// Plays device A (lower id, serves first) as a raw peer against a real engine B and returns
/// the receipt frames B sends back.
async fn feed_engine_b(
    session: &mut LanSession,
    captured: &Captured,
) -> Result<(wire::LanAck, Vec<LanFrame>), Box<dyn std::error::Error>> {
    let frame = session
        .exchange_body(
            LanFrameKind::LanBucketSummary,
            captured.summary_body.clone(),
        )
        .await?;
    if frame.kind != LanFrameKind::LanBucketSummary {
        return Err("expected a summary frame from B".into());
    }
    let none = wire::encode_bucket_request(&wire::LanBucketRequest { bucket_ids: vec![] })?;
    let frame = session
        .exchange_body(LanFrameKind::LanBucketRequest, none)
        .await?;
    if frame.kind != LanFrameKind::LanBucketRequest {
        return Err("expected a request frame from B".into());
    }
    if wire::decode_bucket_request(&frame.body_cbor)?
        .bucket_ids
        .is_empty()
    {
        return Err("B must ask for the buckets of A".into());
    }
    let batch = wire::LanEnvelopeBatch {
        envelopes: captured.envelopes.clone(),
        is_final: true,
    };
    session
        .send_body(
            LanFrameKind::LanEnvelopeBatch,
            wire::encode_envelope_batch(&batch)?,
        )
        .await?;
    let ack_frame = session.receive().await?;
    if ack_frame.kind != LanFrameKind::LanAck {
        return Err("expected an ack frame from B".into());
    }
    let ack = wire::decode_ack(&ack_frame.body_cbor)?;
    let mut rejections = Vec::new();
    for _ in 0..ack.rejected_count {
        rejections.push(session.receive().await?);
    }
    Ok((ack, rejections))
}

fn assert_only_closed_error_bytes(body: &[u8]) -> TestResult {
    let decoded = atago_core::cbor::decode_deterministic(body)?;
    let CborValue::Map(entries) = decoded else {
        return Err("error frame is not a map".into());
    };
    for (key, value) in entries {
        assert!(
            ["schema", "code", "event_id"].contains(&key),
            "unexpected key {key}"
        );
        assert!(
            matches!(value, CborValue::Uint(_) | CborValue::Bytes(_)),
            "unexpected value kind for {key}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn ingest_rejection_on_real_wire_carries_only_the_coarse_code() -> TestResult {
    let pair = setup(true, false, true).await?;
    let mut raw_b = pair.session_b;

    // Phase 1: real engine A serves a raw peer that rejects everything.
    let (synced_a, captured) = tokio::join!(
        pair.engine_a.sync_lan_buckets(pair.session_a),
        capture_from_engine_a(&mut raw_b)
    );
    let (session_a_back, report_a) = synced_a?;
    let captured = captured?;
    assert_eq!(captured.envelopes.len(), 2, "A offers both signed events");
    assert_eq!((report_a.sent, report_a.rejected_by_peer), (0, 2));

    // Phase 2: the genuine bytes go to a real engine B; one actor certificate is revoked.
    let mut raw_a = session_a_back;
    let (synced_b, fed) = tokio::join!(
        pair.engine_b.sync_lan_buckets(raw_b),
        feed_engine_b(&mut raw_a, &captured)
    );
    let (_session_b, report_b) = synced_b?;
    let (ack, rejections) = fed?;
    assert_eq!((report_b.inserted, report_b.rejected), (1, 1));
    assert_eq!((ack.accepted.len(), ack.rejected_count), (1, 1));
    assert_eq!(rejections.len(), 1);
    for frame in &rejections {
        assert!(frame.kind == LanFrameKind::LanError);
        let error = wire::decode_error(&frame.body_cbor)?;
        assert!(error.code == wire::LanErrorCode::EnvelopeRejected);
        assert_only_closed_error_bytes(&frame.body_cbor)?;
    }
    assert!(has_item(&pair.engine_b, ITEM_A1));
    assert!(!has_item(&pair.engine_b, ITEM_A2));
    pair.engine_a.shutdown().await;
    pair.engine_b.shutdown().await;
    Ok(())
}

// ---- Butir 3: a real CheckoutSale travels through the LAN delta sync ----

fn stock_of(engine: &ClientEngineHandle, item: [u8; UUID_LEN]) -> Option<i64> {
    let id = ItemId::from_bytes(item);
    engine
        .current_state()
        .catalog
        .iter()
        .find(|row| row.item_id == id)
        .map(|row| row.stock_qty_scaled)
}

#[tokio::test]
async fn real_checkout_sale_converges_with_the_same_stock_on_the_peer() -> TestResult {
    let pair = setup(false, false, false).await?;
    let qty = i64::try_from(atago_core::pos_m1::QTY_SCALE)?;
    let stock_before = stock_of(&pair.engine_a, ITEM_A1).ok_or("item missing on A")?;
    pair.engine_a
        .dispatch(Intent::AddCartItem {
            item_id: ItemId::from_bytes(ITEM_A1),
            qty_scaled: atago_core::pos_m1::QTY_SCALE,
        })
        .await?;
    pair.engine_a
        .dispatch(Intent::CheckoutSale {
            cash_received_minor: Some(10_000),
        })
        .await?;
    let stock_a = stock_of(&pair.engine_a, ITEM_A1).ok_or("item missing on A after sale")?;
    assert_eq!(stock_a, stock_before - qty, "A sold exactly one unit");

    let (ra, rb) = tokio::join!(
        pair.engine_a.sync_lan_buckets(pair.session_a),
        pair.engine_b.sync_lan_buckets(pair.session_b)
    );
    let (_, report_a) = ra?;
    let (_, report_b) = rb?;
    assert_eq!(report_a.rejected_by_peer, 0, "sale must not be rejected");
    assert_eq!((report_b.inserted, report_b.rejected), (2, 0));
    assert_eq!(
        stock_of(&pair.engine_b, ITEM_A1),
        Some(stock_a),
        "B must show the same stock as A after the sale event arrived"
    );
    pair.engine_a.shutdown().await;
    pair.engine_b.shutdown().await;
    Ok(())
}

// ---- Butir 4: a flipped bit in a genuine envelope is rejected alone (SAD section 9 row 2) ----

#[tokio::test]
async fn tampered_envelope_is_rejected_alone_and_the_session_survives() -> TestResult {
    let pair = setup(true, false, false).await?;
    let mut raw_b = pair.session_b;
    let (synced_a, captured) = tokio::join!(
        pair.engine_a.sync_lan_buckets(pair.session_a),
        capture_from_engine_a(&mut raw_b)
    );
    let (session_a_back, _) = synced_a?;
    let captured = captured?;
    assert_eq!(captured.envelopes.len(), 2, "A offers both signed events");

    // Flip one bit of the LAST envelope so the first one (earlier in A's chain) stays valid.
    let mut tampered = captured.envelopes.clone();
    let last_envelope = tampered.last_mut().ok_or("no envelope captured")?;
    let last_byte = last_envelope.last_mut().ok_or("empty envelope")?;
    *last_byte ^= 0x01;
    let forged = Captured {
        summary_body: captured.summary_body.clone(),
        envelopes: tampered,
    };

    let mut raw_a = session_a_back;
    let (synced_b, fed) = tokio::join!(
        pair.engine_b.sync_lan_buckets(raw_b),
        feed_engine_b(&mut raw_a, &forged)
    );
    let (_session_b, report_b) = synced_b?;
    let (ack, rejections) = fed?;
    assert_eq!((report_b.inserted, report_b.rejected), (1, 1));
    assert_eq!((ack.accepted.len(), ack.rejected_count), (1, 1));
    for frame in &rejections {
        let error = wire::decode_error(&frame.body_cbor)?;
        assert!(error.code == wire::LanErrorCode::EnvelopeRejected);
        assert_only_closed_error_bytes(&frame.body_cbor)?;
    }
    assert!(
        has_item(&pair.engine_b, ITEM_A1),
        "untouched event must enter"
    );
    assert!(
        !has_item(&pair.engine_b, ITEM_A2),
        "tampered event must not enter"
    );
    pair.engine_a.shutdown().await;
    pair.engine_b.shutdown().await;
    Ok(())
}

// ---- B4.8a: locking the vault closes registered LAN sessions (ADR-0144 section 2.6) ----

#[tokio::test]
async fn shift_change_closes_registered_lan_sessions_and_unlock_does_not_reopen() -> TestResult {
    let pair = setup(false, false, false).await?;
    let mut session_a = pair.session_a;
    let registration = pair.engine_a.register_lan_session(&session_a);
    assert!(!registration.is_closed(), "a fresh session starts open");
    pair.engine_a.dispatch(Intent::LockShiftChange).await?;
    assert!(
        registration.is_closed(),
        "a shift change must close the registered session"
    );
    unlock(&pair.engine_a, ACTOR_A1).await?;
    assert!(
        registration.is_closed(),
        "unlocking must not reopen a closed session"
    );
    let sent = session_a
        .send_body(LanFrameKind::LanBucketRequest, vec![0xA0])
        .await;
    assert!(
        matches!(
            sent,
            Err(atago_client_engine::lan_transport::LanTransportError::SessionClosed)
        ),
        "a closed session must refuse frames"
    );
    pair.engine_a.shutdown().await;
    pair.engine_b.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn lan_runtime_dials_accepts_syncs_and_registers_sessions_for_shift_lock() -> TestResult {
    let material_a = device_material(DEVICE_A, DEVICE_A_SEED)?;
    let material_b = device_material(DEVICE_B, DEVICE_B_SEED)?;
    let server_pub = SigningKey::from_bytes(&SERVER_ROSTER_SEED)
        .verifying_key()
        .to_bytes();
    let dir_a = TempDirGuard::new()?;
    let dir_b = TempDirGuard::new()?;
    let port = reserve_loopback_port().await?;
    let peer_a_port = reserve_loopback_port().await?;
    let address = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    let peer_a = LanPeerEndpoint {
        device_id: material_a.device_id,
        address: LanPeerAddress {
            host: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port: peer_a_port,
        },
    };
    let peer_b = LanPeerEndpoint {
        device_id: material_b.device_id,
        address: LanPeerAddress {
            host: address.ip(),
            port,
        },
    };
    let mut config_a = EngineRuntimeConfig::new(
        "LAN runtime test A",
        material_a.device_id,
        TENANT_ID,
        dir_a.0.join("pin.bin"),
        dir_a.0.join("dek.blob"),
        dir_a.0.join("vault.db"),
    )
    .with_trusted_server_roster_pub(server_pub);
    config_a.lan = LanRuntimeConfig {
        listen_address: None,
        mode: LanAddressMode::TestLoopback,
        peers: vec![peer_b],
    };
    let mut config_b = EngineRuntimeConfig::new(
        "LAN runtime test B",
        material_b.device_id,
        TENANT_ID,
        dir_b.0.join("pin.bin"),
        dir_b.0.join("dek.blob"),
        dir_b.0.join("vault.db"),
    )
    .with_trusted_server_roster_pub(server_pub);
    config_b.lan = LanRuntimeConfig {
        listen_address: Some(address),
        mode: LanAddressMode::TestLoopback,
        peers: vec![peer_a],
    };
    let engine_a = ClientEngineHandle::spawn(
        config_a,
        TestSecret,
        HwSecurity,
        SoftwareEd25519DeviceSigner::new(material_a.device_id, material_a.seed.clone()),
        TestEntropy(7),
        FixedTime,
    )?;
    let engine_b = ClientEngineHandle::spawn(
        config_b,
        TestSecret,
        HwSecurity,
        SoftwareEd25519DeviceSigner::new(material_b.device_id, material_b.seed.clone()),
        TestEntropy(11),
        FixedTime,
    )?;
    provision(&engine_a).await?;
    provision(&engine_b).await?;
    unlock(&engine_a, ACTOR_A1).await?;
    unlock(&engine_b, ACTOR_B1).await?;
    let roster = build_roster(
        &material_a,
        &material_b,
        engine_a.device_mldsa65_public_key().await?,
        engine_b.device_mldsa65_public_key().await?,
        false,
    )?;
    for engine in [&engine_a, &engine_b] {
        engine
            .dispatch(Intent::LoadStoreRoster {
                snapshot: roster.clone(),
                trusted_server_roster_pub: Some(server_pub),
            })
            .await?;
    }

    let verifier_a: Arc<dyn LanRosterVerifier> = roster_verifier(roster.clone());
    let verifier_b = roster_verifier(roster);
    let transport: Arc<dyn LanTransportPort> = Arc::new(OpenSslLanTransport);
    let other_tenant_material =
        device_material_for_tenant(OTHER_TENANT_ID, DEVICE_A, DEVICE_A_SEED)?;
    let local_tls = tls_materials(&material_a);
    let wrong_key_tls = LanTlsMaterials {
        certificate_pem: material_a.certificate_pem.clone(),
        device_key: tls_materials(&material_b).device_key,
    };
    let wrong_device_certificate_tls = LanTlsMaterials {
        certificate_pem: material_b.certificate_pem.clone(),
        device_key: tls_materials(&material_a).device_key.clone(),
    };
    let wrong_tenant_certificate_tls = LanTlsMaterials {
        certificate_pem: other_tenant_material.certificate_pem,
        device_key: tls_materials(&material_a).device_key,
    };
    assert!(
        LanRuntime::start(
            LanRuntimeConfig::disabled(),
            material_a.device_id,
            local_tls.clone(),
            Arc::clone(&verifier_a),
            Arc::clone(&transport),
            engine_a.clone(),
        )
        .await
        .is_err_and(|error| error == LanRuntimeError::EngineIdentityMismatch),
        "runtime config must match the engine config"
    );
    assert!(
        LanRuntime::start(
            engine_a.lan_runtime_config().clone(),
            material_b.device_id,
            local_tls.clone(),
            Arc::clone(&verifier_a),
            Arc::clone(&transport),
            engine_a.clone(),
        )
        .await
        .is_err_and(|error| error == LanRuntimeError::EngineIdentityMismatch),
        "local device identity must match the engine"
    );
    for (tls, message) in [
        (wrong_key_tls, "TLS key device ID must match the engine"),
        (
            wrong_device_certificate_tls,
            "TLS certificate device ID must match the engine",
        ),
        (
            wrong_tenant_certificate_tls,
            "TLS certificate tenant ID must match the engine",
        ),
    ] {
        assert!(
            LanRuntime::start(
                engine_a.lan_runtime_config().clone(),
                engine_a.device_id(),
                tls,
                Arc::clone(&verifier_a),
                Arc::clone(&transport),
                engine_a.clone(),
            )
            .await
            .is_err_and(|error| error == LanRuntimeError::LocalTlsIdentityMismatch),
            "{message}"
        );
    }
    let runtime_a = LanRuntime::start_for_engine(
        local_tls,
        verifier_a,
        Arc::clone(&transport),
        engine_a.clone(),
    )
    .await?;
    let runtime_b = LanRuntime::start_for_engine(
        tls_materials(&material_b),
        verifier_b,
        transport,
        engine_b.clone(),
    )
    .await?;
    let (shutdown_a_tx, shutdown_a_rx) = tokio::sync::oneshot::channel();
    let (shutdown_b_tx, shutdown_b_rx) = tokio::sync::oneshot::channel();
    let (reports_a_tx, mut reports_a_rx) = tokio::sync::mpsc::unbounded_channel();
    let (reports_b_tx, mut reports_b_rx) = tokio::sync::mpsc::unbounded_channel();
    let task_a = tokio::spawn(runtime_a.run_until(
        async move {
            let _ = shutdown_a_rx.await;
        },
        move |report| {
            let _ = reports_a_tx.send(report);
        },
    ));
    let task_b = tokio::spawn(runtime_b.run_until(
        async move {
            let _ = shutdown_b_rx.await;
        },
        move |report| {
            let _ = reports_b_tx.send(report);
        },
    ));

    let active_a = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(report) = reports_a_rx.recv().await {
                if report.active_peer_ids.contains(&material_b.device_id) {
                    break report;
                }
            }
        }
    })
    .await
    .map_err(|_| std::io::Error::other("LAN runtime A did not establish its peer session"))?;
    assert!(active_a.synced_peers.is_empty());
    tokio::time::sleep(Duration::from_millis(100)).await;
    let synced_a = tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            if let Some(report) = reports_a_rx.recv().await {
                if !report.synced_peers.is_empty() {
                    break report;
                }
            }
        }
    })
    .await
    .map_err(|_| std::io::Error::other("LAN runtime A did not complete a sync round"))?;
    let synced_b = tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            if let Some(report) = reports_b_rx.recv().await {
                if !report.synced_peers.is_empty() {
                    break report;
                }
            }
        }
    })
    .await
    .map_err(|_| std::io::Error::other("LAN runtime B did not complete a sync round"))?;
    assert_eq!(synced_a.synced_peers.len(), 1);
    assert_eq!(synced_b.synced_peers.len(), 1);
    assert!(synced_a.failures.is_empty());
    assert!(synced_b.failures.is_empty());

    tokio::time::pause();
    engine_a.dispatch(Intent::LockShiftChange).await?;
    tokio::time::advance(Duration::from_secs(
        atago_client_engine::constants::LAN_SYNC_ROUND_INTERVAL_SECS,
    ))
    .await;
    let report_deadline =
        std::time::Instant::now() + Duration::from_secs(LAN_RUNTIME_REPORT_TIMEOUT_SECS);
    let closed_a = loop {
        if let Ok(report) = reports_a_rx.try_recv() {
            if report.active_peer_ids.is_empty() {
                break report;
            }
        }
        if std::time::Instant::now() >= report_deadline {
            return Err(std::io::Error::other(
                "LAN runtime A retained its session after shift lock",
            )
            .into());
        }
        tokio::task::yield_now().await;
    };
    assert!(closed_a.synced_peers.is_empty());
    assert!(
        closed_a.failures.iter().all(|failure| matches!(
            failure,
            atago_client_engine::LanRuntimeFailure::Engine {
                stage: atago_client_engine::LanRuntimeStage::BucketSync,
                error: atago_client_engine::ClientEngineError::VaultLocked,
                ..
            }
        )),
        "shift lock may interrupt an in-flight sync, but no other failure is expected: {:?}",
        closed_a.failures
    );

    let _ = shutdown_a_tx.send(());
    let _ = shutdown_b_tx.send(());
    task_a.await??;
    task_b.await??;
    engine_a.shutdown().await;
    engine_b.shutdown().await;
    Ok(())
}
