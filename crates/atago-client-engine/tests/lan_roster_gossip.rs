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
    issue_lan_device_certificate, LanCertificateIssueInput, StaticRosterVerifier,
};
use atago_client_engine::lan_transport::{
    LanAddressMode, LanFrame, LanFrameKind, LanPeerAddress, LanSession, LanTlsMaterials,
    LanTransportConfig, OpenSslLanTransport, SoftwareEd25519LanTlsKey,
};
use atago_client_engine::{
    ActorCredentials, ClientEngineError, ClientEngineHandle, EngineRuntimeConfig, Intent,
    LanTransportPort, ProvisionVaultRequest, TimeSource, UnlockVaultRequest,
};
use atago_core::actor_record::ActorStatus;
use atago_core::clock_drift_check::CertValidityWindow;
use atago_core::constants::{ED25519_SEED_LEN, KDF_SECRET_LEN, MLDSA65_PUBKEY_LEN, UUID_LEN};
use atago_core::device_record::DeviceStatus;
use atago_core::error::DomainError;
use atago_core::ids::{ActorId, DeviceId, Hash32};
use atago_core::ports::{DeviceSecretPort, DeviceSecurityPort, EntropyPort};
use atago_core::signer::{SoftwareEd25519ActorSigner, SoftwareEd25519DeviceSigner};
use atago_core::vault_policy::{
    DeviceMemoryMib, DevicePasscodeStatus, ProtectionLevel, VaultPlatform,
};
use atago_vault_sql::peer_roster::{
    RosterActorEntry, RosterDeviceEntry, StoreRiskTier, StoreRosterSnapshot, StoredStoreRoster,
    STORE_ROSTER_SCHEMA_V1,
};
use ed25519_dalek::{Signer, SigningKey};
use openssl::pkey::{Id, PKey};
use tokio::net::TcpListener;
use zeroize::Zeroizing;

const NOW_US: i64 = 1_800_000_000_000_000;
const MICROS_PER_MINUTE: i64 = 60_000_000;
const TENANT_ID: [u8; UUID_LEN] = [0x71; UUID_LEN];
const DEVICE_A: [u8; UUID_LEN] = [0xA1; UUID_LEN];
const DEVICE_B: [u8; UUID_LEN] = [0xB2; UUID_LEN];
const DEVICE_A_SEED: [u8; ED25519_SEED_LEN] = [0x5A; ED25519_SEED_LEN];
const DEVICE_B_SEED: [u8; ED25519_SEED_LEN] = [0x5B; ED25519_SEED_LEN];
const SERVER_ROSTER_SEED: [u8; ED25519_SEED_LEN] = [0x71; ED25519_SEED_LEN];
const PEER_CLOSE_TIMEOUT_SECS: u64 = 2;

static TEMP_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new() -> Result<Self, Box<dyn std::error::Error>> {
        let id = TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "atago_lan_roster_gossip_{}_{}",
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
    let device_id = DeviceId::from_bytes(device_bytes);
    let seed = Zeroizing::new(seed_bytes);
    let key = PKey::private_key_from_raw_bytes(seed.as_slice(), Id::ED25519)?;
    let certificate_input = LanCertificateIssueInput {
        tenant_id: TENANT_ID,
        device_id,
        roster_seq: 1,
        store_tier: StoreRiskTier::Standard,
        not_before_us: NOW_US,
    };
    let (certificate_pem, identity) = issue_lan_device_certificate(&key, &certificate_input)?;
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

fn roster_device(material: &DeviceMaterial, status: DeviceStatus) -> RosterDeviceEntry {
    RosterDeviceEntry {
        device_id: material.device_id,
        ed25519_pub: material.ed25519_pub,
        mldsa65_pub: [0; MLDSA65_PUBKEY_LEN],
        status,
        server_device_head_hash: Hash32::ZERO,
    }
}

fn signed_snapshot(
    sequence: u64,
    tenant_id: [u8; UUID_LEN],
    a_status: DeviceStatus,
    b_status: DeviceStatus,
    signing_key: &SigningKey,
) -> Result<StoreRosterSnapshot, Box<dyn std::error::Error>> {
    let a = device_material(DEVICE_A, DEVICE_A_SEED)?;
    let b = device_material(DEVICE_B, DEVICE_B_SEED)?;
    let mut snapshot = StoreRosterSnapshot {
        schema: STORE_ROSTER_SCHEMA_V1,
        tenant_id,
        roster_seq: sequence,
        issued_at_micros: NOW_US,
        store_tier: StoreRiskTier::Standard,
        owner_keys: Vec::new(),
        devices: vec![roster_device(&a, a_status), roster_device(&b, b_status)],
        actors: vec![RosterActorEntry {
            actor_id: ActorId::from_bytes([0xC1; UUID_LEN]),
            ed25519_pub: [0xC2; 32],
            status: ActorStatus::Active,
        }],
        certs: Vec::new(),
        revoked_cert_ids: BTreeSet::new(),
        server_roster_sig: None,
    };
    let preimage = snapshot.signature_preimage()?;
    snapshot.server_roster_sig = Some(signing_key.sign(&preimage).to_bytes());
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

async fn spawn_unlocked_engine(
    dir: &TempDirGuard,
    material: &DeviceMaterial,
    snapshot: StoreRosterSnapshot,
    trusted_roster_pub: [u8; 32],
) -> Result<ClientEngineHandle, Box<dyn std::error::Error>> {
    let config = EngineRuntimeConfig::new(
        "LAN gossip test",
        material.device_id,
        TENANT_ID,
        dir.0.join("pin.bin"),
        dir.0.join("dek.blob"),
        dir.0.join("vault.db"),
    )
    .with_trusted_server_roster_pub(trusted_roster_pub);
    let handle = ClientEngineHandle::spawn(
        config,
        TestSecret,
        HwSecurity,
        SoftwareEd25519DeviceSigner::new(material.device_id, material.seed.clone()),
        TestEntropy(7),
        FixedTime,
    )?;
    handle
        .dispatch(Intent::ProvisionVault(ProvisionVaultRequest {
            pin: Zeroizing::new(b"123456".to_vec()),
        }))
        .await?;
    handle
        .dispatch(Intent::UnlockVault(UnlockVaultRequest {
            pin: Zeroizing::new(b"123456".to_vec()),
            actor: ActorCredentials {
                signer: SoftwareEd25519ActorSigner::new(
                    ActorId::from_bytes([0xD1; UUID_LEN]),
                    Zeroizing::new([0xD2; ED25519_SEED_LEN]),
                ),
                cert_validity: CertValidityWindow::new(
                    NOW_US - MICROS_PER_MINUTE,
                    NOW_US + 30 * MICROS_PER_MINUTE,
                )?,
            },
        }))
        .await?;
    handle
        .dispatch(Intent::LoadStoreRoster {
            snapshot,
            trusted_server_roster_pub: Some(trusted_roster_pub),
        })
        .await?;
    Ok(handle)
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

async fn exchange_hello(
    server: &mut LanSession,
    client: &mut LanSession,
) -> Result<(), Box<dyn std::error::Error>> {
    client.send(hello_frame(client)).await?;
    server.receive().await?;
    server.send(hello_frame(server)).await?;
    client.receive().await?;
    Ok(())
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

fn signed_server_key() -> SigningKey {
    SigningKey::from_bytes(&SERVER_ROSTER_SEED)
}

#[tokio::test]
async fn worker_gossips_signed_snapshots_and_preserves_newer_roster(
) -> Result<(), Box<dyn std::error::Error>> {
    let a = device_material(DEVICE_A, DEVICE_A_SEED)?;
    let b = device_material(DEVICE_B, DEVICE_B_SEED)?;
    let signing_key = signed_server_key();
    let roster_pub = signing_key.verifying_key().to_bytes();
    let older = signed_snapshot(
        1,
        TENANT_ID,
        DeviceStatus::Active,
        DeviceStatus::Active,
        &signing_key,
    )?;
    let newer = signed_snapshot(
        2,
        TENANT_ID,
        DeviceStatus::Active,
        DeviceStatus::Active,
        &signing_key,
    )?;
    let dir_a = TempDirGuard::new()?;
    let dir_b = TempDirGuard::new()?;
    let engine_a = spawn_unlocked_engine(&dir_a, &a, older.clone(), roster_pub).await?;
    let engine_b = spawn_unlocked_engine(&dir_b, &b, newer.clone(), roster_pub).await?;
    let (mut session_a, mut session_b) =
        connect_pair(&a, &b, roster_verifier(older), roster_verifier(newer)).await?;
    exchange_hello(&mut session_a, &mut session_b).await?;

    let (result_a, result_b) = tokio::join!(
        engine_a.exchange_lan_roster_snapshot(session_a),
        engine_b.exchange_lan_roster_snapshot(session_b)
    );
    let _session_a = result_a?;
    let _session_b = result_b?;
    assert_eq!(engine_a.current_state().roster_status.roster_seq, Some(2));
    assert_eq!(engine_b.current_state().roster_status.roster_seq, Some(2));
    engine_a.shutdown().await;
    engine_b.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn worker_rejects_tenant_mismatch_and_bad_server_signature(
) -> Result<(), Box<dyn std::error::Error>> {
    let a = device_material(DEVICE_A, DEVICE_A_SEED)?;
    let b = device_material(DEVICE_B, DEVICE_B_SEED)?;
    let signing_key = signed_server_key();
    let roster_pub = signing_key.verifying_key().to_bytes();
    let initial = signed_snapshot(
        1,
        TENANT_ID,
        DeviceStatus::Active,
        DeviceStatus::Active,
        &signing_key,
    )?;
    let dir = TempDirGuard::new()?;
    let engine = spawn_unlocked_engine(&dir, &a, initial.clone(), roster_pub).await?;

    for (tenant_id, corrupt_signature) in [(TENANT_ID, true), ([0xEE; UUID_LEN], false)] {
        let mut remote = signed_snapshot(
            2,
            tenant_id,
            DeviceStatus::Active,
            DeviceStatus::Active,
            &signing_key,
        )?;
        if corrupt_signature {
            remote.server_roster_sig = Some([0; 64]);
        }
        let (mut session_a, mut session_b) = connect_pair(
            &a,
            &b,
            roster_verifier(initial.clone()),
            roster_verifier(initial.clone()),
        )
        .await?;
        exchange_hello(&mut session_a, &mut session_b).await?;
        let (engine_result, peer_result) = tokio::join!(
            engine.exchange_lan_roster_snapshot(session_a),
            session_b.exchange_roster_snapshot(&remote)
        );
        assert!(peer_result.is_ok());
        assert!(engine_result.is_err());
        assert_eq!(engine.current_state().roster_status.roster_seq, Some(1));
    }

    engine.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn worker_closes_session_when_new_roster_revokes_connected_peer(
) -> Result<(), Box<dyn std::error::Error>> {
    let a = device_material(DEVICE_A, DEVICE_A_SEED)?;
    let b = device_material(DEVICE_B, DEVICE_B_SEED)?;
    let signing_key = signed_server_key();
    let roster_pub = signing_key.verifying_key().to_bytes();
    let initial = signed_snapshot(
        1,
        TENANT_ID,
        DeviceStatus::Active,
        DeviceStatus::Active,
        &signing_key,
    )?;
    let updated = signed_snapshot(
        2,
        TENANT_ID,
        DeviceStatus::Active,
        DeviceStatus::Revoked,
        &signing_key,
    )?;
    let dir = TempDirGuard::new()?;
    let engine = spawn_unlocked_engine(&dir, &a, initial.clone(), roster_pub).await?;
    let (mut session_a, mut session_b) = connect_pair(
        &a,
        &b,
        roster_verifier(initial.clone()),
        roster_verifier(initial),
    )
    .await?;
    exchange_hello(&mut session_a, &mut session_b).await?;

    let (engine_result, peer_result) = tokio::join!(
        engine.exchange_lan_roster_snapshot(session_a),
        session_b.exchange_roster_snapshot(&updated)
    );
    assert!(matches!(
        engine_result,
        Err(ClientEngineError::LanTransport(
            atago_client_engine::LanTransportError::RosterVerificationFailed
        ))
    ));
    assert!(peer_result.is_ok());
    assert_eq!(engine.current_state().roster_status.roster_seq, Some(2));
    engine.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn worker_closes_pending_gossip_when_shift_lock_preempts_io(
) -> Result<(), Box<dyn std::error::Error>> {
    let a = device_material(DEVICE_A, DEVICE_A_SEED)?;
    let b = device_material(DEVICE_B, DEVICE_B_SEED)?;
    let signing_key = signed_server_key();
    let roster_pub = signing_key.verifying_key().to_bytes();
    let initial = signed_snapshot(
        1,
        TENANT_ID,
        DeviceStatus::Active,
        DeviceStatus::Active,
        &signing_key,
    )?;
    let dir = TempDirGuard::new()?;
    let engine = spawn_unlocked_engine(&dir, &a, initial.clone(), roster_pub).await?;
    let (mut session_a, mut session_b) = connect_pair(
        &a,
        &b,
        roster_verifier(initial.clone()),
        roster_verifier(initial),
    )
    .await?;
    exchange_hello(&mut session_a, &mut session_b).await?;

    let peer = tokio::spawn(async move {
        let frame = session_b.receive().await?;
        Ok::<_, atago_client_engine::LanTransportError>((frame, session_b))
    });
    let exchange_engine = engine.clone();
    let exchange = tokio::spawn(async move {
        exchange_engine
            .exchange_lan_roster_snapshot(session_a)
            .await
    });
    let (frame, mut peer_session) = peer.await??;
    assert_eq!(frame.kind, LanFrameKind::LanRosterSnapshot);

    engine.dispatch(Intent::LockShiftChange).await?;
    assert!(matches!(
        exchange.await?,
        Err(ClientEngineError::SessionLocked(_))
    ));
    let close_result = tokio::time::timeout(
        Duration::from_secs(PEER_CLOSE_TIMEOUT_SECS),
        peer_session.receive(),
    )
    .await;
    assert!(matches!(close_result, Ok(Err(_))));

    engine.shutdown().await;
    Ok(())
}
