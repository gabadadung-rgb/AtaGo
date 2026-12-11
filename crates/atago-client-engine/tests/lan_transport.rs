//! B4.3 roster-bound mTLS 1.3 LAN transport contract and loopback E2E tests.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::ops::DerefMut;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use atago_client_engine::constants::{
    LAN_DEFAULT_TCP_PORT, LAN_MAX_FRAME_BYTES, LAN_PROTOCOL_VERSION, LAN_SESSION_IDLE_TIMEOUT_SECS,
    LAN_SESSION_ID_LEN, LAN_SYNC_ROUND_INTERVAL_SECS, LAN_TLS13_GROUPS, STRICT_TLS13_CIPHERSUITES,
};
use atago_client_engine::lan_certificate::{
    issue_lan_device_certificate, DynamicRosterVerifier, LanCertificateIdentity,
    LanCertificateIssueInput, LanRosterVerifier, StaticRosterVerifier,
};
use atago_client_engine::lan_transport::{
    decode_lan_frame, encode_lan_frame, lan_session_is_idle, lan_should_dial,
    lan_should_dial_device_ids, validate_lan_listener_address, validate_lan_peer_address,
    LanAddressMode, LanFrame, LanFrameKind, LanListener, LanPeerAddress, LanPeerEndpoint,
    LanRuntimeConfig, LanRuntimeConfigError, LanSession, LanTlsMaterials, LanTransportConfig,
    LanTransportError, LanTransportPort, OpenSslLanTransport, SoftwareEd25519LanTlsKey,
};
use atago_core::constants::{ED25519_PUBKEY_LEN, ED25519_SEED_LEN, MLDSA65_PUBKEY_LEN, UUID_LEN};
use atago_core::device_record::DeviceStatus;
use atago_core::ids::{DeviceId, Hash32};
use atago_vault_sql::peer_roster::{
    RosterDeviceEntry, StoreRiskTier, StoreRosterSnapshot, StoredStoreRoster,
    STORE_ROSTER_SCHEMA_V1,
};
use openssl::pkey::{Id, PKey};
use openssl::ssl::{
    Ssl, SslAcceptor, SslConnector, SslContextBuilder, SslMethod, SslVerifyMode, SslVersion,
};
use openssl::x509::X509;
use tokio::net::TcpListener;
use tokio_openssl::SslStream as TokioSslStream;
use zeroize::Zeroizing;

const MICROS_PER_SECOND: i64 = 1_000_000;
const TEST_ROSTER_SEQ: u64 = 7;
const TEST_NOT_BEFORE_US: i64 = 1_800_000_000 * MICROS_PER_SECOND;
const TEST_MINUTE_US: i64 = 60 * MICROS_PER_SECOND;

const TEST_TENANT: [u8; UUID_LEN] = [0x71u8; UUID_LEN];
const DEVICE_A: [u8; UUID_LEN] = [0xA1u8; UUID_LEN];
const DEVICE_B: [u8; UUID_LEN] = [0xB2u8; UUID_LEN];
const SEED_A: u8 = 0x5A;
const SEED_B: u8 = 0x5B;
const TLS12_CIPHER_LIST: &str = "ALL:@SECLEVEL=0";
const WEAK_TLS13_CIPHERSUITE: &str = "TLS_AES_128_GCM_SHA256";
const CLASSIC_TLS13_GROUP: &str = "X25519";

#[derive(Clone, Copy)]
enum HostileTlsProfile {
    ClassicX25519,
    Tls12Only,
    Aes128GcmOnly,
}

type SessionOutcome = Result<LanSession, LanTransportError>;

struct DeviceMaterial {
    device_id: DeviceId,
    cert_pem: Vec<u8>,
    seed: Zeroizing<[u8; ED25519_SEED_LEN]>,
    identity: LanCertificateIdentity,
}

fn device_material(device_bytes: [u8; UUID_LEN], seed_byte: u8) -> Result<DeviceMaterial, String> {
    let device_id = DeviceId::from_bytes(device_bytes);
    let seed = Zeroizing::new([seed_byte; ED25519_SEED_LEN]);
    let key = PKey::private_key_from_raw_bytes(seed.as_slice(), Id::ED25519)
        .map_err(|e| e.to_string())?;
    let input = LanCertificateIssueInput {
        tenant_id: TEST_TENANT,
        device_id,
        roster_seq: TEST_ROSTER_SEQ,
        store_tier: StoreRiskTier::Standard,
        not_before_us: TEST_NOT_BEFORE_US,
    };
    let (cert_pem, identity) =
        issue_lan_device_certificate(&key, &input).map_err(|e| e.to_string())?;
    Ok(DeviceMaterial {
        device_id,
        cert_pem,
        seed,
        identity,
    })
}

fn tls_materials(material: &DeviceMaterial) -> LanTlsMaterials {
    LanTlsMaterials {
        certificate_pem: material.cert_pem.clone(),
        device_key: Arc::new(SoftwareEd25519LanTlsKey::new(
            material.device_id,
            material.seed.clone(),
        )),
    }
}

fn roster_device(
    device_id: DeviceId,
    ed25519_pub: [u8; ED25519_PUBKEY_LEN],
    status: DeviceStatus,
) -> RosterDeviceEntry {
    RosterDeviceEntry {
        device_id,
        ed25519_pub,
        mldsa65_pub: [0u8; MLDSA65_PUBKEY_LEN],
        status,
        server_device_head_hash: Hash32::ZERO,
    }
}

fn active_entry(material: &DeviceMaterial) -> RosterDeviceEntry {
    roster_device(
        material.device_id,
        material.identity.ed25519_pub,
        DeviceStatus::Active,
    )
}

fn both_devices(a: &DeviceMaterial, b: &DeviceMaterial) -> Vec<RosterDeviceEntry> {
    vec![active_entry(a), active_entry(b)]
}

fn verifier_for(
    tenant: [u8; UUID_LEN],
    devices: Vec<RosterDeviceEntry>,
) -> Arc<StaticRosterVerifier> {
    let stored = StoredStoreRoster {
        snapshot: StoreRosterSnapshot {
            schema: STORE_ROSTER_SCHEMA_V1,
            tenant_id: tenant,
            roster_seq: TEST_ROSTER_SEQ,
            issued_at_micros: TEST_NOT_BEFORE_US,
            store_tier: StoreRiskTier::Standard,
            owner_keys: Vec::new(),
            devices,
            actors: Vec::new(),
            certs: Vec::new(),
            revoked_cert_ids: BTreeSet::new(),
            server_roster_sig: None,
        },
        received_at_micros: TEST_NOT_BEFORE_US,
    };
    Arc::new(StaticRosterVerifier::new(
        stored,
        TEST_NOT_BEFORE_US + TEST_MINUTE_US,
    ))
}

fn roster_snapshot(
    tenant: [u8; UUID_LEN],
    roster_seq: u64,
    devices: Vec<RosterDeviceEntry>,
) -> StoreRosterSnapshot {
    StoreRosterSnapshot {
        schema: STORE_ROSTER_SCHEMA_V1,
        tenant_id: tenant,
        roster_seq,
        issued_at_micros: TEST_NOT_BEFORE_US,
        store_tier: StoreRiskTier::Standard,
        owner_keys: Vec::new(),
        devices,
        actors: Vec::new(),
        certs: Vec::new(),
        revoked_cert_ids: BTreeSet::new(),
        server_roster_sig: None,
    }
}

fn frame(
    session_id: [u8; LAN_SESSION_ID_LEN],
    protocol_version: u32,
    sequence: u64,
    kind: LanFrameKind,
) -> LanFrame {
    LanFrame {
        schema: 1,
        protocol_version,
        session_id,
        sequence,
        kind,
        body_cbor: vec![0xa0],
    }
}

async fn reserve_loopback_port() -> Result<u16, String> {
    let reservation = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .map_err(|e| e.to_string())?;
    let port = reservation.local_addr().map_err(|e| e.to_string())?.port();
    drop(reservation);
    Ok(port)
}

fn spawn_listener(
    port: u16,
    a: &DeviceMaterial,
    verifier_a: Arc<dyn LanRosterVerifier>,
) -> (
    tokio::sync::oneshot::Receiver<()>,
    tokio::task::JoinHandle<Result<LanListener, LanTransportError>>,
) {
    let server_tls = tls_materials(a);
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let listener = OpenSslLanTransport
            .listen(
                LanTransportConfig {
                    listen_address: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
                    mode: LanAddressMode::TestLoopback,
                },
                server_tls,
                verifier_a,
            )
            .await?;
        ready_tx.send(()).map_err(|_| LanTransportError::Io)?;
        Ok(listener)
    });
    (ready_rx, task)
}

async fn connect_pair(
    a: &DeviceMaterial,
    b: &DeviceMaterial,
    verifier_a: Arc<dyn LanRosterVerifier>,
    verifier_b: Arc<dyn LanRosterVerifier>,
) -> Result<(LanSession, LanSession), String> {
    let port = reserve_loopback_port().await?;
    let (ready_rx, listener_task) = spawn_listener(port, a, verifier_a);
    ready_rx.await.map_err(|e| e.to_string())?;
    let listener = listener_task
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
    let server_result = listener.accept();
    let client_result = OpenSslLanTransport.connect(
        LanPeerAddress {
            host: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port,
        },
        LanAddressMode::TestLoopback,
        tls_materials(b),
        verifier_b,
    );
    let (server, client) = tokio::join!(server_result, client_result);
    Ok((
        server.map_err(|e| e.to_string())?,
        client.map_err(|e| e.to_string())?,
    ))
}

async fn rejection_pair(
    a: &DeviceMaterial,
    b: &DeviceMaterial,
    verifier_a: Arc<StaticRosterVerifier>,
    verifier_b: Arc<StaticRosterVerifier>,
) -> Result<(SessionOutcome, SessionOutcome), String> {
    let port = reserve_loopback_port().await?;
    let (ready_rx, listener_task) = spawn_listener(port, a, verifier_a);
    ready_rx.await.map_err(|e| e.to_string())?;
    let listener = listener_task
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
    let server_result = listener.accept();
    let client_result = OpenSslLanTransport.connect(
        LanPeerAddress {
            host: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port,
        },
        LanAddressMode::TestLoopback,
        tls_materials(b),
        verifier_b,
    );
    let (server_result, client_result) = tokio::join!(server_result, client_result);
    Ok((server_result, client_result))
}

fn set_tls13_bounds(builder: &mut SslContextBuilder) -> Result<(), String> {
    builder
        .set_min_proto_version(Some(SslVersion::TLS1_3))
        .map_err(|e| e.to_string())?;
    builder
        .set_max_proto_version(Some(SslVersion::TLS1_3))
        .map_err(|e| e.to_string())?;
    Ok(())
}

fn apply_hostile_tls_profile(
    builder: &mut SslContextBuilder,
    profile: HostileTlsProfile,
) -> Result<(), String> {
    match profile {
        HostileTlsProfile::ClassicX25519 => {
            set_tls13_bounds(builder)?;
            builder
                .set_ciphersuites(STRICT_TLS13_CIPHERSUITES)
                .map_err(|e| e.to_string())?;
            builder
                .set_groups_list(CLASSIC_TLS13_GROUP)
                .map_err(|e| e.to_string())?;
        }
        HostileTlsProfile::Tls12Only => {
            builder
                .set_min_proto_version(Some(SslVersion::TLS1_2))
                .map_err(|e| e.to_string())?;
            builder
                .set_max_proto_version(Some(SslVersion::TLS1_2))
                .map_err(|e| e.to_string())?;
            builder
                .set_cipher_list(TLS12_CIPHER_LIST)
                .map_err(|e| e.to_string())?;
        }
        HostileTlsProfile::Aes128GcmOnly => {
            set_tls13_bounds(builder)?;
            builder
                .set_ciphersuites(WEAK_TLS13_CIPHERSUITE)
                .map_err(|e| e.to_string())?;
            builder
                .set_groups_list(LAN_TLS13_GROUPS)
                .map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

fn set_test_tls_identity(
    builder: &mut SslContextBuilder,
    material: &DeviceMaterial,
) -> Result<(), String> {
    let cert = X509::from_pem(&material.cert_pem).map_err(|e| e.to_string())?;
    let key = PKey::private_key_from_raw_bytes(material.seed.as_slice(), Id::ED25519)
        .map_err(|e| e.to_string())?;
    builder.set_certificate(&cert).map_err(|e| e.to_string())?;
    builder.set_private_key(&key).map_err(|e| e.to_string())?;
    builder.check_private_key().map_err(|e| e.to_string())?;
    Ok(())
}

fn hostile_server_acceptor(
    material: &DeviceMaterial,
    profile: HostileTlsProfile,
) -> Result<SslAcceptor, String> {
    let mut builder = match profile {
        HostileTlsProfile::Tls12Only => {
            SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server())
        }
        _ => SslAcceptor::mozilla_modern_v5(SslMethod::tls_server()),
    }
    .map_err(|e| e.to_string())?;
    apply_hostile_tls_profile(builder.deref_mut(), profile)?;
    set_test_tls_identity(builder.deref_mut(), material)?;
    builder.set_verify_callback(
        SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT,
        |_, _| true,
    );
    Ok(builder.build())
}

fn hostile_client_connector(
    material: &DeviceMaterial,
    profile: HostileTlsProfile,
) -> Result<SslConnector, String> {
    let mut builder = SslConnector::builder(SslMethod::tls_client()).map_err(|e| e.to_string())?;
    apply_hostile_tls_profile(builder.deref_mut(), profile)?;
    set_test_tls_identity(builder.deref_mut(), material)?;
    builder.set_verify_callback(
        SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT,
        |_, _| true,
    );
    Ok(builder.build())
}

fn expect_handshake_reject(result: SessionOutcome) -> Result<(), String> {
    match result {
        Err(LanTransportError::TlsHandshakeFailed)
        | Err(LanTransportError::TlsVersionRejected)
        | Err(LanTransportError::TlsCipherRejected) => Ok(()),
        Err(other) => Err(format!("galat LAN tidak terduga: {other:?}")),
        Ok(_) => Err("jabat tangan lemah tidak boleh berhasil".to_string()),
    }
}

async fn connect_production_client_to_hostile(
    profile: HostileTlsProfile,
) -> Result<SessionOutcome, String> {
    let a = device_material(DEVICE_A, SEED_A)?;
    let b = device_material(DEVICE_B, SEED_B)?;
    let verifier_b = verifier_for(TEST_TENANT, both_devices(&a, &b));
    let acceptor = hostile_server_acceptor(&a, profile)?;
    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .map_err(|e| e.to_string())?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let server = async move {
        let (tcp, _) = listener.accept().await.map_err(|_| LanTransportError::Io)?;
        let ssl = Ssl::new(acceptor.context()).map_err(|_| LanTransportError::TlsSetupFailed)?;
        let mut tls =
            TokioSslStream::new(ssl, tcp).map_err(|_| LanTransportError::TlsSetupFailed)?;
        Pin::new(&mut tls)
            .accept()
            .await
            .map_err(|_| LanTransportError::TlsHandshakeFailed)
    };
    let client = OpenSslLanTransport.connect(
        LanPeerAddress {
            host: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port,
        },
        LanAddressMode::TestLoopback,
        tls_materials(&b),
        verifier_b,
    );
    let (_server, client_result) = tokio::join!(server, client);
    Ok(client_result)
}

async fn connect_hostile_client_to_production(
    profile: HostileTlsProfile,
) -> Result<SessionOutcome, String> {
    let a = device_material(DEVICE_A, SEED_A)?;
    let b = device_material(DEVICE_B, SEED_B)?;
    let verifier_a = verifier_for(TEST_TENANT, both_devices(&a, &b));
    let port = reserve_loopback_port().await?;
    let (ready_rx, listener_task) = spawn_listener(port, &a, verifier_a);
    ready_rx.await.map_err(|e| e.to_string())?;
    let listener = listener_task
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
    let connector = hostile_client_connector(&b, profile)?;
    let server_result = listener.accept();
    let client = async move {
        let address = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
        let tcp = tokio::net::TcpStream::connect(address)
            .await
            .map_err(|_| LanTransportError::Io)?;
        let mut configured = connector
            .configure()
            .map_err(|_| LanTransportError::TlsSetupFailed)?;
        configured.set_use_server_name_indication(false);
        configured.set_verify_hostname(false);
        configured
            .param_mut()
            .set_ip(IpAddr::V4(Ipv4Addr::LOCALHOST))
            .map_err(|_| LanTransportError::TlsSetupFailed)?;
        let ssl = configured
            .into_ssl("lan-peer")
            .map_err(|_| LanTransportError::TlsSetupFailed)?;
        let mut tls =
            TokioSslStream::new(ssl, tcp).map_err(|_| LanTransportError::TlsSetupFailed)?;
        Pin::new(&mut tls)
            .connect()
            .await
            .map_err(|_| LanTransportError::TlsHandshakeFailed)
    };
    let (server_result, _client) = tokio::join!(server_result, client);
    Ok(server_result)
}

#[test]
fn frame_round_trip_is_deterministic() {
    let original = frame(
        [0x31u8; LAN_SESSION_ID_LEN],
        LAN_PROTOCOL_VERSION,
        0,
        LanFrameKind::LanHello,
    );
    let encoded = encode_lan_frame(&original).expect("frame encoding");
    let decoded = decode_lan_frame(&encoded).expect("frame decoding");
    assert_eq!(original, decoded);
}

#[test]
fn frame_rejects_schema_zero() {
    let mut bad = frame(
        [0x31u8; LAN_SESSION_ID_LEN],
        LAN_PROTOCOL_VERSION,
        0,
        LanFrameKind::LanHello,
    );
    bad.schema = 0;
    assert_eq!(encode_lan_frame(&bad), Err(LanTransportError::InvalidFrame));
}

#[test]
fn frame_rejects_oversized_body() {
    let bad = LanFrame {
        body_cbor: vec![0xa0; LAN_MAX_FRAME_BYTES],
        ..frame(
            [0x31u8; LAN_SESSION_ID_LEN],
            LAN_PROTOCOL_VERSION,
            0,
            LanFrameKind::LanHello,
        )
    };
    assert_eq!(
        encode_lan_frame(&bad),
        Err(LanTransportError::FrameTooLarge)
    );
}

#[test]
fn decode_rejects_truncated_and_trailing_wire() {
    let good = frame(
        [0x31u8; LAN_SESSION_ID_LEN],
        LAN_PROTOCOL_VERSION,
        0,
        LanFrameKind::LanHello,
    );
    let encoded = encode_lan_frame(&good).expect("frame encoding");
    assert_eq!(
        decode_lan_frame(&[]),
        Err(LanTransportError::FrameLengthInvalid)
    );
    let truncated = encoded
        .get(..encoded.len().saturating_sub(1))
        .expect("truncated slice");
    assert_eq!(
        decode_lan_frame(truncated),
        Err(LanTransportError::FrameLengthInvalid)
    );
    let mut trailing = encoded;
    trailing.push(0x00);
    assert_eq!(
        decode_lan_frame(&trailing),
        Err(LanTransportError::FrameLengthInvalid)
    );
}

#[test]
fn address_validation_rejects_wildcard_and_production_loopback() {
    assert_eq!(
        validate_lan_listener_address(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), LAN_DEFAULT_TCP_PORT),
            LanAddressMode::Production,
        ),
        Err(LanTransportError::WildcardListenerForbidden)
    );
    assert_eq!(
        validate_lan_listener_address(
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), LAN_DEFAULT_TCP_PORT),
            LanAddressMode::TestLoopback,
        ),
        Err(LanTransportError::WildcardListenerForbidden)
    );
    let loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), LAN_DEFAULT_TCP_PORT);
    assert_eq!(
        validate_lan_listener_address(loopback, LanAddressMode::Production),
        Err(LanTransportError::LoopbackForbidden)
    );
    assert_eq!(
        validate_lan_listener_address(loopback, LanAddressMode::TestLoopback),
        Ok(())
    );
    assert_eq!(
        validate_lan_peer_address(IpAddr::V4(Ipv4Addr::LOCALHOST), LanAddressMode::Production),
        Err(LanTransportError::LoopbackForbidden)
    );
    assert_eq!(
        validate_lan_peer_address(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            LanAddressMode::TestLoopback
        ),
        Ok(())
    );
    assert_eq!(
        validate_lan_peer_address(
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            LanAddressMode::TestLoopback,
        ),
        Err(LanTransportError::WildcardListenerForbidden)
    );
}

#[tokio::test]
async fn loopback_roster_bound_sessions_exchange_hello_both_directions() -> Result<(), String> {
    let a = device_material(DEVICE_A, SEED_A)?;
    let b = device_material(DEVICE_B, SEED_B)?;
    let verifier_a = verifier_for(TEST_TENANT, both_devices(&a, &b));
    let verifier_b = verifier_for(TEST_TENANT, both_devices(&a, &b));
    let (mut server, mut client) = connect_pair(&a, &b, verifier_a, verifier_b).await?;

    assert_eq!(client.identity().tenant_id, TEST_TENANT);
    assert_eq!(client.identity().device_id, a.device_id);
    assert_eq!(client.identity().roster_seq, TEST_ROSTER_SEQ);
    assert_eq!(server.identity().device_id, b.device_id);
    assert!(client.peer_still_authorized());
    assert!(server.peer_still_authorized());

    let client_hello = frame(
        client.local_session_id(),
        LAN_PROTOCOL_VERSION,
        0,
        LanFrameKind::LanHello,
    );
    client.send(client_hello).await.map_err(|e| e.to_string())?;
    let received = server.receive().await.map_err(|e| e.to_string())?;
    assert_eq!(received.kind, LanFrameKind::LanHello);
    assert_eq!(received.session_id, client.local_session_id());

    let server_hello = frame(
        server.local_session_id(),
        LAN_PROTOCOL_VERSION,
        0,
        LanFrameKind::LanHello,
    );
    server.send(server_hello).await.map_err(|e| e.to_string())?;
    let received = client.receive().await.map_err(|e| e.to_string())?;
    assert_eq!(received.kind, LanFrameKind::LanHello);
    assert_eq!(received.session_id, server.local_session_id());
    Ok(())
}

#[tokio::test]
async fn loopback_sessions_exchange_typed_roster_snapshots_bilaterally() -> Result<(), String> {
    let a = device_material(DEVICE_A, SEED_A)?;
    let b = device_material(DEVICE_B, SEED_B)?;
    let devices = both_devices(&a, &b);
    let verifier_a = verifier_for(TEST_TENANT, devices.clone());
    let verifier_b = verifier_for(TEST_TENANT, devices.clone());
    let (mut server, mut client) = connect_pair(&a, &b, verifier_a, verifier_b).await?;
    let snapshot_a = roster_snapshot(TEST_TENANT, TEST_ROSTER_SEQ, devices.clone());
    let snapshot_b = roster_snapshot(TEST_TENANT, TEST_ROSTER_SEQ + 1, devices);

    exchange_hello(&mut server, &mut client).await?;
    let (server_received, client_received) = tokio::join!(
        server.exchange_roster_snapshot(&snapshot_a),
        client.exchange_roster_snapshot(&snapshot_b)
    );

    assert_eq!(server_received.map_err(|e| e.to_string())?, snapshot_b);
    assert_eq!(client_received.map_err(|e| e.to_string())?, snapshot_a);
    Ok(())
}

async fn exchange_hello(server: &mut LanSession, client: &mut LanSession) -> Result<(), String> {
    client
        .send(frame(
            client.local_session_id(),
            LAN_PROTOCOL_VERSION,
            0,
            LanFrameKind::LanHello,
        ))
        .await
        .map_err(|e| e.to_string())?;
    server.receive().await.map_err(|e| e.to_string())?;
    server
        .send(frame(
            server.local_session_id(),
            LAN_PROTOCOL_VERSION,
            0,
            LanFrameKind::LanHello,
        ))
        .await
        .map_err(|e| e.to_string())?;
    client.receive().await.map_err(|e| e.to_string())?;
    Ok(())
}

#[tokio::test]
async fn roster_mismatch_fails_closed_on_both_sides() -> Result<(), String> {
    let a = device_material(DEVICE_A, SEED_A)?;
    let b = device_material(DEVICE_B, SEED_B)?;
    let verifier_a = verifier_for(TEST_TENANT, vec![active_entry(&a)]);
    let verifier_b = verifier_for(TEST_TENANT, vec![active_entry(&b)]);
    let (server_result, client_result) = rejection_pair(&a, &b, verifier_a, verifier_b).await?;
    assert!(matches!(
        server_result,
        Err(LanTransportError::RosterVerificationFailed)
    ));
    assert!(matches!(
        client_result,
        Err(LanTransportError::RosterVerificationFailed)
    ));
    Ok(())
}

#[tokio::test]
async fn revoked_or_wrong_key_peer_is_rejected_by_server() -> Result<(), String> {
    let a = device_material(DEVICE_A, SEED_A)?;
    let b = device_material(DEVICE_B, SEED_B)?;
    let verifier_b = verifier_for(TEST_TENANT, both_devices(&a, &b));

    let revoked_a = verifier_for(
        TEST_TENANT,
        vec![
            active_entry(&a),
            roster_device(b.device_id, b.identity.ed25519_pub, DeviceStatus::Revoked),
        ],
    );
    let (server_result, client_result) =
        rejection_pair(&a, &b, revoked_a, verifier_b.clone()).await?;
    assert!(matches!(
        server_result,
        Err(LanTransportError::RosterVerificationFailed)
    ));
    assert!(client_result.is_ok());

    let wrong_key_a = verifier_for(
        TEST_TENANT,
        vec![
            active_entry(&a),
            roster_device(
                b.device_id,
                [0x66u8; ED25519_PUBKEY_LEN],
                DeviceStatus::Active,
            ),
        ],
    );
    let (server_result, _client_result) = rejection_pair(&a, &b, wrong_key_a, verifier_b).await?;
    assert!(matches!(
        server_result,
        Err(LanTransportError::RosterVerificationFailed)
    ));
    Ok(())
}

#[tokio::test]
async fn session_enforces_hello_first_protocol_and_identity() -> Result<(), String> {
    let a = device_material(DEVICE_A, SEED_A)?;
    let b = device_material(DEVICE_B, SEED_B)?;
    let verifier_a = verifier_for(TEST_TENANT, both_devices(&a, &b));
    let verifier_b = verifier_for(TEST_TENANT, both_devices(&a, &b));
    let (mut server, mut client) = connect_pair(&a, &b, verifier_a, verifier_b).await?;

    let ack = frame(
        client.local_session_id(),
        LAN_PROTOCOL_VERSION,
        0,
        LanFrameKind::LanAck,
    );
    client.send(ack).await.map_err(|e| e.to_string())?;
    assert_eq!(server.receive().await, Err(LanTransportError::InvalidFrame));

    let bad_version = frame(
        client.local_session_id(),
        LAN_PROTOCOL_VERSION + 1,
        1,
        LanFrameKind::LanHello,
    );
    client.send(bad_version).await.map_err(|e| e.to_string())?;
    assert_eq!(
        server.receive().await,
        Err(LanTransportError::ProtocolVersionRejected)
    );

    let wrong_session = frame(
        [0x99u8; LAN_SESSION_ID_LEN],
        LAN_PROTOCOL_VERSION,
        2,
        LanFrameKind::LanAck,
    );
    assert_eq!(
        client.send(wrong_session).await,
        Err(LanTransportError::SessionIdentityMismatch)
    );

    let bad_sequence = frame(
        client.local_session_id(),
        LAN_PROTOCOL_VERSION,
        9,
        LanFrameKind::LanAck,
    );
    assert_eq!(
        client.send(bad_sequence).await,
        Err(LanTransportError::InvalidFrame)
    );
    Ok(())
}

#[tokio::test]
async fn dynamic_roster_revocation_revalidates_and_closes_active_session() -> Result<(), String> {
    let a = device_material(DEVICE_A, SEED_A)?;
    let b = device_material(DEVICE_B, SEED_B)?;
    let initial = StoredStoreRoster {
        snapshot: roster_snapshot(
            TEST_TENANT,
            TEST_ROSTER_SEQ,
            vec![active_entry(&a), active_entry(&b)],
        ),
        received_at_micros: TEST_NOT_BEFORE_US,
    };
    let verifier_a = Arc::new(DynamicRosterVerifier::new(
        initial.clone(),
        TEST_NOT_BEFORE_US + TEST_MINUTE_US,
    ));
    let verifier_b = Arc::new(DynamicRosterVerifier::new(
        initial,
        TEST_NOT_BEFORE_US + TEST_MINUTE_US,
    ));
    let (mut server, mut client) =
        connect_pair(&a, &b, verifier_a.clone(), verifier_b.clone()).await?;
    exchange_hello(&mut server, &mut client).await?;

    let revoked = StoredStoreRoster {
        snapshot: roster_snapshot(
            TEST_TENANT,
            TEST_ROSTER_SEQ + 1,
            vec![
                roster_device(a.device_id, a.identity.ed25519_pub, DeviceStatus::Revoked),
                active_entry(&b),
            ],
        ),
        received_at_micros: TEST_NOT_BEFORE_US,
    };
    assert!(verifier_a.replace_stored(revoked.clone()));
    assert!(verifier_b.replace_stored(revoked));
    assert_eq!(
        client.revalidate_peer_authorization(TEST_NOT_BEFORE_US + TEST_MINUTE_US),
        Err(LanTransportError::RosterVerificationFailed)
    );
    assert_eq!(
        client
            .send(frame(
                client.local_session_id(),
                LAN_PROTOCOL_VERSION,
                1,
                LanFrameKind::LanAck,
            ))
            .await,
        Err(LanTransportError::SessionClosed)
    );
    Ok(())
}

#[tokio::test]
async fn roster_clock_expiry_revalidates_and_closes_active_session() -> Result<(), String> {
    let a = device_material(DEVICE_A, SEED_A)?;
    let b = device_material(DEVICE_B, SEED_B)?;
    let verifier_a = verifier_for(TEST_TENANT, vec![active_entry(&a), active_entry(&b)]);
    let verifier_b = verifier_for(TEST_TENANT, vec![active_entry(&a), active_entry(&b)]);
    let (mut server, mut client) =
        connect_pair(&a, &b, verifier_a.clone(), verifier_b.clone()).await?;
    exchange_hello(&mut server, &mut client).await?;

    let past_expiry = a.identity.not_after_us + MICROS_PER_SECOND;
    verifier_a.set_now(past_expiry);
    verifier_b.set_now(past_expiry);
    assert_eq!(
        client.revalidate_peer_authorization(past_expiry),
        Err(LanTransportError::RosterVerificationFailed)
    );
    assert_eq!(
        client
            .send(frame(
                client.local_session_id(),
                LAN_PROTOCOL_VERSION,
                1,
                LanFrameKind::LanAck,
            ))
            .await,
        Err(LanTransportError::SessionClosed)
    );
    Ok(())
}

#[tokio::test]
async fn abort_closes_session_and_authorization_tracks_clock() -> Result<(), String> {
    let a = device_material(DEVICE_A, SEED_A)?;
    let b = device_material(DEVICE_B, SEED_B)?;
    let verifier_a = verifier_for(TEST_TENANT, both_devices(&a, &b));
    let verifier_b = verifier_for(TEST_TENANT, both_devices(&a, &b));
    let (mut server, mut client) =
        connect_pair(&a, &b, verifier_a.clone(), verifier_b.clone()).await?;

    assert!(client.peer_still_authorized());
    assert!(server.peer_still_authorized());
    let past_expiry = a.identity.not_after_us + MICROS_PER_SECOND;
    verifier_a.set_now(past_expiry);
    verifier_b.set_now(past_expiry);
    assert!(!client.peer_still_authorized());
    assert!(!server.peer_still_authorized());
    verifier_a.set_now(TEST_NOT_BEFORE_US + TEST_MINUTE_US);
    verifier_b.set_now(TEST_NOT_BEFORE_US + TEST_MINUTE_US);
    assert!(client.peer_still_authorized());

    client.abort().await.map_err(|e| e.to_string())?;
    assert_eq!(
        client
            .send(frame(
                client.local_session_id(),
                LAN_PROTOCOL_VERSION,
                0,
                LanFrameKind::LanHello,
            ))
            .await,
        Err(LanTransportError::SessionClosed)
    );
    assert_eq!(server.receive().await, Err(LanTransportError::Io));
    Ok(())
}

#[tokio::test]
async fn production_mode_rejects_loopback_listener() -> Result<(), String> {
    let a = device_material(DEVICE_A, SEED_A)?;
    let verifier = verifier_for(TEST_TENANT, vec![active_entry(&a)]);
    let listen = OpenSslLanTransport
        .listen(
            LanTransportConfig {
                listen_address: SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                    LAN_DEFAULT_TCP_PORT,
                ),
                mode: LanAddressMode::Production,
            },
            tls_materials(&a),
            verifier,
        )
        .await;
    assert!(matches!(listen, Err(LanTransportError::LoopbackForbidden)));
    Ok(())
}

#[tokio::test]
async fn production_client_rejects_tls12_weak_cipher_and_classic_group() -> Result<(), String> {
    for profile in [
        HostileTlsProfile::ClassicX25519,
        HostileTlsProfile::Tls12Only,
        HostileTlsProfile::Aes128GcmOnly,
    ] {
        expect_handshake_reject(connect_production_client_to_hostile(profile).await?)?;
    }
    Ok(())
}

#[tokio::test]
async fn production_server_rejects_tls12_weak_cipher_and_classic_group() -> Result<(), String> {
    for profile in [
        HostileTlsProfile::ClassicX25519,
        HostileTlsProfile::Tls12Only,
        HostileTlsProfile::Aes128GcmOnly,
    ] {
        expect_handshake_reject(connect_hostile_client_to_production(profile).await?)?;
    }
    Ok(())
}

#[test]
fn lan_b48b_named_limits_and_default_peer_port() {
    assert_eq!(LAN_SYNC_ROUND_INTERVAL_SECS, 30);
    assert_eq!(LAN_SESSION_IDLE_TIMEOUT_SECS, 300);
    assert_eq!(
        LanPeerAddress::with_default_port(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20))).port,
        LAN_DEFAULT_TCP_PORT
    );
}

#[test]
fn lan_b48b_dial_rule_is_deterministic_and_rejects_same_id() {
    assert!(lan_should_dial(DEVICE_A, DEVICE_B));
    assert!(!lan_should_dial(DEVICE_B, DEVICE_A));
    assert!(!lan_should_dial(DEVICE_A, DEVICE_A));
    assert!(lan_should_dial_device_ids(
        DeviceId::from_bytes(DEVICE_A),
        DeviceId::from_bytes(DEVICE_B),
    ));
}

#[test]
fn lan_b48b_idle_window_uses_named_limit() {
    let last_activity = Instant::now();
    assert!(!lan_session_is_idle(
        last_activity,
        last_activity + Duration::from_secs(LAN_SESSION_IDLE_TIMEOUT_SECS - 1),
    ));
    assert!(lan_session_is_idle(
        last_activity,
        last_activity + Duration::from_secs(LAN_SESSION_IDLE_TIMEOUT_SECS),
    ));
}

#[test]
fn lan_runtime_config_rejects_wildcard_listener_and_self_peers() {
    let local_device = DeviceId::from_bytes(DEVICE_A);
    let wildcard = LanRuntimeConfig {
        listen_address: Some(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            LAN_DEFAULT_TCP_PORT,
        )),
        mode: LanAddressMode::Production,
        peers: Vec::new(),
    };
    assert!(matches!(
        wildcard.validate(local_device),
        Err(LanRuntimeConfigError::InvalidListenAddress(
            LanTransportError::WildcardListenerForbidden
        ))
    ));

    let self_peer = LanRuntimeConfig {
        listen_address: None,
        mode: LanAddressMode::Production,
        peers: vec![LanPeerEndpoint {
            device_id: local_device,
            address: LanPeerAddress::with_default_port(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))),
        }],
    };
    assert_eq!(
        self_peer.validate(local_device),
        Err(LanRuntimeConfigError::LocalDeviceIsPeer)
    );
}

#[test]
fn lan_runtime_config_requires_listener_for_inbound_peers() {
    let local_device = DeviceId::from_bytes(DEVICE_B);
    let config = LanRuntimeConfig {
        listen_address: None,
        mode: LanAddressMode::Production,
        peers: vec![LanPeerEndpoint {
            device_id: DeviceId::from_bytes(DEVICE_A),
            address: LanPeerAddress::with_default_port(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))),
        }],
    };
    assert_eq!(
        config.validate(local_device),
        Err(LanRuntimeConfigError::ListenerRequiredForInboundPeer)
    );
}

#[tokio::test]
async fn lan_session_exchanges_hello_bilaterally() -> Result<(), String> {
    let a = device_material(DEVICE_A, SEED_A)?;
    let b = device_material(DEVICE_B, SEED_B)?;
    let devices = both_devices(&a, &b);
    let verifier_a = verifier_for(TEST_TENANT, devices.clone());
    let verifier_b = verifier_for(TEST_TENANT, devices);
    let (mut session_a, mut session_b) = connect_pair(&a, &b, verifier_a, verifier_b).await?;

    let (a_result, b_result) = tokio::join!(session_a.exchange_hello(), session_b.exchange_hello());
    a_result.map_err(|error| error.to_string())?;
    b_result.map_err(|error| error.to_string())?;
    Ok(())
}

// K2-β4 (ADR-0164 §13): zstd dictionary negotiation in the LAN hello exchange.
use atago_client_engine::lan_hello::decode_hello_body;
use atago_core::cbor::{encode, CborValue};
use atago_zstd_frame::{supported_dict_ids, DICT_ID_V1};

#[tokio::test]
async fn k2_beta4_new_peers_negotiate_the_shared_dictionary() -> Result<(), String> {
    let a = device_material(DEVICE_A, SEED_A)?;
    let b = device_material(DEVICE_B, SEED_B)?;
    let devices = both_devices(&a, &b);
    let verifier_a = verifier_for(TEST_TENANT, devices.clone());
    let verifier_b = verifier_for(TEST_TENANT, devices);
    let (mut session_a, mut session_b) = connect_pair(&a, &b, verifier_a, verifier_b).await?;
    assert_eq!(session_a.negotiated_dict_id(), None);
    assert_eq!(session_b.negotiated_dict_id(), None);

    let (a_result, b_result) = tokio::join!(session_a.exchange_hello(), session_b.exchange_hello());
    a_result.map_err(|error| error.to_string())?;
    b_result.map_err(|error| error.to_string())?;

    assert_eq!(session_a.negotiated_dict_id(), Some(DICT_ID_V1));
    assert_eq!(session_b.negotiated_dict_id(), Some(DICT_ID_V1));
    Ok(())
}

#[tokio::test]
async fn k2_beta4_legacy_peer_hello_negotiates_no_dictionary() -> Result<(), String> {
    let a = device_material(DEVICE_A, SEED_A)?;
    let b = device_material(DEVICE_B, SEED_B)?;
    let devices = both_devices(&a, &b);
    let verifier_a = verifier_for(TEST_TENANT, devices.clone());
    let verifier_b = verifier_for(TEST_TENANT, devices);
    let (mut server, mut client) = connect_pair(&a, &b, verifier_a, verifier_b).await?;

    // `client` plays an old build: its hello body is the legacy empty map and it never reads
    // the body of the peer's hello beyond canonical-CBOR validation done by `receive()`.
    let legacy_hello = frame(
        client.local_session_id(),
        LAN_PROTOCOL_VERSION,
        0,
        LanFrameKind::LanHello,
    );
    let (server_result, legacy_received) = tokio::join!(server.exchange_hello(), async {
        client
            .send(legacy_hello)
            .await
            .map_err(|error| error.to_string())?;
        client.receive().await.map_err(|error| error.to_string())
    });
    server_result.map_err(|error| error.to_string())?;

    let received = legacy_received?;
    assert_eq!(received.kind, LanFrameKind::LanHello);
    assert_eq!(
        decode_hello_body(&received.body_cbor),
        Ok(supported_dict_ids())
    );
    assert_eq!(server.negotiated_dict_id(), None);
    Ok(())
}

#[tokio::test]
async fn k2_beta4_malformed_dictionary_list_aborts_the_session() -> Result<(), String> {
    let a = device_material(DEVICE_A, SEED_A)?;
    let b = device_material(DEVICE_B, SEED_B)?;
    let devices = both_devices(&a, &b);
    let verifier_a = verifier_for(TEST_TENANT, devices.clone());
    let verifier_b = verifier_for(TEST_TENANT, devices);
    let (mut server, mut client) = connect_pair(&a, &b, verifier_a, verifier_b).await?;

    let reserved_id_list = [0u8; 4];
    let body_cbor = encode(&CborValue::Map(vec![(
        "supported_dict_ids",
        CborValue::Bytes(&reserved_id_list),
    )]))
    .map_err(|_| "test fixture encode failed".to_string())?;
    let hostile_hello = LanFrame {
        schema: 1,
        protocol_version: LAN_PROTOCOL_VERSION,
        session_id: client.local_session_id(),
        sequence: 0,
        kind: LanFrameKind::LanHello,
        body_cbor,
    };
    let (server_result, send_result) =
        tokio::join!(server.exchange_hello(), client.send(hostile_hello));
    send_result.map_err(|error| error.to_string())?;

    assert_eq!(server_result, Err(LanTransportError::InvalidFrame));
    assert_eq!(server.negotiated_dict_id(), None);
    assert_eq!(
        server.receive().await,
        Err(LanTransportError::SessionClosed)
    );
    Ok(())
}

// K2-β4 B-2 (ADR-0164): `LanEnvelopeBatch` bodies use the dictionary negotiated in `lan_hello`.
use atago_client_engine::constants::{LAN_COMPRESS_MIN_BODY_BYTES, LAN_FRAME_LENGTH_BYTES};
use atago_client_engine::lan_transport::{decode_lan_frame_with_dict, encode_lan_frame_with_dict};
use atago_zstd_frame::{compress_zstd_dict_or_plain, FRAME_MAGIC};

const K2_BETA4_SESSION_ID: [u8; LAN_SESSION_ID_LEN] = [0x4Bu8; LAN_SESSION_ID_LEN];
const K2_BETA4_SEQUENCE: u64 = 5;
const K2_BETA4_TEST_ZSTD_LEVEL: i32 = 3;
const K2_BETA4_FILL_BYTE: u8 = 0x42;
/// Payload size well above the threshold, so the dictionary form is always smaller.
const K2_BETA4_PAYLOAD_LEN: usize = 4 * LAN_COMPRESS_MIN_BODY_BYTES;
/// CBOR byte-string head with a 4-byte length; not the shortest form for lengths below 2^16.
const K2_BETA4_NON_SHORTEST_BYTES_HEAD: u8 = 0x5a;

fn k2_beta4_compressible_body() -> Result<Vec<u8>, String> {
    let payload = vec![K2_BETA4_FILL_BYTE; K2_BETA4_PAYLOAD_LEN];
    encode(&CborValue::Map(vec![(
        "envelopes",
        CborValue::Bytes(&payload),
    )]))
    .map_err(|_| "test fixture encode failed".to_string())
}

fn k2_beta4_frame(kind: LanFrameKind, body_cbor: Vec<u8>) -> LanFrame {
    LanFrame {
        schema: 1,
        protocol_version: LAN_PROTOCOL_VERSION,
        session_id: K2_BETA4_SESSION_ID,
        sequence: K2_BETA4_SEQUENCE,
        kind,
        body_cbor,
    }
}

/// Length-prefixed `lan_envelope_batch` wire around `body` with no body validation, so a test
/// can put bytes on the wire that the production encoder refuses to produce.
fn k2_beta4_raw_envelope_batch_wire(body: &[u8]) -> Result<Vec<u8>, String> {
    let outer = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(1)),
        (
            "protocol_version",
            CborValue::Uint(u64::from(LAN_PROTOCOL_VERSION)),
        ),
        ("session_id", CborValue::Bytes(&K2_BETA4_SESSION_ID)),
        ("sequence", CborValue::Uint(K2_BETA4_SEQUENCE)),
        ("kind", CborValue::Text("lan_envelope_batch")),
        ("body", CborValue::Bytes(body)),
    ]))
    .map_err(|_| "test fixture encode failed".to_string())?;
    let length = u32::try_from(outer.len()).map_err(|_| "test wire too large".to_string())?;
    let mut wire = Vec::with_capacity(LAN_FRAME_LENGTH_BYTES.saturating_add(outer.len()));
    wire.extend_from_slice(&length.to_be_bytes());
    wire.extend_from_slice(&outer);
    Ok(wire)
}

fn k2_beta4_contains_frame_magic(wire: &[u8]) -> bool {
    wire.windows(FRAME_MAGIC.len())
        .any(|window| window == FRAME_MAGIC)
}

#[test]
fn k2_beta4_envelope_batch_is_compressed_with_the_negotiated_dictionary() -> Result<(), String> {
    let frame = k2_beta4_frame(
        LanFrameKind::LanEnvelopeBatch,
        k2_beta4_compressible_body()?,
    );
    let plain_wire = encode_lan_frame(&frame).map_err(|error| error.to_string())?;
    let packed_wire =
        encode_lan_frame_with_dict(&frame, Some(DICT_ID_V1)).map_err(|error| error.to_string())?;

    assert!(packed_wire.len() < plain_wire.len());
    assert!(k2_beta4_contains_frame_magic(&packed_wire));
    assert!(!k2_beta4_contains_frame_magic(&plain_wire));
    assert_eq!(
        decode_lan_frame_with_dict(&packed_wire, Some(DICT_ID_V1)),
        Ok(frame)
    );
    Ok(())
}

#[test]
fn k2_beta4_without_dictionary_the_wire_matches_the_legacy_encoding() -> Result<(), String> {
    let frame = k2_beta4_frame(
        LanFrameKind::LanEnvelopeBatch,
        k2_beta4_compressible_body()?,
    );
    let legacy_wire = encode_lan_frame(&frame).map_err(|error| error.to_string())?;

    assert_eq!(
        encode_lan_frame_with_dict(&frame, None),
        Ok(legacy_wire.clone())
    );
    assert_eq!(
        decode_lan_frame_with_dict(&legacy_wire, None),
        Ok(frame.clone())
    );
    // Plain bodies stay valid after negotiation: bodies below the threshold are never wrapped.
    assert_eq!(
        decode_lan_frame_with_dict(&legacy_wire, Some(DICT_ID_V1)),
        Ok(frame)
    );
    Ok(())
}

#[test]
fn k2_beta4_other_frame_kinds_stay_plain_on_the_wire() -> Result<(), String> {
    let frame = k2_beta4_frame(
        LanFrameKind::LanBucketSummary,
        k2_beta4_compressible_body()?,
    );
    assert_eq!(
        encode_lan_frame_with_dict(&frame, Some(DICT_ID_V1)),
        encode_lan_frame(&frame)
    );
    Ok(())
}

#[test]
fn k2_beta4_compressed_wire_without_negotiated_dictionary_is_rejected() -> Result<(), String> {
    let frame = k2_beta4_frame(
        LanFrameKind::LanEnvelopeBatch,
        k2_beta4_compressible_body()?,
    );
    let packed_wire =
        encode_lan_frame_with_dict(&frame, Some(DICT_ID_V1)).map_err(|error| error.to_string())?;

    assert_eq!(
        decode_lan_frame(&packed_wire),
        Err(LanTransportError::InvalidFrame)
    );
    assert_eq!(
        decode_lan_frame_with_dict(&packed_wire, None),
        Err(LanTransportError::InvalidFrame)
    );
    Ok(())
}

#[test]
fn k2_beta4_non_canonical_decompressed_body_is_rejected() -> Result<(), String> {
    // Positive control: the raw wire builder yields a frame the decoder accepts.
    let canonical = k2_beta4_compressible_body()?;
    let expected = k2_beta4_frame(LanFrameKind::LanEnvelopeBatch, canonical.clone());
    let packed_canonical =
        compress_zstd_dict_or_plain(&canonical, Some(DICT_ID_V1), K2_BETA4_TEST_ZSTD_LEVEL)
            .map_err(|_| "test fixture compress failed".to_string())?;
    let control_wire = k2_beta4_raw_envelope_batch_wire(&packed_canonical)?;
    assert_eq!(
        decode_lan_frame_with_dict(&control_wire, Some(DICT_ID_V1)),
        Ok(expected)
    );

    let payload_len =
        u32::try_from(K2_BETA4_PAYLOAD_LEN).map_err(|_| "test payload too large".to_string())?;
    let mut non_canonical = vec![K2_BETA4_NON_SHORTEST_BYTES_HEAD];
    non_canonical.extend_from_slice(&payload_len.to_be_bytes());
    non_canonical.resize(
        non_canonical.len().saturating_add(K2_BETA4_PAYLOAD_LEN),
        K2_BETA4_FILL_BYTE,
    );
    let packed =
        compress_zstd_dict_or_plain(&non_canonical, Some(DICT_ID_V1), K2_BETA4_TEST_ZSTD_LEVEL)
            .map_err(|_| "test fixture compress failed".to_string())?;
    assert!(packed.starts_with(&FRAME_MAGIC));
    let wire = k2_beta4_raw_envelope_batch_wire(&packed)?;

    assert_eq!(
        decode_lan_frame_with_dict(&wire, Some(DICT_ID_V1)),
        Err(LanTransportError::InvalidFrame)
    );
    Ok(())
}

#[tokio::test]
async fn k2_beta4_new_peers_exchange_compressible_envelope_batches() -> Result<(), String> {
    let a = device_material(DEVICE_A, SEED_A)?;
    let b = device_material(DEVICE_B, SEED_B)?;
    let devices = both_devices(&a, &b);
    let verifier_a = verifier_for(TEST_TENANT, devices.clone());
    let verifier_b = verifier_for(TEST_TENANT, devices);
    let (mut session_a, mut session_b) = connect_pair(&a, &b, verifier_a, verifier_b).await?;
    let (a_hello, b_hello) = tokio::join!(session_a.exchange_hello(), session_b.exchange_hello());
    a_hello.map_err(|error| error.to_string())?;
    b_hello.map_err(|error| error.to_string())?;
    assert_eq!(session_a.negotiated_dict_id(), Some(DICT_ID_V1));
    assert_eq!(session_b.negotiated_dict_id(), Some(DICT_ID_V1));
    let body = k2_beta4_compressible_body()?;

    let (a_result, b_result) = tokio::join!(
        session_a.exchange_body(LanFrameKind::LanEnvelopeBatch, body.clone()),
        session_b.exchange_body(LanFrameKind::LanEnvelopeBatch, body.clone())
    );
    for received in [a_result, b_result] {
        let received = received.map_err(|error| error.to_string())?;
        assert_eq!(received.kind, LanFrameKind::LanEnvelopeBatch);
        assert_eq!(received.body_cbor, body);
    }

    let (send_result, receive_result) = tokio::join!(
        session_a.send_body(LanFrameKind::LanEnvelopeBatch, body.clone()),
        session_b.receive()
    );
    send_result.map_err(|error| error.to_string())?;
    let received = receive_result.map_err(|error| error.to_string())?;
    assert_eq!(received.kind, LanFrameKind::LanEnvelopeBatch);
    assert_eq!(received.body_cbor, body);
    Ok(())
}

#[tokio::test]
async fn k2_beta4_peer_without_dictionary_receives_plain_envelope_batches() -> Result<(), String> {
    let a = device_material(DEVICE_A, SEED_A)?;
    let b = device_material(DEVICE_B, SEED_B)?;
    let devices = both_devices(&a, &b);
    let verifier_a = verifier_for(TEST_TENANT, devices.clone());
    let verifier_b = verifier_for(TEST_TENANT, devices);
    let (mut server, mut client) = connect_pair(&a, &b, verifier_a, verifier_b).await?;

    // `client` plays an old build: legacy empty hello, so its own `negotiated_dict_id` stays
    // `None` and its `receive()` rejects any dictionary frame.
    let legacy_hello = frame(
        client.local_session_id(),
        LAN_PROTOCOL_VERSION,
        0,
        LanFrameKind::LanHello,
    );
    let (server_result, legacy_received) = tokio::join!(server.exchange_hello(), async {
        client
            .send(legacy_hello)
            .await
            .map_err(|error| error.to_string())?;
        client.receive().await.map_err(|error| error.to_string())
    });
    server_result.map_err(|error| error.to_string())?;
    legacy_received?;
    assert_eq!(server.negotiated_dict_id(), None);
    let body = k2_beta4_compressible_body()?;

    let (send_result, receive_result) = tokio::join!(
        server.send_body(LanFrameKind::LanEnvelopeBatch, body.clone()),
        client.receive()
    );
    send_result.map_err(|error| error.to_string())?;
    let received = receive_result.map_err(|error| error.to_string())?;
    assert_eq!(received.kind, LanFrameKind::LanEnvelopeBatch);
    assert_eq!(received.body_cbor, body);
    Ok(())
}
