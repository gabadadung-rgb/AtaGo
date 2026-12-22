//! Strict TLS 1.3 LAN transport with roster-bound peer identity (`ADR-0144`, B4.1/B4.3).
//!
//! TLS proves channel security and private-key possession; peer identity is proven at the
//! application layer against the local store roster via [`LanRosterVerifier`]. No X.509 CA
//! trust list asserts peer identity on its own (`ADR-0144` §2.3.2).

use std::fmt;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::constants::ED25519_SEED_LEN;
use atago_core::error::DomainError;
use atago_core::ids::DeviceId;
use atago_zstd_frame::{negotiate_dict_id, supported_dict_ids};
use openssl::pkey::{Id, PKey, Private};
use openssl::rand::rand_bytes;
use openssl::ssl::{
    Ssl, SslAcceptor, SslAcceptorBuilder, SslConnector, SslConnectorBuilder, SslMethod,
    SslVerifyMode, SslVersion,
};
use openssl::x509::X509;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_openssl::SslStream as TokioSslStream;
use zeroize::Zeroizing;

use crate::constants::{
    LAN_FRAME_LENGTH_BYTES, LAN_FRAME_SCHEMA_V1, LAN_HANDSHAKE_TIMEOUT_SECS, LAN_IDLE_TIMEOUT_SECS,
    LAN_MAX_FRAME_BYTES, LAN_PROTOCOL_VERSION, LAN_READ_TIMEOUT_SECS, LAN_SESSION_ID_LEN,
    LAN_TLS13_GROUPS, LAN_WRITE_TIMEOUT_SECS, STRICT_TLS13_CIPHERSUITES,
};
use crate::lan_body_codec::{unwrap_body_from_wire, wrap_body_for_wire};
use crate::lan_certificate::{
    parse_lan_certificate, verify_stored_lan_certificate, LanCertificateError,
    LanCertificateIdentity, LanRosterVerifier, LanVerifiedSessionIdentity,
};
use crate::lan_hello::{decode_hello_body, encode_hello_body};
use crate::peer_roster::{StoreRosterSnapshot, StoredStoreRoster};
use tokio::sync::Notify;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LanFrameKind {
    LanHello,
    LanRosterSnapshot,
    LanBucketSummary,
    LanBucketRequest,
    LanEnvelopeBatch,
    LanPiiSyncBatch,
    LanFulfillmentRelease,
    LanOwnerAlert,
    LanAck,
    LanError,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanFrame {
    pub schema: u64,
    pub protocol_version: u32,
    pub session_id: [u8; LAN_SESSION_ID_LEN],
    pub sequence: u64,
    pub kind: LanFrameKind,
    pub body_cbor: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanPeerAddress {
    pub host: IpAddr,
    pub port: u16,
}

impl LanPeerAddress {
    pub fn with_default_port(host: IpAddr) -> Self {
        Self {
            host,
            port: crate::constants::LAN_DEFAULT_TCP_PORT,
        }
    }
}

/// One manually configured peer and the tenant device identity it must prove.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanPeerEndpoint {
    pub device_id: DeviceId,
    pub address: LanPeerAddress,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LanRuntimeConfigError {
    InvalidListenAddress(LanTransportError),
    InvalidPeerAddress(LanTransportError),
    LocalDeviceIsPeer,
    DuplicatePeerDevice,
    DuplicatePeerAddress,
    PeerPortInvalid,
    ListenerRequiredForInboundPeer,
}

impl fmt::Display for LanRuntimeConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidListenAddress(error) => {
                write!(f, "Alamat listener LAN tidak valid: {error}")
            }
            Self::InvalidPeerAddress(error) => write!(f, "Alamat peer LAN tidak valid: {error}"),
            Self::LocalDeviceIsPeer => {
                write!(f, "Perangkat lokal tidak boleh terdaftar sebagai peer LAN.")
            }
            Self::DuplicatePeerDevice => write!(f, "Daftar peer LAN memuat device_id ganda."),
            Self::DuplicatePeerAddress => write!(f, "Daftar peer LAN memuat alamat ganda."),
            Self::PeerPortInvalid => write!(f, "Port peer LAN tidak valid."),
            Self::ListenerRequiredForInboundPeer => {
                write!(
                    f,
                    "Listener LAN wajib aktif untuk peer yang akan melakukan dial."
                )
            }
        }
    }
}

impl std::error::Error for LanRuntimeConfigError {}

/// In-memory LAN runtime configuration (`ADR-0149`, B4.8b).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanRuntimeConfig {
    pub listen_address: Option<SocketAddr>,
    pub mode: LanAddressMode,
    pub peers: Vec<LanPeerEndpoint>,
}

impl LanRuntimeConfig {
    pub fn disabled() -> Self {
        Self {
            listen_address: None,
            mode: LanAddressMode::Production,
            peers: Vec::new(),
        }
    }

    pub fn validate(&self, local_device_id: DeviceId) -> Result<(), LanRuntimeConfigError> {
        if let Some(address) = self.listen_address {
            validate_lan_listener_address(address, self.mode)
                .map_err(LanRuntimeConfigError::InvalidListenAddress)?;
        }
        validate_lan_peers(
            &self.peers,
            local_device_id,
            self.listen_address.is_some(),
            self.mode,
        )
    }
}

fn validate_lan_peers(
    peers: &[LanPeerEndpoint],
    local_device_id: DeviceId,
    listener_enabled: bool,
    mode: LanAddressMode,
) -> Result<(), LanRuntimeConfigError> {
    for (index, peer) in peers.iter().enumerate() {
        validate_lan_peer_address(peer.address.host, mode)
            .map_err(LanRuntimeConfigError::InvalidPeerAddress)?;
        if peer.address.port == 0 {
            return Err(LanRuntimeConfigError::PeerPortInvalid);
        }
        if peer.device_id == local_device_id {
            return Err(LanRuntimeConfigError::LocalDeviceIsPeer);
        }
        if !listener_enabled && !lan_should_dial_device_ids(local_device_id, peer.device_id) {
            return Err(LanRuntimeConfigError::ListenerRequiredForInboundPeer);
        }
        if peers
            .iter()
            .take(index)
            .any(|previous| previous.device_id == peer.device_id)
        {
            return Err(LanRuntimeConfigError::DuplicatePeerDevice);
        }
        if peers
            .iter()
            .take(index)
            .any(|previous| previous.address == peer.address)
        {
            return Err(LanRuntimeConfigError::DuplicatePeerAddress);
        }
    }
    Ok(())
}

/// Loopback policy for listeners and peer endpoints (`ADR-0144` §2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LanAddressMode {
    Production,
    TestLoopback,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanTransportConfig {
    pub listen_address: SocketAddr,
    pub mode: LanAddressMode,
}

/// Identity materials for the local side of a LAN mTLS session.
///
/// The private key is never carried as PEM; it stays behind [`LanDeviceTlsKeyPort`].
#[derive(Clone)]
pub struct LanTlsMaterials {
    pub certificate_pem: Vec<u8>,
    pub device_key: Arc<dyn LanDeviceTlsKeyPort>,
}

/// Keystore-bounded device TLS key port (`ADR-0144` §2.3.4).
pub trait LanDeviceTlsKeyPort: Send + Sync {
    fn device_id(&self) -> DeviceId;
    fn build_tls_pkey(&self) -> Result<PKey<Private>, LanTransportError>;
}

/// Software adapter holding the Ed25519 seed in `Zeroizing` RAM (tests and software clients).
pub struct SoftwareEd25519LanTlsKey {
    device_id: DeviceId,
    seed: Zeroizing<[u8; ED25519_SEED_LEN]>,
}

impl SoftwareEd25519LanTlsKey {
    pub fn new(device_id: DeviceId, seed: Zeroizing<[u8; ED25519_SEED_LEN]>) -> Self {
        Self { device_id, seed }
    }
}

impl LanDeviceTlsKeyPort for SoftwareEd25519LanTlsKey {
    fn device_id(&self) -> DeviceId {
        self.device_id
    }

    fn build_tls_pkey(&self) -> Result<PKey<Private>, LanTransportError> {
        PKey::private_key_from_raw_bytes(self.seed.as_slice(), Id::ED25519)
            .map_err(|_| LanTransportError::TlsSetupFailed)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LanTransportError {
    InvalidFrame,
    FrameTooLarge,
    FrameLengthInvalid,
    FrameKindInvalid,
    TlsSetupFailed,
    TlsHandshakeFailed,
    TlsVersionRejected,
    TlsCipherRejected,
    PeerCertificateRequired,
    RosterVerificationFailed,
    WildcardListenerForbidden,
    LoopbackForbidden,
    EntropyFailed,
    SessionIdentityMismatch,
    ProtocolVersionRejected,
    Io,
    Timeout,
    SessionClosed,
}

impl fmt::Display for LanTransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidFrame => write!(f, "Frame LAN tidak sesuai kontrak."),
            Self::FrameTooLarge => write!(f, "Ukuran frame LAN melebihi batas."),
            Self::FrameLengthInvalid => write!(f, "Panjang frame LAN tidak valid."),
            Self::FrameKindInvalid => write!(f, "Jenis frame LAN tidak dikenal."),
            Self::TlsSetupFailed => write!(f, "Konfigurasi TLS LAN gagal."),
            Self::TlsHandshakeFailed => write!(f, "Jabat tangan mTLS LAN gagal."),
            Self::TlsVersionRejected => write!(f, "Versi TLS LAN tidak memenuhi TLS 1.3."),
            Self::TlsCipherRejected => write!(f, "Cipher TLS LAN tidak memenuhi izin."),
            Self::PeerCertificateRequired => {
                write!(f, "Sertifikat perangkat peer wajib diberikan.")
            }
            Self::RosterVerificationFailed => {
                write!(f, "Identitas peer LAN tidak lulus pemeriksaan roster.")
            }
            Self::WildcardListenerForbidden => {
                write!(f, "Listener LAN tidak boleh memakai wildcard.")
            }
            Self::LoopbackForbidden => {
                write!(f, "Alamat loopback LAN hanya diizinkan pada pengujian.")
            }
            Self::EntropyFailed => write!(f, "Sumber keacakan LAN tidak tersedia."),
            Self::SessionIdentityMismatch => {
                write!(f, "Identitas sesi peer LAN tidak konsisten.")
            }
            Self::ProtocolVersionRejected => {
                write!(f, "Versi protokol LAN peer tidak didukung.")
            }
            Self::Io => write!(f, "Sambungan LAN terputus."),
            Self::Timeout => write!(f, "Sambungan LAN melewati batas waktu."),
            Self::SessionClosed => write!(f, "Sesi LAN sudah ditutup."),
        }
    }
}

impl std::error::Error for LanTransportError {}

pub fn validate_lan_listener_address(
    address: SocketAddr,
    mode: LanAddressMode,
) -> Result<(), LanTransportError> {
    if address.ip().is_unspecified() || address.ip().is_multicast() {
        return Err(LanTransportError::WildcardListenerForbidden);
    }
    if let IpAddr::V4(ip) = address.ip() {
        if ip.is_broadcast() {
            return Err(LanTransportError::WildcardListenerForbidden);
        }
    }
    if mode == LanAddressMode::Production && address.ip().is_loopback() {
        return Err(LanTransportError::LoopbackForbidden);
    }
    Ok(())
}

pub fn validate_lan_peer_address(
    host: IpAddr,
    mode: LanAddressMode,
) -> Result<(), LanTransportError> {
    if host.is_multicast() || host.is_unspecified() {
        return Err(LanTransportError::WildcardListenerForbidden);
    }
    if let IpAddr::V4(ip) = host {
        if ip.is_broadcast() {
            return Err(LanTransportError::WildcardListenerForbidden);
        }
    }
    if mode == LanAddressMode::Production && host.is_loopback() {
        return Err(LanTransportError::LoopbackForbidden);
    }
    Ok(())
}

/// Deterministically chooses the dialing side for a manual LAN peer pair.
///
/// The smaller raw 16-byte network-order `device_id` dials; equal IDs cannot form a peer pair.
pub fn lan_should_dial(
    local_device_id: [u8; atago_core::constants::UUID_LEN],
    peer_device_id: [u8; atago_core::constants::UUID_LEN],
) -> bool {
    local_device_id != peer_device_id && local_device_id < peer_device_id
}

pub fn lan_should_dial_device_ids(local_device_id: DeviceId, peer_device_id: DeviceId) -> bool {
    lan_should_dial(*local_device_id.as_bytes(), *peer_device_id.as_bytes())
}

pub fn lan_session_is_idle(last_activity: Instant, now: Instant) -> bool {
    now.saturating_duration_since(last_activity).as_secs()
        >= crate::constants::LAN_SESSION_IDLE_TIMEOUT_SECS
}

pub fn encode_lan_frame(frame: &LanFrame) -> Result<Vec<u8>, LanTransportError> {
    encode_lan_frame_with_dict(frame, None)
}

pub fn encode_lan_frame_with_dict(
    frame: &LanFrame,
    dict_id: Option<u32>,
) -> Result<Vec<u8>, LanTransportError> {
    validate_frame(frame)?;
    let wire_body = wrap_body_for_wire(&frame.kind, &frame.body_cbor, dict_id)
        .map_err(|_| LanTransportError::InvalidFrame)?;
    let cbor =
        encode_lan_frame_cbor(frame, &wire_body).map_err(|_| LanTransportError::InvalidFrame)?;
    if cbor.len() > LAN_MAX_FRAME_BYTES {
        return Err(LanTransportError::FrameTooLarge);
    }
    let length = u32::try_from(cbor.len()).map_err(|_| LanTransportError::FrameTooLarge)?;
    let mut wire = Vec::with_capacity(LAN_FRAME_LENGTH_BYTES.saturating_add(cbor.len()));
    wire.extend_from_slice(&length.to_be_bytes());
    wire.extend_from_slice(&cbor);
    Ok(wire)
}

pub fn decode_lan_frame(wire: &[u8]) -> Result<LanFrame, LanTransportError> {
    decode_lan_frame_with_dict(wire, None)
}

pub fn decode_lan_frame_with_dict(
    wire: &[u8],
    dict_id: Option<u32>,
) -> Result<LanFrame, LanTransportError> {
    if wire.len() < LAN_FRAME_LENGTH_BYTES {
        return Err(LanTransportError::FrameLengthInvalid);
    }
    let length_bytes: [u8; LAN_FRAME_LENGTH_BYTES] = wire
        .get(..LAN_FRAME_LENGTH_BYTES)
        .ok_or(LanTransportError::FrameLengthInvalid)?
        .try_into()
        .map_err(|_| LanTransportError::FrameLengthInvalid)?;
    let length = u32::from_be_bytes(length_bytes) as usize;
    if length > LAN_MAX_FRAME_BYTES {
        return Err(LanTransportError::FrameTooLarge);
    }
    let body = wire
        .get(LAN_FRAME_LENGTH_BYTES..LAN_FRAME_LENGTH_BYTES.saturating_add(length))
        .ok_or(LanTransportError::FrameLengthInvalid)?;
    if LAN_FRAME_LENGTH_BYTES.saturating_add(length) != wire.len() {
        return Err(LanTransportError::FrameLengthInvalid);
    }
    decode_lan_frame_cbor(body, dict_id)
}

fn validate_frame(frame: &LanFrame) -> Result<(), LanTransportError> {
    if frame.schema < 1 || frame.protocol_version < 1 {
        return Err(LanTransportError::InvalidFrame);
    }
    if frame.body_cbor.len() >= LAN_MAX_FRAME_BYTES {
        return Err(LanTransportError::FrameTooLarge);
    }
    let decoded =
        decode_deterministic(&frame.body_cbor).map_err(|_| LanTransportError::InvalidFrame)?;
    let canonical = encode(&decoded).map_err(|_| LanTransportError::InvalidFrame)?;
    if canonical != frame.body_cbor {
        return Err(LanTransportError::InvalidFrame);
    }
    Ok(())
}

fn encode_lan_frame_cbor(frame: &LanFrame, wire_body: &[u8]) -> Result<Vec<u8>, DomainError> {
    let kind = lan_frame_kind_text(frame.kind.clone());
    let root = CborValue::Map(vec![
        ("schema", CborValue::Uint(frame.schema)),
        (
            "protocol_version",
            CborValue::Uint(u64::from(frame.protocol_version)),
        ),
        ("session_id", CborValue::Bytes(frame.session_id.as_slice())),
        ("sequence", CborValue::Uint(frame.sequence)),
        ("kind", CborValue::Text(kind)),
        ("body", CborValue::Bytes(wire_body)),
    ]);
    encode(&root)
}

fn lan_frame_kind_text(kind: LanFrameKind) -> &'static str {
    match kind {
        LanFrameKind::LanHello => "lan_hello",
        LanFrameKind::LanRosterSnapshot => "lan_roster_snapshot",
        LanFrameKind::LanBucketSummary => "lan_bucket_summary",
        LanFrameKind::LanBucketRequest => "lan_bucket_request",
        LanFrameKind::LanEnvelopeBatch => "lan_envelope_batch",
        LanFrameKind::LanPiiSyncBatch => "lan_pii_sync_batch",
        LanFrameKind::LanFulfillmentRelease => "lan_fulfillment_release",
        LanFrameKind::LanOwnerAlert => "lan_owner_alert",
        LanFrameKind::LanAck => "lan_ack",
        LanFrameKind::LanError => "lan_error",
    }
}

fn decode_lan_frame_cbor(body: &[u8], dict_id: Option<u32>) -> Result<LanFrame, LanTransportError> {
    let root = decode_deterministic(body).map_err(|_| LanTransportError::InvalidFrame)?;
    let CborValue::Map(entries) = root else {
        return Err(LanTransportError::InvalidFrame);
    };
    if entries.len() != 6 {
        return Err(LanTransportError::InvalidFrame);
    }
    let schema = cbor_u64(entries.as_slice(), "schema").ok_or(LanTransportError::InvalidFrame)?;
    let protocol_version =
        cbor_u64(entries.as_slice(), "protocol_version").ok_or(LanTransportError::InvalidFrame)?;
    let protocol_version =
        u32::try_from(protocol_version).map_err(|_| LanTransportError::InvalidFrame)?;
    let session_id =
        cbor_bytes(entries.as_slice(), "session_id").ok_or(LanTransportError::InvalidFrame)?;
    let session_id: [u8; LAN_SESSION_ID_LEN] = session_id
        .try_into()
        .map_err(|_| LanTransportError::InvalidFrame)?;
    let sequence =
        cbor_u64(entries.as_slice(), "sequence").ok_or(LanTransportError::InvalidFrame)?;
    let kind = cbor_kind(entries.as_slice()).ok_or(LanTransportError::FrameKindInvalid)?;
    let wire_body =
        cbor_bytes(entries.as_slice(), "body").ok_or(LanTransportError::InvalidFrame)?;
    let body_cbor = unwrap_body_from_wire(&kind, wire_body, dict_id)
        .map_err(|_| LanTransportError::InvalidFrame)?;
    let frame = LanFrame {
        schema,
        protocol_version,
        session_id,
        sequence,
        kind,
        body_cbor,
    };
    validate_frame(&frame)?;
    Ok(frame)
}

fn cbor_u64(entries: &[(&str, CborValue<'_>)], key: &str) -> Option<u64> {
    entries.iter().find_map(|(candidate, value)| {
        if *candidate == key {
            if let CborValue::Uint(raw) = value {
                return Some(*raw);
            }
        }
        None
    })
}

fn cbor_bytes<'a>(entries: &'a [(&str, CborValue<'a>)], key: &str) -> Option<&'a [u8]> {
    entries.iter().find_map(|(candidate, value)| {
        if *candidate == key {
            if let CborValue::Bytes(raw) = value {
                return Some(*raw);
            }
        }
        None
    })
}

fn cbor_kind(entries: &[(&str, CborValue<'_>)]) -> Option<LanFrameKind> {
    let kind = entries.iter().find_map(|(candidate, value)| {
        if *candidate == "kind" {
            if let CborValue::Text(raw) = value {
                return Some(*raw);
            }
        }
        None
    })?;
    match kind {
        "lan_hello" => Some(LanFrameKind::LanHello),
        "lan_roster_snapshot" => Some(LanFrameKind::LanRosterSnapshot),
        "lan_bucket_summary" => Some(LanFrameKind::LanBucketSummary),
        "lan_bucket_request" => Some(LanFrameKind::LanBucketRequest),
        "lan_envelope_batch" => Some(LanFrameKind::LanEnvelopeBatch),
        "lan_pii_sync_batch" => Some(LanFrameKind::LanPiiSyncBatch),
        "lan_fulfillment_release" => Some(LanFrameKind::LanFulfillmentRelease),
        "lan_owner_alert" => Some(LanFrameKind::LanOwnerAlert),
        "lan_ack" => Some(LanFrameKind::LanAck),
        "lan_error" => Some(LanFrameKind::LanError),
        _ => None,
    }
}

pub struct LanListener {
    tcp: TcpListener,
    acceptor: Arc<SslAcceptor>,
    verifier: Arc<dyn LanRosterVerifier>,
}

impl LanListener {
    pub async fn accept(&self) -> Result<LanSession, LanTransportError> {
        let (tcp, _) = tokio::time::timeout(
            Duration::from_secs(LAN_IDLE_TIMEOUT_SECS),
            self.tcp.accept(),
        )
        .await
        .map_err(|_| LanTransportError::Timeout)?
        .map_err(|_| LanTransportError::Io)?;
        accept_lan_session(self.acceptor.as_ref(), &self.verifier, tcp).await
    }
}

/// A roster-verified LAN peer session (`ADR-0144` §2.6).
pub struct LanSession {
    tls: TokioSslStream<TcpStream>,
    verifier: Arc<dyn LanRosterVerifier>,
    peer_identity: LanCertificateIdentity,
    peer_address: IpAddr,
    identity: LanVerifiedSessionIdentity,
    local_session_id: [u8; LAN_SESSION_ID_LEN],
    peer_session_id: Option<[u8; LAN_SESSION_ID_LEN]>,
    next_send: u64,
    next_receive: u64,
    received_first: bool,
    aborted: bool,
    authorization_invalidated: Arc<AtomicBool>,
    sent_hello: bool,
    close_notify: Arc<Notify>,
    roster_exchanged: bool,
    last_activity: Instant,
    negotiated_dict_id: Option<u32>,
}

impl LanSession {
    pub fn identity(&self) -> &LanVerifiedSessionIdentity {
        &self.identity
    }

    pub fn peer_address(&self) -> IpAddr {
        self.peer_address
    }

    /// Zstd dictionary id agreed in the hello exchange; `None` means no compression
    /// (legacy peer or no shared dictionary, `ADR-0164` §13). Lives only as long as the session.
    pub fn negotiated_dict_id(&self) -> Option<u32> {
        self.negotiated_dict_id
    }

    fn touch_activity(&mut self) {
        self.last_activity = Instant::now();
    }

    /// Closes the session when no frame activity occurred for the LAN idle window.
    pub fn close_if_idle(&mut self, now: Instant) -> bool {
        if lan_session_is_idle(self.last_activity, now) {
            self.authorization_invalidated
                .store(true, AtomicOrdering::SeqCst);
            self.close_notify.notify_waiters();
            return true;
        }
        false
    }

    pub fn idle_deadline(&self) -> Instant {
        self.last_activity + Duration::from_secs(crate::constants::LAN_SESSION_IDLE_TIMEOUT_SECS)
    }

    pub fn local_session_id(&self) -> [u8; LAN_SESSION_ID_LEN] {
        self.local_session_id
    }

    /// True while the peer identity still matches the current roster (freshness, key, status).
    pub fn peer_still_authorized(&self) -> bool {
        self.verifier.still_valid(&self.peer_identity)
    }

    pub fn revalidate_peer_authorization(
        &mut self,
        _now_unix_micros: i64,
    ) -> Result<(), LanTransportError> {
        if self.authorization_invalidated.load(AtomicOrdering::SeqCst)
            || !self.peer_still_authorized()
        {
            self.authorization_invalidated
                .store(true, AtomicOrdering::SeqCst);
            return Err(LanTransportError::RosterVerificationFailed);
        }
        Ok(())
    }

    pub(crate) fn verify_peer_against(
        &self,
        stored_roster: &StoredStoreRoster,
        now_unix_micros: i64,
    ) -> Result<(), LanCertificateError> {
        verify_stored_lan_certificate(&self.peer_identity, stored_roster, now_unix_micros)
            .map(|_| ())
    }

    /// Closes the session immediately (roster revocation, rotation, or shift lock).
    pub async fn abort(&mut self) -> Result<(), LanTransportError> {
        if self.aborted {
            return Ok(());
        }
        self.aborted = true;
        self.authorization_invalidated
            .store(true, AtomicOrdering::SeqCst);
        self.tls
            .get_mut()
            .shutdown()
            .await
            .map_err(|_| LanTransportError::Io)
    }

    pub async fn send(&mut self, frame: LanFrame) -> Result<(), LanTransportError> {
        self.ensure_open()?;
        if frame.session_id != self.local_session_id {
            return Err(LanTransportError::SessionIdentityMismatch);
        }
        if frame.sequence != self.next_send {
            return Err(LanTransportError::InvalidFrame);
        }
        let is_initial_hello = frame.kind == LanFrameKind::LanHello && frame.sequence == 0;
        let wire = encode_lan_frame_with_dict(&frame, self.negotiated_dict_id)?;
        write_lan_wire(&mut self.tls, &wire).await?;
        self.next_send = self
            .next_send
            .checked_add(1)
            .ok_or(LanTransportError::InvalidFrame)?;
        self.sent_hello |= is_initial_hello;
        self.touch_activity();
        Ok(())
    }

    pub async fn exchange_hello(&mut self) -> Result<(), LanTransportError> {
        let body_cbor = encode_hello_body(&supported_dict_ids())
            .map_err(|_| LanTransportError::InvalidFrame)?;
        let frame = LanFrame {
            schema: LAN_FRAME_SCHEMA_V1,
            protocol_version: LAN_PROTOCOL_VERSION,
            session_id: self.local_session_id,
            sequence: 0,
            kind: LanFrameKind::LanHello,
            body_cbor,
        };
        match self.exchange_hello_inner(frame).await {
            Ok(()) => Ok(()),
            Err(error) => {
                self.abort().await?;
                Err(error)
            }
        }
    }

    async fn exchange_hello_inner(&mut self, frame: LanFrame) -> Result<(), LanTransportError> {
        self.send(frame).await?;
        let peer_frame = self.receive().await?;
        if peer_frame.kind != LanFrameKind::LanHello {
            return Err(LanTransportError::FrameKindInvalid);
        }
        let peer_dict_ids = decode_hello_body(&peer_frame.body_cbor)
            .map_err(|_| LanTransportError::InvalidFrame)?;
        self.negotiated_dict_id = negotiate_dict_id(&supported_dict_ids(), &peer_dict_ids);
        Ok(())
    }

    pub async fn receive(&mut self) -> Result<LanFrame, LanTransportError> {
        self.ensure_open()?;
        let frame =
            read_lan_frame_or_close(&mut self.tls, &self.close_notify, self.negotiated_dict_id)
                .await?;
        // The peer may have lost authorization while this read was waiting; drop its frame.
        self.ensure_open()?;
        self.validate_peer_frame_identity(&frame)?;
        validate_received_sequence(self, &frame)?;
        self.touch_activity();
        Ok(frame)
    }

    pub async fn exchange_roster_snapshot(
        &mut self,
        snapshot: &StoreRosterSnapshot,
    ) -> Result<StoreRosterSnapshot, LanTransportError> {
        match self.exchange_roster_snapshot_inner(snapshot).await {
            Ok(peer_snapshot) => {
                self.roster_exchanged = true;
                Ok(peer_snapshot)
            }
            Err(error) => {
                self.abort().await?;
                Err(error)
            }
        }
    }

    async fn exchange_roster_snapshot_inner(
        &mut self,
        snapshot: &StoreRosterSnapshot,
    ) -> Result<StoreRosterSnapshot, LanTransportError> {
        if !self.sent_hello || !self.received_first || self.peer_session_id.is_none() {
            return Err(LanTransportError::InvalidFrame);
        }
        if !self.peer_still_authorized() {
            return Err(LanTransportError::RosterVerificationFailed);
        }
        let body_cbor = snapshot
            .to_wire_cbor()
            .map_err(|_| LanTransportError::InvalidFrame)?;
        let frame = LanFrame {
            schema: LAN_FRAME_SCHEMA_V1,
            protocol_version: LAN_PROTOCOL_VERSION,
            session_id: self.local_session_id,
            sequence: self.next_send,
            kind: LanFrameKind::LanRosterSnapshot,
            body_cbor,
        };
        let peer_frame = self.exchange_frame(frame).await?;
        if peer_frame.kind != LanFrameKind::LanRosterSnapshot {
            return Err(LanTransportError::FrameKindInvalid);
        }
        StoreRosterSnapshot::from_wire_cbor(&peer_frame.body_cbor)
            .map_err(|_| LanTransportError::InvalidFrame)
    }

    async fn exchange_frame(&mut self, frame: LanFrame) -> Result<LanFrame, LanTransportError> {
        self.ensure_open()?;
        if frame.session_id != self.local_session_id || frame.sequence != self.next_send {
            return Err(LanTransportError::SessionIdentityMismatch);
        }
        let dict_id = self.negotiated_dict_id;
        let wire = encode_lan_frame_with_dict(&frame, dict_id)?;
        let (send_result, receive_result) = {
            let (mut reader, mut writer) = tokio::io::split(&mut self.tls);
            tokio::join!(
                write_lan_wire(&mut writer, &wire),
                read_lan_frame_or_close(&mut reader, &self.close_notify, dict_id)
            )
        };
        send_result?;
        self.next_send = self
            .next_send
            .checked_add(1)
            .ok_or(LanTransportError::InvalidFrame)?;
        let peer_frame = receive_result?;
        self.validate_peer_frame_identity(&peer_frame)?;
        validate_received_sequence(self, &peer_frame)?;
        self.touch_activity();
        Ok(peer_frame)
    }

    fn ensure_open(&self) -> Result<(), LanTransportError> {
        let authorization_invalid = self.authorization_invalidated.load(AtomicOrdering::SeqCst)
            || !self.peer_still_authorized();
        if authorization_invalid {
            self.authorization_invalidated
                .store(true, AtomicOrdering::SeqCst);
        }
        if self.aborted || authorization_invalid {
            Err(LanTransportError::SessionClosed)
        } else {
            Ok(())
        }
    }

    fn validate_peer_frame_identity(&mut self, frame: &LanFrame) -> Result<(), LanTransportError> {
        if frame.protocol_version != LAN_PROTOCOL_VERSION {
            return Err(LanTransportError::ProtocolVersionRejected);
        }
        match self.peer_session_id {
            None => {
                self.peer_session_id = Some(frame.session_id);
            }
            Some(expected) => {
                if frame.session_id != expected {
                    return Err(LanTransportError::SessionIdentityMismatch);
                }
            }
        }
        Ok(())
    }
}

async fn write_lan_wire<W>(writer: &mut W, wire: &[u8]) -> Result<(), LanTransportError>
where
    W: AsyncWrite + Unpin,
{
    tokio::time::timeout(Duration::from_secs(LAN_WRITE_TIMEOUT_SECS), async {
        writer.write_all(wire).await?;
        writer.flush().await
    })
    .await
    .map_err(|_| LanTransportError::Timeout)?
    .map_err(|_| LanTransportError::Io)
}

async fn read_lan_frame<R>(
    reader: &mut R,
    dict_id: Option<u32>,
) -> Result<LanFrame, LanTransportError>
where
    R: AsyncRead + Unpin,
{
    let mut prefix = [0u8; LAN_FRAME_LENGTH_BYTES];
    read_lan_bytes(reader, &mut prefix).await?;
    let length = usize::try_from(u32::from_be_bytes(prefix))
        .map_err(|_| LanTransportError::FrameLengthInvalid)?;
    validate_lan_frame_length(length)?;
    let mut body = vec![0u8; length];
    read_lan_bytes(reader, &mut body).await?;
    decode_lan_frame_cbor(&body, dict_id)
}

async fn read_lan_bytes<R>(reader: &mut R, target: &mut [u8]) -> Result<(), LanTransportError>
where
    R: AsyncRead + Unpin,
{
    tokio::time::timeout(Duration::from_secs(LAN_READ_TIMEOUT_SECS), async {
        reader.read_exact(target).await
    })
    .await
    .map_err(|_| LanTransportError::Timeout)?
    .map_err(|_| LanTransportError::Io)?;
    Ok(())
}

fn validate_lan_frame_length(length: usize) -> Result<(), LanTransportError> {
    if length == 0 {
        return Err(LanTransportError::FrameLengthInvalid);
    }
    if length > LAN_MAX_FRAME_BYTES {
        return Err(LanTransportError::FrameTooLarge);
    }
    Ok(())
}

fn validate_received_sequence(
    session: &mut LanSession,
    frame: &LanFrame,
) -> Result<(), LanTransportError> {
    if frame.sequence != session.next_receive {
        return Err(LanTransportError::InvalidFrame);
    }
    if !session.received_first {
        if frame.kind != LanFrameKind::LanHello || frame.sequence != 0 {
            return Err(LanTransportError::InvalidFrame);
        }
        session.received_first = true;
    }
    session.next_receive = session
        .next_receive
        .checked_add(1)
        .ok_or(LanTransportError::InvalidFrame)?;
    Ok(())
}

/// Thin LAN transport port (`ADR-0144` §2.2). A `Noise_XX` adapter can be added later without
/// touching the sync logic.
pub trait LanTransportPort: Send + Sync {
    fn listen(
        &self,
        config: LanTransportConfig,
        tls: LanTlsMaterials,
        verifier: Arc<dyn LanRosterVerifier>,
    ) -> Pin<Box<dyn Future<Output = Result<LanListener, LanTransportError>> + Send + '_>>;

    fn connect(
        &self,
        peer: LanPeerAddress,
        mode: LanAddressMode,
        tls: LanTlsMaterials,
        verifier: Arc<dyn LanRosterVerifier>,
    ) -> Pin<Box<dyn Future<Output = Result<LanSession, LanTransportError>> + Send + '_>>;
}

pub struct OpenSslLanTransport;

impl LanTransportPort for OpenSslLanTransport {
    fn listen(
        &self,
        config: LanTransportConfig,
        tls: LanTlsMaterials,
        verifier: Arc<dyn LanRosterVerifier>,
    ) -> Pin<Box<dyn Future<Output = Result<LanListener, LanTransportError>> + Send + '_>> {
        Box::pin(async move {
            validate_lan_listener_address(config.listen_address, config.mode)?;
            let acceptor = build_lan_tls_acceptor(&tls)?;
            let tcp = TcpListener::bind(config.listen_address)
                .await
                .map_err(|_| LanTransportError::Io)?;
            Ok(LanListener {
                tcp,
                acceptor: Arc::new(acceptor),
                verifier,
            })
        })
    }

    fn connect(
        &self,
        peer: LanPeerAddress,
        mode: LanAddressMode,
        tls: LanTlsMaterials,
        verifier: Arc<dyn LanRosterVerifier>,
    ) -> Pin<Box<dyn Future<Output = Result<LanSession, LanTransportError>> + Send + '_>> {
        Box::pin(async move {
            validate_lan_peer_address(peer.host, mode)?;
            let connector = build_lan_tls_connector(&tls)?;
            let address = SocketAddr::new(peer.host, peer.port);
            let tcp = tokio::time::timeout(
                Duration::from_secs(LAN_HANDSHAKE_TIMEOUT_SECS),
                TcpStream::connect(address),
            )
            .await
            .map_err(|_| LanTransportError::Timeout)?
            .map_err(|_| LanTransportError::Io)?;
            connect_lan_session(&connector, &verifier, tcp, peer.host).await
        })
    }
}

fn build_lan_tls_acceptor(materials: &LanTlsMaterials) -> Result<SslAcceptor, LanTransportError> {
    let mut builder = SslAcceptor::mozilla_modern_v5(SslMethod::tls_server())
        .map_err(|_| LanTransportError::TlsSetupFailed)?;
    configure_lan_tls_builder(&mut builder)?;
    set_lan_server_identity(&mut builder, materials)?;
    // TLS proves possession only; identity is proven against the store roster after the
    // handshake (`ADR-0144` §2.3.2), so every leaf certificate is accepted here.
    builder.set_verify_callback(
        SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT,
        |_, _| true,
    );
    Ok(builder.build())
}

fn build_lan_tls_connector(materials: &LanTlsMaterials) -> Result<SslConnector, LanTransportError> {
    let mut builder = SslConnector::builder(SslMethod::tls_client())
        .map_err(|_| LanTransportError::TlsSetupFailed)?;
    configure_lan_connector_builder(&mut builder)?;
    set_lan_client_identity(&mut builder, materials)?;
    // TLS proves possession only; identity is proven against the store roster after the
    // handshake (`ADR-0144` §2.3.2), so every leaf certificate is accepted here.
    builder.set_verify_callback(
        SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT,
        |_, _| true,
    );
    Ok(builder.build())
}

fn configure_lan_tls_builder(builder: &mut SslAcceptorBuilder) -> Result<(), LanTransportError> {
    builder
        .set_min_proto_version(Some(SslVersion::TLS1_3))
        .map_err(|_| LanTransportError::TlsSetupFailed)?;
    builder
        .set_max_proto_version(Some(SslVersion::TLS1_3))
        .map_err(|_| LanTransportError::TlsSetupFailed)?;
    builder
        .set_ciphersuites(STRICT_TLS13_CIPHERSUITES)
        .map_err(|_| LanTransportError::TlsSetupFailed)?;
    builder
        .set_groups_list(LAN_TLS13_GROUPS)
        .map_err(|_| LanTransportError::TlsSetupFailed)?;
    Ok(())
}

fn configure_lan_connector_builder(
    builder: &mut SslConnectorBuilder,
) -> Result<(), LanTransportError> {
    builder
        .set_min_proto_version(Some(SslVersion::TLS1_3))
        .map_err(|_| LanTransportError::TlsSetupFailed)?;
    builder
        .set_max_proto_version(Some(SslVersion::TLS1_3))
        .map_err(|_| LanTransportError::TlsSetupFailed)?;
    builder
        .set_ciphersuites(STRICT_TLS13_CIPHERSUITES)
        .map_err(|_| LanTransportError::TlsSetupFailed)?;
    builder
        .set_groups_list(LAN_TLS13_GROUPS)
        .map_err(|_| LanTransportError::TlsSetupFailed)?;
    Ok(())
}

fn set_lan_server_identity(
    builder: &mut SslAcceptorBuilder,
    materials: &LanTlsMaterials,
) -> Result<(), LanTransportError> {
    let cert = X509::from_pem(&materials.certificate_pem)
        .map_err(|_| LanTransportError::TlsSetupFailed)?;
    let key = materials.device_key.build_tls_pkey()?;
    builder
        .set_certificate(&cert)
        .map_err(|_| LanTransportError::TlsSetupFailed)?;
    builder
        .set_private_key(&key)
        .map_err(|_| LanTransportError::TlsSetupFailed)?;
    builder
        .check_private_key()
        .map_err(|_| LanTransportError::TlsSetupFailed)?;
    Ok(())
}

fn set_lan_client_identity(
    builder: &mut SslConnectorBuilder,
    materials: &LanTlsMaterials,
) -> Result<(), LanTransportError> {
    let cert = X509::from_pem(&materials.certificate_pem)
        .map_err(|_| LanTransportError::TlsSetupFailed)?;
    let key = materials.device_key.build_tls_pkey()?;
    builder
        .set_certificate(&cert)
        .map_err(|_| LanTransportError::TlsSetupFailed)?;
    builder
        .set_private_key(&key)
        .map_err(|_| LanTransportError::TlsSetupFailed)?;
    builder
        .check_private_key()
        .map_err(|_| LanTransportError::TlsSetupFailed)?;
    Ok(())
}

async fn accept_lan_session(
    acceptor: &SslAcceptor,
    verifier: &Arc<dyn LanRosterVerifier>,
    tcp: TcpStream,
) -> Result<LanSession, LanTransportError> {
    let peer_address = tcp.peer_addr().map_err(|_| LanTransportError::Io)?.ip();
    let ssl = Ssl::new(acceptor.context()).map_err(|_| LanTransportError::TlsSetupFailed)?;
    let mut tls = TokioSslStream::new(ssl, tcp).map_err(|_| LanTransportError::TlsSetupFailed)?;
    tokio::time::timeout(
        Duration::from_secs(LAN_HANDSHAKE_TIMEOUT_SECS),
        Pin::new(&mut tls).accept(),
    )
    .await
    .map_err(|_| LanTransportError::Timeout)?
    .map_err(|_| LanTransportError::TlsHandshakeFailed)?;
    verify_lan_post_handshake(&tls)?;
    let peer_identity = parse_peer_lan_identity(&tls)?;
    new_lan_session(tls, verifier.clone(), peer_identity, peer_address)
}

async fn connect_lan_session(
    connector: &SslConnector,
    verifier: &Arc<dyn LanRosterVerifier>,
    tcp: TcpStream,
    host: IpAddr,
) -> Result<LanSession, LanTransportError> {
    let peer_address = tcp.peer_addr().map_err(|_| LanTransportError::Io)?.ip();
    let mut configured = connector
        .configure()
        .map_err(|_| LanTransportError::TlsSetupFailed)?;
    configured.set_use_server_name_indication(false);
    configured.set_verify_hostname(false);
    configured
        .param_mut()
        .set_ip(host)
        .map_err(|_| LanTransportError::TlsSetupFailed)?;
    let ssl = configured
        .into_ssl("lan-peer")
        .map_err(|_| LanTransportError::TlsSetupFailed)?;
    let mut tls = TokioSslStream::new(ssl, tcp).map_err(|_| LanTransportError::TlsSetupFailed)?;
    tokio::time::timeout(
        Duration::from_secs(LAN_HANDSHAKE_TIMEOUT_SECS),
        Pin::new(&mut tls).connect(),
    )
    .await
    .map_err(|_| LanTransportError::Timeout)?
    .map_err(|_| LanTransportError::TlsHandshakeFailed)?;
    verify_lan_post_handshake(&tls)?;
    let peer_identity = parse_peer_lan_identity(&tls)?;
    new_lan_session(tls, verifier.clone(), peer_identity, peer_address)
}

fn new_lan_session(
    tls: TokioSslStream<TcpStream>,
    verifier: Arc<dyn LanRosterVerifier>,
    peer_identity: LanCertificateIdentity,
    peer_address: IpAddr,
) -> Result<LanSession, LanTransportError> {
    let identity = verifier
        .verify_peer(&peer_identity)
        .map_err(|_| LanTransportError::RosterVerificationFailed)?;
    let mut local_session_id = [0u8; LAN_SESSION_ID_LEN];
    rand_bytes(&mut local_session_id).map_err(|_| LanTransportError::EntropyFailed)?;
    Ok(LanSession {
        tls,
        verifier,
        peer_identity,
        peer_address,
        identity,
        local_session_id,
        peer_session_id: None,
        next_send: 0,
        next_receive: 0,
        received_first: false,
        aborted: false,
        authorization_invalidated: Arc::new(AtomicBool::new(false)),
        sent_hello: false,
        close_notify: Arc::new(Notify::new()),
        roster_exchanged: false,
        last_activity: Instant::now(),
        negotiated_dict_id: None,
    })
}

fn parse_peer_lan_identity(
    tls: &TokioSslStream<TcpStream>,
) -> Result<LanCertificateIdentity, LanTransportError> {
    let cert = tls
        .ssl()
        .peer_certificate()
        .ok_or(LanTransportError::PeerCertificateRequired)?;
    let der = cert
        .to_der()
        .map_err(|_| LanTransportError::TlsSetupFailed)?;
    parse_lan_certificate(&der).map_err(|_| LanTransportError::RosterVerificationFailed)
}

fn verify_lan_post_handshake(tls: &TokioSslStream<TcpStream>) -> Result<(), LanTransportError> {
    let ssl = tls.ssl();
    if ssl.version2() != Some(SslVersion::TLS1_3) {
        return Err(LanTransportError::TlsVersionRejected);
    }
    let cipher = ssl
        .current_cipher()
        .map(|value| value.name())
        .ok_or(LanTransportError::TlsCipherRejected)?;
    if !matches!(
        cipher,
        "TLS_AES_256_GCM_SHA384" | "TLS_CHACHA20_POLY1305_SHA256"
    ) {
        return Err(LanTransportError::TlsCipherRejected);
    }
    ssl.peer_certificate()
        .ok_or(LanTransportError::PeerCertificateRequired)?;
    Ok(())
}

async fn read_lan_frame_or_close<R>(
    reader: &mut R,
    close: &Notify,
    dict_id: Option<u32>,
) -> Result<LanFrame, LanTransportError>
where
    R: AsyncRead + Unpin,
{
    tokio::select! {
        frame = read_lan_frame(reader, dict_id) => frame,
        () = close.notified() => Err(LanTransportError::SessionClosed),
    }
}

/// Cloneable handle that closes one session from outside (registry, shift lock, revocation).
#[derive(Clone)]
pub struct LanSessionCloseHandle {
    invalidated: Arc<AtomicBool>,
    wake: Arc<Notify>,
}

impl LanSessionCloseHandle {
    /// Marks the session closed and wakes a pending read.
    pub fn close(&self) {
        self.invalidated.store(true, AtomicOrdering::SeqCst);
        self.wake.notify_one();
    }

    pub fn is_closed(&self) -> bool {
        self.invalidated.load(AtomicOrdering::SeqCst)
    }
}

impl LanSession {
    pub fn close_handle(&self) -> LanSessionCloseHandle {
        LanSessionCloseHandle {
            invalidated: Arc::clone(&self.authorization_invalidated),
            wake: Arc::clone(&self.close_notify),
        }
    }

    /// True once one roster gossip round succeeded; stays true while the session lives.
    pub fn roster_exchange_completed(&self) -> bool {
        self.roster_exchanged
    }

    /// Sends `body_cbor` as the next frame of `kind` with the next sequence number.
    pub async fn send_body(
        &mut self,
        kind: LanFrameKind,
        body_cbor: Vec<u8>,
    ) -> Result<(), LanTransportError> {
        let frame = self.next_outgoing_frame(kind, body_cbor);
        self.send(frame).await
    }

    /// Sends the next frame and receives the peer's next frame at the same time.
    pub async fn exchange_body(
        &mut self,
        kind: LanFrameKind,
        body_cbor: Vec<u8>,
    ) -> Result<LanFrame, LanTransportError> {
        let frame = self.next_outgoing_frame(kind, body_cbor);
        self.exchange_frame(frame).await
    }

    fn next_outgoing_frame(&self, kind: LanFrameKind, body_cbor: Vec<u8>) -> LanFrame {
        LanFrame {
            schema: LAN_FRAME_SCHEMA_V1,
            protocol_version: LAN_PROTOCOL_VERSION,
            session_id: self.local_session_id,
            sequence: self.next_send,
            kind,
            body_cbor,
        }
    }
}
