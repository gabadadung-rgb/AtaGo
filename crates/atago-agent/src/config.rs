//! Bounded operational constants, transport binding policies, and neutral Indonesian errors (`ADR-0139`).

use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;

use atago_client_engine::{ClientEngineError, SessionLockReason};

/// Default loopback IPv4 bind address (`127.0.0.1`).
pub const DEFAULT_LOOPBACK_IPV4: Ipv4Addr = Ipv4Addr::LOCALHOST;

/// Entropy size in bytes for one-time pairing tokens and session cookies (`256-bit`).
pub const PAIRING_TOKEN_BYTES: usize = 32;

/// Maximum local HTTP request header block size (`16 KiB`).
pub const MAX_LOCAL_HTTP_HEAD_BYTES: usize = 16 * 1024;

/// Maximum local IPC JSON/CBOR request payload size (`1 MiB`).
pub const MAX_LOCAL_IPC_BODY_BYTES: usize = 1024 * 1024;

/// Native OS PIN dialog timeout in seconds (`60s`).
pub const PIN_DIALOG_TIMEOUT_SECS: u64 = 60;

/// Minimum allowed PIN byte length (`SAD §6.1`).
pub const MIN_PIN_LENGTH_BYTES: usize = 6;

/// Maximum allowed PIN byte length (`SAD §6.1`).
pub const MAX_PIN_LENGTH_BYTES: usize = 64;

/// Maximum peripheral I/O wait time before reporting timeout without aborting saved SQLCipher sales.
pub const PERIPHERAL_IO_TIMEOUT_MS: u64 = 3_000;

/// Maximum ESC/POS binary buffer sent in one print job (`64 KiB`).
pub const ESC_POS_MAX_BYTES: usize = 65_536;

/// Cookie name used after exchanging the one-time pairing token (`HttpOnly; Secure; SameSite=Strict`).
pub const LOCAL_SESSION_COOKIE_NAME: &str = "__Host-atago_local_sid";

/// Supported encrypted LAN transport modes when binding beyond loopback (`SAD §2.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LanTransportCipherMode {
    MutualTls13,
    NoiseXxAead,
}

/// Network binding configuration enforcing loopback-by-default and encrypted-only LAN transport.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalBindMode {
    LoopbackOnly {
        port: u16,
    },
    LanEncrypted {
        bind_ip: IpAddr,
        port: u16,
        cipher_mode: LanTransportCipherMode,
    },
}

impl LocalBindMode {
    /// Validates that non-loopback addresses are never bound without explicit encrypted transport.
    pub fn validated_socket_addr(&self) -> Result<std::net::SocketAddr, AgentError> {
        match self {
            Self::LoopbackOnly { port } => Ok(std::net::SocketAddr::new(
                IpAddr::V4(DEFAULT_LOOPBACK_IPV4),
                *port,
            )),
            Self::LanEncrypted { bind_ip, port, .. } => {
                if bind_ip.is_unspecified() {
                    return Err(AgentError::InsecureNonLoopbackBindRejected);
                }
                Ok(std::net::SocketAddr::new(*bind_ip, *port))
            }
        }
    }
}

/// Runtime configuration for `atago-agent`.
#[derive(Debug, Clone)]
pub struct AgentConfig {
    pub bind_mode: LocalBindMode,
    pub allowed_origins: Vec<String>,
    pub static_ui_dir: PathBuf,
    pub ui_release_pubkey_ed25519: [u8; 32],
    pub state_dir: PathBuf,
    pub peripheral_timeout_ms: u64,
}

/// Neutral Indonesian errors emitted by `atago-agent` without leaking secrets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentError {
    InsecureNonLoopbackBindRejected,
    TlsProvisioningFailed,
    TrustStoreInstallFailed(String),
    UnauthorizedOriginOrPairingToken,
    StaticUiIntegrityFailed,
    GuiSessionUnavailable,
    PinPromptCancelledOrTimedOut,
    ActorCredentialsUnavailable,
    SessionLocked(SessionLockReason),
    CheckoutIdempotencyConflict,
    CertExpiredOffline,
    OwnerKeyRosterSyncRequired,
    AgentAlreadyEnrolled,
    AgentUnenrolled,
    AgentStateCorruptOrIncomplete,
    ApproverSameAsActor,
    SupervisorSlotNotEnrolled,
    SoftwareFallbackDisallowedHighValue,
    Engine(ClientEngineError),
    PeripheralIoFailed(String),
}

impl std::fmt::Display for AgentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InsecureNonLoopbackBindRejected => {
                write!(
                    f,
                    "Alamat jaringan non-loopback ditolak tanpa enkripsi transport."
                )
            }
            Self::TlsProvisioningFailed => {
                write!(f, "Inisialisasi sertifikat TLS 1.3 lokal perangkat gagal.")
            }
            Self::TrustStoreInstallFailed(msg) => {
                write!(
                    f,
                    "Pemasangan sertifikat lokal ke penyimpanan tepercaya gagal: {msg}"
                )
            }
            Self::UnauthorizedOriginOrPairingToken => {
                write!(
                    f,
                    "Permintaan lokal ditolak karena asal halaman atau sesi tidak valid."
                )
            }
            Self::StaticUiIntegrityFailed => {
                write!(
                    f,
                    "Tanda tangan digital berkas antarmuka lokal tidak valid."
                )
            }
            Self::GuiSessionUnavailable => {
                write!(
                    f,
                    "Sesi tampilan grafis OS tidak tersedia untuk menampilkan dialog PIN."
                )
            }
            Self::PinPromptCancelledOrTimedOut => {
                write!(f, "Pengisian PIN dibatalkan atau melewati batas waktu.")
            }
            Self::ActorCredentialsUnavailable => {
                write!(
                    f,
                    "Kunci penandatangan kasir tidak tersedia atau gagal dibuka."
                )
            }
            Self::SessionLocked(reason) => {
                write!(
                    f,
                    "Sesi kasir terkunci ({reason:?}). Buka kunci melalui dialog perangkat."
                )
            }
            Self::CheckoutIdempotencyConflict => {
                write!(
                    f,
                    "Permintaan checkout berulang dengan rincian belanja berbeda ditolak."
                )
            }
            Self::CertExpiredOffline => {
                write!(
                    f,
                    "Akses perangkat ini perlu diperpanjang dulu. Sambungkan ke internet sebentar supaya pemilik toko bisa menyetujuinya."
                )
            }
            Self::OwnerKeyRosterSyncRequired => {
                write!(
                    f,
                    "Data kunci pemilik toko baru diperbarui. Sambungkan ke internet dan tarik pembaruan data toko dulu, ya."
                )
            }
            Self::AgentAlreadyEnrolled => {
                write!(f, "Perangkat ini sudah terhubung ke sebuah toko.")
            }
            Self::AgentUnenrolled => {
                write!(
                    f,
                    "Perangkat ini belum terhubung ke toko mana pun. Masukkan kode undangan dari pemilik toko dulu."
                )
            }
            Self::AgentStateCorruptOrIncomplete => {
                write!(
                    f,
                    "Data pengaturan perangkat ini belum lengkap atau tidak terbaca. Biarkan dulu data yang ada dan minta pemilik toko mengeceknya."
                )
            }
            Self::ApproverSameAsActor => {
                write!(
                    f,
                    "Persetujuan ini perlu pakai akun supervisor lain, bukan akun yang sedang aktif."
                )
            }
            Self::SupervisorSlotNotEnrolled => {
                write!(
                    f,
                    "Akun supervisor ini belum terdaftar di perangkat ini. Minta pemilik toko menambahkannya dulu."
                )
            }
            Self::SoftwareFallbackDisallowedHighValue => {
                write!(
                    f,
                    "Toko ini wajib memakai perangkat dengan chip keamanan bawaan (TPM/Keystore). Gunakan perangkat yang mendukung untuk lanjut."
                )
            }
            Self::Engine(err) => write!(f, "{err}"),
            Self::PeripheralIoFailed(msg) => {
                write!(f, "Perangkat kasir tambahan gagal merespons: {msg}")
            }
        }
    }
}

impl std::error::Error for AgentError {}

impl From<ClientEngineError> for AgentError {
    fn from(value: ClientEngineError) -> Self {
        Self::Engine(value)
    }
}
