//! Neutral Indonesian error types without leaking secrets (`PIN`, `DEK`, keys, or Bearer tokens).

use std::fmt;

use atago_core::error::DomainError;
use atago_core::vault_v2::error::VaultV2Error;

use crate::edc_port::EdcPortError;
use crate::lan_bucket_sync::LanSyncError;
use crate::lan_transport::LanTransportError;
use crate::peer_verify::PeerVerifyError;
use crate::types::SessionLockReason;

/// Structured errors emitted by `atago-client-engine`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientEngineError {
    Domain(DomainError),
    VaultAlreadyProvisioned,
    VaultNotProvisioned,
    VaultLocked,
    SessionLocked(SessionLockReason),
    InvalidPin {
        remaining: u8,
    },
    PinWipeRequired,
    EmptyCart,
    CartTooLarge,
    ActiveCartNotEmpty,
    ParkedCartLimitReached,
    ParkedCartNotFound,
    InvalidParkedCartLabel,
    ItemNotFound,
    ItemInactive,
    ItemPriceMissing,
    InvalidQuantity,
    InsufficientStock,
    InsufficientCashReceived,
    IdempotencyConflict,
    LocationNotConfigured,
    InvalidPaymentPlan,
    InvalidConfig(String),
    ParentSaleNotFound,
    ParentSaleNotReversible,
    SaleAlreadyReversed,
    StepUpRequired,
    ChainRecoveryBlocking,
    RecoveryEventNotFound,
    SyncNotConfigured,
    PlaintextHttpForbidden,
    InvalidEndpointUrl,
    InsufficientSpkiPins,
    DuplicateOrZeroSpkiPin,
    TlsSetupFailed,
    TlsHandshakeFailed,
    TlsVersionRejected,
    SpkiPinMismatch,
    HttpTransportFailed,
    PayloadTooLarge,
    InvalidServerResponse,
    ServerRejectedHttp {
        status: u16,
        code: String,
        message: String,
    },
    LanTransport(LanTransportError),
    LanGossipInProgress,
    LanSync(LanSyncError),
    LanSyncInProgress,
    PeerVerify(PeerVerifyError),
    OwnerRoleRequired,
    WorkerChannelClosed,
    TenderSagaActiveCartFrozen,
    TenderSagaNotFound,
    TenderSagaInvalidState,
    TenderSagaExternalBeforeResidual,
    TenderSagaPendingLegMustResolve,
    TenderSagaCompensationRequired,
    TenderSagaTakeoverNotAllowed,
    EcrInquiryRequiredBeforeRetry,
    EdcPort(EdcPortError),
    PpobInvalidRequest,
    PpobIntentMismatch,
    NeuroCore(atago_neuro_core::NeuroError),
    NeuroMemory(atago_neuro_memory::NeuroMemoryError),
    NeuroRuntime(atago_neuro_runtime::NeuroRuntimeError),
    NeuroDraftNotFound,
    NeuroDraftConfirmationRequired,
    NeuroDraftClarificationPending,
    NeuroDraftEpochMismatch,
    NeuroCryptoFailed,
    InvalidCashRoundingStep,
    QuickSkuDisabled,
    QuickSkuDuplicateCheckRequired,
    QuickSkuQuotaExceeded {
        used: u32,
        quota: u32,
    },
    QuickSkuNotFound,
    QuickSkuAlreadyResolved,
    CanonicalSkuNotActive,
    InvalidReviewKey,
    InvalidOnboardingDraft,
    VaultV2(VaultV2Error),
    PinBackoffActive {
        remaining_ms: u64,
    },
    OwnerPinChangeThrottled {
        remaining_ms: u64,
    },
    OwnerVaultUnavailableV1,
    Grosir(crate::grosir::GrosirError),
    SandboxNotActive,
    SandboxPathInvalid,
    SandboxSideEffectBlocked(crate::sandbox::SandboxBlockedSideEffect),
    PhoneRescueTenantMismatch,
    PhoneRescueRosterRejected,
    PhoneRescueSnapshotCorrupt,
    ApproverSameAsActor,
    SupervisorSlotNotEnrolled,
    SoftwareFallbackDisallowedHighValue,
}

impl From<DomainError> for ClientEngineError {
    fn from(value: DomainError) -> Self {
        match value {
            DomainError::PinWipeRequired => Self::PinWipeRequired,
            DomainError::VaultLocked => Self::VaultLocked,
            DomainError::VaultAlreadyProvisioned => Self::VaultAlreadyProvisioned,
            DomainError::LocalChainRecoveryRequired => Self::ChainRecoveryBlocking,
            other => Self::Domain(other),
        }
    }
}

impl fmt::Display for ClientEngineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Domain(err) => write!(f, "{err}"),
            Self::InvalidCashRoundingStep => write!(
                f,
                "Langkah pembulatan tunai harus 100 atau 500 satuan minor."
            ),
            Self::QuickSkuDisabled => write!(
                f,
                "Pembuatan SKU cepat tidak diaktifkan untuk toko ini."
            ),
            Self::QuickSkuDuplicateCheckRequired => write!(
                f,
                "Konfirmasi pemeriksaan duplikat wajib dilakukan sebelum membuat SKU cepat."
            ),
            Self::QuickSkuQuotaExceeded { used, quota } => write!(
                f,
                "Kuota harian SKU cepat telah tercapai ({used}/{quota})."
            ),
            Self::QuickSkuNotFound => write!(f, "SKU sementara tidak ditemukan."),
            Self::QuickSkuAlreadyResolved => {
                write!(f, "SKU sementara sudah selesai ditinjau sebelumnya.")
            }
            Self::CanonicalSkuNotActive => write!(
                f,
                "SKU tujuan penggabungan harus merupakan barang aktif di katalog."
            ),
            Self::InvalidReviewKey => {
                write!(f, "Kunci item antrean tinjauan pemilik tidak valid.")
            }
            Self::InvalidOnboardingDraft => {
                write!(f, "Draf onboarding tidak ditemukan atau tidak valid.")
            }
            Self::VaultV2(err) => write!(f, "{err}"),
            Self::PinBackoffActive { remaining_ms } => write!(
                f,
                "Pembukaan kunci dijeda sementara ({remaining_ms} ms tersisa)."
            ),
            Self::OwnerPinChangeThrottled { remaining_ms } => write!(
                f,
                "Perubahan PIN pemilik sedang dijeda ({remaining_ms} ms tersisa)."
            ),
            Self::OwnerVaultUnavailableV1 => write!(
                f,
                "Brankas pemilik tidak tersedia pada mode vault V1. Gunakan provisi vault V2."
            ),
            Self::Grosir(err) => err.fmt(f),
            Self::SandboxNotActive => {
                write!(f, "Mode latihan sedang tidak aktif.")
            }
            Self::SandboxPathInvalid => {
                write!(f, "Direktori mode latihan tidak valid atau tidak aman.")
            }
            Self::SandboxSideEffectBlocked(effect) => write!(
                f,
                "Tindakan {} dinonaktifkan selama mode latihan.",
                effect.label_id()
            ),
            Self::PhoneRescueTenantMismatch => {
                write!(
                    f,
                    "Data pemulihan perangkat tidak cocok dengan identitas toko ini."
                )
            }
            Self::PhoneRescueRosterRejected => {
                write!(
                    f,
                    "Daftar perangkat pemulihan tidak dapat diverifikasi atau sudah usang."
                )
            }
            Self::PhoneRescueSnapshotCorrupt => {
                write!(
                    f,
                    "Salinan katalog pemulihan tidak valid atau rusak sehingga dibatalkan."
                )
            }
            Self::ApproverSameAsActor => write!(
                f,
                "Persetujuan ini perlu pakai akun supervisor lain, bukan akun yang sedang aktif."
            ),
            Self::SupervisorSlotNotEnrolled => write!(
                f,
                "Akun supervisor ini belum terdaftar di perangkat ini. Minta pemilik toko menambahkannya dulu."
            ),
            Self::SoftwareFallbackDisallowedHighValue => write!(
                f,
                "Toko ini wajib memakai perangkat dengan chip keamanan bawaan (TPM/Keystore). Gunakan perangkat yang mendukung untuk lanjut."
            ),
            Self::VaultAlreadyProvisioned => {
                write!(f, "Vault perangkat sudah terprovisi sebelumnya.")
            }
            Self::VaultNotProvisioned => {
                write!(f, "Vault perangkat belum diprovisi. Silakan selesaikan provisi awal.")
            }
            Self::VaultLocked => {
                write!(f, "Sesi terkunci. Silakan masukkan PIN untuk membuka kunci.")
            }
            Self::SessionLocked(reason) => match reason {
                SessionLockReason::IdleTimeout => write!(
                    f,
                    "Sesi kasir dikunci otomatis karena tidak aktif. Silakan masukkan PIN untuk melanjutkan."
                ),
                SessionLockReason::ClockRollback => write!(
                    f,
                    "Sesi kasir dikunci otomatis karena perubahan waktu perangkat. Silakan masukkan PIN untuk melanjutkan."
                ),
                SessionLockReason::ShiftChange => write!(
                    f,
                    "Sesi kasir dikunci untuk pergantian shift. Silakan masukkan PIN untuk melanjutkan."
                ),
                SessionLockReason::PinWipe => write!(
                    f,
                    "Sesi dikunci karena batas percobaan PIN tercapai. Silakan hubungi pemilik untuk provisi ulang."
                ),
                SessionLockReason::RecoveryWipe => write!(
                    f,
                    "Sesi dikunci karena batas percobaan PIN tercapai. Data lokal tetap tersimpan untuk pemulihan dan pengiriman antrean."
                ),
            },
            Self::InvalidPin { remaining } => write!(
                f,
                "PIN belum sesuai. Sisa percobaan sebelum kunci dihapus: {remaining}."
            ),
            Self::PinWipeRequired => write!(
                f,
                "Batas percobaan PIN tercapai sehingga kunci lokal dihapus dan sesi dikunci."
            ),
            Self::EmptyCart => write!(f, "Keranjang masih kosong. Tambahkan barang terlebih dahulu."),
            Self::CartTooLarge => write!(f, "Jumlah baris barang di keranjang melampaui batas."),
            Self::ActiveCartNotEmpty => write!(
                f,
                "Selesaikan atau tahan keranjang aktif terlebih dahulu sebelum membuka keranjang tahanan."
            ),
            Self::ParkedCartLimitReached => write!(
                f,
                "Batas keranjang tahanan tercapai. Lanjutkan atau hapus salah satu keranjang tahanan terlebih dahulu."
            ),
            Self::ParkedCartNotFound => write!(f, "Keranjang tahanan tidak ditemukan."),
            Self::InvalidParkedCartLabel => write!(
                f,
                "Label keranjang tahanan melebihi batas atau memuat karakter tidak valid."
            ),
            Self::ItemNotFound => write!(f, "Barang tidak ditemukan di katalog kasir lokal."),
            Self::ItemInactive => write!(f, "Barang sedang tidak aktif dan tidak dapat dijual."),
            Self::ItemPriceMissing => write!(f, "Harga jual barang belum tersedia di katalog lokal."),
            Self::InvalidQuantity => write!(f, "Kuantitas atau subtotal barang belum valid."),
            Self::InsufficientStock => write!(f, "Stok barang tidak mencukupi untuk jumlah yang diminta."),
            Self::InsufficientCashReceived => {
                write!(f, "Nominal pembayaran tunai kurang dari total transaksi.")
            }
            Self::IdempotencyConflict => write!(
                f,
                "Permintaan transaksi memakai identitas yang sama dengan isi berbeda. Muat ulang transaksi sebelum mencoba lagi."
            ),
            Self::LocationNotConfigured => {
                write!(f, "Identitas cabang aktif belum diatur pada perangkat ini.")
            }
            Self::InvalidPaymentPlan => write!(
                f,
                "Rincian pembayaran, potongan, pajak, atau pembulatan belum sesuai dengan total transaksi."
            ),
            Self::InvalidConfig(msg) => write!(f, "Konfigurasi mesin klien belum valid: {msg}"),
            Self::ParentSaleNotFound => write!(f, "Transaksi penjualan asal tidak ditemukan."),
            Self::ParentSaleNotReversible => {
                write!(f, "Transaksi asal belum memenuhi syarat untuk dibatalkan (void).")
            }
            Self::SaleAlreadyReversed => write!(f, "Transaksi penjualan ini sudah pernah dibatalkan."),
            Self::StepUpRequired => {
                write!(f, "Operasi ini memerlukan persetujuan aktor kedua (step-up).")
            }
            Self::ChainRecoveryBlocking => write!(
                f,
                "Antrean transaksi perlu diselaraskan ulang sebelum transaksi baru dapat dicatat. Selesaikan atau batalkan pemulihan terlebih dahulu."
            ),
            Self::RecoveryEventNotFound => write!(f, "Event pemulihan tidak ditemukan di outbox lokal."),
            Self::SyncNotConfigured => write!(
                f,
                "Konfigurasi endpoint dan kredensial sinkronisasi belum tersedia."
            ),
            Self::PlaintextHttpForbidden => {
                write!(f, "Protokol HTTP polos ditolak: klien Kelas A wajib HTTPS TLS 1.3.")
            }
            Self::InvalidEndpointUrl => write!(f, "URL endpoint Jalur A tidak valid."),
            Self::InsufficientSpkiPins => write!(
                f,
                "Pinning SPKI wajib memuat 2 hingga 16 pin SHA-256 (utama + cadangan rotasi)."
            ),
            Self::DuplicateOrZeroSpkiPin => {
                write!(f, "Pin SPKI mengandung nilai nol atau duplikat sehingga ditolak.")
            }
            Self::TlsSetupFailed => write!(f, "Inisialisasi konteks TLS 1.3 klien gagal."),
            Self::TlsHandshakeFailed => write!(f, "Jabat tangan TLS ke server gagal atau terputus."),
            Self::TlsVersionRejected => {
                write!(f, "Versi atau cipher TLS server tidak memenuhi syarat TLS 1.3 sehingga sambungan diputus.")
            }
            Self::SpkiPinMismatch => {
                write!(f, "Pin SPKI sertifikat server tidak cocok dengan pin yang tepercaya.")
            }
            Self::HttpTransportFailed => write!(f, "Pengiriman permintaan HTTPS Jalur A gagal."),
            Self::PayloadTooLarge => write!(f, "Ukuran muatan terkompresi melampaui batas protokol Jalur A."),
            Self::InvalidServerResponse => write!(f, "Respons server tidak sesuai kontrak CBOR Jalur A."),
            Self::ServerRejectedHttp {
                status,
                code,
                message,
            } => write!(f, "Server menolak permintaan ({status} {code}): {message}"),
            Self::LanTransport(err) => err.fmt(f),
            Self::LanSync(err) => write!(f, "{err}"),
            Self::LanSyncInProgress => f.write_str(
                "Sinkronisasi LAN sedang berjalan. Tunggu sampai selesai, lalu coba lagi.",
            ),
            Self::LanGossipInProgress => {
                write!(f, "Pertukaran roster LAN lain sedang berlangsung.")
            }
            Self::PeerVerify(err) => write!(f, "{err}"),
            Self::OwnerRoleRequired => write!(
                f,
                "Sesi kasir tidak memiliki hak akses pemilik untuk data HPP atau modal."
            ),
            Self::WorkerChannelClosed => write!(f, "Utas pekerja mesin klien sudah berhenti."),
            Self::TenderSagaActiveCartFrozen => write!(
                f,
                "Tagihan sedang terkunci pada sesi pembayaran bertahap. Selesaikan atau batalkan pembayaran bertahap terlebih dahulu."
            ),
            Self::TenderSagaNotFound => write!(f, "Sesi pembayaran bertahap tidak ditemukan."),
            Self::TenderSagaInvalidState => write!(
                f,
                "Status sesi pembayaran bertahap belum memenuhi syarat untuk tindakan ini."
            ),
            Self::TenderSagaExternalBeforeResidual => write!(
                f,
                "Kaki pembayaran eksternal harus ditangkap sebelum menambahkan pembayaran penutup lokal."
            ),
            Self::TenderSagaPendingLegMustResolve => write!(
                f,
                "Masih ada pembayaran eksternal yang menunggu konfirmasi. Periksa atau batalkan pembayaran tersebut terlebih dahulu."
            ),
            Self::TenderSagaCompensationRequired => write!(
                f,
                "Masih ada dana eksternal tertangkap yang belum dicatat kompensasinya."
            ),
            Self::TenderSagaTakeoverNotAllowed => write!(
                f,
                "Pengambilalihan sesi pembayaran bertahap memerlukan sesi berbeda, dana eksternal tertangkap, dan keranjang aktif yang kosong."
            ),
            Self::EcrInquiryRequiredBeforeRetry => write!(
                f,
                "Transaksi EDC sebelumnya belum pasti. Jalankan pemeriksaan transaksi terakhir sebelum mencoba pembayaran ulang."
            ),
            Self::EdcPort(err) => err.fmt(f),
            Self::PpobInvalidRequest => write!(
                f,
                "Parameter transaksi PPOB belum lengkap atau tidak sesuai ketentuan."
            ),
            Self::PpobIntentMismatch => write!(
                f,
                "Respons server PPOB tidak cocok dengan transaksi yang sedang diproses."
            ),
            Self::NeuroCore(err) => err.fmt(f),
            Self::NeuroMemory(err) => err.fmt(f),
            Self::NeuroRuntime(err) => err.fmt(f),
            Self::NeuroDraftNotFound => write!(f, "Draf bantuan cerdas tidak ditemukan."),
            Self::NeuroDraftConfirmationRequired => write!(
                f,
                "Draf wajib dikonfirmasi secara eksplisit oleh pengguna sebelum diterapkan."
            ),
            Self::NeuroDraftClarificationPending => write!(
                f,
                "Masih ada baris draf yang belum cocok dengan katalog; selesaikan koreksi terlebih dahulu."
            ),
            Self::NeuroDraftEpochMismatch => write!(
                f,
                "Draf berasal dari sesi sebelumnya yang sudah berakhir dan tidak dapat diterapkan."
            ),
            Self::NeuroCryptoFailed => write!(
                f,
                "Enkripsi atau dekripsi antrean nota terenkripsi gagal diverifikasi."
            ),
        }
    }
}

impl std::error::Error for ClientEngineError {}

impl From<EdcPortError> for ClientEngineError {
    fn from(value: EdcPortError) -> Self {
        Self::EdcPort(value)
    }
}

impl From<LanTransportError> for ClientEngineError {
    fn from(value: LanTransportError) -> Self {
        Self::LanTransport(value)
    }
}

impl From<LanSyncError> for ClientEngineError {
    fn from(value: LanSyncError) -> Self {
        match value {
            LanSyncError::Transport(error) => Self::LanTransport(error),
            other => Self::LanSync(other),
        }
    }
}

impl From<atago_neuro_core::NeuroError> for ClientEngineError {
    fn from(value: atago_neuro_core::NeuroError) -> Self {
        Self::NeuroCore(value)
    }
}

impl From<atago_neuro_memory::NeuroMemoryError> for ClientEngineError {
    fn from(value: atago_neuro_memory::NeuroMemoryError) -> Self {
        Self::NeuroMemory(value)
    }
}

impl From<atago_neuro_runtime::NeuroRuntimeError> for ClientEngineError {
    fn from(value: atago_neuro_runtime::NeuroRuntimeError) -> Self {
        Self::NeuroRuntime(value)
    }
}

impl From<crate::grosir::GrosirError> for ClientEngineError {
    fn from(value: crate::grosir::GrosirError) -> Self {
        Self::Grosir(value)
    }
}

impl From<VaultV2Error> for ClientEngineError {
    fn from(value: VaultV2Error) -> Self {
        match value {
            VaultV2Error::Locked { remaining_ms } => Self::PinBackoffActive { remaining_ms },
            VaultV2Error::OwnerPinChangeThrottled { remaining_ms } => {
                Self::OwnerPinChangeThrottled { remaining_ms }
            }
            other => Self::VaultV2(other),
        }
    }
}
