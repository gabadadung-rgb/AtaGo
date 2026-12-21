//! Dedicated error types for `vault_v2` (does not alter `DomainError`).
//!
//! User-facing `Display` messages are neutral Indonesian (no-blame) and never leak secrets
//! or colliding actor identities.

use std::fmt;

use crate::error::DomainError;

/// Failure returned by `MonotonicClockPort`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClockError {
    Unavailable,
}

/// Failure returned by `KeyringV2StorePort` or `PinStateStoreV2Port`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreError {
    IoFailure,
    Corrupt,
}

/// Failure returned by `DeviceSecretDestroyPort`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DestroyError {
    IoFailure,
}

/// Structured error enum for `vault_v2` operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultV2Error {
    DeviceSecretUnavailable,
    EntropyUnavailable,
    PortFailure,
    ClockUnavailable,
    StateWriteFailed,
    WipeFailed,
    InvalidKeyring,
    InvalidBundle,
    InvalidKdfParams,
    SoftwareKdfDisallowedForHighValue,
    KdfDowngradeRejected,
    KdfFailed,
    SealFailed,
    PinTooShort,
    DuplicateActorId,
    SlotLimitExceeded,
    ActiveOwnerLimitExceeded,
    SlotNotFoundOrRevoked,
    LegacyPinState,
    PinStateUnsupported,
    MixedGenerations,
    RecoveryRequiredForWipeAfter10,
    PolicyNotAllowedForTier,
    InvalidWipeThreshold,
    CashierPinMustDifferFromOwner,
    OwnerPinMustDifferFromCashier,
    OwnerPinChangeThrottled { remaining_ms: u64 },
    WrongPin { backoff_ms: u64 },
    Locked { remaining_ms: u64 },
    AlreadyEnrolled,
    NotEnrolled,
    RecoveryNotRegistered,
    InvalidRecoveryCode,
    RecoveryDecryptionFailed,
    RecoveryIdentityMismatch,
    WipeStateBlocksReset,
    ReEnrollRequired,
}

impl VaultV2Error {
    /// Maps pre-verification `DomainError` variants from `DeviceSecretPort`/`EntropyPort`.
    pub fn from_platform_domain_error(err: DomainError) -> Self {
        match err {
            DomainError::DeviceSecretUnavailable => Self::DeviceSecretUnavailable,
            DomainError::EntropyUnavailable => Self::EntropyUnavailable,
            _ => Self::PortFailure,
        }
    }
}

fn platform_or_format_message(err: &VaultV2Error) -> Option<&'static str> {
    match err {
        VaultV2Error::DeviceSecretUnavailable => Some("Rahasia perangkat belum tersedia saat ini."),
        VaultV2Error::EntropyUnavailable => Some("Data acak perangkat belum tersedia saat ini."),
        VaultV2Error::PortFailure => {
            Some("Operasi penyimpanan perangkat belum dapat diselesaikan.")
        }
        VaultV2Error::ClockUnavailable => Some("Jam monotonik perangkat belum dapat dibaca."),
        VaultV2Error::StateWriteFailed => {
            Some("Catatan status percobaan PIN belum dapat disimpan.")
        }
        VaultV2Error::WipeFailed => Some("Penghapusan kunci belum tuntas dan akan dicoba ulang."),
        VaultV2Error::InvalidKeyring => {
            Some("Format penyimpanan kunci versi 2 tidak sah atau rusak.")
        }
        VaultV2Error::InvalidBundle => Some("Isi paket kunci tidak memenuhi batas keamanan."),
        VaultV2Error::InvalidKdfParams => {
            Some("Parameter KDF tidak termasuk profil yang diizinkan.")
        }
        VaultV2Error::SoftwareKdfDisallowedForHighValue => {
            Some("Profil KDF perangkat lunak tidak diizinkan untuk tenant bernilai tinggi.")
        }
        VaultV2Error::KdfDowngradeRejected => {
            Some("Parameter KDF slot tidak sesuai dengan kebijakan perlindungan aktif.")
        }
        VaultV2Error::KdfFailed => Some("Derivasi kunci belum berhasil dijalankan."),
        VaultV2Error::SealFailed => Some("Pembungkusan paket kunci belum dapat diselesaikan."),
        _ => None,
    }
}

fn slot_message(err: &VaultV2Error) -> Option<&'static str> {
    match err {
        VaultV2Error::PinTooShort => Some("Panjang PIN belum memenuhi batas minimum."),
        VaultV2Error::DuplicateActorId => {
            Some("Identitas aktor sudah pernah digunakan pada keyring ini.")
        }
        VaultV2Error::SlotLimitExceeded => {
            Some("Jumlah slot kunci pada perangkat sudah mencapai batas.")
        }
        VaultV2Error::ActiveOwnerLimitExceeded => {
            Some("Hanya satu slot pemilik aktif yang diizinkan.")
        }
        VaultV2Error::SlotNotFoundOrRevoked => {
            Some("Slot aktor tidak ditemukan atau sudah dicabut.")
        }
        VaultV2Error::AlreadyEnrolled => Some("Keyring versi 2 sudah terdaftar di perangkat ini."),
        VaultV2Error::NotEnrolled => Some("Keyring versi 2 belum terdaftar di perangkat ini."),
        _ => None,
    }
}

fn policy_message(err: &VaultV2Error) -> Option<&'static str> {
    match err {
        VaultV2Error::LegacyPinState => {
            Some("Berkas status PIN lama terdeteksi dan tidak ditimpa.")
        }
        VaultV2Error::PinStateUnsupported => {
            Some("Versi berkas status PIN belum didukung dan tidak ditimpa.")
        }
        VaultV2Error::MixedGenerations => {
            Some("Terdeteksi campuran berkas vault generasi lama dan baru.")
        }
        VaultV2Error::RecoveryRequiredForWipeAfter10 => {
            Some("Kebijakan hapus setelah 10 gagal memerlukan berkas pemulihan terdaftar.")
        }
        VaultV2Error::PolicyNotAllowedForTier => {
            Some("Kebijakan percobaan PIN tidak sesuai dengan tingkat tenant.")
        }
        VaultV2Error::InvalidWipeThreshold => {
            Some("Ambang batas hapus PIN harus bernilai 5 atau 10.")
        }
        VaultV2Error::CashierPinMustDifferFromOwner => {
            Some("PIN kasir harus berbeda dari PIN pemilik.")
        }
        VaultV2Error::OwnerPinMustDifferFromCashier => {
            Some("PIN pemilik baru tidak dapat digunakan karena bentrok dengan slot lain.")
        }
        _ => None,
    }
}

fn recovery_message(err: &VaultV2Error) -> Option<&'static str> {
    match err {
        VaultV2Error::RecoveryNotRegistered => {
            Some("Berkas pemulihan belum terdaftar di perangkat ini.")
        }
        VaultV2Error::InvalidRecoveryCode => Some("Kode pemulihan tidak valid atau salah ketik."),
        VaultV2Error::RecoveryDecryptionFailed => {
            Some("Berkas pemulihan gagal dibuka dengan kode yang diberikan.")
        }
        VaultV2Error::RecoveryIdentityMismatch => {
            Some("Identitas berkas pemulihan tidak cocok dengan perangkat ini.")
        }
        VaultV2Error::WipeStateBlocksReset => {
            Some("Status penghapusan melarang pengaturan ulang PIN langsung.")
        }
        VaultV2Error::ReEnrollRequired => {
            Some("Perangkat wajib didaftarkan ulang sebelum dapat digunakan kembali.")
        }
        _ => None,
    }
}

impl fmt::Display for VaultV2Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let static_msg = platform_or_format_message(self)
            .or_else(|| slot_message(self))
            .or_else(|| policy_message(self))
            .or_else(|| recovery_message(self));
        if let Some(msg) = static_msg {
            return write!(f, "{msg}");
        }
        match self {
            Self::OwnerPinChangeThrottled { remaining_ms } => {
                write!(
                    f,
                    "Perubahan PIN pemilik sedang dijeda ({remaining_ms} ms tersisa)."
                )
            }
            Self::WrongPin { backoff_ms } => {
                write!(f, "PIN tidak cocok (jeda berikutnya {backoff_ms} ms).")
            }
            Self::Locked { remaining_ms } => {
                write!(f, "Pembukaan kunci dijeda ({remaining_ms} ms tersisa).")
            }
            _ => Ok(()),
        }
    }
}

impl std::error::Error for VaultV2Error {}
