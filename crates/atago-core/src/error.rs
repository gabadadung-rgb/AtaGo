//! Structured domain errors. User-facing text is neutral Indonesian (no-blame).

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DomainError {
    /// A fixed-length field has the wrong length.
    InvalidLength {
        field: &'static str,
        expected: usize,
        actual: usize,
    },
    /// Payload `schema` is below the minimum (SAD 4.1).
    InvalidSchemaVersion,
    /// A CBOR map contains the same key twice.
    DuplicateMapKey,
    /// A length does not fit into u64.
    CborLengthOverflow,
    /// The Ed25519 public key bytes are not a valid key.
    InvalidPublicKey,
    /// The Ed25519 signature does not match the message.
    BadSignature,
    /// Bytes are not deterministic CBOR within the supported subset (SAD 4.1).
    MalformedCbor,
    /// An event type is registered a second time.
    DuplicateTypeRegistration,
    /// A type is registered with no supported schema version.
    EmptySchemaVersions,
    /// An event type name is empty.
    EmptyEventType,
    /// An event type name is reserved for a capability action (ADR-0106).
    ReservedEventType,
    /// The vault is locked: idle timeout, shift change, backwards clock, or not yet unlocked
    /// (ADR-0054, SAD 6).
    VaultLocked,
    /// An idle timeout is zero or longer than the maximum (ADR-0054 item 5).
    InvalidIdleTimeout,
    /// Too many failed PIN attempts: the wrapped DEK must be wiped (ADR-0054 item 8, SAD 6).
    PinWipeRequired,
    /// The PIN attempt counter could not be read or written (ADR-0059).
    PinStoreUnavailable,
    /// Argon2id parameters are outside the ADR-0062 bounds.
    InvalidKdfParams,
    /// The Argon2id library rejected the derivation (ADR-0062; practically unreachable
    /// with typed inputs).
    KdfFailed,
    /// The vault blob is malformed: wrong length, unknown version or algorithm (ADR-0063).
    InvalidVaultBlob,
    /// The platform could not provide the device secret (ADR-0063 K1-A).
    DeviceSecretUnavailable,
    /// The platform could not provide random bytes (ADR-0063).
    EntropyUnavailable,
    /// Sealing the vault key failed (ADR-0063; practically unreachable with typed inputs).
    VaultSealFailed,
    /// Wiping the wrapped DEK blob failed: overwrite, sync, or remove (ADR-0066).
    VaultWipeFailed,
    /// The vault is already provisioned; re-provisioning is refused (ADR-0067).
    VaultAlreadyProvisioned,
    /// The local database could not be opened, or the key was rejected (ADR-0070, fail-closed).
    DatabaseUnavailable,
    /// The local database file is corrupt (ADR-0070).
    DatabaseCorrupt,
    /// A statement on the local database failed (ADR-0070).
    DatabaseFailed,
    /// `device_prev_hash` in the preimage differs from the stored local device head
    /// (SAD 4.2 and 4.6, Irisan 4E-2).
    LocalDeviceHeadMismatch,
    /// `event_id` in the preimage differs from the `event_id` given by the caller
    /// (SAD 4.2, Irisan 4E-2).
    EventIdMismatch,
    /// `device_id` does not match the device identity stored in `local_meta` (SAD 4.2, 6, Irisan 4E-3).
    LocalDeviceIdMismatch,
    /// No unlocked actor key is bound to the active session, or `actor_id` in payload differs
    /// (SAD 4.1, 6, Irisan 4E-3).
    ActorKeyUnavailable,
    /// Approver identity equals the primary actor identity on a step-up event (SAD 4.8, ADR-0007).
    SameActorAndApprover,
    /// Event timestamp is negative (before Unix epoch 1970-01-01T00:00:00Z) (SAD 4.1, 5).
    InvalidTimestamp,
    /// No unlocked device ML-DSA-65 key is bound to the active session (SAD 4.10, ADR-0093).
    DeviceMldsaKeyUnavailable,
    /// Device ML-DSA-65 signature generation failed (SAD 4.10, ADR-0093).
    MldsaSigningFailed,
    /// New vault PIN is shorter than `MIN_VAULT_PIN_LEN` (ADR-0104).
    PinTooShort { min_len: usize, actual_len: usize },
    /// Platform lacks required hardware-backed keystore or failed to report (SAD 6, ADR-0104).
    HardwareKeystoreRequired,
    /// Device RAM is below the mandatory threshold for software-tier Argon2id (ADR-0104).
    InsufficientDeviceMemory {
        required_total_mib: u64,
        required_avail_mib: u64,
        actual_total_mib: u64,
        actual_avail_mib: u64,
    },
    /// Device screen-lock passcode is required on this platform (SAD 6, ADR-0060 P4).
    DevicePasscodeRequired,
    /// Wrapped DEK blob KDF tier does not match the active device protection policy (ADR-0104).
    ProtectionDowngradeRejected,
    /// Pre-login vault metadata file is missing, malformed, or failed authentication (ADR-0104).
    InvalidVaultMeta,
    /// Offline normal window or rollback tolerance is outside ADR-0111 policy bounds.
    InvalidOfflinePolicy,
    /// Quarantine release command contains no event IDs (ADR-0111 A4.3).
    EmptyReleaseEventList,
    /// Event timestamp falls outside the local capability certificate validity window (ADR-0111 A5).
    OutsideCertificateWindow,
    /// Local device clock rolled back more than 15 minutes behind the last recorded event (ADR-0111 A5).
    LocalClockSkewTooLarge,
    /// Downstream local events await recovery after a server REJECT before recording new events (ADR-0112).
    LocalChainRecoveryRequired,
    /// Server recovery horizon does not match the local event chain history (ADR-0112).
    LocalChainRecoveryMismatch,
    /// A downstream reversal targets an event that was rejected or superseded (ADR-0112).
    RecoveryReversalTargetRejected,
    /// The selected local outbox event is not eligible for automatic post-REJECT resigning (ADR-0112).
    RecoverySourceNotRecoverable,
    /// Windows software fallback requires an explicit auditable CNG/TPM fallback reason (ADR-0116).
    WindowsFallbackReasonRequired,
    /// Linux software fallback requires an explicit auditable TPM 2.0 fallback reason (ADR-0136).
    LinuxFallbackReasonRequired,
    /// Reported Windows fallback reason conflicts with platform or protection level (ADR-0116).
    InconsistentProtectionReport,
    /// POS module payload violates item, quantity, or reversal rules (ADR-0121).
    InvalidPosPayload,
}

impl fmt::Display for DomainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength {
                field,
                expected,
                actual,
            } => write!(
                f,
                "Panjang data '{field}' belum sesuai: seharusnya {expected} byte, diterima {actual} byte."
            ),
            Self::InvalidSchemaVersion => {
                write!(f, "Versi skema harus bernilai 1 atau lebih.")
            }
            Self::DuplicateMapKey => {
                write!(f, "Data memuat kunci yang sama lebih dari satu kali.")
            }
            Self::CborLengthOverflow => write!(f, "Ukuran data terlalu besar untuk diproses."),
            Self::InvalidPublicKey => write!(f, "Kunci publik belum dapat dikenali."),
            Self::BadSignature => write!(f, "Tanda tangan belum cocok dengan data."),
            Self::MalformedCbor => {
                write!(f, "Data belum berupa CBOR deterministik yang sah.")
            }
            Self::DuplicateTypeRegistration => write!(
                f,
                "Tipe event ini sudah terdaftar sebelumnya, jadi pendaftaran kedua tidak dilakukan."
            ),
            Self::EmptySchemaVersions => write!(
                f,
                "Daftar versi skema untuk tipe ini masih kosong; isi setidaknya satu versi."
            ),
            Self::EmptyEventType => write!(f, "Nama tipe event belum diisi."),
            Self::ReservedEventType => write!(
                f,
                "Nama tipe ini dicadangkan untuk hak persetujuan; gunakan nama lain."
            ),
            Self::VaultLocked => write!(
                f,
                "Vault sedang terkunci. Silakan buka kunci dengan PIN untuk melanjutkan."
            ),
            Self::InvalidIdleTimeout => write!(
                f,
                "Batas waktu kunci otomatis belum sesuai: isi lebih dari nol dan tidak lebih lama dari batas standar."
            ),
            Self::PinWipeRequired => write!(
                f,
                "Batas percobaan PIN sudah tercapai, sehingga kunci vault perlu dipulihkan lewat langkah pemulihan."
            ),
            Self::PinStoreUnavailable => write!(
                f,
                "Hitungan percobaan PIN belum dapat dibaca atau disimpan, sehingga proses belum dilanjutkan. Silakan coba lagi sebentar lagi."
            ),
            Self::InvalidKdfParams => write!(
                f,
                "Pengaturan KDF belum sesuai; periksa batas memori, iterasi, dan paralelisme."
            ),
            Self::KdfFailed => write!(
                f,
                "Kunci vault belum dapat diturunkan, sehingga proses belum dilanjutkan. Silakan coba lagi."
            ),
            Self::InvalidVaultBlob => write!(
                f,
                "Data penyimpanan kunci vault belum sesuai formatnya, sehingga belum dapat dibuka."
            ),
            Self::DeviceSecretUnavailable => write!(
                f,
                "Rahasia perangkat belum dapat diambil dari penyimpanan aman, sehingga proses belum dilanjutkan. Silakan coba lagi."
            ),
            Self::EntropyUnavailable => write!(
                f,
                "Data acak belum dapat disediakan oleh perangkat, sehingga proses belum dilanjutkan. Silakan coba lagi."
            ),
            Self::VaultSealFailed => write!(
                f,
                "Kunci vault belum dapat disimpan dengan aman, sehingga proses belum dilanjutkan. Silakan coba lagi."
            ),
            Self::VaultWipeFailed => write!(
                f,
                "Kunci vault yang tersimpan belum dapat dihapus dengan tuntas, sehingga proses belum dilanjutkan. Silakan coba lagi."
            ),
            Self::VaultAlreadyProvisioned => write!(
                f,
                "Vault sudah terprovisi sebelumnya, sehingga penyiapan ulang tidak dilakukan."
            ),
            Self::DatabaseUnavailable => write!(
                f,
                "Basis data lokal belum dapat dibuka, sehingga proses belum dilanjutkan. Silakan coba lagi."
            ),
            Self::DatabaseCorrupt => write!(
                f,
                "Berkas basis data lokal rusak atau tidak utuh, sehingga belum dibuka."
            ),
            Self::DatabaseFailed => write!(
                f,
                "Perintah pada basis data lokal belum berhasil, sehingga proses belum dilanjutkan. Silakan coba lagi."
            ),
            Self::LocalDeviceHeadMismatch => write!(
                f,
                "Urutan rantai event perangkat belum cocok dengan catatan lokal, sehingga event belum disimpan. Silakan coba lagi atau hubungi pemilik usaha bila berulang."
            ),
            Self::EventIdMismatch => write!(
                f,
                "Identitas event pada data yang ditandatangani belum sama dengan identitas yang diberikan, sehingga event belum disimpan. Silakan coba lagi."
            ),
                    Self::LocalDeviceIdMismatch => write!(
                f,
                "Identitas perangkat belum cocok dengan catatan basis data lokal, sehingga event belum disimpan. Silakan periksa pendaftaran perangkat ini."
            ),
            Self::ActorKeyUnavailable => write!(
                f,
                "Kunci aktor yang aktif belum tersedia atau tidak cocok dengan identitas aktor pada event, sehingga proses belum dilanjutkan. Silakan buka kunci sesi aktor terlebih dahulu."
            ),
            Self::SameActorAndApprover => write!(
                f,
                "Penyetuju aksi berisiko harus berbeda dari aktor yang mencatat transaksi, sehingga persetujuan belum dapat diterima."
            ),
            Self::InvalidTimestamp => write!(
                f,
                "Waktu kejadian event belum valid, sehingga event belum dapat dicatat. Silakan periksa pengaturan waktu perangkat."
            ),
            Self::DeviceMldsaKeyUnavailable => write!(
                f,
                "Kunci perangkat ML-DSA-65 belum tersedia pada sesi aktif, sehingga event belum disimpan. Silakan buka kunci vault terlebih dahulu."
            ),
            Self::MldsaSigningFailed => write!(
                f,
                "Tanda tangan perangkat ML-DSA-65 belum dapat dibuat, sehingga event belum disimpan. Silakan coba lagi."
            ),
            Self::PinTooShort {
                min_len,
                actual_len,
            } => write!(
                f,
                "Panjang PIN minimal {min_len} karakter (diterima {actual_len} karakter), sehingga penyiapan vault belum dilanjutkan."
            ),
            Self::HardwareKeystoreRequired => write!(
                f,
                "Perangkat ini belum menyediakan penyimpanan kunci berbasis perangkat keras yang diwajibkan, sehingga vault tidak dapat dibuka."
            ),
            Self::InsufficientDeviceMemory {
                required_total_mib,
                required_avail_mib,
                actual_total_mib,
                actual_avail_mib,
            } => write!(
                f,
                "Kapasitas memori perangkat belum mencukupi untuk perlindungan vault (dibutuhkan total {required_total_mib} MiB dan tersedia {required_avail_mib} MiB; terbaca {actual_total_mib} MiB / {actual_avail_mib} MiB)."
            ),
            Self::DevicePasscodeRequired => write!(
                f,
                "Kunci layar perangkat (passcode) wajib diaktifkan terlebih dahulu sebelum menggunakan vault di perangkat ini."
            ),
            Self::ProtectionDowngradeRejected => write!(
                f,
                "Tingkat perlindungan berkas vault tidak sesuai dengan kebijakan keamanan perangkat ini, sehingga pembukaan vault ditolak."
            ),
            Self::InvalidVaultMeta => write!(
                f,
                "Metadata tingkat perlindungan vault tidak utuh atau belum sesuai konteks perangkat, sehingga proses belum dilanjutkan."
            ),
            Self::InvalidOfflinePolicy => write!(
                f,
                "Pengaturan batas waktu offline atau toleransi mundur jam berada di luar ketentuan kebijakan."
            ),
            Self::EmptyReleaseEventList => write!(
                f,
                "Daftar transaksi yang akan dilepas dari karantina masih kosong."
            ),
            Self::OutsideCertificateWindow => write!(
                f,
                "Waktu transaksi berada di luar masa berlaku sertifikat akses perangkat ini, sehingga belum dapat dicatat. Silakan perbarui atau perpanjang sertifikat melalui pemilik usaha."
            ),
            Self::LocalClockSkewTooLarge => write!(
                f,
                "Jam perangkat tercatat mundur lebih dari 15 menit dari transaksi terakhir, sehingga pencatatan ditahan sementara. Silakan cocokkan tanggal dan waktu perangkat lalu coba lagi."
            ),
            Self::LocalChainRecoveryRequired => write!(
                f,
                "Rantai transaksi lokal perlu dipulihkan terlebih dahulu setelah ada transaksi yang ditolak server, sehingga transaksi baru ditahan sementara."
            ),
            Self::LocalChainRecoveryMismatch => write!(
                f,
                "Data pemulihan rantai dari server tidak cocok dengan riwayat transaksi lokal perangkat ini, sehingga pemulihan tidak dijalankan."
            ),
            Self::RecoveryReversalTargetRejected => write!(
                f,
                "Transaksi pembatalan ini merujuk transaksi sebelumnya yang ditolak server, sehingga tidak dapat ditandatangani ulang secara otomatis."
            ),
            Self::RecoverySourceNotRecoverable => write!(
                f,
                "Transaksi lokal yang dipilih tidak termasuk transaksi yang dapat dipulihkan ulang."
            ),
            Self::WindowsFallbackReasonRequired => write!(
                f,
                "Mode perangkat lunak pada Windows membutuhkan alasan fallback CNG/TPM yang tercatat agar dapat diaudit."
            ),
            Self::LinuxFallbackReasonRequired => write!(
                f,
                "Mode perangkat lunak pada Linux membutuhkan alasan fallback TPM 2.0 yang tercatat agar dapat diaudit."
            ),
            Self::InconsistentProtectionReport => write!(
                f,
                "Laporan status keamanan perangkat tidak konsisten dengan platform atau tingkat perlindungan yang dilaporkan."
            ),
            Self::InvalidPosPayload => write!(
                f,
                "Isi transaksi POS belum memenuhi aturan format, kuantitas, atau pembalikan jurnal."
            ),
        }
    }
}

impl std::error::Error for DomainError {}
