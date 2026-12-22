//! Closed error enum and natural Bahasa Indonesia user-facing messages for tenant genesis
//! and device enrollment (`ADR-0182`, `RFC tenant-genesis-and-enrollment-v1 §9`).

use std::fmt;

use http::StatusCode;

/// Non-error replay notice returned on idempotent `PendingGenesis` replays when
/// `claim_code` is intentionally withheld (`claim_code: null, code_already_issued: true`).
pub const REPLAY_PENDING_NOTICE: &str =
    "Pendaftaran toko sudah tercatat. Kalau kode sebelumnya belum sempat tersimpan, ulangi pendaftaran setelah jeda sebentar.";

/// All 20 canonical error codes defined in `RFC tenant-genesis-and-enrollment-v1 §9`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GenesisError {
    PowInvalidOrExpired,
    GenesisRateLimited,
    GenesisIdempotencyConflict,
    InvalidInputField,
    DeviceKeyInvalidOrPopFailed,
    DeviceOrActorAlreadyExists,
    ClaimCodeInvalidOrExpired,
    ClaimCodeAttemptsExceeded,
    JoinCodeInvalidOrExpired,
    JoinCodeAttemptsExceeded,
    QuotaDevicesExceeded,
    QuotaActorsExceeded,
    CertExpiredOffline,
    OwnerKeyRosterSyncRequired,
    AgentAlreadyEnrolled,
    AgentUnenrolled,
    AgentStateCorruptOrIncomplete,
    ApproverSameAsActor,
    SupervisorSlotNotEnrolled,
    SoftwareFallbackDisallowedHighValue,
}

impl GenesisError {
    /// Returns the closed machine-readable ASCII error code.
    pub const fn error_code(self) -> &'static str {
        match self {
            Self::PowInvalidOrExpired => "POW_INVALID_OR_EXPIRED",
            Self::GenesisRateLimited => "GENESIS_RATE_LIMITED",
            Self::GenesisIdempotencyConflict => "GENESIS_IDEMPOTENCY_CONFLICT",
            Self::InvalidInputField => "INVALID_INPUT_FIELD",
            Self::DeviceKeyInvalidOrPopFailed => "DEVICE_KEY_INVALID_OR_POP_FAILED",
            Self::DeviceOrActorAlreadyExists => "DEVICE_OR_ACTOR_ALREADY_EXISTS",
            Self::ClaimCodeInvalidOrExpired => "CLAIM_CODE_INVALID_OR_EXPIRED",
            Self::ClaimCodeAttemptsExceeded => "CLAIM_CODE_ATTEMPTS_EXCEEDED",
            Self::JoinCodeInvalidOrExpired => "JOIN_CODE_INVALID_OR_EXPIRED",
            Self::JoinCodeAttemptsExceeded => "JOIN_CODE_ATTEMPTS_EXCEEDED",
            Self::QuotaDevicesExceeded => "QUOTA_DEVICES_EXCEEDED",
            Self::QuotaActorsExceeded => "QUOTA_ACTORS_EXCEEDED",
            Self::CertExpiredOffline => "CERT_EXPIRED_OFFLINE",
            Self::OwnerKeyRosterSyncRequired => "OWNER_KEY_ROSTER_SYNC_REQUIRED",
            Self::AgentAlreadyEnrolled => "AGENT_ALREADY_ENROLLED",
            Self::AgentUnenrolled => "AGENT_UNENROLLED",
            Self::AgentStateCorruptOrIncomplete => "AGENT_STATE_CORRUPT_OR_INCOMPLETE",
            Self::ApproverSameAsActor => "APPROVER_SAME_AS_ACTOR",
            Self::SupervisorSlotNotEnrolled => "SUPERVISOR_SLOT_NOT_ENROLLED",
            Self::SoftwareFallbackDisallowedHighValue => "SOFTWARE_FALLBACK_DISALLOWED_HIGH_VALUE",
        }
    }

    /// Maps each genesis/enrollment error to its exact HTTP status code from `RFC §9`.
    pub const fn status_code(self) -> StatusCode {
        match self {
            Self::PowInvalidOrExpired
            | Self::InvalidInputField
            | Self::DeviceKeyInvalidOrPopFailed
            | Self::ClaimCodeInvalidOrExpired
            | Self::JoinCodeInvalidOrExpired => StatusCode::BAD_REQUEST,
            Self::GenesisRateLimited
            | Self::ClaimCodeAttemptsExceeded
            | Self::JoinCodeAttemptsExceeded => StatusCode::TOO_MANY_REQUESTS,
            Self::GenesisIdempotencyConflict
            | Self::DeviceOrActorAlreadyExists
            | Self::QuotaDevicesExceeded
            | Self::QuotaActorsExceeded
            | Self::OwnerKeyRosterSyncRequired
            | Self::AgentAlreadyEnrolled
            | Self::AgentUnenrolled => StatusCode::CONFLICT,
            Self::CertExpiredOffline
            | Self::ApproverSameAsActor
            | Self::SupervisorSlotNotEnrolled
            | Self::SoftwareFallbackDisallowedHighValue => StatusCode::FORBIDDEN,
            Self::AgentStateCorruptOrIncomplete => StatusCode::SERVICE_UNAVAILABLE,
        }
    }

    /// Returns the exact natural, no-blame Bahasa Indonesia user message from `RFC §9`.
    pub const fn user_message(self) -> &'static str {
        match self {
            Self::PowInvalidOrExpired => {
                "Verifikasi pendaftaran barusan sudah habis waktunya. Coba ulangi sebentar lagi."
            }
            Self::GenesisRateLimited => {
                "Pendaftaran dari jaringan ini lagi agak ramai. Tunggu sebentar, lalu coba lagi."
            }
            Self::GenesisIdempotencyConflict => {
                "Pendaftaran ini sudah tercatat untuk data toko yang lain. Mulai pendaftaran baru kalau mau buat toko berbeda."
            }
            Self::InvalidInputField => {
                "Ada isian yang formatnya belum pas. Cek kembali nama, nomor WhatsApp, atau email yang dimasukkan."
            }
            Self::DeviceKeyInvalidOrPopFailed => {
                "Kunci perangkat belum terbaca dengan benar. Coba ulangi proses pendaftarannya."
            }
            Self::DeviceOrActorAlreadyExists => {
                "Perangkat atau akun ini sudah dipakai di toko. Pakai perangkat atau akun baru untuk mendaftar."
            }
            Self::ClaimCodeInvalidOrExpired => {
                "Kode aktivasi belum cocok atau sudah habis waktunya. Coba buat pendaftaran baru dari awal."
            }
            Self::ClaimCodeAttemptsExceeded => {
                "Kode aktivasi ini sudah terlalu sering dicoba, jadi ditutup dulu. Silakan ulangi pendaftaran dari awal."
            }
            Self::JoinCodeInvalidOrExpired => {
                "Kode undangan belum cocok atau sudah habis waktunya. Cek lagi atau minta kode baru dari pemilik toko."
            }
            Self::JoinCodeAttemptsExceeded => {
                "Kode undangan ini sudah terlalu sering dicoba, jadi ditutup dulu. Minta kode baru dari pemilik toko."
            }
            Self::QuotaDevicesExceeded => {
                "Jumlah perangkat di paket sekarang sudah penuh (maksimal 5). Lepas perangkat yang tidak dipakai kalau mau tambah yang baru."
            }
            Self::QuotaActorsExceeded => {
                "Jumlah akun staf di paket sekarang sudah penuh (maksimal 10). Nonaktifkan akun yang sudah tidak dipakai untuk menambah baru."
            }
            Self::CertExpiredOffline => {
                "Akses perangkat ini perlu diperpanjang dulu. Sambungkan ke internet sebentar supaya pemilik toko bisa menyetujuinya."
            }
            Self::OwnerKeyRosterSyncRequired => {
                "Data kunci pemilik toko baru diperbarui. Sambungkan ke internet dan tarik pembaruan data toko dulu, ya."
            }
            Self::AgentAlreadyEnrolled => "Perangkat ini sudah terhubung ke sebuah toko.",
            Self::AgentUnenrolled => {
                "Perangkat ini belum terhubung ke toko mana pun. Masukkan kode undangan dari pemilik toko dulu."
            }
            Self::AgentStateCorruptOrIncomplete => {
                "Data pengaturan perangkat ini belum lengkap atau tidak terbaca. Biarkan dulu data yang ada dan minta pemilik toko mengeceknya."
            }
            Self::ApproverSameAsActor => {
                "Persetujuan ini perlu pakai akun supervisor lain, bukan akun yang sedang aktif."
            }
            Self::SupervisorSlotNotEnrolled => {
                "Akun supervisor ini belum terdaftar di perangkat ini. Minta pemilik toko menambahkannya dulu."
            }
            Self::SoftwareFallbackDisallowedHighValue => {
                "Toko ini wajib memakai perangkat dengan chip keamanan bawaan (TPM/Keystore). Gunakan perangkat yang mendukung untuk lanjut."
            }
        }
    }

    /// Returns all 20 canonical error variants for completeness testing.
    pub const fn all() -> [Self; 20] {
        [
            Self::PowInvalidOrExpired,
            Self::GenesisRateLimited,
            Self::GenesisIdempotencyConflict,
            Self::InvalidInputField,
            Self::DeviceKeyInvalidOrPopFailed,
            Self::DeviceOrActorAlreadyExists,
            Self::ClaimCodeInvalidOrExpired,
            Self::ClaimCodeAttemptsExceeded,
            Self::JoinCodeInvalidOrExpired,
            Self::JoinCodeAttemptsExceeded,
            Self::QuotaDevicesExceeded,
            Self::QuotaActorsExceeded,
            Self::CertExpiredOffline,
            Self::OwnerKeyRosterSyncRequired,
            Self::AgentAlreadyEnrolled,
            Self::AgentUnenrolled,
            Self::AgentStateCorruptOrIncomplete,
            Self::ApproverSameAsActor,
            Self::SupervisorSlotNotEnrolled,
            Self::SoftwareFallbackDisallowedHighValue,
        ]
    }
}

impl fmt::Display for GenesisError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.user_message())
    }
}

impl std::error::Error for GenesisError {}
