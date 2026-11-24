//! Worker port errors. Local to this crate on purpose: a new `DomainError` variant would force
//! a change in the exhaustive matches of `atago-core` (ADR-0012), and this slice needs none.

use std::fmt;

/// A port could not answer. The worker must not call `admit()` after one of these (SAD 5.5
/// item 4): a lookup that failed is not the same as "nothing found".
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkerError {
    /// The seal signer (test key or KMS) could not sign.
    SealSignerUnavailable,
    /// The trusted owner key source could not be read.
    OwnerKeyUnavailable,
    /// The database connection or server is unavailable.
    DatabaseUnavailable,
    /// PostgreSQL denied the worker's database permission.
    DatabasePermissionDenied,
    /// An unclassified database error; only a safe SQLSTATE may be displayed.
    DatabaseOther { sqlstate: String },
    /// The worker session is missing, expired, or revoked.
    SessionNotActive,
    /// The session tenant does not match the transaction tenant.
    SessionTenantMismatch,
    /// The worker identifier is empty or invalid.
    InvalidWorkerId,
    /// A value returned by the database has an invalid representation.
    InvalidDatabaseValue,
    /// A state that `admit()` and the payload readers should make impossible (ADR-0084 D6).
    /// The event must not be marked processed.
    AdmissionInconsistent,
    /// Pending-causal reprocessing exceeded `MAX_REPROCESS_DEPTH` (ADR-0078).
    ReprocessDepthExceeded,
    /// The server clock could not be read as microseconds since the Unix epoch (ADR-0088).
    /// Every decision depends on the clock, so this halts the whole batch.
    ClockUnavailable,
    /// The reject code could not be written to the log (ADR-0085 D1). The row is not marked.
    RejectLogFailed,
}

impl fmt::Display for WorkerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SealSignerUnavailable => write!(
                f,
                "Penanda tangan segel belum dapat dihubungi, sehingga proses belum dilanjutkan. Silakan coba lagi."
            ),
            Self::OwnerKeyUnavailable => write!(
                f,
                "Kunci publik pemilik tenant belum dapat dibaca, sehingga proses belum dilanjutkan. Silakan coba lagi."
            ),
            Self::DatabaseUnavailable => write!(
                f,
                "Database belum dapat dihubungi, sehingga proses belum dilanjutkan. Silakan coba lagi."
            ),
            Self::DatabasePermissionDenied => write!(
                f,
                "Akses database untuk proses ini ditolak. Proses belum dilanjutkan."
            ),
            Self::DatabaseOther { sqlstate } => {
                let is_valid_sqlstate = sqlstate.len() == 5
                    && sqlstate
                        .bytes()
                        .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit());

                if is_valid_sqlstate {
                    write!(
                        f,
                        "Kesalahan database (SQLSTATE {sqlstate}). Proses belum dilanjutkan."
                    )
                } else {
                    write!(
                        f,
                        "Kesalahan database dengan kode yang tidak valid. Proses belum dilanjutkan."
                    )
                }
            }
            Self::SessionNotActive => write!(
                f,
                "Sesi worker tidak aktif atau tidak valid. Proses belum dilanjutkan."
            ),
            Self::SessionTenantMismatch => write!(
                f,
                "Tenant pada sesi tidak sesuai dengan konteks transaksi. Proses belum dilanjutkan."
            ),
            Self::InvalidWorkerId => write!(
                f,
                "Identitas worker tidak valid. Proses belum dilanjutkan."
            ),
            Self::InvalidDatabaseValue => write!(
                f,
                "Data dari database memiliki format yang tidak valid. Proses belum dilanjutkan."
            ),
            Self::AdmissionInconsistent => write!(
                f,
                "Hasil pemeriksaan event tidak konsisten dengan isinya. Event belum ditandai selesai dan proses belum dilanjutkan."
            ),
            Self::ReprocessDepthExceeded => write!(
                f,
                "Proses ulang event pending melebihi batas kedalaman. Sebagian event pending tetap menunggu."
            ),
            Self::ClockUnavailable => write!(
                f,
                "Waktu dari jam server belum dapat dibaca, sehingga proses dihentikan. Silakan coba lagi."
            ),
            Self::RejectLogFailed => write!(
                f,
                "Kode penolakan belum dapat dicatat, sehingga event belum ditandai selesai. Silakan coba lagi."
            ),
        }
    }
}

impl std::error::Error for WorkerError {}
