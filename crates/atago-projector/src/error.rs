//! Error types for `atago-projector` (ADR-0121, ADR-0134, ADR-0135).

use std::fmt;

/// Errors raised by the PN-Counter/LWW reducers or PostgreSQL projection worker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProjectorError {
    NumericOverflow,
    MalformedEventPayload,
    JournalEntriesMismatch,
    InvalidReversalTarget,
    DuplicateReversal,
    SessionTenantMismatch,
    DatabasePermissionDenied,
    DatabaseUnavailable,
    InvalidDatabaseValue,
    CheckpointIntegrityViolation { detail: String },
    DatabaseOther { sqlstate: String },
}

impl fmt::Display for ProjectorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NumericOverflow => {
                write!(f, "Nilai numerik stok atau margin melampaui batas presisi yang diizinkan.")
            }
            Self::MalformedEventPayload => {
                write!(f, "Payload event transaksi atau katalog tidak sesuai kontrak.")
            }
            Self::JournalEntriesMismatch => write!(
                f,
                "Baris jurnal di ledger tidak cocok dengan payload event yang diproyeksikan."
            ),
            Self::InvalidReversalTarget => write!(
                f,
                "Target pembatalan tidak ditemukan, sudah dibatalkan, atau bukan transaksi induk yang sah."
            ),
            Self::DuplicateReversal => write!(
                f,
                "Transaksi induk sudah pernah dibatalkan sebelumnya."
            ),
            Self::SessionTenantMismatch => write!(
                f,
                "Sesi proyektor tidak aktif atau tenant sesi tidak sesuai."
            ),
            Self::DatabasePermissionDenied => {
                write!(f, "Hak akses basis data proyektor ditolak.")
            }
            Self::DatabaseUnavailable => write!(f, "Basis data proyektor belum dapat dihubungi."),
            Self::InvalidDatabaseValue => {
                write!(f, "Format data yang dibaca proyektor dari basis data tidak valid.")
            }
            Self::CheckpointIntegrityViolation { detail } => {
                write!(f, "Pelanggaran integritas epoch checkpoint proyektor: {detail}")
            }
            Self::DatabaseOther { sqlstate } => {
                write!(f, "Kesalahan basis data proyektor (SQLSTATE {sqlstate}).")
            }
        }
    }
}

impl std::error::Error for ProjectorError {}

pub(crate) fn map_pg_error(err: &postgres::Error) -> ProjectorError {
    if let Some(db_err) = err.as_db_error() {
        let code = db_err.code().code();
        if code == "42501" {
            return ProjectorError::DatabasePermissionDenied;
        }
        if code == "22003" {
            return ProjectorError::NumericOverflow;
        }
        return ProjectorError::DatabaseOther {
            sqlstate: code.to_owned(),
        };
    }
    ProjectorError::DatabaseUnavailable
}
