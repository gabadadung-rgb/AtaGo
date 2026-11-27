//! Safe, neutral error types and PostgreSQL SQLSTATE mapping for `atago-server` (ADR-0112).

use std::fmt;

use crate::protocol::MAX_SYNC_BATCH_LEN;

/// Errors returned by Jalur A validation and session-scoped PostgreSQL operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerError {
    EmptyBatch,
    BatchTooLarge { count: usize, max: usize },
    InvalidFieldLength { field: &'static str },
    UnpairedApproverFields,
    DeviceSessionMismatch,
    SessionNotActive,
    SessionTenantMismatch,
    InvalidDatabaseValue,
    UnknownRejectCode,
    DatabasePermissionDenied,
    DatabaseUnavailable,
    DatabaseOther { sqlstate: String },
}

impl fmt::Display for ServerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyBatch => write!(f, "Batch sinkronisasi tidak boleh kosong."),
            Self::BatchTooLarge { count, max } => write!(
                f,
                "Jumlah event dalam satu batch ({count}) melebihi batas maksimum {max}."
            ),
            Self::InvalidFieldLength { field } => write!(
                f,
                "Panjang data pada kolom '{field}' belum sesuai ketentuan."
            ),
            Self::UnpairedApproverFields => write!(
                f,
                "Identitas dan tanda tangan approver harus dikirim berpasangan atau keduanya kosong."
            ),
            Self::DeviceSessionMismatch => write!(
                f,
                "Identitas perangkat tidak sesuai dengan sesi API yang aktif."
            ),
            Self::SessionNotActive => write!(
                f,
                "Sesi API tidak ditemukan, tidak aktif, atau telah kedaluwarsa."
            ),
            Self::SessionTenantMismatch => write!(
                f,
                "Tenant pada sesi API tidak sesuai dengan konteks yang diminta."
            ),
            Self::InvalidDatabaseValue => write!(
                f,
                "Data status sinkronisasi dari database memiliki format yang tidak valid."
            ),
            Self::UnknownRejectCode => write!(
                f,
                "Kode penolakan yang tersimpan di database tidak dikenali."
            ),
            Self::DatabasePermissionDenied => {
                write!(f, "Akses database untuk operasi ini ditolak.")
            }
            Self::DatabaseUnavailable => write!(
                f,
                "Layanan database belum dapat dihubungi saat ini. Silakan coba lagi."
            ),
            Self::DatabaseOther { sqlstate } => {
                if is_valid_sqlstate(sqlstate) {
                    write!(f, "Kesalahan database (SQLSTATE {sqlstate}).")
                } else {
                    write!(f, "Kesalahan database yang belum terklasifikasi.")
                }
            }
        }
    }
}

impl std::error::Error for ServerError {}

pub(crate) fn ensure_batch_bounds(count: usize, allow_empty: bool) -> Result<(), ServerError> {
    if !allow_empty && count == 0 {
        return Err(ServerError::EmptyBatch);
    }
    if count > MAX_SYNC_BATCH_LEN {
        return Err(ServerError::BatchTooLarge {
            count,
            max: MAX_SYNC_BATCH_LEN,
        });
    }
    Ok(())
}

fn is_valid_sqlstate(sqlstate: &str) -> bool {
    sqlstate.len() == 5
        && sqlstate
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit())
}

pub(crate) fn map_pg_error(error: &postgres::Error) -> ServerError {
    if let Some(db_err) = error.as_db_error() {
        let code = db_err.code().code();
        return match code {
            "42501" => ServerError::DatabasePermissionDenied,
            "57P01" => ServerError::DatabaseUnavailable,
            _ if code.starts_with("08") => ServerError::DatabaseUnavailable,
            _ => ServerError::DatabaseOther {
                sqlstate: code.to_owned(),
            },
        };
    }
    if error.is_closed() {
        ServerError::DatabaseUnavailable
    } else {
        ServerError::DatabaseOther {
            sqlstate: String::new(),
        }
    }
}
