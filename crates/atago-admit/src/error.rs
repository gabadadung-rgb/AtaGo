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
        }
    }
}

impl std::error::Error for WorkerError {}
