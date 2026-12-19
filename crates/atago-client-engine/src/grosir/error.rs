//! Neutral Indonesian error messages for Owner-only `SembakoGrosir` calculations.

use std::fmt;

/// Structured error for integer-only Owner `SembakoGrosir` validation and math.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrosirError {
    InvalidItemId,
    InvalidMinMarginBps,
    InvalidRoundingStep,
    NegativeAmount,
    InvalidQuantity,
    ArithmeticOverflow,
    BatchTooLarge,
    InvalidSupplierId,
    EmptyReceiptArtifact,
    InvalidAuditTimestamp,
}

impl fmt::Display for GrosirError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidItemId => write!(f, "Identitas barang tidak valid."),
            Self::InvalidMinMarginBps => {
                write!(
                    f,
                    "Batas margin minimum harus kurang dari 10.000 bps (100%)."
                )
            }
            Self::InvalidRoundingStep => {
                write!(f, "Langkah pembulatan saran harga harus 100 atau 500.")
            }
            Self::NegativeAmount => {
                write!(f, "Nilai nominal biaya atau harga tidak boleh negatif.")
            }
            Self::InvalidQuantity => write!(f, "Kuantitas barang tidak valid."),
            Self::ArithmeticOverflow => {
                write!(f, "Perhitungan nominal melebihi batas integer yang aman.")
            }
            Self::BatchTooLarge => {
                write!(f, "Jumlah baris paket penyesuaian harga melebihi batas.")
            }
            Self::InvalidSupplierId => {
                write!(f, "Identitas distributor tidak valid.")
            }
            Self::EmptyReceiptArtifact => {
                write!(
                    f,
                    "Artefak nota untuk sidik jari BLAKE3 tidak boleh kosong."
                )
            }
            Self::InvalidAuditTimestamp => {
                write!(f, "Waktu audit stok tidak valid.")
            }
        }
    }
}

impl std::error::Error for GrosirError {}
