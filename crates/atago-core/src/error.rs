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
        }
    }
}

impl std::error::Error for DomainError {}
