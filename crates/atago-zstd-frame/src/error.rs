//! Frame codec errors. Messages never contain payload bytes (CLAUDE.md §5.7, §8).

use core::fmt;

/// Error returned by frame encoding and decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    /// Input is shorter than a complete header or frame.
    Truncated,
    /// Header magic is not `AGZ\x01`.
    BadMagic,
    /// Header carries the reserved dictionary id 0.
    ReservedDictId,
    /// Dictionary id is not present in the local registry.
    UnknownDict(u32),
    /// Declared or actual output length exceeds the allowed limit.
    LengthExceedsLimit,
    /// Actual output length differs from the declared header length.
    LengthMismatch,
    /// Compression failed.
    Compress,
    /// Decompression failed.
    Decompress,
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("bingkai data tidak lengkap"),
            Self::BadMagic => f.write_str("penanda bingkai tidak dikenali"),
            Self::ReservedDictId => f.write_str("nomor kamus 0 tidak berlaku"),
            Self::UnknownDict(id) => write!(f, "kamus nomor {id} tidak tersedia di perangkat ini"),
            Self::LengthExceedsLimit => f.write_str("ukuran data melampaui batas yang diizinkan"),
            Self::LengthMismatch => f.write_str("ukuran data tidak sesuai dengan header bingkai"),
            Self::Compress => f.write_str("pemampatan data gagal"),
            Self::Decompress => f.write_str("pembukaan data terkompresi gagal"),
        }
    }
}

impl std::error::Error for FrameError {}
