//! Structured domain errors for `atago-neuro-core`.
//!
//! Display messages are neutral Indonesian (`no-blame`) and never include raw
//! receipt text, keys, PINs, DEKs, tokens, or HPP cost values (`CLAUDE.md §1, §8`).

use std::fmt;

/// Structured fail-closed error returned by neuro-symbolic core operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NeuroError {
    InvalidEpochSession,
    StaleEpochSession,
    SessionLocked,
    OwnerRoleRequired,
    TenantMismatch,
    InvalidCoordinate,
    InvalidConfidence,
    InvalidTextField,
    InvalidQuantity,
    InvalidAmount,
    InvalidDraftTicket,
    CardinalityExceeded,
    CatalogContextFull,
    DuplicateItemId,
    ZeroItemId,
    UnknownCatalogItem,
    AlgebraMismatch,
    HeavyBrainUnavailable,
    OperationCancelled,
    UntrustedProposalRejected,
}

fn error_message(err: &NeuroError) -> &'static str {
    match err {
        NeuroError::InvalidEpochSession => "Sesi kerja belum valid. Silakan buka ulang sesi.",
        NeuroError::StaleEpochSession => {
            "Draf berasal dari sesi sebelumnya dan diabaikan. Silakan ulangi pemindaian."
        }
        NeuroError::SessionLocked => "Sesi sedang terkunci. Buka kunci untuk melanjutkan.",
        NeuroError::OwnerRoleRequired => "Tindakan ini memerlukan sesi pemilik toko.",
        NeuroError::TenantMismatch => "Identitas toko tidak cocok dengan sesi aktif.",
        NeuroError::InvalidCoordinate => "Koordinat kotak baca berada di luar batas yang sah.",
        NeuroError::InvalidConfidence => "Skor keyakinan berada di luar rentang yang sah.",
        NeuroError::InvalidTextField => "Teks masukan kosong, terlalu panjang, atau tidak sah.",
        NeuroError::InvalidQuantity => "Jumlah barang berada di luar batas yang sah.",
        NeuroError::InvalidAmount => "Nominal uang berada di luar batas yang sah.",
        NeuroError::InvalidDraftTicket => "Struktur draf tidak lengkap atau tidak konsisten.",
        NeuroError::CardinalityExceeded => "Jumlah baris melebihi batas aman pemrosesan.",
        NeuroError::CatalogContextFull => "Jumlah katalog melebihi batas memori sesi lokal.",
        NeuroError::DuplicateItemId => "Ditemukan identitas barang ganda dalam konteks sesi.",
        NeuroError::ZeroItemId => "Identitas barang tidak boleh kosong.",
        NeuroError::UnknownCatalogItem => "Barang belum terdaftar pada katalog toko aktif.",
        NeuroError::AlgebraMismatch => "Hitungan baris atau total belum seimbang.",
        NeuroError::HeavyBrainUnavailable => {
            "Asisten lanjutan belum tersedia. Gunakan masukan manual atau coba lagi nanti."
        }
        NeuroError::OperationCancelled => "Proses bantu dibatalkan agar kasir tetap lancar.",
        NeuroError::UntrustedProposalRejected => {
            "Usulan tidak memenuhi pemeriksaan keamanan dan tidak diterapkan."
        }
    }
}

impl fmt::Display for NeuroError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(error_message(self))
    }
}

impl std::error::Error for NeuroError {}
