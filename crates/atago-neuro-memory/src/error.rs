//! Structured domain errors for `atago-neuro-memory` (neutral Indonesian, zero secret leakage).

use std::fmt;

use atago_neuro_core::NeuroError;

/// Fail-closed error type for role-separated episodic memory and DAG crystallization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NeuroMemoryError {
    Core(NeuroError),
    InvalidPath,
    SamePathForbidden,
    DatabaseOpenFailed,
    DatabaseWrongKey,
    DatabaseQueryFailed,
    RoleViolation,
    TenantMismatch,
    CapacityExceeded,
    InvalidDagStructure,
    DagCycleOrBackwardJump,
    GasLimitExceeded,
    RewriteOutputExceeded,
    BlobTooLarge,
    BlobCorrupt,
    UnsupportedBlobVersion,
    ReplayRegression,
    RuleNotFound,
    InvalidDeferredEntry,
    InvalidSupplierRecord,
}

impl From<NeuroError> for NeuroMemoryError {
    fn from(err: NeuroError) -> Self {
        Self::Core(err)
    }
}

fn memory_error_message(err: &NeuroMemoryError) -> &'static str {
    match err {
        NeuroMemoryError::Core(_) => "Validasi inti draf tidak terpenuhi.",
        NeuroMemoryError::InvalidPath => "Lokasi berkas memori lokal tidak sah.",
        NeuroMemoryError::SamePathForbidden => {
            "Berkas memori kasir dan pemilik harus terpisah secara fisik."
        }
        NeuroMemoryError::DatabaseOpenFailed => "Basis data memori lokal tidak dapat dibuka.",
        NeuroMemoryError::DatabaseWrongKey => {
            "Kunci enkripsi memori lokal tidak cocok atau berkas rusak."
        }
        NeuroMemoryError::DatabaseQueryFailed => "Operasi baca/tulis memori lokal gagal.",
        NeuroMemoryError::RoleViolation => "Akses memori ditolak karena tidak sesuai peran aktif.",
        NeuroMemoryError::TenantMismatch => "Identitas toko tidak cocok dengan berkas memori.",
        NeuroMemoryError::CapacityExceeded => "Kapasitas memori pola lokal sudah mencapai batas.",
        NeuroMemoryError::InvalidDagStructure => {
            "Struktur aturan DAG tidak sah atau tidak lengkap."
        }
        NeuroMemoryError::DagCycleOrBackwardJump => {
            "Aturan DAG wajib maju searah tanpa perulangan."
        }
        NeuroMemoryError::GasLimitExceeded => {
            "Eksekusi aturan melampaui batas langkah aman dan dihentikan."
        }
        NeuroMemoryError::RewriteOutputExceeded => {
            "Hasil perbaikan teks melampaui batas panjang aman."
        }
        NeuroMemoryError::BlobTooLarge => "Ukuran aturan terkompilasi melebihi batas aman.",
        NeuroMemoryError::BlobCorrupt => "Data aturan terkompilasi rusak atau gagal verifikasi.",
        NeuroMemoryError::UnsupportedBlobVersion => {
            "Versi format aturan terkompilasi tidak didukung."
        }
        NeuroMemoryError::ReplayRegression => {
            "Aturan baru gagal uji ulang terhadap contoh acuan dan tidak diaktifkan."
        }
        NeuroMemoryError::RuleNotFound => "Aturan terkompilasi tidak ditemukan.",
        NeuroMemoryError::InvalidDeferredEntry => {
            "Data antrean pemeriksaan nota tidak sah atau melampaui batas."
        }
        NeuroMemoryError::InvalidSupplierRecord => {
            "Data bukti atau riwayat harga distributor tidak sah."
        }
    }
}

impl fmt::Display for NeuroMemoryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Core(inner) => write!(f, "{inner}"),
            other => f.write_str(memory_error_message(other)),
        }
    }
}

impl std::error::Error for NeuroMemoryError {}
