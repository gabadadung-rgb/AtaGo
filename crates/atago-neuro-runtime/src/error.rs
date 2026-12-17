//! Structured errors for `atago-neuro-runtime` with neutral Indonesian user-facing messages.

use std::fmt;

/// Error returned by sensor adapters, Luma8 preprocessing, STT compilation, FSM, or IPC codec.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NeuroRuntimeError {
    Cancelled,
    InvalidEpochGeneration,
    InvalidCoordinates,
    InvalidConfidenceBps,
    EmptySensorInput,
    TooManyTokens,
    TokenTextTooLong,
    InvalidTranscriptControlChar,
    TranscriptTooLong,
    InvalidImageDimensions,
    InvalidImageStride,
    TruncatedImageBuffer,
    ImageMemoryBudgetExceeded,
    SlotBusy,
    InvalidFsmTransition,
    StaleEpochGeneration,
    DegradedToManualMode,
    InvalidIpcFrame,
    IpcPayloadTooLarge,
    IpcIntegrityMismatch,
    SensorUnavailable,
}

impl fmt::Display for NeuroRuntimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::Cancelled => "Proses bantuan cerdas dibatalkan; lanjutkan input manual.",
            Self::InvalidEpochGeneration => "Sesi bantuan cerdas tidak sah; buka ulang sesi.",
            Self::InvalidCoordinates => "Koordinat kotak teks di luar rentang yang sah.",
            Self::InvalidConfidenceBps => "Nilai tingkat keyakinan di luar rentang yang sah.",
            Self::EmptySensorInput => "Masukan sensor kosong; silakan ulangi atau ketik manual.",
            Self::TooManyTokens => "Jumlah teks pada nota melebihi batas aman pemrosesan.",
            Self::TokenTextTooLong => "Potongan teks melebihi batas panjang yang diizinkan.",
            Self::InvalidTranscriptControlChar => "Transkrip suara memuat karakter tidak sah.",
            Self::TranscriptTooLong => "Transkrip suara terlalu panjang untuk satu perintah.",
            Self::InvalidImageDimensions => "Ukuran gambar tidak memenuhi batas pemrosesan.",
            Self::InvalidImageStride => "Lebar baris data gambar tidak sah.",
            Self::TruncatedImageBuffer => "Data gambar tidak lengkap.",
            Self::ImageMemoryBudgetExceeded => "Ukuran gambar melebihi batas anggaran memori 2 MB.",
            Self::SlotBusy => "Proses bantuan cerdas sedang sibuk; lanjutkan input manual.",
            Self::InvalidFsmTransition => "Urutan status mesin bantuan cerdas tidak sah.",
            Self::StaleEpochGeneration => {
                "Hasil bantuan cerdas berasal dari sesi lama dan diabaikan."
            }
            Self::DegradedToManualMode => {
                "Mode bantuan otomatis dialihkan ke mode manual sementara."
            }
            Self::InvalidIpcFrame => "Format bingkai komunikasi proses terisolasi tidak sah.",
            Self::IpcPayloadTooLarge => "Muatan bingkai komunikasi melebihi batas ukuran.",
            Self::IpcIntegrityMismatch => "Pemeriksaan integritas bingkai komunikasi gagal.",
            Self::SensorUnavailable => "Sensor perangkat belum tersedia; gunakan input manual.",
        };
        write!(f, "{msg}")
    }
}

impl std::error::Error for NeuroRuntimeError {}
