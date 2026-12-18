//! Structured errors for `atago-neuro-runtime` with neutral Indonesian user-facing messages.

use std::fmt;

/// Error returned by sensor adapters, preprocessing, STT, FSM, IPC codec, or PII redactor.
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
    InvalidZoneBounds,
    NoRedactedItemsRemaining,
    TooManyRedactedCrops,
    RedactedCropTooLarge,
    CropOutsideAllowedZone,
    CloudOptInDisabled,
    HumanConfirmationRequired,
    PreviewDigestMismatch,
    InvalidConfirmedPayload,
    SandboxPrivilegeViolation,
    SandboxWorkerFault,
}

fn runtime_error_message(err: &NeuroRuntimeError) -> &'static str {
    match err {
        NeuroRuntimeError::Cancelled => "Proses bantuan cerdas dibatalkan; lanjutkan input manual.",
        NeuroRuntimeError::InvalidEpochGeneration => {
            "Sesi bantuan cerdas tidak sah; buka ulang sesi."
        }
        NeuroRuntimeError::InvalidCoordinates => "Koordinat kotak teks di luar rentang yang sah.",
        NeuroRuntimeError::InvalidConfidenceBps => {
            "Nilai tingkat keyakinan di luar rentang yang sah."
        }
        NeuroRuntimeError::EmptySensorInput => {
            "Masukan sensor kosong; silakan ulangi atau ketik manual."
        }
        NeuroRuntimeError::TooManyTokens => "Jumlah teks pada nota melebihi batas aman pemrosesan.",
        NeuroRuntimeError::TokenTextTooLong => {
            "Potongan teks melebihi batas panjang yang diizinkan."
        }
        NeuroRuntimeError::InvalidTranscriptControlChar => {
            "Transkrip suara memuat karakter tidak sah."
        }
        NeuroRuntimeError::TranscriptTooLong => {
            "Transkrip suara terlalu panjang untuk satu perintah."
        }
        NeuroRuntimeError::InvalidImageDimensions => {
            "Ukuran gambar tidak memenuhi batas pemrosesan."
        }
        NeuroRuntimeError::InvalidImageStride => "Lebar baris data gambar tidak sah.",
        NeuroRuntimeError::TruncatedImageBuffer => "Data gambar tidak lengkap.",
        NeuroRuntimeError::ImageMemoryBudgetExceeded => {
            "Ukuran gambar melebihi batas anggaran memori 2 MB."
        }
        NeuroRuntimeError::SlotBusy => {
            "Proses bantuan cerdas sedang sibuk; lanjutkan input manual."
        }
        NeuroRuntimeError::InvalidFsmTransition => "Urutan status mesin bantuan cerdas tidak sah.",
        NeuroRuntimeError::StaleEpochGeneration => {
            "Hasil bantuan cerdas berasal dari sesi lama dan diabaikan."
        }
        NeuroRuntimeError::DegradedToManualMode => {
            "Mode bantuan otomatis dialihkan ke mode manual sementara."
        }
        NeuroRuntimeError::InvalidIpcFrame => {
            "Format bingkai komunikasi proses terisolasi tidak sah."
        }
        NeuroRuntimeError::IpcPayloadTooLarge => "Muatan bingkai komunikasi melebihi batas ukuran.",
        NeuroRuntimeError::IpcIntegrityMismatch => {
            "Pemeriksaan integritas bingkai komunikasi gagal."
        }
        NeuroRuntimeError::SensorUnavailable => {
            "Sensor perangkat belum tersedia; gunakan input manual."
        }
        NeuroRuntimeError::InvalidZoneBounds => "Batas zona baris barang pada nota tidak sah.",
        NeuroRuntimeError::NoRedactedItemsRemaining => {
            "Tidak ada baris barang yang tersisa setelah penyaringan privasi."
        }
        NeuroRuntimeError::TooManyRedactedCrops => {
            "Jumlah potongan gambar melebihi batas aman pengiriman."
        }
        NeuroRuntimeError::RedactedCropTooLarge => {
            "Ukuran potongan gambar melebihi batas anggaran aman."
        }
        NeuroRuntimeError::CropOutsideAllowedZone => {
            "Potongan gambar berada di luar zona baris barang yang diizinkan."
        }
        NeuroRuntimeError::CloudOptInDisabled => {
            "Bantuan baca nota daring sedang nonaktif; aktifkan opt-in terlebih dahulu."
        }
        NeuroRuntimeError::HumanConfirmationRequired => {
            "Pratinjau penyaringan privasi wajib disetujui secara eksplisit sebelum dikirim."
        }
        NeuroRuntimeError::PreviewDigestMismatch => {
            "Ringkasan pratinjau tidak cocok dengan data yang disetujui."
        }
        NeuroRuntimeError::InvalidConfirmedPayload => {
            "Muatan pengiriman nota daring rusak atau gagal verifikasi."
        }
        NeuroRuntimeError::SandboxPrivilegeViolation => {
            "Konfigurasi proses terisolasi melanggar batas hak akses minimum."
        }
        NeuroRuntimeError::SandboxWorkerFault => {
            "Proses bantuan cerdas terisolasi berhenti tak terduga; beralih ke jalur aman."
        }
    }
}

impl fmt::Display for NeuroRuntimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(runtime_error_message(self))
    }
}

impl std::error::Error for NeuroRuntimeError {}
