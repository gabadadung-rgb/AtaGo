//! Structured neutral errors and PostgreSQL SQLSTATE mapping for `/v1/b/ai/...` (ADR-0173).

use std::fmt;

use http::StatusCode;

use crate::api_error::{map_lane_b_pg_error, ServerError};

/// Domain errors for `HeavyBrainServerPort`, CBOR allowlist wire, opt-in policy, and quotas.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeavyBrainError {
    OptInDisabled,
    QuotaExceeded,
    OutputTokenBudgetExceeded,
    MockAdapterForbiddenInProduction,
    UnknownProvider,
    DuplicateProviderRegistration,
    InvalidField { field: &'static str },
    ForbiddenCatalogOrPiiKey,
    RequestDigestMismatch,
    ProviderUnavailable,
    ProviderOutputInvalid,
}

impl HeavyBrainError {
    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::OptInDisabled => "AI_OPT_IN_DISABLED",
            Self::QuotaExceeded => "AI_QUOTA_EXCEEDED",
            Self::OutputTokenBudgetExceeded => "AI_OUTPUT_TOKEN_BUDGET_EXCEEDED",
            Self::MockAdapterForbiddenInProduction => "AI_MOCK_FORBIDDEN_IN_PRODUCTION",
            Self::UnknownProvider => "AI_UNKNOWN_PROVIDER",
            Self::DuplicateProviderRegistration => "AI_DUPLICATE_PROVIDER",
            Self::InvalidField { .. } => "AI_INVALID_FIELD",
            Self::ForbiddenCatalogOrPiiKey => "AI_FORBIDDEN_CATALOG_OR_PII_KEY",
            Self::RequestDigestMismatch => "AI_REQUEST_DIGEST_MISMATCH",
            Self::ProviderUnavailable => "AI_PROVIDER_UNAVAILABLE",
            Self::ProviderOutputInvalid => "AI_PROVIDER_OUTPUT_INVALID",
        }
    }

    pub const fn status_code(&self) -> StatusCode {
        match self {
            Self::OptInDisabled => StatusCode::FORBIDDEN,
            Self::QuotaExceeded => StatusCode::TOO_MANY_REQUESTS,
            Self::OutputTokenBudgetExceeded
            | Self::InvalidField { .. }
            | Self::ForbiddenCatalogOrPiiKey
            | Self::RequestDigestMismatch => StatusCode::BAD_REQUEST,
            Self::MockAdapterForbiddenInProduction | Self::UnknownProvider => {
                StatusCode::UNPROCESSABLE_ENTITY
            }
            Self::DuplicateProviderRegistration => StatusCode::CONFLICT,
            Self::ProviderUnavailable => StatusCode::SERVICE_UNAVAILABLE,
            Self::ProviderOutputInvalid => StatusCode::BAD_GATEWAY,
        }
    }
}

impl fmt::Display for HeavyBrainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OptInDisabled => write!(
                f,
                "Fitur bantuan baca nota daring belum diaktifkan oleh pemilik toko."
            ),
            Self::QuotaExceeded => write!(
                f,
                "Kuota harian bantuan baca nota daring telah tercapai; gunakan mode lokal atau manual."
            ),
            Self::OutputTokenBudgetExceeded => write!(
                f,
                "Keluaran penyedia melampaui batas token yang ditetapkan kebijakan toko."
            ),
            Self::MockAdapterForbiddenInProduction => write!(
                f,
                "Adaptor simulasi AI tidak diizinkan pada profil produksi."
            ),
            Self::UnknownProvider => write!(f, "Penyedia layanan AI yang diminta tidak terdaftar."),
            Self::DuplicateProviderRegistration => {
                write!(f, "Kode penyedia layanan AI sudah terdaftar sebelumnya.")
            }
            Self::InvalidField { field } => {
                write!(f, "Parameter permintaan layanan AI tidak sah pada '{field}'.")
            }
            Self::ForbiddenCatalogOrPiiKey => write!(
                f,
                "Permintaan ditolak karena memuat kunci di luar daftar izin baris nota mentah."
            ),
            Self::RequestDigestMismatch => write!(
                f,
                "Sidik integritas permintaan nota tidak cocok dengan isi baris dan potongan gambar."
            ),
            Self::ProviderUnavailable => write!(
                f,
                "Layanan baca nota daring sedang tidak tersedia; lanjutkan secara lokal atau manual."
            ),
            Self::ProviderOutputInvalid => write!(
                f,
                "Respons penyedia baca nota tidak memenuhi format batas aman."
            ),
        }
    }
}

impl std::error::Error for HeavyBrainError {}

/// Maps PostgreSQL `0054` RPC errors into typed `ServerError::HeavyBrain` variants.
pub(crate) fn map_heavy_brain_pg_error(err: &postgres::Error) -> ServerError {
    if let Some(db_err) = err.as_db_error() {
        let code = db_err.code().code();
        if code == "P0001" {
            let msg = db_err.message();
            if msg.contains("opt-in is disabled") {
                return ServerError::HeavyBrain(HeavyBrainError::OptInDisabled);
            }
            if msg.contains("daily quota exceeded") {
                return ServerError::HeavyBrain(HeavyBrainError::QuotaExceeded);
            }
            if msg.contains("max_output_tokens") {
                return ServerError::HeavyBrain(HeavyBrainError::OutputTokenBudgetExceeded);
            }
            if msg.contains("provider_id does not match") {
                return ServerError::HeavyBrain(HeavyBrainError::UnknownProvider);
            }
            return ServerError::HeavyBrain(HeavyBrainError::InvalidField { field: "policy" });
        }
    }
    map_lane_b_pg_error(err)
}
