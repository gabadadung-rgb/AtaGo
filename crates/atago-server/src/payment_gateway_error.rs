//! Safe, neutral error types for `PaymentGatewayPort` and gateway adapters
//! (RFC 12B-4 §3.1–§3.2, §4.2; errata E-252, E-255, E-257; ADR-0170).

use std::fmt;

use http::StatusCode;

use crate::payment_gateway_types::{PaymentIntentStatus, ProfileLifecycleStatus};

/// Structured domain and adapter errors for payment gateway operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PaymentGatewayError {
    MockAdapterForbiddenInProduction,
    TenantOwnedCredentialsUnsupported,
    UnexpectedCredentialsBlob,
    InvalidField {
        field: &'static str,
    },
    ProviderMismatch,
    UnknownProvider,
    DuplicateProviderRegistration,
    ProfileNotActiveForIntent {
        status: ProfileLifecycleStatus,
    },
    ProfileNotAllowedForReconciliation {
        status: ProfileLifecycleStatus,
    },
    ProfileLocationMismatch,
    DuplicateExternalRef,
    IntentNotFound,
    IntentNotCancellable {
        current_status: PaymentIntentStatus,
    },
    InvalidStatusTransition {
        from: PaymentIntentStatus,
        to: PaymentIntentStatus,
    },
    WebhookPayloadTooLarge {
        actual: usize,
        max: usize,
    },
    WebhookMissingHeader {
        header: &'static str,
    },
    WebhookTimestampOutOfWindow,
    WebhookInvalidSignature,
    WebhookMalformedPayload,
    InvalidSettlementMath,
    InvalidChannelBankCombination,
    CryptoFailure,
    InternalStatePoisoned,
}

impl PaymentGatewayError {
    /// Returns a closed ASCII machine-readable error code.
    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::MockAdapterForbiddenInProduction => "MOCK_ADAPTER_FORBIDDEN_IN_PRODUCTION",
            Self::TenantOwnedCredentialsUnsupported => "TENANT_OWNED_CREDENTIALS_UNSUPPORTED",
            Self::UnexpectedCredentialsBlob => "UNEXPECTED_CREDENTIALS_BLOB",
            Self::InvalidField { .. } => "INVALID_GATEWAY_FIELD",
            Self::ProviderMismatch => "GATEWAY_PROVIDER_MISMATCH",
            Self::UnknownProvider => "UNKNOWN_PAYMENT_PROVIDER",
            Self::DuplicateProviderRegistration => "DUPLICATE_PAYMENT_PROVIDER",
            Self::ProfileNotActiveForIntent { .. } => "PROFILE_NOT_ACTIVE_FOR_INTENT",
            Self::ProfileNotAllowedForReconciliation { .. } => {
                "PROFILE_NOT_ALLOWED_FOR_RECONCILIATION"
            }
            Self::ProfileLocationMismatch => "PROFILE_LOCATION_MISMATCH",
            Self::DuplicateExternalRef => "DUPLICATE_EXTERNAL_REF",
            Self::IntentNotFound => "PAYMENT_INTENT_NOT_FOUND",
            Self::IntentNotCancellable { .. } => "PAYMENT_INTENT_NOT_CANCELLABLE",
            Self::InvalidStatusTransition { .. } => "INVALID_PAYMENT_STATUS_TRANSITION",
            Self::WebhookPayloadTooLarge { .. } => "WEBHOOK_PAYLOAD_TOO_LARGE",
            Self::WebhookMissingHeader { .. } => "WEBHOOK_MISSING_HEADER",
            Self::WebhookTimestampOutOfWindow => "WEBHOOK_TIMESTAMP_OUT_OF_WINDOW",
            Self::WebhookInvalidSignature => "WEBHOOK_INVALID_SIGNATURE",
            Self::WebhookMalformedPayload => "WEBHOOK_MALFORMED_PAYLOAD",
            Self::InvalidSettlementMath => "INVALID_SETTLEMENT_MATH",
            Self::InvalidChannelBankCombination => "INVALID_CHANNEL_BANK_COMBINATION",
            Self::CryptoFailure => "GATEWAY_CRYPTO_FAILURE",
            Self::InternalStatePoisoned => "GATEWAY_INTERNAL_STATE_ERROR",
        }
    }

    /// Maps each gateway error to its canonical HTTP status code.
    pub const fn status_code(&self) -> StatusCode {
        match self {
            Self::MockAdapterForbiddenInProduction => StatusCode::FORBIDDEN,
            Self::WebhookInvalidSignature | Self::WebhookTimestampOutOfWindow => {
                StatusCode::UNAUTHORIZED
            }
            Self::InvalidField { .. }
            | Self::WebhookMissingHeader { .. }
            | Self::WebhookMalformedPayload => StatusCode::BAD_REQUEST,
            Self::WebhookPayloadTooLarge { .. } => StatusCode::PAYLOAD_TOO_LARGE,
            Self::UnknownProvider | Self::IntentNotFound => StatusCode::NOT_FOUND,
            Self::DuplicateProviderRegistration
            | Self::DuplicateExternalRef
            | Self::IntentNotCancellable { .. }
            | Self::InvalidStatusTransition { .. } => StatusCode::CONFLICT,
            Self::TenantOwnedCredentialsUnsupported
            | Self::UnexpectedCredentialsBlob
            | Self::ProviderMismatch
            | Self::ProfileNotActiveForIntent { .. }
            | Self::ProfileNotAllowedForReconciliation { .. }
            | Self::ProfileLocationMismatch
            | Self::InvalidSettlementMath
            | Self::InvalidChannelBankCombination => StatusCode::UNPROCESSABLE_ENTITY,
            Self::CryptoFailure | Self::InternalStatePoisoned => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

impl fmt::Display for PaymentGatewayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MockAdapterForbiddenInProduction => write!(
                f,
                "Adaptor simulasi pembayaran tidak diizinkan pada profil produksi."
            ),
            Self::TenantOwnedCredentialsUnsupported => write!(
                f,
                "Mode kredensial mandiri penyewa belum didukung pada rilis ini."
            ),
            Self::UnexpectedCredentialsBlob => write!(
                f,
                "Profil sub-akun platform tidak boleh menyimpan kredensial terenkripsi."
            ),
            Self::InvalidField { field } => {
                write!(
                    f,
                    "Nilai bidang '{field}' pada permintaan gateway tidak valid."
                )
            }
            Self::ProviderMismatch => {
                write!(
                    f,
                    "Penyedia pembayaran pada permintaan tidak sesuai adaptor aktif."
                )
            }
            Self::UnknownProvider => write!(f, "Penyedia pembayaran tidak terdaftar."),
            Self::DuplicateProviderRegistration => {
                write!(
                    f,
                    "Penyedia pembayaran sudah terdaftar pada registri adaptor."
                )
            }
            Self::ProfileNotActiveForIntent { status } => write!(
                f,
                "Profil pembayaran berstatus '{}' sehingga belum dapat membuat intent baru.",
                status.as_code()
            ),
            Self::ProfileNotAllowedForReconciliation { status } => write!(
                f,
                "Profil pembayaran berstatus '{}' sehingga tidak dapat memproses rekonsiliasi.",
                status.as_code()
            ),
            Self::ProfileLocationMismatch => {
                write!(
                    f,
                    "Profil pembayaran tidak berlaku untuk cabang yang diminta."
                )
            }
            Self::DuplicateExternalRef => {
                write!(f, "Referensi eksternal pembayaran sudah digunakan.")
            }
            Self::IntentNotFound => write!(f, "Intent pembayaran tidak ditemukan."),
            Self::IntentNotCancellable { current_status } => write!(
                f,
                "Intent pembayaran berstatus '{}' sehingga tidak dapat dibatalkan.",
                current_status.as_code()
            ),
            Self::InvalidStatusTransition { from, to } => write!(
                f,
                "Transisi status pembayaran dari '{}' ke '{}' tidak valid.",
                from.as_code(),
                to.as_code()
            ),
            Self::WebhookPayloadTooLarge { actual, max } => write!(
                f,
                "Ukuran muatan webhook ({actual} byte) melampaui batas {max} byte."
            ),
            Self::WebhookMissingHeader { header } => {
                write!(f, "Header webhook wajib '{header}' tidak ditemukan.")
            }
            Self::WebhookTimestampOutOfWindow => {
                write!(f, "Stempel waktu webhook berada di luar jendela toleransi.")
            }
            Self::WebhookInvalidSignature => write!(f, "Tanda tangan webhook tidak valid."),
            Self::WebhookMalformedPayload => write!(f, "Format muatan webhook tidak dapat dibaca."),
            Self::InvalidSettlementMath => {
                write!(
                    f,
                    "Rincian nominal settlement tidak memenuhi gross = net + MDR."
                )
            }
            Self::InvalidChannelBankCombination => write!(
                f,
                "Kombinasi kanal kliring dan akun bank tujuan settlement tidak valid."
            ),
            Self::CryptoFailure => write!(f, "Operasi kriptografi gateway gagal diproses."),
            Self::InternalStatePoisoned => {
                write!(
                    f,
                    "Keadaan internal adaptor gateway tidak tersedia saat ini."
                )
            }
        }
    }
}

impl std::error::Error for PaymentGatewayError {}
