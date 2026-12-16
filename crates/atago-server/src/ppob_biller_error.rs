//! Safe, neutral error types for `PpobBillerPort`, PPOB routes, and `0052`/`0053` SQL mapping
//! (RFC 12B-4 §5; ADR-0170 §15; errata E-257, E-267).
//!
//! User-facing messages are neutral Indonesian and strictly never reveal `biller_cost_minor`,
//! cost margins, or raw customer targets.

use std::fmt;

use http::StatusCode;

use crate::api_error::ServerError;
use crate::payment_gateway_types::ProfileLifecycleStatus;

/// Structured domain and adapter errors for PPOB Non-Custodial operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PpobBillerError {
    MockAdapterForbiddenInProduction,
    TenantOwnedCredentialsUnsupported,
    UnexpectedCredentialsBlob,
    InvalidField { field: &'static str },
    ProviderMismatch,
    UnknownProvider,
    DuplicateProviderRegistration,
    ProfileNotActive { status: ProfileLifecycleStatus },
    ProfileNotAllowedForReconciliation { status: ProfileLifecycleStatus },
    ProfileLocationMismatch,
    BelowCostBlocked,
    TargetHashMismatch,
    MissingSerialOrToken,
    IntentExpired,
    IntentNotFound,
    InquiryBillNotFound,
    DuplicateExternalRef,
    WebhookPayloadTooLarge { actual: usize, max: usize },
    WebhookMissingHeader { header: &'static str },
    WebhookTimestampOutOfWindow,
    WebhookInvalidSignature,
    WebhookMalformedPayload,
    CryptoFailure,
    InternalStatePoisoned,
}

impl PpobBillerError {
    /// Returns a closed ASCII machine-readable error code.
    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::MockAdapterForbiddenInProduction => "PPOB_MOCK_ADAPTER_FORBIDDEN_IN_PRODUCTION",
            Self::TenantOwnedCredentialsUnsupported => "TENANT_OWNED_CREDENTIALS_UNSUPPORTED",
            Self::UnexpectedCredentialsBlob => "UNEXPECTED_CREDENTIALS_BLOB",
            Self::InvalidField { .. } => "INVALID_PPOB_FIELD",
            Self::ProviderMismatch => "PPOB_PROVIDER_MISMATCH",
            Self::UnknownProvider => "UNKNOWN_PPOB_PROVIDER",
            Self::DuplicateProviderRegistration => "DUPLICATE_PPOB_PROVIDER",
            Self::ProfileNotActive { .. } => "PPOB_PROFILE_NOT_ACTIVE",
            Self::ProfileNotAllowedForReconciliation { .. } => {
                "PPOB_PROFILE_NOT_ALLOWED_FOR_RECONCILIATION"
            }
            Self::ProfileLocationMismatch => "PPOB_PROFILE_LOCATION_MISMATCH",
            Self::BelowCostBlocked => "PPOB_BELOW_COST_BLOCKED",
            Self::TargetHashMismatch => "PPOB_TARGET_HASH_MISMATCH",
            Self::MissingSerialOrToken => "PPOB_MISSING_SERIAL_OR_TOKEN",
            Self::IntentExpired => "PPOB_INTENT_EXPIRED",
            Self::IntentNotFound => "PPOB_INTENT_NOT_FOUND",
            Self::InquiryBillNotFound => "PPOB_INQUIRY_BILL_NOT_FOUND",
            Self::DuplicateExternalRef => "PPOB_DUPLICATE_EXTERNAL_REF",
            Self::WebhookPayloadTooLarge { .. } => "WEBHOOK_PAYLOAD_TOO_LARGE",
            Self::WebhookMissingHeader { .. } => "WEBHOOK_MISSING_HEADER",
            Self::WebhookTimestampOutOfWindow => "WEBHOOK_TIMESTAMP_OUT_OF_WINDOW",
            Self::WebhookInvalidSignature => "WEBHOOK_INVALID_SIGNATURE",
            Self::WebhookMalformedPayload => "WEBHOOK_MALFORMED_PAYLOAD",
            Self::CryptoFailure => "PPOB_CRYPTO_FAILURE",
            Self::InternalStatePoisoned => "PPOB_INTERNAL_STATE_ERROR",
        }
    }

    /// Maps each PPOB error to its canonical HTTP status code.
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
            Self::UnknownProvider | Self::IntentNotFound | Self::InquiryBillNotFound => {
                StatusCode::NOT_FOUND
            }
            Self::DuplicateProviderRegistration | Self::DuplicateExternalRef => {
                StatusCode::CONFLICT
            }
            Self::TenantOwnedCredentialsUnsupported
            | Self::UnexpectedCredentialsBlob
            | Self::ProviderMismatch
            | Self::ProfileNotActive { .. }
            | Self::ProfileNotAllowedForReconciliation { .. }
            | Self::ProfileLocationMismatch
            | Self::BelowCostBlocked
            | Self::TargetHashMismatch
            | Self::MissingSerialOrToken
            | Self::IntentExpired => StatusCode::UNPROCESSABLE_ENTITY,
            Self::CryptoFailure | Self::InternalStatePoisoned => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

impl fmt::Display for PpobBillerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MockAdapterForbiddenInProduction => {
                write!(f, "Adaptor simulasi PPOB tidak diizinkan pada profil produksi.")
            }
            Self::TenantOwnedCredentialsUnsupported => write!(
                f,
                "Mode kredensial milik tenant belum didukung pada tahap ini; gunakan mode sub-akun platform."
            ),
            Self::UnexpectedCredentialsBlob => {
                write!(f, "Data kredensial tidak diperbolehkan pada mode sub-akun platform.")
            }
            Self::InvalidField { field } => {
                write!(f, "Nilai kolom '{field}' pada permintaan PPOB belum sesuai ketentuan.")
            }
            Self::ProviderMismatch => {
                write!(f, "Kode penyedia layanan PPOB tidak sesuai dengan profil yang diminta.")
            }
            Self::UnknownProvider => write!(f, "Penyedia layanan PPOB belum terdaftar pada server."),
            Self::DuplicateProviderRegistration => {
                write!(f, "Penyedia layanan PPOB dengan kode tersebut sudah terdaftar.")
            }
            Self::ProfileNotActive { .. } => {
                write!(f, "Profil PPOB belum berstatus aktif untuk membuat transaksi baru.")
            }
            Self::ProfileNotAllowedForReconciliation { .. } => {
                write!(f, "Profil PPOB tidak mengizinkan rekonsiliasi status saat ini.")
            }
            Self::ProfileLocationMismatch => {
                write!(f, "Profil PPOB terikat pada cabang lain dan tidak sesuai permintaan.")
            }
            Self::BelowCostBlocked => write!(
                f,
                "Harga jual produk PPOB belum memenuhi batas harga saat ini. Minta pemilik memperbarui daftar harga."
            ),
            Self::TargetHashMismatch => write!(
                f,
                "Nomor tujuan pelanggan tidak cocok dengan data pengecekan tagihan sebelumnya."
            ),
            Self::MissingSerialOrToken => {
                write!(f, "Bukti nomor seri atau token dari penyedia layanan belum lengkap.")
            }
            Self::IntentExpired => {
                write!(f, "Masa berlaku pengecekan tagihan PPOB telah berakhir; ulangi pengecekan.")
            }
            Self::IntentNotFound => write!(f, "Data permintaan PPOB tidak ditemukan."),
            Self::InquiryBillNotFound => {
                write!(f, "Tagihan PPOB untuk nomor tujuan tersebut tidak ditemukan.")
            }
            Self::DuplicateExternalRef => {
                write!(f, "Referensi eksternal permintaan PPOB sudah tercatat sebelumnya.")
            }
            Self::WebhookPayloadTooLarge { actual, max } => write!(
                f,
                "Ukuran muatan webhook ({actual} byte) melebihi batas maksimum {max} byte."
            ),
            Self::WebhookMissingHeader { header } => {
                write!(f, "Header webhook wajib '{header}' tidak ditemukan.")
            }
            Self::WebhookTimestampOutOfWindow => {
                write!(f, "Waktu pengiriman webhook berada di luar jendela toleransi.")
            }
            Self::WebhookInvalidSignature => {
                write!(f, "Tanda tangan kriptografi webhook tidak sesuai.")
            }
            Self::WebhookMalformedPayload => {
                write!(f, "Struktur muatan webhook PPOB tidak dapat diproses.")
            }
            Self::CryptoFailure => write!(f, "Terjadi kendala kriptografi internal saat memproses PPOB."),
            Self::InternalStatePoisoned => {
                write!(f, "Terjadi kendala status internal pada adaptor PPOB.")
            }
        }
    }
}

impl std::error::Error for PpobBillerError {}

/// Maps PostgreSQL errors from `0052`/`0053` PPOB RPCs into safe `ServerError` variants.
pub(crate) fn map_ppob_pg_error(error: &postgres::Error) -> ServerError {
    if let Some(db_err) = error.as_db_error() {
        let code = db_err.code().code();
        return match code {
            "23505" | "40001" => ServerError::Conflict,
            "P0002" => ServerError::ResourceNotFound,
            "23514" => ServerError::DomainRuleRejected,
            "P0001" => map_ppob_p0001_message(db_err.message()),
            "42501" => ServerError::DatabasePermissionDenied,
            "57P01" => ServerError::DatabaseUnavailable,
            _ if code.starts_with("08") => ServerError::DatabaseUnavailable,
            _ => ServerError::DatabaseOther {
                sqlstate: code.to_owned(),
            },
        };
    }
    if error.is_closed() {
        ServerError::DatabaseUnavailable
    } else {
        ServerError::DatabaseOther {
            sqlstate: String::new(),
        }
    }
}

fn map_ppob_p0001_message(msg: &str) -> ServerError {
    if msg.contains("below_cost_guard") {
        ServerError::PpobBiller(PpobBillerError::BelowCostBlocked)
    } else if msg.contains("TENANT_OWNED_CREDENTIALS") {
        ServerError::PpobBiller(PpobBillerError::TenantOwnedCredentialsUnsupported)
    } else {
        ServerError::DomainRuleRejected
    }
}
