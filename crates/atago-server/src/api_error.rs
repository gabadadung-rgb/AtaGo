//! Safe, neutral error types and PostgreSQL/HTTP mapping for `atago-server` (ADR-0112, ADR-0113).

use std::fmt;

use atago_core::owner_report_common::OwnerReportError;
use atago_core::pii_envelope::PiiRejectCode;
use http::StatusCode;

use crate::genesis_error::GenesisError;
use crate::heavy_brain_error::HeavyBrainError;
use crate::payment_gateway_error::PaymentGatewayError;
use crate::ppob_biller_error::PpobBillerError;
use crate::protocol::MAX_SYNC_BATCH_LEN;

/// Errors returned by Jalur A transport, wire decoding, and session-scoped PostgreSQL operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerError {
    EmptyBatch,
    BatchTooLarge { count: usize, max: usize },
    InvalidFieldLength { field: &'static str },
    UnpairedApproverFields,
    UnexpectedApproverFields,
    DeviceSessionMismatch,
    SessionNotActive,
    SessionTenantMismatch,
    InvalidDatabaseValue,
    UnknownRejectCode,
    DatabasePermissionDenied,
    DatabaseUnavailable,
    DatabaseOther { sqlstate: String },
    UnsupportedMediaType,
    UnsupportedContentEncoding,
    InvalidCompression,
    CompressedPayloadTooLarge { actual: usize, max: usize },
    DecompressedPayloadTooLarge { max: usize },
    MalformedWirePayload,
    InvalidSessionHeaders,
    LaneBAuthFailed,
    TlsRequiredForLaneB,
    LaneBAuthConnectorUnavailable,
    LaneBPayloadTooLarge { actual: usize, max: usize },
    UnsupportedLaneBContentEncoding,
    OwnerKeyUnavailable,
    InvalidEnrollmentPublicKey,
    InvalidCapabilityCertificate,
    Conflict,
    ResourceNotFound,
    DomainRuleRejected,
    ReportSourceTooLarge { max: usize },
    OwnerReportConnectorUnavailable,
    OwnerReportRejected(OwnerReportError),
    InvalidQuarantineRelease,
    InvalidQuarantineDismiss,
    InvalidWebAuthnCredential,
    InvalidFido2Assertion,
    WebVirtualTerminalDisabled,
    VtKmsSignerUnavailable,
    RosterSignerUnavailable,
    GatewaySettlerSignerUnavailable,
    PiiSignerUnavailable,
    PiiKeyConfigInvalid,
    PiiRejected(PiiRejectCode),
    PaymentGateway(PaymentGatewayError),
    PpobBiller(PpobBillerError),
    HeavyBrain(HeavyBrainError),
    Genesis(GenesisError),
    InternalServerError,
}

impl ServerError {
    /// Returns a closed, machine-readable ASCII error code for CBOR error responses.
    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::EmptyBatch => "EMPTY_BATCH",
            Self::BatchTooLarge { .. } => "BATCH_TOO_LARGE",
            Self::InvalidFieldLength { .. } => "INVALID_FIELD_LENGTH",
            Self::UnpairedApproverFields => "UNPAIRED_APPROVER_FIELDS",
            Self::UnexpectedApproverFields => "UNEXPECTED_APPROVER_FIELDS",
            Self::DeviceSessionMismatch => "DEVICE_SESSION_MISMATCH",
            Self::SessionNotActive => "SESSION_NOT_ACTIVE",
            Self::SessionTenantMismatch => "SESSION_TENANT_MISMATCH",
            Self::InvalidDatabaseValue => "INVALID_DATABASE_VALUE",
            Self::UnknownRejectCode => "UNKNOWN_REJECT_CODE",
            Self::DatabasePermissionDenied => "DATABASE_PERMISSION_DENIED",
            Self::DatabaseUnavailable => "DATABASE_UNAVAILABLE",
            Self::DatabaseOther { .. } => "DATABASE_ERROR",
            Self::UnsupportedMediaType => "UNSUPPORTED_MEDIA_TYPE",
            Self::UnsupportedContentEncoding => "UNSUPPORTED_CONTENT_ENCODING",
            Self::InvalidCompression => "INVALID_COMPRESSION",
            Self::CompressedPayloadTooLarge { .. } => "COMPRESSED_PAYLOAD_TOO_LARGE",
            Self::DecompressedPayloadTooLarge { .. } => "DECOMPRESSED_PAYLOAD_TOO_LARGE",
            Self::MalformedWirePayload => "MALFORMED_WIRE_PAYLOAD",
            Self::InvalidSessionHeaders => "INVALID_SESSION_HEADERS",
            Self::LaneBAuthFailed => "LANE_B_AUTH_FAILED",
            Self::TlsRequiredForLaneB => "TLS_REQUIRED_FOR_LANE_B",
            Self::LaneBAuthConnectorUnavailable => "LANE_B_UNAVAILABLE",
            Self::LaneBPayloadTooLarge { .. } => "LANE_B_PAYLOAD_TOO_LARGE",
            Self::UnsupportedLaneBContentEncoding => "UNSUPPORTED_LANE_B_CONTENT_ENCODING",
            Self::OwnerKeyUnavailable => "OWNER_KEY_UNAVAILABLE",
            Self::InvalidEnrollmentPublicKey => "INVALID_ENROLLMENT_PUBLIC_KEY",
            Self::InvalidCapabilityCertificate => "INVALID_CAPABILITY_CERTIFICATE",
            Self::Conflict => "CONFLICT",
            Self::ResourceNotFound => "RESOURCE_NOT_FOUND",
            Self::DomainRuleRejected => "DOMAIN_RULE_REJECTED",
            Self::ReportSourceTooLarge { .. } => "REPORT_SOURCE_TOO_LARGE",
            Self::OwnerReportConnectorUnavailable => "OWNER_REPORT_UNAVAILABLE",
            Self::OwnerReportRejected(err) => owner_report_error_code(*err),
            Self::InvalidQuarantineRelease => "INVALID_QUARANTINE_RELEASE",
            Self::InvalidQuarantineDismiss => "INVALID_QUARANTINE_DISMISS",
            Self::InvalidWebAuthnCredential => "INVALID_WEBAUTHN_CREDENTIAL",
            Self::InvalidFido2Assertion => "INVALID_FIDO2_ASSERTION",
            Self::WebVirtualTerminalDisabled => "WEB_VIRTUAL_TERMINAL_DISABLED",
            Self::VtKmsSignerUnavailable => "VT_KMS_SIGNER_UNAVAILABLE",
            Self::RosterSignerUnavailable => "ROSTER_SIGNER_UNAVAILABLE",
            Self::GatewaySettlerSignerUnavailable => "GATEWAY_SETTLER_SIGNER_UNAVAILABLE",
            Self::PiiSignerUnavailable => "PII_SIGNER_UNAVAILABLE",
            Self::PiiKeyConfigInvalid => "PII_KEY_CONFIG_INVALID",
            Self::PiiRejected(code) => code.as_str(),
            Self::PaymentGateway(err) => err.error_code(),
            Self::PpobBiller(err) => err.error_code(),
            Self::HeavyBrain(err) => err.error_code(),
            Self::Genesis(err) => err.error_code(),
            Self::InternalServerError => "INTERNAL_SERVER_ERROR",
        }
    }

    /// Maps each server error to its HTTP status code.
    pub const fn status_code(&self) -> StatusCode {
        match self {
            Self::EmptyBatch
            | Self::BatchTooLarge { .. }
            | Self::InvalidFieldLength { .. }
            | Self::UnpairedApproverFields
            | Self::UnexpectedApproverFields
            | Self::InvalidCompression
            | Self::MalformedWirePayload
            | Self::InvalidSessionHeaders => StatusCode::BAD_REQUEST,
            Self::SessionNotActive | Self::LaneBAuthFailed => StatusCode::UNAUTHORIZED,
            Self::DeviceSessionMismatch
            | Self::SessionTenantMismatch
            | Self::DatabasePermissionDenied
            | Self::TlsRequiredForLaneB
            | Self::OwnerKeyUnavailable
            | Self::WebVirtualTerminalDisabled => StatusCode::FORBIDDEN,
            Self::ResourceNotFound => StatusCode::NOT_FOUND,
            Self::Conflict => StatusCode::CONFLICT,
            Self::CompressedPayloadTooLarge { .. }
            | Self::DecompressedPayloadTooLarge { .. }
            | Self::LaneBPayloadTooLarge { .. } => StatusCode::PAYLOAD_TOO_LARGE,
            Self::UnsupportedMediaType
            | Self::UnsupportedContentEncoding
            | Self::UnsupportedLaneBContentEncoding => StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Self::InvalidEnrollmentPublicKey
            | Self::InvalidCapabilityCertificate
            | Self::DomainRuleRejected
            | Self::ReportSourceTooLarge { .. }
            | Self::InvalidQuarantineRelease
            | Self::InvalidQuarantineDismiss
            | Self::InvalidWebAuthnCredential
            | Self::InvalidFido2Assertion
            | Self::PiiKeyConfigInvalid
            | Self::PiiRejected(_) => StatusCode::UNPROCESSABLE_ENTITY,
            Self::DatabaseUnavailable
            | Self::LaneBAuthConnectorUnavailable
            | Self::VtKmsSignerUnavailable
            | Self::RosterSignerUnavailable
            | Self::GatewaySettlerSignerUnavailable
            | Self::PiiSignerUnavailable
            | Self::OwnerReportConnectorUnavailable => StatusCode::SERVICE_UNAVAILABLE,
            Self::OwnerReportRejected(err) => owner_report_status_code(*err),
            Self::PaymentGateway(err) => err.status_code(),
            Self::PpobBiller(err) => err.status_code(),
            Self::HeavyBrain(err) => err.status_code(),
            Self::Genesis(err) => err.status_code(),
            Self::InvalidDatabaseValue
            | Self::UnknownRejectCode
            | Self::DatabaseOther { .. }
            | Self::InternalServerError => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

impl fmt::Display for ServerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyBatch => write!(f, "Batch sinkronisasi tidak boleh kosong."),
            Self::ReportSourceTooLarge { max } => write!(
                f,
                "Data sumber laporan melebihi batas {max} baris. Persempit tanggal atau pilih satu cabang, lalu coba lagi."
            ),
            Self::OwnerReportConnectorUnavailable => write!(
                f,
                "Layanan pembacaan laporan pemilik belum tersedia pada konfigurasi server ini."
            ),
            Self::OwnerReportRejected(err) => write!(f, "{err}"),
            Self::BatchTooLarge { count, max } => write!(
                f,
                "Jumlah event dalam satu batch ({count}) melebihi batas maksimum {max}."
            ),
            Self::InvalidFieldLength { field } => write!(
                f,
                "Panjang data pada kolom '{field}' belum sesuai ketentuan."
            ),
            Self::UnpairedApproverFields => write!(
                f,
                "Identitas dan tanda tangan approver harus dikirim berpasangan atau keduanya kosong."
            ),
            Self::UnexpectedApproverFields => write!(
                f,
                "Kolom persetujuan approver hanya diperbolehkan untuk jenis event yang memerlukan otorisasi berjenjang."
            ),
            Self::DeviceSessionMismatch => write!(
                f,
                "Identitas perangkat tidak sesuai dengan sesi API yang aktif."
            ),
            Self::SessionNotActive => write!(
                f,
                "Sesi API tidak ditemukan, tidak aktif, atau telah kedaluwarsa."
            ),
            Self::SessionTenantMismatch => write!(
                f,
                "Tenant pada sesi API tidak sesuai dengan konteks yang diminta."
            ),
            Self::InvalidDatabaseValue => write!(
                f,
                "Data status sinkronisasi dari database memiliki format yang tidak valid."
            ),
            Self::UnknownRejectCode => write!(
                f,
                "Kode penolakan yang tersimpan di database tidak dikenali."
            ),
            Self::DatabasePermissionDenied => {
                write!(f, "Akses database untuk operasi ini ditolak.")
            }
            Self::DatabaseUnavailable => write!(
                f,
                "Layanan database belum dapat dihubungi saat ini. Silakan coba lagi."
            ),
            Self::DatabaseOther { sqlstate } => {
                if is_valid_sqlstate(sqlstate) {
                    write!(f, "Kesalahan database (SQLSTATE {sqlstate}).")
                } else {
                    write!(f, "Kesalahan database yang belum terklasifikasi.")
                }
            }
            Self::UnsupportedMediaType => write!(
                f,
                "Tipe konten permintaan harus menggunakan 'application/cbor'."
            ),
            Self::UnsupportedContentEncoding => write!(
                f,
                "Pengkodean konten permintaan harus menggunakan kompresi 'zstd'."
            ),
            Self::InvalidCompression => write!(
                f,
                "Data terkompresi zstd rusak atau tidak dapat dibaca."
            ),
            Self::CompressedPayloadTooLarge { actual, max } => write!(
                f,
                "Ukuran badan terkompresi ({actual} byte) melebihi batas maksimum {max} byte."
            ),
            Self::DecompressedPayloadTooLarge { max } => write!(
                f,
                "Ukuran data hasil dekompresi melebihi batas maksimum {max} byte."
            ),
            Self::MalformedWirePayload => write!(
                f,
                "Struktur pesan CBOR permintaan tidak sesuai dengan protokol Jalur A."
            ),
            Self::InvalidSessionHeaders => write!(
                f,
                "Header otentikasi sesi, tenant, atau perangkat tidak lengkap atau tidak valid."
            ),
            Self::LaneBAuthFailed
            | Self::TlsRequiredForLaneB
            | Self::LaneBAuthConnectorUnavailable
            | Self::LaneBPayloadTooLarge { .. }
            | Self::UnsupportedLaneBContentEncoding
            | Self::OwnerKeyUnavailable
            | Self::InvalidEnrollmentPublicKey
            | Self::InvalidCapabilityCertificate
            | Self::Conflict
            | Self::ResourceNotFound
            | Self::DomainRuleRejected
            | Self::InvalidQuarantineRelease
            | Self::InvalidQuarantineDismiss
            | Self::InvalidWebAuthnCredential
            | Self::InvalidFido2Assertion
            | Self::WebVirtualTerminalDisabled
            | Self::VtKmsSignerUnavailable
            | Self::PiiSignerUnavailable
            | Self::PiiKeyConfigInvalid
            | Self::PiiRejected(_) => fmt_lane_b_error(self, f),
            Self::RosterSignerUnavailable => write!(
                f,
                "Layanan penandatanganan daftar perangkat toko belum tersedia. Silakan coba lagi beberapa saat lagi."
            ),
            Self::GatewaySettlerSignerUnavailable => write!(
                f,
                "Layanan penandatanganan penyelesaian pembayaran digital belum tersedia. Silakan coba lagi beberapa saat lagi."
            ),
            Self::PaymentGateway(err) => write!(f, "{err}"),
            Self::PpobBiller(err) => write!(f, "{err}"),
            Self::HeavyBrain(err) => write!(f, "{err}"),
            Self::Genesis(err) => write!(f, "{err}"),
            Self::InternalServerError => write!(
                f,
                "Terjadi kesalahan internal pada layanan sinkronisasi."
            ),
        }
    }
}

impl std::error::Error for ServerError {}

pub(crate) fn ensure_batch_bounds(count: usize, allow_empty: bool) -> Result<(), ServerError> {
    if !allow_empty && count == 0 {
        return Err(ServerError::EmptyBatch);
    }
    if count > MAX_SYNC_BATCH_LEN {
        return Err(ServerError::BatchTooLarge {
            count,
            max: MAX_SYNC_BATCH_LEN,
        });
    }
    Ok(())
}

fn is_valid_sqlstate(sqlstate: &str) -> bool {
    sqlstate.len() == 5
        && sqlstate
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit())
}

pub(crate) fn map_pg_error(error: &postgres::Error) -> ServerError {
    if let Some(db_err) = error.as_db_error() {
        let code = db_err.code().code();
        return match code {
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

fn fmt_lane_b_error(err: &ServerError, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match err {
        ServerError::LaneBAuthFailed => write!(
            f,
            "Otentikasi sesi Jalur B tidak sah, dibekukan, atau dikunci sementara."
        ),
        ServerError::TlsRequiredForLaneB => write!(
            f,
            "Endpoint Jalur B wajib diakses melalui koneksi TLS 1.3 yang aktif."
        ),
        ServerError::LaneBAuthConnectorUnavailable => write!(
            f,
            "Koneksi layanan otentikasi Jalur B belum tersedia pada konfigurasi server ini."
        ),
        ServerError::LaneBPayloadTooLarge { actual, max } => write!(
            f,
            "Ukuran badan permintaan Jalur B ({actual} byte) melebihi batas maksimum {max} byte."
        ),
        ServerError::UnsupportedLaneBContentEncoding => write!(
            f,
            "Permintaan Jalur B tidak mendukung pengkodean konten terkompresi."
        ),
        ServerError::OwnerKeyUnavailable => write!(
            f,
            "Kunci publik pemilik tenant belum tersedia untuk memverifikasi sertifikat kapabilitas."
        ),
        ServerError::InvalidEnrollmentPublicKey => write!(
            f,
            "Kunci publik pendaftaran perangkat atau aktor tidak valid atau tergolong lemah/degenerate."
        ),
        ServerError::InvalidCapabilityCertificate => write!(
            f,
            "Sertifikat kapabilitas atau tanda tangan pemilik tidak sah."
        ),
        ServerError::Conflict => write!(
            f,
            "Data dengan identitas tersebut sudah tercatat atau tindakan tidak dapat diulang."
        ),
        ServerError::ResourceNotFound => write!(
            f,
            "Data perangkat, aktor, atau sertifikat yang dimaksud tidak ditemukan pada tenant ini."
        ),
        ServerError::DomainRuleRejected => write!(
            f,
            "Permintaan ditolak karena melanggar aturan validitas atau status domain Jalur B."
        ),
        ServerError::InvalidQuarantineRelease => write!(
            f,
            "Perintah rilis karantina, waktu terbit, sertifikat kapabilitas, atau tanda tangan tidak sah."
        ),
        ServerError::InvalidQuarantineDismiss => write!(
            f,
            "Perintah penolakan karantina, alasan, waktu terbit, sertifikat kapabilitas, atau tanda tangan tidak sah."
        ),
        ServerError::InvalidWebAuthnCredential => write!(
            f,
            "Kredensial WebAuthn atau kunci COSE tidak valid atau algoritma tidak didukung."
        ),
        ServerError::InvalidFido2Assertion => write!(
            f,
            "Bukti otentikasi FIDO2 tidak valid atau verifikasi pengguna (userVerification) tidak terpenuhi."
        ),
        ServerError::WebVirtualTerminalDisabled => write!(
            f,
            "Mode terminal web virtual tidak diaktifkan untuk tenant ini."
        ),
        ServerError::VtKmsSignerUnavailable => write!(
            f,
            "Layanan penandatanganan KMS terminal virtual belum tersedia atau gagal memproses permintaan."
        ),
        ServerError::PiiSignerUnavailable => write!(
            f,
            "Layanan penandatanganan tombstone PII belum tersedia atau gagal memproses permintaan."
        ),
        ServerError::PiiKeyConfigInvalid => write!(
            f,
            "Konfigurasi kunci publik tombstone PII tidak valid."
        ),
        ServerError::PiiRejected(code) => write!(
            f,
            "Permintaan PII ditolak ({}).",
            code.as_str()
        ),
        _ => write!(f, "Terjadi kesalahan layanan Jalur B."),
    }
}

pub(crate) fn map_lane_b_pg_error(error: &postgres::Error) -> ServerError {
    if let Some(db_err) = error.as_db_error() {
        let code = db_err.code().code();
        return match code {
            "23505" => ServerError::Conflict,
            "23514" => ServerError::InvalidEnrollmentPublicKey,
            "P0002" => ServerError::ResourceNotFound,
            "P0001" => {
                if db_err.message().contains("WEB_VIRTUAL_TERMINAL") {
                    ServerError::WebVirtualTerminalDisabled
                } else {
                    ServerError::DomainRuleRejected
                }
            }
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

const fn owner_report_error_code(err: OwnerReportError) -> &'static str {
    match err {
        OwnerReportError::RangeTooLarge => "REPORT_RANGE_TOO_LARGE",
        OwnerReportError::InvalidDateRange => "REPORT_INVALID_DATE_RANGE",
        OwnerReportError::InvalidPageLimit => "REPORT_INVALID_PAGE_LIMIT",
        OwnerReportError::TooManyAccounts => "REPORT_TOO_MANY_ACCOUNTS",
        OwnerReportError::AmountOverflow => "REPORT_AMOUNT_OVERFLOW",
        OwnerReportError::LedgerImbalance => "REPORT_LEDGER_IMBALANCE",
        OwnerReportError::InvalidDate => "REPORT_INVALID_DATE",
        OwnerReportError::InvalidLocationId => "REPORT_INVALID_LOCATION_ID",
        OwnerReportError::NegativeAmount => "REPORT_NEGATIVE_AMOUNT",
    }
}

const fn owner_report_status_code(err: OwnerReportError) -> StatusCode {
    match err {
        OwnerReportError::RangeTooLarge
        | OwnerReportError::InvalidDateRange
        | OwnerReportError::InvalidPageLimit
        | OwnerReportError::TooManyAccounts
        | OwnerReportError::InvalidDate
        | OwnerReportError::InvalidLocationId => StatusCode::UNPROCESSABLE_ENTITY,
        OwnerReportError::AmountOverflow
        | OwnerReportError::LedgerImbalance
        | OwnerReportError::NegativeAmount => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

pub(crate) fn map_dp_pg_error(error: &postgres::Error) -> ServerError {
    if let Some(db_err) = error.as_db_error() {
        let code = db_err.code().code();
        return match code {
            "23505" | "40001" => ServerError::Conflict,
            "P0002" => ServerError::ResourceNotFound,
            "23514" => ServerError::DomainRuleRejected,
            "P0001" => {
                if db_err.message().contains("TENANT_OWNED_CREDENTIALS") {
                    ServerError::PaymentGateway(
                        PaymentGatewayError::TenantOwnedCredentialsUnsupported,
                    )
                } else {
                    ServerError::DomainRuleRejected
                }
            }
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

/// Returns `true` when `error` is a PostgreSQL `23505` unique violation on `constraint`.
pub(crate) fn is_pg_constraint_violation(error: &postgres::Error, constraint: &str) -> bool {
    error.as_db_error().is_some_and(|db_err| {
        db_err.code().code() == "23505" && db_err.constraint() == Some(constraint)
    })
}

fn map_genesis_p0001(msg: &str) -> ServerError {
    if msg.contains("GENESIS_RATE_LIMITED") {
        ServerError::Genesis(GenesisError::GenesisRateLimited)
    } else if msg.contains("QUOTA_DEVICES_EXCEEDED") {
        ServerError::Genesis(GenesisError::QuotaDevicesExceeded)
    } else if msg.contains("QUOTA_ACTORS_EXCEEDED") {
        ServerError::Genesis(GenesisError::QuotaActorsExceeded)
    } else if msg.contains("MAX_ACTIVE_JOIN_CODES_EXCEEDED") {
        ServerError::Conflict
    } else {
        ServerError::DomainRuleRejected
    }
}

fn map_genesis_unique(msg: &str, constraint: Option<&str>) -> ServerError {
    if msg.contains("GENESIS_IDEMPOTENCY_CONFLICT") {
        ServerError::Genesis(GenesisError::GenesisIdempotencyConflict)
    } else if constraint == Some("genesis_consumed_challenges_pkey") {
        ServerError::Genesis(GenesisError::PowInvalidOrExpired)
    } else if msg.contains("DEVICE_OR_ACTOR_ALREADY_EXISTS")
        || matches!(
            constraint,
            Some("tenants_pkey" | "tenant_devices_pkey" | "actors_pkey")
        )
    {
        ServerError::Genesis(GenesisError::DeviceOrActorAlreadyExists)
    } else {
        ServerError::Conflict
    }
}

fn map_genesis_not_found_or_denied(code: &str, msg: &str) -> ServerError {
    if msg.contains("CLAIM_CODE_INVALID_OR_EXPIRED") {
        ServerError::Genesis(GenesisError::ClaimCodeInvalidOrExpired)
    } else if msg.contains("JOIN_CODE_INVALID_OR_EXPIRED") {
        ServerError::Genesis(GenesisError::JoinCodeInvalidOrExpired)
    } else if msg.contains("DEVICE_OR_ACTOR_NOT_ACTIVE") {
        ServerError::Genesis(GenesisError::DeviceKeyInvalidOrPopFailed)
    } else if code == "P0002" {
        ServerError::ResourceNotFound
    } else {
        ServerError::DatabasePermissionDenied
    }
}

/// Maps PostgreSQL errors from migration `0057` genesis/enrollment RPCs to `ServerError`.
pub(crate) fn map_genesis_pg_error(error: &postgres::Error) -> ServerError {
    if let Some(db_err) = error.as_db_error() {
        let code = db_err.code().code();
        let msg = db_err.message();
        return match code {
            "P0001" => map_genesis_p0001(msg),
            "23505" => map_genesis_unique(msg, db_err.constraint()),
            "23514" => ServerError::Genesis(GenesisError::DeviceKeyInvalidOrPopFailed),
            "22023" => ServerError::Genesis(GenesisError::InvalidInputField),
            "P0002" | "42501" => map_genesis_not_found_or_denied(code, msg),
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
