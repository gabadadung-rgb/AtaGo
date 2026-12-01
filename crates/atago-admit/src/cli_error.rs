//! CLI parsing and binary startup errors of `atago-admit` (Step 6H-3, ADR-0101). Moved out of
//! `cli.rs` with byte-identical messages; `cli` re-exports both types.

use std::fmt;
use std::io::ErrorKind;

use crate::aws_kms_seal_signer::AwsKmsInitError;
use crate::cli::{EXIT_CONFIG_OR_USAGE, EXIT_RUNTIME_ERROR};
use crate::config_error::ConfigError;
use crate::file_owner_keys::OwnerKeyLoadError;
use crate::gcp_kms_seal_signer::GcpKmsInitError;
use crate::openbao_seal_signer::OpenBaoInitError;
use crate::remote_kms_seal_signer::RemoteKmsInitError;
use crate::tenant_loop::LoopStopError;
use crate::test_seal_signer::SealSignerError;
use crate::tls_config::TlsConfigError;

/// Suffix of every startup refusal message.
const NOT_STARTED: &str = "Proses belum dimulai.";
const MSG_CONFLICTING_SIGNERS: &str =
    "Opsi --test-seal-key-file tidak dapat digabung dengan opsi OpenBao. Proses belum dimulai.";
const MSG_INVALID_PASSWORD_FILE: &str =
    "Berkas kata sandi database kosong atau memuat lebih dari satu baris. Proses belum dimulai.";
const MSG_DATABASE_CONNECT_FAILED: &str =
    "Sambungan ke database PostgreSQL gagal dibuka. Proses belum dimulai.";

/// Neutral Indonesian CLI parsing error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliParseError {
    UnknownFlag { flag: String },
    MissingValue { flag: &'static str },
    DuplicateFlag { flag: &'static str },
    EmptyValue { flag: &'static str },
    InvalidPort { raw: String },
    UnexpectedPositional { arg: String },
    MissingRequiredFlag { flag: &'static str },
    ConflictingSealSigners,
    InvalidTls(TlsConfigError),
}

impl fmt::Display for CliParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownFlag { flag } => write!(f, "Opsi {flag} tidak dikenal. {NOT_STARTED}"),
            Self::MissingValue { flag } => write!(f, "Opsi {flag} memerlukan nilai. {NOT_STARTED}"),
            Self::DuplicateFlag { flag } => {
                write!(
                    f,
                    "Opsi {flag} hanya boleh diberikan satu kali. {NOT_STARTED}"
                )
            }
            Self::EmptyValue { flag } => {
                write!(
                    f,
                    "Nilai untuk opsi {flag} tidak boleh kosong. {NOT_STARTED}"
                )
            }
            Self::InvalidPort { raw } => write!(
                f,
                "Port database '{raw}' tidak valid (harus 1..=65535). {NOT_STARTED}"
            ),
            Self::UnexpectedPositional { arg } => {
                write!(f, "Argumen posisi '{arg}' tidak didukung. {NOT_STARTED}")
            }
            Self::MissingRequiredFlag { flag } => {
                write!(f, "Opsi wajib {flag} belum diberikan. {NOT_STARTED}")
            }
            Self::InvalidTls(err) => write!(f, "{err}"),
            Self::ConflictingSealSigners => f.write_str(MSG_CONFLICTING_SIGNERS),
        }
    }
}

impl std::error::Error for CliParseError {}

/// Startup or runtime failure of the worker binary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BinaryError {
    Cli(CliParseError),
    ConfigReadFailed { io_kind: ErrorKind },
    ConfigInvalid(ConfigError),
    OwnerKeys(OwnerKeyLoadError),
    OpenBaoInit(OpenBaoInitError),
    RemoteKmsInit(RemoteKmsInitError),
    AwsKmsInit(AwsKmsInitError),
    GcpKmsInit(GcpKmsInitError),
    Tls(TlsConfigError),
    SealSigner(SealSignerError),
    PasswordReadFailed { io_kind: ErrorKind },
    InvalidPasswordFile,
    DatabaseConnectFailed,
    LoopStopped(LoopStopError),
}

impl BinaryError {
    /// Exit code matching ADR-0100 item 4/5, ADR-0101, and ADR-0102.
    pub const fn exit_code(&self) -> u8 {
        match self {
            Self::LoopStopped(_) | Self::DatabaseConnectFailed => EXIT_RUNTIME_ERROR,
            Self::Cli(_)
            | Self::ConfigReadFailed { .. }
            | Self::ConfigInvalid(_)
            | Self::OwnerKeys(_)
            | Self::OpenBaoInit(_)
            | Self::RemoteKmsInit(_)
            | Self::AwsKmsInit(_)
            | Self::GcpKmsInit(_)
            | Self::Tls(_)
            | Self::SealSigner(_)
            | Self::PasswordReadFailed { .. }
            | Self::InvalidPasswordFile => EXIT_CONFIG_OR_USAGE,
        }
    }
}

impl fmt::Display for BinaryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cli(err) => write!(f, "{err}"),
            Self::ConfigReadFailed { io_kind } => write!(
                f,
                "Berkas konfigurasi worker gagal dibaca ({io_kind:?}). {NOT_STARTED}"
            ),
            Self::ConfigInvalid(err) => write!(f, "{err}"),
            Self::OwnerKeys(err) => write!(f, "{err}"),
            Self::OpenBaoInit(err) => write!(f, "{err}"),
            Self::RemoteKmsInit(err) => write!(f, "{err}"),
            Self::AwsKmsInit(err) => write!(f, "{err}"),
            Self::GcpKmsInit(err) => write!(f, "{err}"),
            Self::Tls(err) => write!(f, "{err}"),
            Self::SealSigner(err) => write!(f, "{err}"),
            Self::PasswordReadFailed { io_kind } => write!(
                f,
                "Berkas kata sandi database gagal dibaca ({io_kind:?}). {NOT_STARTED}"
            ),
            Self::InvalidPasswordFile => f.write_str(MSG_INVALID_PASSWORD_FILE),
            Self::DatabaseConnectFailed => f.write_str(MSG_DATABASE_CONNECT_FAILED),
            Self::LoopStopped(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for BinaryError {}
