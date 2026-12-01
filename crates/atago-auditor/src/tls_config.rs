//! Strict TLS 1.3 and PostgreSQL `verify-full` connector helpers for `atago-auditor`
//! (SAD v0.4.7 section 2.1, ADR-0103, ADR-0130).

use std::fmt;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode, SslVersion};
use postgres_openssl::MakeTlsConnector;

/// PostgreSQL TLS mode (`disable` allowed only on Unix sockets or loopback).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DbSslMode {
    #[default]
    Disable,
    VerifyFull,
}

impl DbSslMode {
    pub fn parse(raw: &str) -> Result<Self, TlsConfigError> {
        match raw {
            "disable" => Ok(Self::Disable),
            "verify-full" => Ok(Self::VerifyFull),
            _ => Err(TlsConfigError::UnsupportedDbSslMode {
                mode: raw.to_owned(),
            }),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Disable => "disable",
            Self::VerifyFull => "verify-full",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DbTlsCliParams {
    pub mode: DbSslMode,
    pub root_cert: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TlsConfigError {
    UnsupportedDbSslMode { mode: String },
    MissingDbSslRootCert,
    UnexpectedDbSslRootCertWhenDisabled,
    CaCertLoadFailed { path: String, io_kind: ErrorKind },
    SslConnectorInitFailed,
    PlaintextToNonLocalHost { host: String },
    VerifyFullOnUnixSocket,
}

impl fmt::Display for TlsConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedDbSslMode { mode } => write!(
                f,
                "Mode TLS database '{mode}' tidak didukung (hanya 'disable' atau 'verify-full')."
            ),
            Self::MissingDbSslRootCert => {
                write!(
                    f,
                    "Mode TLS database 'verify-full' memerlukan --db-ssl-root-cert."
                )
            }
            Self::UnexpectedDbSslRootCertWhenDisabled => write!(
                f,
                "Opsi --db-ssl-root-cert tidak boleh dipakai saat --db-ssl-mode disable."
            ),
            Self::CaCertLoadFailed { path, io_kind } => write!(
                f,
                "Berkas sertifikat CA '{path}' gagal dimuat ({io_kind:?})."
            ),
            Self::SslConnectorInitFailed => {
                write!(f, "Konteks TLS OpenSSL gagal diinisialisasi.")
            }
            Self::PlaintextToNonLocalHost { host } => write!(
                f,
                "Host database '{host}' bukan soket Unix/lokal; sambungan tanpa TLS ditolak."
            ),
            Self::VerifyFullOnUnixSocket => {
                write!(f, "Mode TLS 'verify-full' tidak berlaku pada soket Unix.")
            }
        }
    }
}

impl std::error::Error for TlsConfigError {}

pub fn validate_db_tls_params(
    mode: DbSslMode,
    root_cert: Option<&Path>,
) -> Result<(), TlsConfigError> {
    match (mode, root_cert) {
        (DbSslMode::Disable, None) => Ok(()),
        (DbSslMode::Disable, Some(_)) => Err(TlsConfigError::UnexpectedDbSslRootCertWhenDisabled),
        (DbSslMode::VerifyFull, None) => Err(TlsConfigError::MissingDbSslRootCert),
        (DbSslMode::VerifyFull, Some(path)) => {
            if path.as_os_str().is_empty() {
                return Err(TlsConfigError::MissingDbSslRootCert);
            }
            Ok(())
        }
    }
}

const PLAINTEXT_ALLOWED_HOSTS: [&str; 3] = ["127.0.0.1", "::1", "localhost"];
const UNIX_SOCKET_PREFIX: char = '/';

pub fn check_db_host_for_mode(host: &str, mode: DbSslMode) -> Result<(), TlsConfigError> {
    let is_unix_socket = host.starts_with(UNIX_SOCKET_PREFIX);
    match mode {
        DbSslMode::VerifyFull if is_unix_socket => Err(TlsConfigError::VerifyFullOnUnixSocket),
        DbSslMode::VerifyFull => Ok(()),
        DbSslMode::Disable if is_unix_socket || PLAINTEXT_ALLOWED_HOSTS.contains(&host) => Ok(()),
        DbSslMode::Disable => Err(TlsConfigError::PlaintextToNonLocalHost {
            host: host.to_owned(),
        }),
    }
}

pub fn build_postgres_verify_full_connector(
    root_cert: &Path,
) -> Result<MakeTlsConnector, TlsConfigError> {
    let ssl_connector = build_verified_tls13_connector(Some(root_cert))?;
    Ok(MakeTlsConnector::new(ssl_connector))
}

/// Builds an OpenSSL TLS 1.3 client connector verifying peer cert + hostname.
/// When `ca_cert_path` is `None`, system default verify paths are used.
pub fn build_verified_tls13_connector(
    ca_cert_path: Option<&Path>,
) -> Result<SslConnector, TlsConfigError> {
    let mut builder = SslConnector::builder(SslMethod::tls_client())
        .map_err(|_| TlsConfigError::SslConnectorInitFailed)?;
    builder
        .set_min_proto_version(Some(SslVersion::TLS1_3))
        .map_err(|_| TlsConfigError::SslConnectorInitFailed)?;
    builder.set_verify(SslVerifyMode::PEER);
    if let Some(path) = ca_cert_path {
        let load_failed = |io_kind: ErrorKind| TlsConfigError::CaCertLoadFailed {
            path: path.display().to_string(),
            io_kind,
        };
        std::fs::metadata(path).map_err(|err| load_failed(err.kind()))?;
        builder
            .set_ca_file(path)
            .map_err(|_| load_failed(ErrorKind::InvalidData))?;
    } else {
        builder
            .set_default_verify_paths()
            .map_err(|_| TlsConfigError::SslConnectorInitFailed)?;
    }
    Ok(builder.build())
}
