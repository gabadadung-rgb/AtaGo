//! Unified TLS configuration and OpenSSL connector builders for `atago-admit`
//! (Step 6G-5b, ADR-0103).

use std::fmt;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
use postgres_openssl::MakeTlsConnector;

/// Explicit PostgreSQL TLS mode selected on the command line (ADR-0103).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DbSslMode {
    /// Plaintext / Unix socket / local loopback connection without TLS (default).
    #[default]
    Disable,
    /// Full TLS certificate-chain and hostname verification against a CA root bundle.
    VerifyFull,
}

impl DbSslMode {
    /// Parses `--db-ssl-mode` strictly; only `disable` and `verify-full` are accepted.
    pub fn parse(raw: &str) -> Result<Self, TlsConfigError> {
        match raw {
            "disable" => Ok(Self::Disable),
            "verify-full" => Ok(Self::VerifyFull),
            _ => Err(TlsConfigError::UnsupportedDbSslMode {
                mode: raw.to_owned(),
            }),
        }
    }

    /// Returns the canonical CLI token for this mode.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Disable => "disable",
            Self::VerifyFull => "verify-full",
        }
    }
}

/// Validated PostgreSQL TLS parameters (ADR-0103).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DbTlsCliParams {
    pub mode: DbSslMode,
    pub root_cert: Option<PathBuf>,
}

/// Errors from TLS parameter validation or OpenSSL certificate/connector initialization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TlsConfigError {
    UnsupportedDbSslMode { mode: String },
    MissingDbSslRootCert,
    UnexpectedDbSslRootCertWhenDisabled,
    MissingOpenBaoCaCertForHttps,
    UnexpectedOpenBaoCaCertForHttp,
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
                "Mode TLS database '{mode}' tidak didukung (hanya 'disable' atau 'verify-full'). Proses belum dimulai."
            ),
            Self::MissingDbSslRootCert => write!(
                f,
                "Mode TLS database 'verify-full' memerlukan --db-ssl-root-cert. Proses belum dimulai."
            ),
            Self::UnexpectedDbSslRootCertWhenDisabled => write!(
                f,
                "Opsi --db-ssl-root-cert tidak dapat dipakai saat --db-ssl-mode disable. Proses belum dimulai."
            ),
            Self::MissingOpenBaoCaCertForHttps => write!(
                f,
                "Endpoint OpenBao https:// memerlukan --openbao-ca-cert. Proses belum dimulai."
            ),
            Self::UnexpectedOpenBaoCaCertForHttp => write!(
                f,
                "Opsi --openbao-ca-cert tidak dapat dipakai dengan endpoint http://. Proses belum dimulai."
            ),
            Self::CaCertLoadFailed { path, io_kind } => write!(
                f,
                "Berkas sertifikat CA '{path}' gagal dimuat ({io_kind:?}). Proses belum dimulai."
            ),
            Self::PlaintextToNonLocalHost { host } => write!(
                f,
                "Host database '{host}' bukan soket Unix atau alamat lokal, sehingga sambungan tanpa TLS ditolak. Gunakan --db-ssl-mode verify-full. Proses belum dimulai."
            ),
            Self::VerifyFullOnUnixSocket => write!(
                f,
                "Mode TLS 'verify-full' tidak dapat dipakai pada soket Unix. Gunakan --db-ssl-mode disable untuk soket lokal. Proses belum dimulai."
            ),
            Self::SslConnectorInitFailed => write!(
                f,
                "Konteks TLS OpenSSL gagal diinisialisasi. Proses belum dimulai."
            ),
        }
    }
}

impl std::error::Error for TlsConfigError {}

/// Validates `(DbSslMode, Option<&Path>)` combinations for PostgreSQL connections.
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

/// Builds a `MakeTlsConnector` enforcing full certificate chain and hostname verification.
pub fn build_postgres_verify_full_connector(
    root_cert: &Path,
) -> Result<MakeTlsConnector, TlsConfigError> {
    let ssl_connector = build_verified_ssl_connector(root_cert)?;
    Ok(MakeTlsConnector::new(ssl_connector))
}

/// Builds an `SslConnector` enforcing full certificate chain and hostname verification
/// for OpenBao `https://` endpoints.
pub fn build_openbao_https_connector(ca_cert: &Path) -> Result<SslConnector, TlsConfigError> {
    build_verified_ssl_connector(ca_cert)
}

fn build_verified_ssl_connector(ca_cert_path: &Path) -> Result<SslConnector, TlsConfigError> {
    let load_failed = |io_kind: ErrorKind| TlsConfigError::CaCertLoadFailed {
        path: ca_cert_path.display().to_string(),
        io_kind,
    };
    std::fs::metadata(ca_cert_path).map_err(|err| load_failed(err.kind()))?;
    let mut builder = SslConnector::builder(SslMethod::tls_client())
        .map_err(|_| TlsConfigError::SslConnectorInitFailed)?;
    builder.set_verify(SslVerifyMode::PEER);
    builder
        .set_ca_file(ca_cert_path)
        .map_err(|_| load_failed(ErrorKind::InvalidData))?;
    Ok(builder.build())
}

/// Host names for which a connection without TLS is accepted (ADR-0103 item 3).
const PLAINTEXT_ALLOWED_HOSTS: [&str; 3] = ["127.0.0.1", "::1", "localhost"];

/// Prefix that marks a PostgreSQL host value as a Unix socket directory.
const UNIX_SOCKET_PREFIX: char = '/';

/// Checks `--db-host` against the TLS mode (ADR-0103 item 3): `disable` only for Unix sockets and
/// loopback names, and `verify-full` never for Unix sockets.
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
