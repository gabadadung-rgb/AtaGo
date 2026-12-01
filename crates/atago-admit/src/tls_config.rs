//! Unified TLS configuration and OpenSSL connector builders for `atago-admit`
//! (Step 6G-5b, Phase 9C; ADR-0103, ADR-0131).

use std::fmt;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use openssl::ssl::{SslConnector, SslFiletype, SslMethod, SslVerifyMode, SslVersion};
use openssl::x509::store::X509Lookup;
use openssl::x509::verify::X509VerifyFlags;
use openssl::x509::X509Crl;
use postgres_openssl::MakeTlsConnector;

/// Strict TLS 1.3 AEAD ciphersuites (SAD v0.4.7 section 2.1).
pub const STRICT_TLS13_CIPHERSUITES: &str = "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256";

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

/// Mutual TLS client certificate and private key pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientIdentityParams {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
}

/// Optional mTLS client identity and CRL verification parameters (ADR-0103, ADR-0131).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MtlsCrlParams {
    pub crl_path: Option<PathBuf>,
    pub client_identity: Option<ClientIdentityParams>,
}

/// Validated PostgreSQL TLS parameters (ADR-0103).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DbTlsCliParams {
    pub mode: DbSslMode,
    pub root_cert: Option<PathBuf>,
    pub mtls_crl: MtlsCrlParams,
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
    UnpairedClientCertAndKey,
    ClientIdentityRequiresTls,
    CrlRequiresTls,
    ClientIdentityLoadFailed { path: String, io_kind: ErrorKind },
    CrlLoadFailed { path: String, io_kind: ErrorKind },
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
            Self::UnpairedClientCertAndKey => write!(
                f,
                "Sertifikat dan kunci privat klien mTLS harus diberikan berpasangan. Proses belum dimulai."
            ),
            Self::ClientIdentityRequiresTls => write!(
                f,
                "Sertifikat klien mTLS hanya dapat dipakai bersama sambungan TLS aktif. Proses belum dimulai."
            ),
            Self::CrlRequiresTls => write!(
                f,
                "Berkas CRL hanya dapat dipakai bersama sambungan TLS aktif. Proses belum dimulai."
            ),
            Self::ClientIdentityLoadFailed { path, io_kind } => write!(
                f,
                "Berkas identitas klien mTLS '{path}' gagal dimuat ({io_kind:?}). Proses belum dimulai."
            ),
            Self::CrlLoadFailed { path, io_kind } => write!(
                f,
                "Berkas CRL '{path}' gagal dimuat ({io_kind:?}). Proses belum dimulai."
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

/// Validates mTLS client identity and CRL parameters against whether TLS is enabled.
pub fn validate_mtls_crl_params(
    tls_enabled: bool,
    client_cert: Option<PathBuf>,
    client_key: Option<PathBuf>,
    crl_path: Option<PathBuf>,
) -> Result<MtlsCrlParams, TlsConfigError> {
    let client_identity = match (client_cert, client_key) {
        (Some(cert_path), Some(key_path)) => {
            if cert_path.as_os_str().is_empty() || key_path.as_os_str().is_empty() {
                return Err(TlsConfigError::UnpairedClientCertAndKey);
            }
            Some(ClientIdentityParams {
                cert_path,
                key_path,
            })
        }
        (Some(_), None) | (None, Some(_)) => return Err(TlsConfigError::UnpairedClientCertAndKey),
        (None, None) => None,
    };

    if !tls_enabled && client_identity.is_some() {
        return Err(TlsConfigError::ClientIdentityRequiresTls);
    }
    if !tls_enabled && crl_path.is_some() {
        return Err(TlsConfigError::CrlRequiresTls);
    }

    Ok(MtlsCrlParams {
        crl_path,
        client_identity,
    })
}

/// Builds a `MakeTlsConnector` enforcing full certificate chain and hostname verification.
pub fn build_postgres_verify_full_connector(
    root_cert: &Path,
) -> Result<MakeTlsConnector, TlsConfigError> {
    build_postgres_verify_full_connector_with_mtls(root_cert, None, None)
}

/// Builds a `MakeTlsConnector` enforcing TLS 1.3, chain/hostname verification, and optional
/// mTLS client identity + CRL checking.
pub fn build_postgres_verify_full_connector_with_mtls(
    root_cert: &Path,
    crl_path: Option<&Path>,
    client_identity: Option<&ClientIdentityParams>,
) -> Result<MakeTlsConnector, TlsConfigError> {
    let ssl_connector =
        build_strict_tls13_client_connector(Some(root_cert), crl_path, client_identity)?;
    Ok(MakeTlsConnector::new(ssl_connector))
}

/// Builds an `SslConnector` enforcing full certificate chain and hostname verification
/// for OpenBao `https://` endpoints.
pub fn build_openbao_https_connector(ca_cert: &Path) -> Result<SslConnector, TlsConfigError> {
    build_strict_tls13_client_connector(Some(ca_cert), None, None)
}

/// Builds a strict TLS 1.3 OpenSSL `SslConnector` with optional custom CA, CRL enforcement,
/// and mTLS client certificate + private key.
pub fn build_strict_tls13_client_connector(
    ca_cert_path: Option<&Path>,
    crl_path: Option<&Path>,
    client_identity: Option<&ClientIdentityParams>,
) -> Result<SslConnector, TlsConfigError> {
    let mut builder = SslConnector::builder(SslMethod::tls_client())
        .map_err(|_| TlsConfigError::SslConnectorInitFailed)?;
    builder
        .set_min_proto_version(Some(SslVersion::TLS1_3))
        .map_err(|_| TlsConfigError::SslConnectorInitFailed)?;
    builder
        .set_ciphersuites(STRICT_TLS13_CIPHERSUITES)
        .map_err(|_| TlsConfigError::SslConnectorInitFailed)?;
    builder.set_verify(SslVerifyMode::PEER);

    if let Some(ca_path) = ca_cert_path {
        let load_failed = |io_kind: ErrorKind| TlsConfigError::CaCertLoadFailed {
            path: ca_path.display().to_string(),
            io_kind,
        };
        std::fs::metadata(ca_path).map_err(|err| load_failed(err.kind()))?;
        builder
            .set_ca_file(ca_path)
            .map_err(|_| load_failed(ErrorKind::InvalidData))?;
    } else {
        builder
            .set_default_verify_paths()
            .map_err(|_| TlsConfigError::SslConnectorInitFailed)?;
    }

    if let Some(crl_file) = crl_path {
        apply_crl_file(&mut builder, crl_file)?;
    }

    if let Some(identity) = client_identity {
        apply_client_identity(&mut builder, identity)?;
    }

    Ok(builder.build())
}

fn apply_crl_file(
    builder: &mut openssl::ssl::SslConnectorBuilder,
    crl_path: &Path,
) -> Result<(), TlsConfigError> {
    let Some(path_str) = crl_path.to_str() else {
        return Err(TlsConfigError::CrlLoadFailed {
            path: crl_path.display().to_string(),
            io_kind: ErrorKind::InvalidInput,
        });
    };
    if path_str.as_bytes().contains(&0) {
        return Err(TlsConfigError::CrlLoadFailed {
            path: crl_path.display().to_string(),
            io_kind: ErrorKind::InvalidInput,
        });
    }
    let pem_bytes = std::fs::read(crl_path).map_err(|err| TlsConfigError::CrlLoadFailed {
        path: crl_path.display().to_string(),
        io_kind: err.kind(),
    })?;
    let _parsed_crl = X509Crl::from_pem(&pem_bytes).map_err(|_| TlsConfigError::CrlLoadFailed {
        path: crl_path.display().to_string(),
        io_kind: ErrorKind::InvalidData,
    })?;
    let store = builder.cert_store_mut();
    let lookup = store
        .add_lookup(X509Lookup::file())
        .map_err(|_| TlsConfigError::SslConnectorInitFailed)?;
    let loaded = lookup
        .load_crl_file(crl_path, SslFiletype::PEM)
        .map_err(|_| TlsConfigError::CrlLoadFailed {
            path: crl_path.display().to_string(),
            io_kind: ErrorKind::InvalidData,
        })?;
    if loaded <= 0 {
        return Err(TlsConfigError::CrlLoadFailed {
            path: crl_path.display().to_string(),
            io_kind: ErrorKind::InvalidData,
        });
    }
    store
        .set_flags(X509VerifyFlags::CRL_CHECK | X509VerifyFlags::CRL_CHECK_ALL)
        .map_err(|_| TlsConfigError::SslConnectorInitFailed)?;
    Ok(())
}

fn apply_client_identity(
    builder: &mut openssl::ssl::SslConnectorBuilder,
    identity: &ClientIdentityParams,
) -> Result<(), TlsConfigError> {
    std::fs::metadata(&identity.cert_path).map_err(|err| {
        TlsConfigError::ClientIdentityLoadFailed {
            path: identity.cert_path.display().to_string(),
            io_kind: err.kind(),
        }
    })?;
    std::fs::metadata(&identity.key_path).map_err(|err| {
        TlsConfigError::ClientIdentityLoadFailed {
            path: identity.key_path.display().to_string(),
            io_kind: err.kind(),
        }
    })?;
    builder
        .set_certificate_chain_file(&identity.cert_path)
        .map_err(|_| TlsConfigError::ClientIdentityLoadFailed {
            path: identity.cert_path.display().to_string(),
            io_kind: ErrorKind::InvalidData,
        })?;
    builder
        .set_private_key_file(&identity.key_path, SslFiletype::PEM)
        .map_err(|_| TlsConfigError::ClientIdentityLoadFailed {
            path: identity.key_path.display().to_string(),
            io_kind: ErrorKind::InvalidData,
        })?;
    builder
        .check_private_key()
        .map_err(|_| TlsConfigError::ClientIdentityLoadFailed {
            path: identity.key_path.display().to_string(),
            io_kind: ErrorKind::InvalidData,
        })?;
    Ok(())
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
