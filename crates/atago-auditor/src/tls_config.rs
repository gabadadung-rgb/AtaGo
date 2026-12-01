//! Strict TLS 1.3, mTLS, CRL, and PostgreSQL `verify-full` connector helpers for
//! `atago-auditor` (SAD v0.4.7 section 2.1, ADR-0103, ADR-0130, ADR-0131).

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
    UnpairedClientIdentity,
    UnexpectedCrlOrClientIdentityWhenDisabled,
    CaCertLoadFailed { path: String, io_kind: ErrorKind },
    CrlLoadFailed { path: String, io_kind: ErrorKind },
    ClientIdentityLoadFailed { path: String, io_kind: ErrorKind },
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
            Self::UnpairedClientIdentity => write!(
                f,
                "Sertifikat klien mTLS dan kunci privat klien harus diberikan berpasangan."
            ),
            Self::UnexpectedCrlOrClientIdentityWhenDisabled => write!(
                f,
                "Opsi CRL atau mTLS tidak boleh dipakai saat sambungan non-TLS/disable."
            ),
            Self::CaCertLoadFailed { path, io_kind } => write!(
                f,
                "Berkas sertifikat CA '{path}' gagal dimuat ({io_kind:?})."
            ),
            Self::CrlLoadFailed { path, io_kind } => write!(
                f,
                "Berkas CRL '{path}' gagal dimuat atau tidak valid ({io_kind:?})."
            ),
            Self::ClientIdentityLoadFailed { path, io_kind } => write!(
                f,
                "Berkas identitas klien mTLS '{path}' gagal dimuat ({io_kind:?})."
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

/// Validates optional CRL and client identity cert/key pairing.
pub fn validate_mtls_crl_params(
    crl: Option<&Path>,
    client_cert: Option<&Path>,
    client_key: Option<&Path>,
) -> Result<MtlsCrlParams, TlsConfigError> {
    let client_identity = match (client_cert, client_key) {
        (None, None) => None,
        (Some(c), Some(k)) => {
            if c.as_os_str().is_empty() || k.as_os_str().is_empty() {
                return Err(TlsConfigError::UnpairedClientIdentity);
            }
            Some(ClientIdentityParams {
                cert_path: c.to_path_buf(),
                key_path: k.to_path_buf(),
            })
        }
        (Some(_), None) | (None, Some(_)) => return Err(TlsConfigError::UnpairedClientIdentity),
    };
    let crl_path = match crl {
        Some(p) if p.as_os_str().is_empty() => {
            return Err(TlsConfigError::CrlLoadFailed {
                path: String::new(),
                io_kind: ErrorKind::InvalidInput,
            });
        }
        Some(p) => Some(p.to_path_buf()),
        None => None,
    };
    Ok(MtlsCrlParams {
        crl_path,
        client_identity,
    })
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
    build_postgres_verify_full_connector_with_mtls(root_cert, &MtlsCrlParams::default())
}

pub fn build_postgres_verify_full_connector_with_mtls(
    root_cert: &Path,
    mtls_crl: &MtlsCrlParams,
) -> Result<MakeTlsConnector, TlsConfigError> {
    let ssl_connector = build_verified_tls13_connector_with_mtls(Some(root_cert), mtls_crl)?;
    Ok(MakeTlsConnector::new(ssl_connector))
}

/// Builds an OpenSSL TLS 1.3 client connector verifying peer cert + hostname.
/// When `ca_cert_path` is `None`, system default verify paths are used.
pub fn build_verified_tls13_connector(
    ca_cert_path: Option<&Path>,
) -> Result<SslConnector, TlsConfigError> {
    build_verified_tls13_connector_with_mtls(ca_cert_path, &MtlsCrlParams::default())
}

/// Builds an OpenSSL TLS 1.3 client connector with optional CRL revocation enforcement
/// and optional mTLS client certificate + private key.
pub fn build_verified_tls13_connector_with_mtls(
    ca_cert_path: Option<&Path>,
    mtls_crl: &MtlsCrlParams,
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

    if let Some(crl_path) = mtls_crl.crl_path.as_deref() {
        apply_crl_file(&mut builder, crl_path)?;
    }
    if let Some(identity) = mtls_crl.client_identity.as_ref() {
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
