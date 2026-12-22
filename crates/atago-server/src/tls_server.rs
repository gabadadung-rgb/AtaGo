//! Fail-closed TLS server listener (OpenSSL) and PostgreSQL connector for `atago-server`
//! (SAD 2, 7.1; ADR-0103, ADR-0113).

use std::fmt;
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use hyper::body::Incoming;
use hyper::Request;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoConnBuilder;
use openssl::ssl::{Ssl, SslAcceptor, SslFiletype, SslMethod, SslVerifyMode, SslVersion};
use openssl::x509::store::X509Lookup;
use openssl::x509::verify::X509VerifyFlags;
use openssl::x509::X509Crl;
use postgres::config::SslMode;
use postgres::{Client, Config, NoTls, Transaction};
use postgres_openssl::MakeTlsConnector;
use tokio::net::{TcpListener, TcpStream};
use tokio_openssl::SslStream;
use tower::Service;

use crate::api_error::{map_lane_b_pg_error, map_pg_error, ServerError};
use crate::http_transport::ApiDbConnector;
use crate::lane_b_session::{begin_lane_b_tx, AuthDbConnector, LaneBSession, VerifiedLaneBTx};
use crate::owner_report_session::{begin_owner_read_tx, OwnerReportConnector, VerifiedOwnerReadTx};
use crate::session::{begin_api_tx, ApiSession, VerifiedApiTx};

/// Default bind host (loopback only).
pub const DEFAULT_BIND_HOST: &str = "127.0.0.1";
/// Default HTTPS bind port.
pub const DEFAULT_BIND_PORT: u16 = 8443;
/// Default PostgreSQL TCP port.
pub const DEFAULT_DB_PORT: u16 = 5432;
/// Maximum duration allowed for a client TLS handshake before dropping the socket.
pub const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Strict AEAD ciphersuites allowed on TLS 1.3 client connections (SAD 2.1, ADR-0125).
pub const STRICT_TLS13_CIPHERSUITES: &str = "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256";
/// Jalur A group offer: hybrid preferred, classical fallback allowed (`ADR-0145` §2.4).
pub const OPPORTUNISTIC_TLS13_GROUPS: &str = "X25519MLKEM768:X25519";

const LOOPBACK_HOSTS: [&str; 3] = ["127.0.0.1", "::1", "localhost"];
const UNIX_SOCKET_PREFIX: char = '/';

/// Direct TCP peer socket address injected into Axum request extensions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerSocketAddr(pub SocketAddr);

/// Optional mTLS client verification and CRL configuration for `atago-server` (ADR-0131).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerClientMtlsConfig {
    pub client_ca_cert: PathBuf,
    pub client_crl: Option<PathBuf>,
}

/// Server TLS mode (ADR-0113 item 5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerTlsMode {
    /// TLS using PEM certificate chain and PEM private key.
    Tls {
        cert_path: PathBuf,
        key_path: PathBuf,
    },
    /// Plaintext HTTP allowed only on loopback behind a local reverse proxy.
    InsecureLoopbackHttp,
}

/// PostgreSQL TLS mode (`disable` on local/Unix socket, or `verify-full` with root CA).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DbSslMode {
    #[default]
    Disable,
    VerifyFull,
}

impl DbSslMode {
    /// Parses `--db-ssl-mode` strictly.
    pub fn parse(raw: &str) -> Result<Self, StartupConfigError> {
        match raw {
            "disable" => Ok(Self::Disable),
            "verify-full" => Ok(Self::VerifyFull),
            _ => Err(StartupConfigError::UnsupportedDbSslMode {
                mode: raw.to_owned(),
            }),
        }
    }
}

/// Validated PostgreSQL connection parameters for `atago-server`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerDbConfig {
    pub host: String,
    pub port: u16,
    pub dbname: String,
    pub user: String,
    pub password_file: Option<PathBuf>,
    pub ssl_mode: DbSslMode,
    pub ssl_root_cert: Option<PathBuf>,
}

/// Startup configuration errors with neutral Indonesian messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartupConfigError {
    InvalidBindAddress {
        host: String,
        port: u16,
    },
    TlsRequiredForNonLoopback {
        host: String,
    },
    UnpairedServerTlsPaths,
    ServerTlsAndInsecureConflict,
    TlsAssetLoadFailed {
        path: String,
        io_kind: ErrorKind,
    },
    TlsAcceptorInitFailed,
    UnsupportedDbSslMode {
        mode: String,
    },
    MissingDbSslRootCert,
    UnexpectedDbSslRootCertWhenDisabled,
    PlaintextDbToNonLocalHost {
        host: String,
    },
    VerifyFullDbOnUnixSocket,
    DbRootCertLoadFailed {
        path: String,
        io_kind: ErrorKind,
    },
    DbPasswordReadFailed {
        path: String,
        io_kind: ErrorKind,
    },
    BindFailed {
        addr: SocketAddr,
        io_kind: ErrorKind,
    },
    TlsRequiredForLaneB,
    AuthDbPasswordWithoutUser,
    OwnerDbPasswordWithoutUser,
    OwnerKeysLoadFailed {
        path: String,
        io_kind: ErrorKind,
    },
    VtKmsConfigInvalid {
        message: String,
    },
    GenesisConfigInvalid {
        message: String,
    },
    ClientMtlsRequiresServerTls,
    MissingClientCaCertForCrl,
}

impl fmt::Display for StartupConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidBindAddress { host, port } => write!(
                f,
                "Alamat bind '{host}:{port}' tidak valid. Proses belum dimulai."
            ),
            Self::TlsRequiredForNonLoopback { host } => write!(
                f,
                "Host bind '{host}' bukan loopback sehingga memerlukan --tls-cert dan --tls-key. Proses belum dimulai."
            ),
            Self::UnpairedServerTlsPaths => write!(
                f,
                "Opsi --tls-cert dan --tls-key harus diberikan berpasangan. Proses belum dimulai."
            ),
            Self::ServerTlsAndInsecureConflict => write!(
                f,
                "Opsi --allow-insecure-loopback-http tidak dapat digabung dengan --tls-cert/--tls-key. Proses belum dimulai."
            ),
            Self::TlsAssetLoadFailed { path, io_kind } => write!(
                f,
                "Berkas TLS '{path}' gagal dimuat ({io_kind:?}). Proses belum dimulai."
            ),
            Self::TlsAcceptorInitFailed => write!(
                f,
                "Konteks server TLS OpenSSL gagal diinisialisasi. Proses belum dimulai."
            ),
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
            Self::PlaintextDbToNonLocalHost { host } => write!(
                f,
                "Host database '{host}' bukan alamat lokal sehingga sambungan tanpa TLS ditolak. Proses belum dimulai."
            ),
            Self::VerifyFullDbOnUnixSocket => write!(
                f,
                "Mode TLS 'verify-full' tidak dapat dipakai pada soket Unix. Proses belum dimulai."
            ),
            Self::DbRootCertLoadFailed { path, io_kind } => write!(
                f,
                "Berkas sertifikat CA database '{path}' gagal dimuat ({io_kind:?}). Proses belum dimulai."
            ),
            Self::DbPasswordReadFailed { path, io_kind } => write!(
                f,
                "Berkas kata sandi database '{path}' gagal dibaca ({io_kind:?}). Proses belum dimulai."
            ),
            Self::BindFailed { addr, io_kind } => write!(
                f,
                "Server gagal mengikat soket pada {addr} ({io_kind:?}). Proses belum dimulai."
            ),
            Self::TlsRequiredForLaneB => write!(
                f,
                "Opsi Jalur B (--auth-db-user / --owner-db-user / --owner-keys) wajib memakai TLS dan tidak dapat digabung dengan --allow-insecure-loopback-http. Proses belum dimulai."
            ),
            Self::AuthDbPasswordWithoutUser => write!(
                f,
                "Opsi --auth-db-password-file memerlukan --auth-db-user. Proses belum dimulai."
            ),
            Self::OwnerDbPasswordWithoutUser => write!(
                f,
                "Opsi --owner-db-password-file memerlukan --owner-db-user. Proses belum dimulai."
            ),
            Self::OwnerKeysLoadFailed { path, io_kind } => write!(
                f,
                "Berkas kunci publik pemilik '{path}' gagal dimuat atau tidak valid ({io_kind:?}). Proses belum dimulai."
            ),
            Self::VtKmsConfigInvalid { message } => write!(f, "{message}"),
            Self::GenesisConfigInvalid { message } => write!(
                f,
                "Konfigurasi pendaftaran toko tidak valid: {message}. Proses belum dimulai."
            ),
            Self::ClientMtlsRequiresServerTls => write!(
                f,
                "Opsi --tls-client-ca / --tls-client-crl memerlukan TLS server (--tls-cert dan --tls-key). Proses belum dimulai."
            ),
            Self::MissingClientCaCertForCrl => write!(
                f,
                "Opsi --tls-client-crl memerlukan --tls-client-ca. Proses belum dimulai."
            ),
        }
    }
}

impl std::error::Error for StartupConfigError {}

/// Checks whether a bind host string is strictly loopback.
pub fn is_loopback_bind_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Validates server bind address and TLS mode fail-closed (ADR-0113 item 5).
pub fn validate_server_tls_mode(
    bind_host: &str,
    bind_port: u16,
    tls_cert: Option<PathBuf>,
    tls_key: Option<PathBuf>,
    allow_insecure_loopback: bool,
) -> Result<(SocketAddr, ServerTlsMode), StartupConfigError> {
    let addr = resolve_bind_addr(bind_host, bind_port)?;
    let mode = match (tls_cert, tls_key, allow_insecure_loopback) {
        (Some(_), Some(_), true) | (Some(_), None, true) | (None, Some(_), true) => {
            return Err(StartupConfigError::ServerTlsAndInsecureConflict);
        }
        (Some(_), None, false) | (None, Some(_), false) => {
            return Err(StartupConfigError::UnpairedServerTlsPaths);
        }
        (Some(cert_path), Some(key_path), false) => ServerTlsMode::Tls {
            cert_path,
            key_path,
        },
        (None, None, true) => {
            if !addr.ip().is_loopback() {
                return Err(StartupConfigError::TlsRequiredForNonLoopback {
                    host: bind_host.to_owned(),
                });
            }
            ServerTlsMode::InsecureLoopbackHttp
        }
        (None, None, false) => {
            return Err(StartupConfigError::TlsRequiredForNonLoopback {
                host: bind_host.to_owned(),
            });
        }
    };
    Ok((addr, mode))
}

fn resolve_bind_addr(host: &str, port: u16) -> Result<SocketAddr, StartupConfigError> {
    if port == 0 {
        return Err(StartupConfigError::InvalidBindAddress {
            host: host.to_owned(),
            port,
        });
    }
    if host.eq_ignore_ascii_case("localhost") {
        return Ok(SocketAddr::from(([127, 0, 0, 1], port)));
    }
    let ip: IpAddr = host
        .parse()
        .map_err(|_| StartupConfigError::InvalidBindAddress {
            host: host.to_owned(),
            port,
        })?;
    Ok(SocketAddr::new(ip, port))
}

/// Validates PostgreSQL TLS parameters fail-closed (ADR-0103).
pub fn validate_server_db_config(cfg: &ServerDbConfig) -> Result<(), StartupConfigError> {
    let is_unix = cfg.host.starts_with(UNIX_SOCKET_PREFIX);
    match (cfg.ssl_mode, cfg.ssl_root_cert.as_deref()) {
        (DbSslMode::Disable, Some(_)) => {
            return Err(StartupConfigError::UnexpectedDbSslRootCertWhenDisabled);
        }
        (DbSslMode::VerifyFull, None) => return Err(StartupConfigError::MissingDbSslRootCert),
        (DbSslMode::VerifyFull, Some(p)) if p.as_os_str().is_empty() => {
            return Err(StartupConfigError::MissingDbSslRootCert);
        }
        _ => {}
    }
    match cfg.ssl_mode {
        DbSslMode::VerifyFull if is_unix => Err(StartupConfigError::VerifyFullDbOnUnixSocket),
        DbSslMode::VerifyFull => Ok(()),
        DbSslMode::Disable if is_unix || LOOPBACK_HOSTS.contains(&cfg.host.as_str()) => Ok(()),
        DbSslMode::Disable => Err(StartupConfigError::PlaintextDbToNonLocalHost {
            host: cfg.host.clone(),
        }),
    }
}

/// Validates optional `--tls-client-ca` and `--tls-client-crl` flags against server TLS mode.
pub fn validate_server_client_mtls(
    tls_mode: &ServerTlsMode,
    client_ca: Option<PathBuf>,
    client_crl: Option<PathBuf>,
) -> Result<Option<ServerClientMtlsConfig>, StartupConfigError> {
    match (client_ca, client_crl) {
        (None, None) => Ok(None),
        (None, Some(_)) => Err(StartupConfigError::MissingClientCaCertForCrl),
        (Some(ca), crl) => {
            if matches!(tls_mode, ServerTlsMode::InsecureLoopbackHttp) {
                return Err(StartupConfigError::ClientMtlsRequiresServerTls);
            }
            if ca.as_os_str().is_empty() {
                return Err(StartupConfigError::TlsAssetLoadFailed {
                    path: String::new(),
                    io_kind: ErrorKind::InvalidInput,
                });
            }
            Ok(Some(ServerClientMtlsConfig {
                client_ca_cert: ca,
                client_crl: crl,
            }))
        }
    }
}

fn build_ssl_acceptor_with_mtls(
    cert_path: &Path,
    key_path: &Path,
    client_mtls: Option<&ServerClientMtlsConfig>,
) -> Result<SslAcceptor, StartupConfigError> {
    std::fs::metadata(cert_path).map_err(|e| StartupConfigError::TlsAssetLoadFailed {
        path: cert_path.display().to_string(),
        io_kind: e.kind(),
    })?;
    std::fs::metadata(key_path).map_err(|e| StartupConfigError::TlsAssetLoadFailed {
        path: key_path.display().to_string(),
        io_kind: e.kind(),
    })?;
    let mut builder = SslAcceptor::mozilla_modern_v5(SslMethod::tls_server())
        .map_err(|_| StartupConfigError::TlsAcceptorInitFailed)?;
    builder
        .set_min_proto_version(Some(SslVersion::TLS1_3))
        .map_err(|_| StartupConfigError::TlsAcceptorInitFailed)?;
    builder
        .set_max_proto_version(Some(SslVersion::TLS1_3))
        .map_err(|_| StartupConfigError::TlsAcceptorInitFailed)?;
    builder
        .set_ciphersuites(STRICT_TLS13_CIPHERSUITES)
        .map_err(|_| StartupConfigError::TlsAcceptorInitFailed)?;
    builder
        .set_groups_list(OPPORTUNISTIC_TLS13_GROUPS)
        .map_err(|_| StartupConfigError::TlsAcceptorInitFailed)?;
    builder.set_certificate_chain_file(cert_path).map_err(|_| {
        StartupConfigError::TlsAssetLoadFailed {
            path: cert_path.display().to_string(),
            io_kind: ErrorKind::InvalidData,
        }
    })?;
    builder
        .set_private_key_file(key_path, SslFiletype::PEM)
        .map_err(|_| StartupConfigError::TlsAssetLoadFailed {
            path: key_path.display().to_string(),
            io_kind: ErrorKind::InvalidData,
        })?;
    builder
        .check_private_key()
        .map_err(|_| StartupConfigError::TlsAcceptorInitFailed)?;

    if let Some(mtls) = client_mtls {
        std::fs::metadata(&mtls.client_ca_cert).map_err(|e| {
            StartupConfigError::TlsAssetLoadFailed {
                path: mtls.client_ca_cert.display().to_string(),
                io_kind: e.kind(),
            }
        })?;
        builder.set_ca_file(&mtls.client_ca_cert).map_err(|_| {
            StartupConfigError::TlsAssetLoadFailed {
                path: mtls.client_ca_cert.display().to_string(),
                io_kind: ErrorKind::InvalidData,
            }
        })?;
        builder.set_verify(SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT);

        if let Some(crl_path) = mtls.client_crl.as_deref() {
            let Some(path_str) = crl_path.to_str() else {
                return Err(StartupConfigError::TlsAssetLoadFailed {
                    path: crl_path.display().to_string(),
                    io_kind: ErrorKind::InvalidInput,
                });
            };
            if path_str.as_bytes().contains(&0) {
                return Err(StartupConfigError::TlsAssetLoadFailed {
                    path: crl_path.display().to_string(),
                    io_kind: ErrorKind::InvalidInput,
                });
            }
            let pem_bytes =
                std::fs::read(crl_path).map_err(|e| StartupConfigError::TlsAssetLoadFailed {
                    path: crl_path.display().to_string(),
                    io_kind: e.kind(),
                })?;
            let _parsed = X509Crl::from_pem(&pem_bytes).map_err(|_| {
                StartupConfigError::TlsAssetLoadFailed {
                    path: crl_path.display().to_string(),
                    io_kind: ErrorKind::InvalidData,
                }
            })?;
            let store = builder.cert_store_mut();
            let lookup = store
                .add_lookup(X509Lookup::file())
                .map_err(|_| StartupConfigError::TlsAcceptorInitFailed)?;
            let loaded = lookup
                .load_crl_file(crl_path, SslFiletype::PEM)
                .map_err(|_| StartupConfigError::TlsAssetLoadFailed {
                    path: crl_path.display().to_string(),
                    io_kind: ErrorKind::InvalidData,
                })?;
            if loaded <= 0 {
                return Err(StartupConfigError::TlsAssetLoadFailed {
                    path: crl_path.display().to_string(),
                    io_kind: ErrorKind::InvalidData,
                });
            }
            store
                .set_flags(X509VerifyFlags::CRL_CHECK | X509VerifyFlags::CRL_CHECK_ALL)
                .map_err(|_| StartupConfigError::TlsAcceptorInitFailed)?;
        }
    }

    Ok(builder.build())
}

/// Session-scoped PostgreSQL connector for `atago_api_user`.
#[derive(Debug, Clone)]
pub struct PostgresApiConnector {
    config: ServerDbConfig,
    password: Option<String>,
}

impl PostgresApiConnector {
    /// Validates database TLS settings and reads the optional password file once at startup.
    pub fn from_config(config: ServerDbConfig) -> Result<Self, StartupConfigError> {
        validate_server_db_config(&config)?;
        if let Some(root_cert) = config.ssl_root_cert.as_deref() {
            std::fs::metadata(root_cert).map_err(|e| StartupConfigError::DbRootCertLoadFailed {
                path: root_cert.display().to_string(),
                io_kind: e.kind(),
            })?;
        }
        let password = match config.password_file.as_deref() {
            Some(path) => {
                let raw = std::fs::read_to_string(path).map_err(|e| {
                    StartupConfigError::DbPasswordReadFailed {
                        path: path.display().to_string(),
                        io_kind: e.kind(),
                    }
                })?;
                Some(raw.trim_end_matches(['\r', '\n']).to_owned())
            }
            None => None,
        };
        Ok(Self { config, password })
    }

    fn connect(&self) -> Result<Client, ServerError> {
        let mut pg = Config::new();
        pg.host(&self.config.host)
            .port(self.config.port)
            .dbname(&self.config.dbname)
            .user(&self.config.user);
        if let Some(pw) = self.password.as_deref() {
            pg.password(pw);
        }
        match self.config.ssl_mode {
            DbSslMode::Disable => {
                pg.ssl_mode(SslMode::Disable);
                pg.connect(NoTls).map_err(|e| map_pg_error(&e))
            }
            DbSslMode::VerifyFull => {
                let root_cert = self
                    .config
                    .ssl_root_cert
                    .as_deref()
                    .ok_or(ServerError::InternalServerError)?;
                let tls = build_pg_tls_connector(root_cert)?;
                pg.ssl_mode(SslMode::Require);
                pg.connect(tls).map_err(|e| map_pg_error(&e))
            }
        }
    }
}

fn build_pg_tls_connector(root_cert: &Path) -> Result<MakeTlsConnector, ServerError> {
    let mut builder = openssl::ssl::SslConnector::builder(SslMethod::tls_client())
        .map_err(|_| ServerError::InternalServerError)?;
    builder.set_verify(openssl::ssl::SslVerifyMode::PEER);
    builder
        .set_ca_file(root_cert)
        .map_err(|_| ServerError::InternalServerError)?;
    Ok(MakeTlsConnector::new(builder.build()))
}

impl ApiDbConnector for PostgresApiConnector {
    fn run_in_session<F, T>(&self, session: &ApiSession, op: F) -> Result<T, ServerError>
    where
        F: FnOnce(&mut VerifiedApiTx<'_>) -> Result<T, ServerError> + Send,
        T: Send,
    {
        let mut client = self.connect()?;
        let mut tx = begin_api_tx(&mut client, session)?;
        let out = op(&mut tx)?;
        tx.commit()?;
        Ok(out)
    }
}

/// Session-scoped PostgreSQL connector for `atago_auth_user` (Jalur B, ADR-0125).
#[derive(Debug, Clone)]
pub struct PostgresAuthConnector {
    inner: PostgresApiConnector,
}

impl PostgresAuthConnector {
    /// Validates database TLS settings and reads the optional password file once at startup.
    pub fn from_config(config: ServerDbConfig) -> Result<Self, StartupConfigError> {
        Ok(Self {
            inner: PostgresApiConnector::from_config(config)?,
        })
    }
}

impl AuthDbConnector for PostgresAuthConnector {
    fn run_in_lane_b_session_dyn(
        &self,
        session: &LaneBSession,
        op: &mut (dyn FnMut(&mut VerifiedLaneBTx<'_>) -> Result<(), ServerError> + Send),
    ) -> Result<(), ServerError> {
        let mut client = self.inner.connect()?;
        let mut tx = begin_lane_b_tx(&mut client, session)?;
        op(&mut tx)?;
        tx.commit()?;
        Ok(())
    }

    fn run_lane_b_auth_tx_dyn(
        &self,
        op: &mut (dyn FnMut(&mut Transaction<'_>) -> Result<(), ServerError> + Send),
    ) -> Result<(), ServerError> {
        let mut client = self.inner.connect()?;
        let mut tx = client.transaction().map_err(|e| map_lane_b_pg_error(&e))?;
        op(&mut tx)?;
        tx.commit().map_err(|e| map_lane_b_pg_error(&e))?;
        Ok(())
    }
}

/// Read-only PostgreSQL connector for `atago_owner_reader` (Owner reports, E-249).
#[derive(Debug, Clone)]
pub struct PostgresOwnerReportConnector {
    inner: PostgresApiConnector,
}

impl PostgresOwnerReportConnector {
    /// Validates database TLS settings and reads the optional password file once at startup.
    pub fn from_config(config: ServerDbConfig) -> Result<Self, StartupConfigError> {
        Ok(Self {
            inner: PostgresApiConnector::from_config(config)?,
        })
    }
}

impl OwnerReportConnector for PostgresOwnerReportConnector {
    fn run_owner_read(
        &self,
        session: &LaneBSession,
        op: &mut (dyn FnMut(&mut VerifiedOwnerReadTx<'_>) -> Result<(), ServerError> + Send),
    ) -> Result<(), ServerError> {
        let mut client = self.inner.connect()?;
        let mut tx = begin_owner_read_tx(&mut client, session)?;
        op(&mut tx)?;
        tx.commit()
    }
}

/// Binds a `TcpListener` and prepares TLS state if `ServerTlsMode::Tls` is selected.
pub async fn bind_jalur_a_listener(
    addr: SocketAddr,
    tls_mode: &ServerTlsMode,
) -> Result<(TcpListener, Option<Arc<SslAcceptor>>), StartupConfigError> {
    bind_jalur_a_listener_with_mtls(addr, tls_mode, None).await
}

/// Binds a `TcpListener` with optional mTLS client certificate + CRL verification.
pub async fn bind_jalur_a_listener_with_mtls(
    addr: SocketAddr,
    tls_mode: &ServerTlsMode,
    client_mtls: Option<&ServerClientMtlsConfig>,
) -> Result<(TcpListener, Option<Arc<SslAcceptor>>), StartupConfigError> {
    let acceptor = match tls_mode {
        ServerTlsMode::Tls {
            cert_path,
            key_path,
        } => Some(Arc::new(build_ssl_acceptor_with_mtls(
            cert_path,
            key_path,
            client_mtls,
        )?)),
        ServerTlsMode::InsecureLoopbackHttp => {
            if client_mtls.is_some() {
                return Err(StartupConfigError::ClientMtlsRequiresServerTls);
            }
            None
        }
    };
    let listener = TcpListener::bind(addr)
        .await
        .map_err(|e| StartupConfigError::BindFailed {
            addr,
            io_kind: e.kind(),
        })?;
    Ok((listener, acceptor))
}

/// Serves the Jalur A `Router` over an already-bound listener until `shutdown` resolves.
pub async fn serve_on_listener<F>(
    listener: TcpListener,
    acceptor: Option<Arc<SslAcceptor>>,
    app: Router,
    shutdown: F,
) -> Result<(), StartupConfigError>
where
    F: std::future::Future<Output = ()> + Send,
{
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            _ = &mut shutdown => return Ok(()),
            accepted = listener.accept() => {
                let Ok((stream, peer)) = accepted else {
                    continue;
                };
                let app_clone = app.clone();
                let acceptor_clone = acceptor.clone();
                tokio::spawn(async move {
                    serve_single_connection(stream, peer, acceptor_clone, app_clone).await;
                });
            }
        }
    }
}

async fn serve_single_connection(
    stream: TcpStream,
    peer: SocketAddr,
    acceptor: Option<Arc<SslAcceptor>>,
    app: Router,
) {
    let service = hyper::service::service_fn(move |mut req: Request<Incoming>| {
        req.extensions_mut().insert(PeerSocketAddr(peer));
        let mut svc = app.clone();
        async move { svc.call(req).await }
    });
    match acceptor {
        Some(acc) => {
            let Ok(tls_stream) = accept_tls_stream(stream, &acc, TLS_HANDSHAKE_TIMEOUT).await
            else {
                return;
            };
            let io = TokioIo::new(tls_stream);
            let _ = AutoConnBuilder::new(TokioExecutor::new())
                .serve_connection(io, service)
                .await;
        }
        None => {
            let io = TokioIo::new(stream);
            let _ = AutoConnBuilder::new(TokioExecutor::new())
                .serve_connection(io, service)
                .await;
        }
    }
}

/// Error returned when an incoming TLS handshake fails or exceeds `TLS_HANDSHAKE_TIMEOUT`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsAcceptError {
    HandshakeFailed,
    HandshakeTimedOut,
}

impl fmt::Display for TlsAcceptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HandshakeFailed => write!(f, "Jabat tangan TLS klien gagal."),
            Self::HandshakeTimedOut => write!(f, "Batas waktu jabat tangan TLS klien habis."),
        }
    }
}

impl std::error::Error for TlsAcceptError {}

/// Performs an OpenSSL server TLS handshake bounded by `timeout`.
pub async fn accept_tls_stream(
    stream: TcpStream,
    acceptor: &SslAcceptor,
    timeout: Duration,
) -> Result<SslStream<TcpStream>, TlsAcceptError> {
    let ssl = Ssl::new(acceptor.context()).map_err(|_| TlsAcceptError::HandshakeFailed)?;
    let mut tls_stream =
        SslStream::new(ssl, stream).map_err(|_| TlsAcceptError::HandshakeFailed)?;
    match tokio::time::timeout(timeout, Pin::new(&mut tls_stream).accept()).await {
        Ok(Ok(())) => Ok(tls_stream),
        Ok(Err(_)) => Err(TlsAcceptError::HandshakeFailed),
        Err(_) => Err(TlsAcceptError::HandshakeTimedOut),
    }
}
