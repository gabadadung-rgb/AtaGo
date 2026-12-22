//! CLI parsing and runtime wiring for the `atago-server` binary (ADR-0113).

use std::fmt;
use std::io::Write;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use crate::cli_roster::{
    attach_roster_signer, finish_roster_kms, take_roster_flag, RosterKmsCliConfig, RosterKmsRaw,
    FLAG_ROSTER_KMS_PREFIX,
};
use crate::enrollment_db::PgEnrollmentStore;
use crate::genesis_db::PgGenesisStore;
use crate::genesis_gate::{parse_pow_target_bits, PowMacKeyRing, TrustedProxies};
use crate::genesis_http::{now_secs, PowOnlyRegistrationGate};
use crate::http_transport::{build_jalur_a_router, ServerAppState};
use crate::lane_b_session::AuthDbConnector;
use crate::owner_keys::{EmptyOwnerPubResolver, FileOwnerPubMap, OwnerPubResolver};
use crate::owner_report_session::OwnerReportConnector;
use crate::tls_server::{
    bind_jalur_a_listener_with_mtls, serve_on_listener, validate_server_client_mtls,
    validate_server_tls_mode, DbSslMode, PostgresApiConnector, PostgresAuthConnector,
    PostgresOwnerReportConnector, ServerClientMtlsConfig, ServerDbConfig, ServerTlsMode,
    StartupConfigError, DEFAULT_BIND_HOST, DEFAULT_BIND_PORT, DEFAULT_DB_PORT,
};
use crate::vt_signer::{
    load_openbao_vt_config, parse_vt_mtls_crl_params, validate_vt_mtls_crl_params,
    validate_webauthn_origin, OpenBaoVirtualTerminalSigner, VirtualTerminalSigner, VtMtlsCrlParams,
    VtTlsPaths,
};

/// Exit code when `--help` is printed or server shuts down cleanly.
pub const EXIT_OK: u8 = 0;
/// Exit code on runtime server error.
pub const EXIT_RUNTIME_ERROR: u8 = 1;
/// Exit code on invalid CLI arguments or fail-closed startup configuration error.
pub const EXIT_CONFIG_OR_USAGE: u8 = 2;

const MIN_TCP_PORT: u16 = 1;

const FLAG_HELP_LONG: &str = "--help";
const FLAG_HELP_SHORT: &str = "-h";
const FLAG_BIND_HOST: &str = "--bind-host";
const FLAG_BIND_PORT: &str = "--bind-port";
const FLAG_TLS_CERT: &str = "--tls-cert";
const FLAG_TLS_KEY: &str = "--tls-key";
const FLAG_TLS_CLIENT_CA: &str = "--tls-client-ca";
const FLAG_TLS_CLIENT_CRL: &str = "--tls-client-crl";
const FLAG_ALLOW_INSECURE_LOOPBACK: &str = "--allow-insecure-loopback-http";
const FLAG_DB_HOST: &str = "--db-host";
const FLAG_DB_PORT: &str = "--db-port";
const FLAG_DB_NAME: &str = "--db-name";
const FLAG_DB_USER: &str = "--db-user";
const FLAG_DB_PASSWORD_FILE: &str = "--db-password-file";
const FLAG_DB_SSL_MODE: &str = "--db-ssl-mode";
const FLAG_DB_SSL_ROOT_CERT: &str = "--db-ssl-root-cert";
const FLAG_AUTH_DB_USER: &str = "--auth-db-user";
const FLAG_AUTH_DB_PASSWORD_FILE: &str = "--auth-db-password-file";
const FLAG_OWNER_DB_USER: &str = "--owner-db-user";
const FLAG_OWNER_DB_PASSWORD_FILE: &str = "--owner-db-password-file";
const FLAG_OWNER_KEYS: &str = "--owner-keys";
const FLAG_VT_KMS_URL: &str = "--vt-kms-url";
const FLAG_VT_KMS_TOKEN_FILE: &str = "--vt-kms-token-file";
const FLAG_VT_KMS_CA_CERT: &str = "--vt-kms-ca-cert";
const FLAG_VT_KMS_CRL: &str = "--vt-kms-crl";
const FLAG_VT_KMS_CLIENT_CERT: &str = "--vt-kms-client-cert";
const FLAG_VT_KMS_CLIENT_KEY: &str = "--vt-kms-client-key";
const FLAG_VT_KMS_MOUNT: &str = "--vt-kms-mount";
const FLAG_VT_KMS_DEV_ED_PREFIX: &str = "--vt-kms-device-ed25519-prefix";
const FLAG_VT_KMS_DEV_MLDSA_PREFIX: &str = "--vt-kms-device-mldsa65-prefix";
const FLAG_VT_KMS_ACTOR_ED_PREFIX: &str = "--vt-kms-actor-ed25519-prefix";
const FLAG_VT_WEBAUTHN_ORIGIN: &str = "--vt-webauthn-origin";

const USAGE_TEXT: &str =
    "Pemakaian: atago-server --db-host <HOST> --db-name <DBNAME> --db-user <USER> [OPSI]

Opsi wajib:
  --db-host <HOST>                   Host atau direktori soket Unix PostgreSQL
  --db-name <DBNAME>                 Nama database PostgreSQL
  --db-user <USER>                   Peran database API (misal atago_api_user)

Opsi server & TLS:
  --bind-host <HOST>                 Alamat bind server (bawaan: 127.0.0.1)
  --bind-port <PORT>                 Port bind server (bawaan: 8443)
  --tls-cert <PATH>                  Berkas rantai sertifikat TLS PEM
  --tls-key <PATH>                   Berkas kunci privat TLS PEM
  --tls-client-ca <PATH>             Berkas CA PEM opsional untuk verifikasi mTLS klien
  --tls-client-crl <PATH>            Berkas CRL PEM opsional untuk pencabutan sertifikat klien
  --allow-insecure-loopback-http     Izinkan HTTP polos khusus alamat loopback

Opsi database:
  --db-port <PORT>                   Port PostgreSQL (bawaan: 5432)
  --db-password-file <PATH>          Berkas satu baris kata sandi database
  --db-ssl-mode <MODE>               TLS database: disable (bawaan) atau verify-full
  --db-ssl-root-cert <PATH>          Berkas CA root untuk verify-full

Opsi Jalur B (opsional, wajib TLS 1.3):
  --auth-db-user <USER>              Peran database Jalur B (misal atago_auth_user)
  --auth-db-password-file <PATH>     Berkas satu baris kata sandi peran auth
  --owner-db-user <USER>             Peran database laporan owner (misal atago_owner_reader)
  --owner-db-password-file <PATH>    Berkas satu baris kata sandi peran owner
  --owner-keys <PATH>                Berkas peta kunci publik Ed25519 pemilik tenant
  --vt-kms-url <URL>                 Alamat OpenBao Transit KMS untuk WEB_VIRTUAL_TERMINAL
  --vt-kms-token-file <PATH>         Berkas satu baris token KMS VT
  --vt-kms-ca-cert <PATH>            Berkas CA root untuk --vt-kms-url https://
  --vt-kms-crl <PATH>                Berkas CRL PEM opsional untuk koneksi OpenBao VT
  --vt-kms-client-cert <PATH>        Berkas sertifikat klien mTLS PEM untuk OpenBao VT
  --vt-kms-client-key <PATH>         Berkas kunci privat klien mTLS PEM untuk OpenBao VT
  --vt-kms-mount <NAME>              Nama mount Transit KMS VT (bawaan: transit)
  --vt-kms-device-ed25519-prefix <P> Awalan key ID Ed25519 perangkat VT
  --vt-kms-device-mldsa65-prefix <P> Awalan key ID ML-DSA-65 perangkat VT
  --vt-kms-actor-ed25519-prefix <P>  Awalan key ID Ed25519 aktor VT
  --vt-webauthn-origin <ORIGIN>      Origin WebAuthn sah untuk assertion FIDO2 VT

Opsi penandatangan roster toko (opsional, wajib TLS; kunci KMS terpisah dari VT):
  --roster-kms-url <URL>             Alamat OpenBao Transit KMS untuk daftar perangkat toko
  --roster-kms-token-file <PATH>     Berkas satu baris token KMS roster
  --roster-kms-ca-cert <PATH>        Berkas CA root untuk --roster-kms-url https://
  --roster-kms-crl <PATH>            Berkas CRL PEM opsional untuk koneksi OpenBao roster
  --roster-kms-client-cert <PATH>    Berkas sertifikat klien mTLS PEM untuk OpenBao roster
  --roster-kms-client-key <PATH>     Berkas kunci privat klien mTLS PEM untuk OpenBao roster
  --roster-kms-mount <NAMA>          Nama mount Transit KMS roster (bawaan: transit)
  --roster-kms-key <NAMA>            Nama kunci Transit roster (bawaan: atago-store-roster-ed25519)

Opsi umum:
  -h, --help                         Tampilkan bantuan ini
";

/// Parsed and validated CLI arguments for `atago-server`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VtKmsCliConfig {
    pub url: String,
    pub token_file: PathBuf,
    pub ca_cert: Option<PathBuf>,
    pub mtls_crl: VtMtlsCrlParams,
    pub mount: Option<String>,
    pub device_ed25519_prefix: Option<String>,
    pub device_mldsa65_prefix: Option<String>,
    pub actor_ed25519_prefix: Option<String>,
    pub webauthn_origin: String,
}

const ENV_GENESIS_POW_TARGET_BITS: &str = "ATAGO_GENESIS_POW_TARGET_BITS";
const ENV_TRUSTED_PROXIES: &str = "ATAGO_TRUSTED_PROXIES";
const ENV_GENESIS_POW_KEY_FILE: &str = "ATAGO_GENESIS_POW_KEY_FILE";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerCliArgs {
    pub bind_addr: SocketAddr,
    pub tls_mode: ServerTlsMode,
    pub client_mtls: Option<ServerClientMtlsConfig>,
    pub db: ServerDbConfig,
    pub auth_db: Option<ServerDbConfig>,
    pub owner_report_db: Option<ServerDbConfig>,
    pub owner_keys_path: Option<PathBuf>,
    pub vt_kms: Option<VtKmsCliConfig>,
    pub roster_kms: Option<RosterKmsCliConfig>,
    pub genesis_pow_target_bits: u8,
    pub trusted_proxies: TrustedProxies,
    pub genesis_pow_key_file: Option<PathBuf>,
}

/// Parses genesis anti-abuse environment variables (`ATAGO_GENESIS_POW_TARGET_BITS`,
/// `ATAGO_TRUSTED_PROXIES`, and `ATAGO_GENESIS_POW_KEY_FILE` path only).
pub fn parse_genesis_env_with<F>(
    get_env: F,
) -> Result<(u8, TrustedProxies, Option<PathBuf>), StartupConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    let raw_bits = get_env(ENV_GENESIS_POW_TARGET_BITS);
    let target_bits = parse_pow_target_bits(raw_bits.as_deref()).map_err(|_| {
        StartupConfigError::GenesisConfigInvalid {
            message: format!("{ENV_GENESIS_POW_TARGET_BITS} harus berupa angka 12..=26"),
        }
    })?;
    let trusted_proxies = match get_env(ENV_TRUSTED_PROXIES) {
        Some(csv) if !csv.trim().is_empty() => TrustedProxies::parse_csv(&csv).map_err(|_| {
            StartupConfigError::GenesisConfigInvalid {
                message: format!("{ENV_TRUSTED_PROXIES} bukan daftar IP/CIDR valid"),
            }
        })?,
        _ => TrustedProxies::empty(),
    };
    let key_file = match get_env(ENV_GENESIS_POW_KEY_FILE) {
        Some(path) if !path.trim().is_empty() => Some(PathBuf::from(path.trim())),
        _ => None,
    };
    Ok((target_bits, trusted_proxies, key_file))
}

/// Outcome of CLI argument parsing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerCliOutcome {
    Help,
    Run(Box<ServerCliArgs>),
}

/// CLI parsing errors with neutral Indonesian messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerCliParseError {
    DuplicateFlag { flag: &'static str },
    MissingRequiredFlag { flag: &'static str },
    MissingValue { flag: &'static str },
    EmptyValue { flag: &'static str },
    InvalidPort { flag: &'static str, raw: String },
    UnknownFlag { flag: String },
    UnexpectedPositional { value: String },
    Startup(StartupConfigError),
    RosterKmsConfigInvalid { message: String },
}

impl fmt::Display for ServerCliParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DuplicateFlag { flag } => {
                write!(
                    f,
                    "Opsi '{flag}' diberikan lebih dari satu kali. Proses belum dimulai."
                )
            }
            Self::MissingRequiredFlag { flag } => {
                write!(
                    f,
                    "Opsi wajib '{flag}' belum diberikan. Proses belum dimulai."
                )
            }
            Self::MissingValue { flag } => {
                write!(f, "Opsi '{flag}' memerlukan nilai. Proses belum dimulai.")
            }
            Self::EmptyValue { flag } => {
                write!(
                    f,
                    "Nilai untuk opsi '{flag}' tidak boleh kosong. Proses belum dimulai."
                )
            }
            Self::InvalidPort { flag, raw } => {
                write!(f, "Nomor port '{raw}' pada '{flag}' tidak valid (1..65535). Proses belum dimulai.")
            }
            Self::UnknownFlag { flag } => {
                write!(
                    f,
                    "Opsi '{flag}' tidak dikenali. Gunakan --help untuk bantuan."
                )
            }
            Self::UnexpectedPositional { value } => {
                write!(
                    f,
                    "Argumen posisional '{value}' tidak didukung. Proses belum dimulai."
                )
            }
            Self::Startup(err) => write!(f, "{err}"),
            Self::RosterKmsConfigInvalid { message } => write!(
                f,
                "Konfigurasi KMS roster toko tidak valid: {message}. Proses belum dimulai."
            ),
        }
    }
}

impl std::error::Error for ServerCliParseError {}

#[derive(Default)]
struct RawServerCliBuilder {
    bind_host: Option<String>,
    bind_port: Option<u16>,
    tls_cert: Option<PathBuf>,
    tls_key: Option<PathBuf>,
    tls_client_ca: Option<PathBuf>,
    tls_client_crl: Option<PathBuf>,
    allow_insecure_loopback: bool,
    db_host: Option<String>,
    db_port: Option<u16>,
    db_name: Option<String>,
    db_user: Option<String>,
    db_password_file: Option<PathBuf>,
    db_ssl_mode: Option<DbSslMode>,
    db_ssl_root_cert: Option<PathBuf>,
    auth_db_user: Option<String>,
    auth_db_password_file: Option<PathBuf>,
    owner_db_user: Option<String>,
    owner_db_password_file: Option<PathBuf>,
    owner_keys: Option<PathBuf>,
    vt_kms_url: Option<String>,
    vt_kms_token_file: Option<PathBuf>,
    vt_kms_ca_cert: Option<PathBuf>,
    vt_kms_crl: Option<PathBuf>,
    vt_kms_client_cert: Option<PathBuf>,
    vt_kms_client_key: Option<PathBuf>,
    vt_kms_mount: Option<String>,
    vt_kms_dev_ed_prefix: Option<String>,
    vt_kms_dev_mldsa_prefix: Option<String>,
    vt_kms_actor_ed_prefix: Option<String>,
    vt_webauthn_origin: Option<String>,
    roster: RosterKmsRaw,
}

pub(crate) fn set_unique_string(
    slot: &mut Option<String>,
    flag: &'static str,
    val: String,
) -> Result<(), ServerCliParseError> {
    if slot.is_some() {
        return Err(ServerCliParseError::DuplicateFlag { flag });
    }
    if val.is_empty() {
        return Err(ServerCliParseError::EmptyValue { flag });
    }
    *slot = Some(val);
    Ok(())
}

pub(crate) fn set_unique_path(
    slot: &mut Option<PathBuf>,
    flag: &'static str,
    val: String,
) -> Result<(), ServerCliParseError> {
    if slot.is_some() {
        return Err(ServerCliParseError::DuplicateFlag { flag });
    }
    if val.is_empty() {
        return Err(ServerCliParseError::EmptyValue { flag });
    }
    *slot = Some(PathBuf::from(val));
    Ok(())
}

fn set_unique_port(
    slot: &mut Option<u16>,
    flag: &'static str,
    val: String,
) -> Result<(), ServerCliParseError> {
    if slot.is_some() {
        return Err(ServerCliParseError::DuplicateFlag { flag });
    }
    let port: u16 = val.parse().map_err(|_| ServerCliParseError::InvalidPort {
        flag,
        raw: val.clone(),
    })?;
    if port < MIN_TCP_PORT {
        return Err(ServerCliParseError::InvalidPort { flag, raw: val });
    }
    *slot = Some(port);
    Ok(())
}

pub(crate) fn next_arg_value<I>(
    iter: &mut I,
    flag: &'static str,
) -> Result<String, ServerCliParseError>
where
    I: Iterator<Item = String>,
{
    iter.next()
        .ok_or(ServerCliParseError::MissingValue { flag })
}

/// Parses command-line arguments without the binary name (`argv[1..]`).
pub fn parse_server_args<I>(args: I) -> Result<ServerCliOutcome, ServerCliParseError>
where
    I: IntoIterator<Item = String>,
{
    let mut builder = RawServerCliBuilder::default();
    let mut iter = args.into_iter();
    while let Some(token) = iter.next() {
        match token.as_str() {
            FLAG_HELP_LONG | FLAG_HELP_SHORT => return Ok(ServerCliOutcome::Help),
            FLAG_ALLOW_INSECURE_LOOPBACK => {
                if builder.allow_insecure_loopback {
                    return Err(ServerCliParseError::DuplicateFlag {
                        flag: FLAG_ALLOW_INSECURE_LOOPBACK,
                    });
                }
                builder.allow_insecure_loopback = true;
            }
            FLAG_BIND_HOST => {
                let v = next_arg_value(&mut iter, FLAG_BIND_HOST)?;
                set_unique_string(&mut builder.bind_host, FLAG_BIND_HOST, v)?;
            }
            FLAG_BIND_PORT => {
                let v = next_arg_value(&mut iter, FLAG_BIND_PORT)?;
                set_unique_port(&mut builder.bind_port, FLAG_BIND_PORT, v)?;
            }
            FLAG_TLS_CERT => {
                let v = next_arg_value(&mut iter, FLAG_TLS_CERT)?;
                set_unique_path(&mut builder.tls_cert, FLAG_TLS_CERT, v)?;
            }
            FLAG_TLS_KEY => {
                let v = next_arg_value(&mut iter, FLAG_TLS_KEY)?;
                set_unique_path(&mut builder.tls_key, FLAG_TLS_KEY, v)?;
            }
            FLAG_TLS_CLIENT_CA => {
                let v = next_arg_value(&mut iter, FLAG_TLS_CLIENT_CA)?;
                set_unique_path(&mut builder.tls_client_ca, FLAG_TLS_CLIENT_CA, v)?;
            }
            FLAG_TLS_CLIENT_CRL => {
                let v = next_arg_value(&mut iter, FLAG_TLS_CLIENT_CRL)?;
                set_unique_path(&mut builder.tls_client_crl, FLAG_TLS_CLIENT_CRL, v)?;
            }
            FLAG_DB_HOST => {
                let v = next_arg_value(&mut iter, FLAG_DB_HOST)?;
                set_unique_string(&mut builder.db_host, FLAG_DB_HOST, v)?;
            }
            FLAG_DB_PORT => {
                let v = next_arg_value(&mut iter, FLAG_DB_PORT)?;
                set_unique_port(&mut builder.db_port, FLAG_DB_PORT, v)?;
            }
            FLAG_DB_NAME => {
                let v = next_arg_value(&mut iter, FLAG_DB_NAME)?;
                set_unique_string(&mut builder.db_name, FLAG_DB_NAME, v)?;
            }
            FLAG_DB_USER => {
                let v = next_arg_value(&mut iter, FLAG_DB_USER)?;
                set_unique_string(&mut builder.db_user, FLAG_DB_USER, v)?;
            }
            FLAG_DB_PASSWORD_FILE => {
                let v = next_arg_value(&mut iter, FLAG_DB_PASSWORD_FILE)?;
                set_unique_path(&mut builder.db_password_file, FLAG_DB_PASSWORD_FILE, v)?;
            }
            FLAG_DB_SSL_MODE => {
                if builder.db_ssl_mode.is_some() {
                    return Err(ServerCliParseError::DuplicateFlag {
                        flag: FLAG_DB_SSL_MODE,
                    });
                }
                let v = next_arg_value(&mut iter, FLAG_DB_SSL_MODE)?;
                let mode = DbSslMode::parse(&v).map_err(ServerCliParseError::Startup)?;
                builder.db_ssl_mode = Some(mode);
            }
            FLAG_DB_SSL_ROOT_CERT => {
                let v = next_arg_value(&mut iter, FLAG_DB_SSL_ROOT_CERT)?;
                set_unique_path(&mut builder.db_ssl_root_cert, FLAG_DB_SSL_ROOT_CERT, v)?;
            }
            FLAG_AUTH_DB_USER => {
                let v = next_arg_value(&mut iter, FLAG_AUTH_DB_USER)?;
                set_unique_string(&mut builder.auth_db_user, FLAG_AUTH_DB_USER, v)?;
            }
            FLAG_AUTH_DB_PASSWORD_FILE => {
                let v = next_arg_value(&mut iter, FLAG_AUTH_DB_PASSWORD_FILE)?;
                set_unique_path(
                    &mut builder.auth_db_password_file,
                    FLAG_AUTH_DB_PASSWORD_FILE,
                    v,
                )?;
            }
            FLAG_OWNER_DB_USER => {
                let v = next_arg_value(&mut iter, FLAG_OWNER_DB_USER)?;
                set_unique_string(&mut builder.owner_db_user, FLAG_OWNER_DB_USER, v)?;
            }
            FLAG_OWNER_DB_PASSWORD_FILE => {
                let v = next_arg_value(&mut iter, FLAG_OWNER_DB_PASSWORD_FILE)?;
                set_unique_path(
                    &mut builder.owner_db_password_file,
                    FLAG_OWNER_DB_PASSWORD_FILE,
                    v,
                )?;
            }
            FLAG_OWNER_KEYS => {
                let v = next_arg_value(&mut iter, FLAG_OWNER_KEYS)?;
                set_unique_path(&mut builder.owner_keys, FLAG_OWNER_KEYS, v)?;
            }
            FLAG_VT_KMS_URL => {
                let v = next_arg_value(&mut iter, FLAG_VT_KMS_URL)?;
                set_unique_string(&mut builder.vt_kms_url, FLAG_VT_KMS_URL, v)?;
            }
            FLAG_VT_KMS_TOKEN_FILE => {
                let v = next_arg_value(&mut iter, FLAG_VT_KMS_TOKEN_FILE)?;
                set_unique_path(&mut builder.vt_kms_token_file, FLAG_VT_KMS_TOKEN_FILE, v)?;
            }
            FLAG_VT_KMS_CA_CERT => {
                let v = next_arg_value(&mut iter, FLAG_VT_KMS_CA_CERT)?;
                set_unique_path(&mut builder.vt_kms_ca_cert, FLAG_VT_KMS_CA_CERT, v)?;
            }
            FLAG_VT_KMS_CRL => {
                let v = next_arg_value(&mut iter, FLAG_VT_KMS_CRL)?;
                set_unique_path(&mut builder.vt_kms_crl, FLAG_VT_KMS_CRL, v)?;
            }
            FLAG_VT_KMS_CLIENT_CERT => {
                let v = next_arg_value(&mut iter, FLAG_VT_KMS_CLIENT_CERT)?;
                set_unique_path(&mut builder.vt_kms_client_cert, FLAG_VT_KMS_CLIENT_CERT, v)?;
            }
            FLAG_VT_KMS_CLIENT_KEY => {
                let v = next_arg_value(&mut iter, FLAG_VT_KMS_CLIENT_KEY)?;
                set_unique_path(&mut builder.vt_kms_client_key, FLAG_VT_KMS_CLIENT_KEY, v)?;
            }
            FLAG_VT_KMS_MOUNT => {
                let v = next_arg_value(&mut iter, FLAG_VT_KMS_MOUNT)?;
                set_unique_string(&mut builder.vt_kms_mount, FLAG_VT_KMS_MOUNT, v)?;
            }
            FLAG_VT_KMS_DEV_ED_PREFIX => {
                let v = next_arg_value(&mut iter, FLAG_VT_KMS_DEV_ED_PREFIX)?;
                set_unique_string(
                    &mut builder.vt_kms_dev_ed_prefix,
                    FLAG_VT_KMS_DEV_ED_PREFIX,
                    v,
                )?;
            }
            FLAG_VT_KMS_DEV_MLDSA_PREFIX => {
                let v = next_arg_value(&mut iter, FLAG_VT_KMS_DEV_MLDSA_PREFIX)?;
                set_unique_string(
                    &mut builder.vt_kms_dev_mldsa_prefix,
                    FLAG_VT_KMS_DEV_MLDSA_PREFIX,
                    v,
                )?;
            }
            FLAG_VT_KMS_ACTOR_ED_PREFIX => {
                let v = next_arg_value(&mut iter, FLAG_VT_KMS_ACTOR_ED_PREFIX)?;
                set_unique_string(
                    &mut builder.vt_kms_actor_ed_prefix,
                    FLAG_VT_KMS_ACTOR_ED_PREFIX,
                    v,
                )?;
            }
            FLAG_VT_WEBAUTHN_ORIGIN => {
                let v = next_arg_value(&mut iter, FLAG_VT_WEBAUTHN_ORIGIN)?;
                set_unique_string(&mut builder.vt_webauthn_origin, FLAG_VT_WEBAUTHN_ORIGIN, v)?;
            }
            other if other.starts_with(FLAG_ROSTER_KMS_PREFIX) => {
                take_roster_flag(&mut builder.roster, other, &mut iter)?;
            }
            other if other.starts_with('-') => {
                return Err(ServerCliParseError::UnknownFlag {
                    flag: other.to_owned(),
                });
            }
            other => {
                return Err(ServerCliParseError::UnexpectedPositional {
                    value: other.to_owned(),
                });
            }
        }
    }
    finish_server_args(builder)
}

fn resolve_optional_role_db(
    base: &ServerDbConfig,
    user: Option<String>,
    password_file: Option<PathBuf>,
    missing_user_err: StartupConfigError,
) -> Result<Option<ServerDbConfig>, ServerCliParseError> {
    if password_file.is_some() && user.is_none() {
        return Err(ServerCliParseError::Startup(missing_user_err));
    }
    match user {
        Some(role_user) => {
            let cfg = ServerDbConfig {
                host: base.host.clone(),
                port: base.port,
                dbname: base.dbname.clone(),
                user: role_user,
                password_file,
                ssl_mode: base.ssl_mode,
                ssl_root_cert: base.ssl_root_cert.clone(),
            };
            crate::tls_server::validate_server_db_config(&cfg)
                .map_err(ServerCliParseError::Startup)?;
            Ok(Some(cfg))
        }
        None => Ok(None),
    }
}

fn finish_server_args(b: RawServerCliBuilder) -> Result<ServerCliOutcome, ServerCliParseError> {
    let db_host = b
        .db_host
        .ok_or(ServerCliParseError::MissingRequiredFlag { flag: FLAG_DB_HOST })?;
    let dbname = b
        .db_name
        .ok_or(ServerCliParseError::MissingRequiredFlag { flag: FLAG_DB_NAME })?;
    let user = b
        .db_user
        .ok_or(ServerCliParseError::MissingRequiredFlag { flag: FLAG_DB_USER })?;
    let bind_host = b.bind_host.unwrap_or_else(|| DEFAULT_BIND_HOST.to_owned());
    let bind_port = b.bind_port.unwrap_or(DEFAULT_BIND_PORT);
    let (bind_addr, tls_mode) = validate_server_tls_mode(
        &bind_host,
        bind_port,
        b.tls_cert,
        b.tls_key,
        b.allow_insecure_loopback,
    )
    .map_err(ServerCliParseError::Startup)?;
    let client_mtls = validate_server_client_mtls(&tls_mode, b.tls_client_ca, b.tls_client_crl)
        .map_err(ServerCliParseError::Startup)?;
    let db = ServerDbConfig {
        host: db_host,
        port: b.db_port.unwrap_or(DEFAULT_DB_PORT),
        dbname,
        user,
        password_file: b.db_password_file,
        ssl_mode: b.db_ssl_mode.unwrap_or_default(),
        ssl_root_cert: b.db_ssl_root_cert,
    };
    crate::tls_server::validate_server_db_config(&db).map_err(ServerCliParseError::Startup)?;
    let any_vt_flag = b.vt_kms_url.is_some()
        || b.vt_kms_token_file.is_some()
        || b.vt_kms_ca_cert.is_some()
        || b.vt_kms_crl.is_some()
        || b.vt_kms_client_cert.is_some()
        || b.vt_kms_client_key.is_some()
        || b.vt_kms_mount.is_some()
        || b.vt_kms_dev_ed_prefix.is_some()
        || b.vt_kms_dev_mldsa_prefix.is_some()
        || b.vt_kms_actor_ed_prefix.is_some()
        || b.vt_webauthn_origin.is_some();
    let any_owner_db_flag = b.owner_db_user.is_some() || b.owner_db_password_file.is_some();
    if matches!(tls_mode, ServerTlsMode::InsecureLoopbackHttp)
        && (b.auth_db_user.is_some() || any_owner_db_flag || b.owner_keys.is_some() || any_vt_flag)
    {
        return Err(ServerCliParseError::Startup(
            StartupConfigError::TlsRequiredForLaneB,
        ));
    }
    let auth_db = resolve_optional_role_db(
        &db,
        b.auth_db_user,
        b.auth_db_password_file,
        StartupConfigError::AuthDbPasswordWithoutUser,
    )?;
    let owner_report_db = resolve_optional_role_db(
        &db,
        b.owner_db_user,
        b.owner_db_password_file,
        StartupConfigError::OwnerDbPasswordWithoutUser,
    )?;
    let vt_kms = if any_vt_flag {
        let url = b
            .vt_kms_url
            .ok_or(ServerCliParseError::MissingRequiredFlag {
                flag: FLAG_VT_KMS_URL,
            })?;
        let token_file = b
            .vt_kms_token_file
            .ok_or(ServerCliParseError::MissingRequiredFlag {
                flag: FLAG_VT_KMS_TOKEN_FILE,
            })?;
        let origin_raw = b
            .vt_webauthn_origin
            .ok_or(ServerCliParseError::MissingRequiredFlag {
                flag: FLAG_VT_WEBAUTHN_ORIGIN,
            })?;
        let webauthn_origin = validate_webauthn_origin(&origin_raw).map_err(|e| {
            ServerCliParseError::Startup(StartupConfigError::VtKmsConfigInvalid {
                message: e.to_string(),
            })
        })?;
        let loaded_vt = load_openbao_vt_config(
            &url,
            b.vt_kms_mount.as_deref(),
            b.vt_kms_dev_ed_prefix.as_deref(),
            b.vt_kms_dev_mldsa_prefix.as_deref(),
            b.vt_kms_actor_ed_prefix.as_deref(),
            &token_file,
            b.vt_kms_ca_cert.as_deref(),
        )
        .map_err(|e| {
            ServerCliParseError::Startup(StartupConfigError::VtKmsConfigInvalid {
                message: e.to_string(),
            })
        })?;
        let vt_mtls_crl = parse_vt_mtls_crl_params(
            b.vt_kms_crl.as_deref(),
            b.vt_kms_client_cert.as_deref(),
            b.vt_kms_client_key.as_deref(),
        )
        .map_err(|e| {
            ServerCliParseError::Startup(StartupConfigError::VtKmsConfigInvalid {
                message: e.to_string(),
            })
        })?;
        validate_vt_mtls_crl_params(loaded_vt.endpoint.scheme, &vt_mtls_crl).map_err(|e| {
            ServerCliParseError::Startup(StartupConfigError::VtKmsConfigInvalid {
                message: e.to_string(),
            })
        })?;
        Some(VtKmsCliConfig {
            url,
            token_file,
            ca_cert: b.vt_kms_ca_cert,
            mtls_crl: vt_mtls_crl,
            mount: b.vt_kms_mount,
            device_ed25519_prefix: b.vt_kms_dev_ed_prefix,
            device_mldsa65_prefix: b.vt_kms_dev_mldsa_prefix,
            actor_ed25519_prefix: b.vt_kms_actor_ed_prefix,
            webauthn_origin,
        })
    } else {
        None
    };
    let roster_kms = finish_roster_kms(
        b.roster,
        matches!(tls_mode, ServerTlsMode::InsecureLoopbackHttp),
    )?;
    let (genesis_pow_target_bits, trusted_proxies, genesis_pow_key_file) =
        parse_genesis_env_with(|key| std::env::var(key).ok())
            .map_err(ServerCliParseError::Startup)?;
    Ok(ServerCliOutcome::Run(Box::new(ServerCliArgs {
        bind_addr,
        tls_mode,
        client_mtls,
        db,
        auth_db,
        owner_report_db,
        owner_keys_path: b.owner_keys,
        vt_kms,
        roster_kms,
        genesis_pow_target_bits,
        trusted_proxies,
        genesis_pow_key_file,
    })))
}

/// Entrypoint runner testable with custom stdout/stderr sinks.
pub fn run_server_main<I, WOut, WErr>(args: I, stdout: &mut WOut, stderr: &mut WErr) -> u8
where
    I: IntoIterator<Item = String>,
    WOut: Write,
    WErr: Write,
{
    let parsed = match parse_server_args(args) {
        Ok(ServerCliOutcome::Help) => {
            let _ = write!(stdout, "{USAGE_TEXT}");
            return EXIT_OK;
        }
        Ok(ServerCliOutcome::Run(cfg)) => *cfg,
        Err(err) => {
            let _ = writeln!(stderr, "{err}");
            return EXIT_CONFIG_OR_USAGE;
        }
    };
    let app_state = match build_app_state_from_args(&parsed) {
        Ok(state) => state,
        Err(err) => {
            let _ = writeln!(stderr, "{err}");
            return EXIT_CONFIG_OR_USAGE;
        }
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(_) => {
            let _ = writeln!(stderr, "Runtime jaringan gagal diinisialisasi.");
            return EXIT_RUNTIME_ERROR;
        }
    };
    let outcome = runtime.block_on(async move {
        let (listener, acceptor) = bind_jalur_a_listener_with_mtls(
            parsed.bind_addr,
            &parsed.tls_mode,
            parsed.client_mtls.as_ref(),
        )
        .await?;
        let app = build_jalur_a_router(app_state);
        serve_on_listener(listener, acceptor, app, async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
    });
    match outcome {
        Ok(()) => EXIT_OK,
        Err(err) => {
            let _ = writeln!(stderr, "{err}");
            EXIT_CONFIG_OR_USAGE
        }
    }
}

fn build_pow_key_ring(
    key_file: Option<&std::path::Path>,
) -> Result<PowMacKeyRing, StartupConfigError> {
    let ts_secs = now_secs().map_err(|_| StartupConfigError::GenesisConfigInvalid {
        message: "waktu sistem tidak valid".to_owned(),
    })?;
    match key_file {
        Some(path) => PowMacKeyRing::from_key_file(path, ts_secs).map_err(|_| {
            StartupConfigError::GenesisConfigInvalid {
                message: format!(
                    "berkas kunci PoW '{}' gagal dimuat (wajib file 32 byte mode 0600)",
                    path.display()
                ),
            }
        }),
        None => {
            PowMacKeyRing::generate(ts_secs).map_err(|_| StartupConfigError::GenesisConfigInvalid {
                message: "gagal membuat kunci PoW acak".to_owned(),
            })
        }
    }
}

/// Builds the shared server state (connectors, owner keys, optional KMS signers).
pub fn build_app_state_from_args(
    parsed: &ServerCliArgs,
) -> Result<ServerAppState<PostgresApiConnector>, StartupConfigError> {
    let connector = Arc::new(PostgresApiConnector::from_config(parsed.db.clone())?);
    let pow_ring = Arc::new(Mutex::new(build_pow_key_ring(
        parsed.genesis_pow_key_file.as_deref(),
    )?));
    let genesis_gate = Arc::new(PowOnlyRegistrationGate::new(
        Arc::clone(&pow_ring),
        parsed.genesis_pow_target_bits,
    ));
    let mut state = ServerAppState::new(connector)
        .with_tls_enabled(matches!(parsed.tls_mode, ServerTlsMode::Tls { .. }))
        .with_pow_keys(pow_ring)
        .with_genesis_gate(genesis_gate)
        .with_trusted_proxies(Arc::new(parsed.trusted_proxies.clone()))
        .with_min_pow_target_bits(parsed.genesis_pow_target_bits);
    if let Some(auth_cfg) = parsed.auth_db.clone() {
        let auth_conn: Arc<dyn AuthDbConnector> =
            Arc::new(PostgresAuthConnector::from_config(auth_cfg)?);
        let genesis_store = Arc::new(PgGenesisStore::new(Arc::clone(&auth_conn)));
        let enrollment_store = Arc::new(PgEnrollmentStore::new(Arc::clone(&auth_conn)));
        state = state
            .with_auth_connector(auth_conn)
            .with_genesis_store(genesis_store)
            .with_enrollment_store(enrollment_store);
    }
    if let Some(owner_cfg) = parsed.owner_report_db.clone() {
        let owner_conn: Arc<dyn OwnerReportConnector> =
            Arc::new(PostgresOwnerReportConnector::from_config(owner_cfg)?);
        state = state.with_owner_report_connector(owner_conn);
    }
    let owner_keys: Arc<dyn OwnerPubResolver> = match parsed.owner_keys_path.as_deref() {
        Some(path) => {
            let loaded = FileOwnerPubMap::load_from_path(path).map_err(|e| {
                StartupConfigError::OwnerKeysLoadFailed {
                    path: path.display().to_string(),
                    io_kind: e.kind(),
                }
            })?;
            Arc::new(loaded)
        }
        None => Arc::new(EmptyOwnerPubResolver),
    };
    let state = state.with_owner_keys(owner_keys);
    let state = attach_roster_signer(state, parsed.roster_kms.as_ref())?;
    if let Some(vt_cfg) = parsed.vt_kms.as_ref() {
        let signer: Arc<dyn VirtualTerminalSigner> = Arc::new(
            OpenBaoVirtualTerminalSigner::from_paths_with_mtls(
                &vt_cfg.url,
                vt_cfg.mount.as_deref(),
                vt_cfg.device_ed25519_prefix.as_deref(),
                vt_cfg.device_mldsa65_prefix.as_deref(),
                vt_cfg.actor_ed25519_prefix.as_deref(),
                &vt_cfg.token_file,
                VtTlsPaths {
                    ca_cert: vt_cfg.ca_cert.as_deref(),
                    mtls_crl: &vt_cfg.mtls_crl,
                },
            )
            .map_err(|e| StartupConfigError::VtKmsConfigInvalid {
                message: e.to_string(),
            })?,
        );
        return Ok(state.with_vt_signer(signer, vt_cfg.webauthn_origin.clone()));
    }
    Ok(state)
}
