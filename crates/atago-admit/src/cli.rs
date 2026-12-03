//! CLI parsing and runtime wiring for the `atago-admit` worker binary (Step 6G-4, Step 6G-5a,
//! ADR-0097, ADR-0099, ADR-0100, ADR-0101, ADR-0102).

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use postgres::config::SslMode;
use postgres::{Client, NoTls};

use crate::aws_kms_seal_signer::{AwsCredentialPaths, AwsKmsSealSigner, AwsTlsPaths};
use crate::batch_ports::SystemClock;
use crate::constants::POLL_INTERVAL_MS;
use crate::error::WorkerError;
use crate::file_owner_keys::FileOwnerKeys;
use crate::gcp_kms_seal_signer::GcpKmsSealSigner;
use crate::openbao_seal_signer::OpenBaoSealSigner;
use crate::pending_alarm::PendingAlarmTracker;
use crate::process_batch::{process_batch, BatchDeps, BatchReport};
use crate::quarantine_release::{
    process_quarantine_dismiss_queue, process_quarantine_release_queue, QueueDismissReport,
    QueueReleaseReport,
};
use crate::reject_log::WriterRejectLog;
use crate::remote_kms_seal_signer::RemoteKmsSealSigner;
use crate::round_log::RoundLogger;
use crate::signer::SealSigner;
use crate::stuck_alarm::StuckAlarmTracker;
use crate::tenant_loop::{build_type_registry, LoopStopError, TenantLoopRunner};
use crate::test_seal_signer::open_configured_seal_signer;
use crate::tls_config::{
    build_postgres_verify_full_connector_with_mtls, check_db_host_for_mode, validate_db_tls_params,
    validate_mtls_crl_params, DbSslMode, DbTlsCliParams, MtlsCrlParams, TlsConfigError,
};
use crate::worker_config::{parse_worker_config, WorkerConfig};

pub use crate::cli_error::{BinaryError, CliParseError};

/// Default PostgreSQL TCP port when `--db-port` is omitted.
pub const DEFAULT_DB_PORT: u16 = 5432;
/// Minimum valid TCP port.
pub const MIN_DB_PORT: u16 = 1;
/// Process exit code when `--once` finishes cleanly or `--help` is printed.
pub const EXIT_OK: u8 = 0;
/// Process exit code on runtime error or tenant eviction.
pub const EXIT_RUNTIME_ERROR: u8 = 1;
/// Process exit code on CLI usage, configuration, key-loading, or startup refusal error.
pub const EXIT_CONFIG_OR_USAGE: u8 = 2;

const FLAG_HELP_LONG: &str = "--help";
const FLAG_HELP_SHORT: &str = "-h";
const FLAG_ONCE: &str = "--once";
const FLAG_CONFIG: &str = "--config";
const FLAG_OWNER_KEYS: &str = "--owner-keys";
const FLAG_OPENBAO_URL: &str = "--openbao-url";
const FLAG_OPENBAO_TOKEN_FILE: &str = "--openbao-token-file";
const FLAG_OPENBAO_MOUNT: &str = "--openbao-mount";
const FLAG_OPENBAO_CA_CERT: &str = "--openbao-ca-cert";
const FLAG_OPENBAO_CLIENT_CERT: &str = "--openbao-client-cert";
const FLAG_OPENBAO_CLIENT_KEY: &str = "--openbao-client-key";
const FLAG_OPENBAO_CRL: &str = "--openbao-crl";
const FLAG_REMOTE_KMS_URL: &str = "--remote-kms-url";
const FLAG_REMOTE_KMS_TOKEN_FILE: &str = "--remote-kms-token-file";
const FLAG_REMOTE_KMS_CA_CERT: &str = "--remote-kms-ca-cert";
const FLAG_REMOTE_KMS_CRL: &str = "--remote-kms-crl";
const FLAG_REMOTE_KMS_CLIENT_CERT: &str = "--remote-kms-client-cert";
const FLAG_REMOTE_KMS_CLIENT_KEY: &str = "--remote-kms-client-key";
const FLAG_AWS_KMS_URL: &str = "--aws-kms-url";
const FLAG_AWS_KMS_REGION: &str = "--aws-kms-region";
const FLAG_AWS_KMS_ACCESS_KEY_FILE: &str = "--aws-kms-access-key-file";
const FLAG_AWS_KMS_SECRET_KEY_FILE: &str = "--aws-kms-secret-key-file";
const FLAG_AWS_KMS_SESSION_TOKEN_FILE: &str = "--aws-kms-session-token-file";
const FLAG_AWS_KMS_CA_CERT: &str = "--aws-kms-ca-cert";
const FLAG_AWS_KMS_CRL: &str = "--aws-kms-crl";
const FLAG_AWS_KMS_CLIENT_CERT: &str = "--aws-kms-client-cert";
const FLAG_AWS_KMS_CLIENT_KEY: &str = "--aws-kms-client-key";
const FLAG_GCP_KMS_URL: &str = "--gcp-kms-url";
const FLAG_GCP_KMS_RESOURCE: &str = "--gcp-kms-resource-name";
const FLAG_GCP_KMS_TOKEN_FILE: &str = "--gcp-kms-token-file";
const FLAG_GCP_KMS_CA_CERT: &str = "--gcp-kms-ca-cert";
const FLAG_GCP_KMS_CRL: &str = "--gcp-kms-crl";
const FLAG_GCP_KMS_CLIENT_CERT: &str = "--gcp-kms-client-cert";
const FLAG_GCP_KMS_CLIENT_KEY: &str = "--gcp-kms-client-key";
const FLAG_TEST_SEAL_KEY: &str = "--test-seal-key-file";
const FLAG_DB_HOST: &str = "--db-host";
const FLAG_DB_PORT: &str = "--db-port";
const FLAG_DB_NAME: &str = "--db-name";
const FLAG_DB_USER: &str = "--db-user";
const FLAG_DB_PASSWORD_FILE: &str = "--db-password-file";
const FLAG_DB_SSL_MODE: &str = "--db-ssl-mode";
const FLAG_DB_SSL_ROOT_CERT: &str = "--db-ssl-root-cert";
const FLAG_DB_SSL_CERT: &str = "--db-ssl-cert";
const FLAG_DB_SSL_KEY: &str = "--db-ssl-key";
const FLAG_DB_SSL_CRL: &str = "--db-ssl-crl";

const USAGE_TEXT: &str = "\
Pemakaian: atago-admit --config <PATH> --owner-keys <PATH> --db-host <HOST> --db-name <DBNAME> --db-user <USER> [OPSI]\n\
\n\
Opsi wajib:\n\
  --config <PATH>              Jalur berkas konfigurasi worker\n\
  --owner-keys <PATH>          Jalur berkas kunci publik pemilik tenant (read-only)\n\
  --db-host <HOST>             Host atau direktori soket Unix PostgreSQL\n\
  --db-name <DBNAME>           Nama database PostgreSQL\n\
  --db-user <USER>             Nama peran database runtime (misal atago_admit)\n\
\n\
Opsi tambahan:\n\
  --openbao-url <URL>          Alamat OpenBao Transit (http:// hanya host lokal; https:// untuk host lain)\n\
  --openbao-token-file <PATH>  Berkas satu baris berisi token OpenBao Transit\n\
  --openbao-mount <NAME>       Nama mount Transit OpenBao (bawaan: transit)\n\
  --openbao-ca-cert <PATH>     Berkas CA untuk https:// OpenBao (wajib untuk https, dilarang untuk http)\n\
  --db-port <PORT>             Port PostgreSQL (bawaan: 5432)\n\
  --db-password-file <PATH>    Berkas satu baris berisi kata sandi database\n\
  --db-ssl-mode <MODE>         TLS database: disable (bawaan, hanya host lokal) atau verify-full\n\
  --db-ssl-root-cert <PATH>    Berkas CA root untuk verify-full\n\
  --test-seal-key-file <PATH>  Berkas benih segel uji 32-byte (hanya build fitur uji)\n\
  --once                       Jalankan satu putaran untuk semua tenant lalu keluar\n\
  -h, --help                   Tampilkan bantuan ini\n";

/// Execution mode selected on the command line (ADR-0100 item 5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunMode {
    Once,
    Polling,
}

/// Database connection parameters supplied on the command line (ADR-0101).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbCliParams {
    pub host: String,
    pub port: u16,
    pub dbname: String,
    pub user: String,
    pub password_file: Option<PathBuf>,
    pub tls: DbTlsCliParams,
}

/// OpenBao Transit connection parameters supplied on the command line (ADR-0102).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenBaoCliParams {
    pub url: String,
    pub token_file: PathBuf,
    pub mount: Option<String>,
    pub ca_cert: Option<PathBuf>,
    pub mtls_crl: MtlsCrlParams,
}

/// Vendor-agnostic Remote KMS (`ATAGO_KMS_SIGN_V1`) parameters (ADR-0131).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteKmsCliParams {
    pub url: String,
    pub token_file: Option<PathBuf>,
    pub ca_cert: Option<PathBuf>,
    pub mtls_crl: MtlsCrlParams,
}

/// Optional AWS KMS parameters (ADR-0098, ADR-0131).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AwsKmsCliParams {
    pub url: String,
    pub region: String,
    pub access_key_file: PathBuf,
    pub secret_key_file: PathBuf,
    pub session_token_file: Option<PathBuf>,
    pub ca_cert: Option<PathBuf>,
    pub mtls_crl: MtlsCrlParams,
}

/// Optional GCP Cloud KMS parameters (ADR-0098, ADR-0131).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GcpKmsCliParams {
    pub url: String,
    pub resource_name: String,
    pub token_file: PathBuf,
    pub ca_cert: Option<PathBuf>,
    pub mtls_crl: MtlsCrlParams,
}

/// Validated command-line arguments for the worker binary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerCliArgs {
    pub config_path: PathBuf,
    pub owner_keys_path: PathBuf,
    pub openbao: Option<Box<OpenBaoCliParams>>,
    pub remote_kms: Option<Box<RemoteKmsCliParams>>,
    pub aws_kms: Option<Box<AwsKmsCliParams>>,
    pub gcp_kms: Option<Box<GcpKmsCliParams>>,
    pub test_seal_key_file: Option<PathBuf>,
    pub db: DbCliParams,
    pub mode: RunMode,
}

/// Result of parsing `std::env::args()`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliOutcome {
    HelpPrinted,
    Parsed(Box<WorkerCliArgs>),
}

/// Returns the Indonesian usage text for `--help`.
pub const fn format_usage_text() -> &'static str {
    USAGE_TEXT
}

/// Validates the TLS mode, root certificate, and host together (ADR-0103 item 3).
fn resolve_db_tls(
    host: &str,
    mode_raw: Option<&str>,
    root_cert: Option<PathBuf>,
    client_cert: Option<PathBuf>,
    client_key: Option<PathBuf>,
    crl_path: Option<PathBuf>,
) -> Result<DbTlsCliParams, CliParseError> {
    let mode = match mode_raw {
        Some(raw) => DbSslMode::parse(raw),
        None => Ok(DbSslMode::default()),
    }
    .map_err(CliParseError::InvalidTls)?;
    validate_db_tls_params(mode, root_cert.as_deref()).map_err(CliParseError::InvalidTls)?;
    check_db_host_for_mode(host, mode).map_err(CliParseError::InvalidTls)?;
    let mtls_crl = validate_mtls_crl_params(
        mode == DbSslMode::VerifyFull,
        client_cert,
        client_key,
        crl_path,
    )
    .map_err(CliParseError::InvalidTls)?;
    Ok(DbTlsCliParams {
        mode,
        root_cert,
        mtls_crl,
    })
}

#[derive(Default)]
struct CliBuilder {
    config_path: Option<PathBuf>,
    owner_keys_path: Option<PathBuf>,
    openbao_url: Option<String>,
    openbao_token_file: Option<PathBuf>,
    openbao_mount: Option<String>,
    openbao_ca_cert: Option<PathBuf>,
    openbao_client_cert: Option<PathBuf>,
    openbao_client_key: Option<PathBuf>,
    openbao_crl: Option<PathBuf>,
    remote_kms_url: Option<String>,
    remote_kms_token_file: Option<PathBuf>,
    remote_kms_ca_cert: Option<PathBuf>,
    remote_kms_crl: Option<PathBuf>,
    remote_kms_client_cert: Option<PathBuf>,
    remote_kms_client_key: Option<PathBuf>,
    aws_kms_url: Option<String>,
    aws_kms_region: Option<String>,
    aws_kms_access_key_file: Option<PathBuf>,
    aws_kms_secret_key_file: Option<PathBuf>,
    aws_kms_session_token_file: Option<PathBuf>,
    aws_kms_ca_cert: Option<PathBuf>,
    aws_kms_crl: Option<PathBuf>,
    aws_kms_client_cert: Option<PathBuf>,
    aws_kms_client_key: Option<PathBuf>,
    gcp_kms_url: Option<String>,
    gcp_kms_resource_name: Option<String>,
    gcp_kms_token_file: Option<PathBuf>,
    gcp_kms_ca_cert: Option<PathBuf>,
    gcp_kms_crl: Option<PathBuf>,
    gcp_kms_client_cert: Option<PathBuf>,
    gcp_kms_client_key: Option<PathBuf>,
    test_seal_key_file: Option<PathBuf>,
    db_host: Option<String>,
    db_port: Option<u16>,
    db_name: Option<String>,
    db_user: Option<String>,
    db_password_file: Option<PathBuf>,
    db_ssl_mode: Option<String>,
    db_ssl_root_cert: Option<PathBuf>,
    db_ssl_cert: Option<PathBuf>,
    db_ssl_key: Option<PathBuf>,
    db_ssl_crl: Option<PathBuf>,
    once: bool,
}

/// Unwraps a required flag value or names the missing flag.
fn require<T>(slot: Option<T>, flag: &'static str) -> Result<T, CliParseError> {
    slot.ok_or(CliParseError::MissingRequiredFlag { flag })
}

/// Builds the OpenBao parameters. An incomplete set names its missing partner (ADR-0102,
/// ADR-0103).
fn resolve_openbao(
    url: Option<String>,
    token_file: Option<PathBuf>,
    mount: Option<String>,
    ca_cert: Option<PathBuf>,
    client_cert: Option<PathBuf>,
    client_key: Option<PathBuf>,
    crl: Option<PathBuf>,
) -> Result<Option<Box<OpenBaoCliParams>>, CliParseError> {
    let any_mtls = client_cert.is_some() || client_key.is_some() || crl.is_some();
    match (url, token_file) {
        (Some(url), Some(token_file)) => {
            let tls_enabled = url.trim().starts_with("https://");
            let mtls_crl = validate_mtls_crl_params(tls_enabled, client_cert, client_key, crl)
                .map_err(CliParseError::InvalidTls)?;
            Ok(Some(Box::new(OpenBaoCliParams {
                url,
                token_file,
                mount,
                ca_cert,
                mtls_crl,
            })))
        }
        (Some(_), None) => Err(CliParseError::MissingRequiredFlag {
            flag: FLAG_OPENBAO_TOKEN_FILE,
        }),
        (None, Some(_)) => Err(CliParseError::MissingRequiredFlag {
            flag: FLAG_OPENBAO_URL,
        }),
        (None, None) if mount.is_some() || ca_cert.is_some() || any_mtls => {
            Err(CliParseError::MissingRequiredFlag {
                flag: FLAG_OPENBAO_URL,
            })
        }
        (None, None) => Ok(None),
    }
}

fn resolve_remote_kms(
    url: Option<String>,
    token_file: Option<PathBuf>,
    ca_cert: Option<PathBuf>,
    client_cert: Option<PathBuf>,
    client_key: Option<PathBuf>,
    crl: Option<PathBuf>,
) -> Result<Option<Box<RemoteKmsCliParams>>, CliParseError> {
    let any_extra = token_file.is_some()
        || ca_cert.is_some()
        || client_cert.is_some()
        || client_key.is_some()
        || crl.is_some();
    let Some(url) = url else {
        if any_extra {
            return Err(CliParseError::MissingRequiredFlag {
                flag: FLAG_REMOTE_KMS_URL,
            });
        }
        return Ok(None);
    };
    let tls_enabled = url.trim().starts_with("https://");
    let mtls_crl = validate_mtls_crl_params(tls_enabled, client_cert, client_key, crl)
        .map_err(CliParseError::InvalidTls)?;
    Ok(Some(Box::new(RemoteKmsCliParams {
        url,
        token_file,
        ca_cert,
        mtls_crl,
    })))
}

struct AwsDraft {
    url: Option<String>,
    region: Option<String>,
    access_key_file: Option<PathBuf>,
    secret_key_file: Option<PathBuf>,
    session_token_file: Option<PathBuf>,
    ca_cert: Option<PathBuf>,
    crl: Option<PathBuf>,
    client_cert: Option<PathBuf>,
    client_key: Option<PathBuf>,
}

fn resolve_aws_kms(draft: AwsDraft) -> Result<Option<Box<AwsKmsCliParams>>, CliParseError> {
    let any = draft.url.is_some()
        || draft.region.is_some()
        || draft.access_key_file.is_some()
        || draft.secret_key_file.is_some()
        || draft.session_token_file.is_some()
        || draft.ca_cert.is_some()
        || draft.crl.is_some()
        || draft.client_cert.is_some()
        || draft.client_key.is_some();
    if !any {
        return Ok(None);
    }
    let url = require(draft.url, FLAG_AWS_KMS_URL)?;
    let region = require(draft.region, FLAG_AWS_KMS_REGION)?;
    let access_key_file = require(draft.access_key_file, FLAG_AWS_KMS_ACCESS_KEY_FILE)?;
    let secret_key_file = require(draft.secret_key_file, FLAG_AWS_KMS_SECRET_KEY_FILE)?;
    let tls_enabled = url.trim().starts_with("https://");
    let mtls_crl =
        validate_mtls_crl_params(tls_enabled, draft.client_cert, draft.client_key, draft.crl)
            .map_err(CliParseError::InvalidTls)?;
    Ok(Some(Box::new(AwsKmsCliParams {
        url,
        region,
        access_key_file,
        secret_key_file,
        session_token_file: draft.session_token_file,
        ca_cert: draft.ca_cert,
        mtls_crl,
    })))
}

struct GcpDraft {
    url: Option<String>,
    resource_name: Option<String>,
    token_file: Option<PathBuf>,
    ca_cert: Option<PathBuf>,
    crl: Option<PathBuf>,
    client_cert: Option<PathBuf>,
    client_key: Option<PathBuf>,
}

fn resolve_gcp_kms(draft: GcpDraft) -> Result<Option<Box<GcpKmsCliParams>>, CliParseError> {
    let any = draft.url.is_some()
        || draft.resource_name.is_some()
        || draft.token_file.is_some()
        || draft.ca_cert.is_some()
        || draft.crl.is_some()
        || draft.client_cert.is_some()
        || draft.client_key.is_some();
    if !any {
        return Ok(None);
    }
    let url = require(draft.url, FLAG_GCP_KMS_URL)?;
    let resource_name = require(draft.resource_name, FLAG_GCP_KMS_RESOURCE)?;
    let token_file = require(draft.token_file, FLAG_GCP_KMS_TOKEN_FILE)?;
    let tls_enabled = url.trim().starts_with("https://");
    let mtls_crl =
        validate_mtls_crl_params(tls_enabled, draft.client_cert, draft.client_key, draft.crl)
            .map_err(CliParseError::InvalidTls)?;
    Ok(Some(Box::new(GcpKmsCliParams {
        url,
        resource_name,
        token_file,
        ca_cert: draft.ca_cert,
        mtls_crl,
    })))
}

impl CliBuilder {
    fn has_any_openbao(&self) -> bool {
        self.openbao_url.is_some()
            || self.openbao_token_file.is_some()
            || self.openbao_mount.is_some()
            || self.openbao_ca_cert.is_some()
            || self.openbao_client_cert.is_some()
            || self.openbao_client_key.is_some()
            || self.openbao_crl.is_some()
    }

    fn has_any_remote_kms(&self) -> bool {
        self.remote_kms_url.is_some()
            || self.remote_kms_token_file.is_some()
            || self.remote_kms_ca_cert.is_some()
            || self.remote_kms_crl.is_some()
            || self.remote_kms_client_cert.is_some()
            || self.remote_kms_client_key.is_some()
    }

    fn has_any_aws_kms(&self) -> bool {
        self.aws_kms_url.is_some()
            || self.aws_kms_region.is_some()
            || self.aws_kms_access_key_file.is_some()
            || self.aws_kms_secret_key_file.is_some()
            || self.aws_kms_session_token_file.is_some()
            || self.aws_kms_ca_cert.is_some()
            || self.aws_kms_crl.is_some()
            || self.aws_kms_client_cert.is_some()
            || self.aws_kms_client_key.is_some()
    }

    fn has_any_gcp_kms(&self) -> bool {
        self.gcp_kms_url.is_some()
            || self.gcp_kms_resource_name.is_some()
            || self.gcp_kms_token_file.is_some()
            || self.gcp_kms_ca_cert.is_some()
            || self.gcp_kms_crl.is_some()
            || self.gcp_kms_client_cert.is_some()
            || self.gcp_kms_client_key.is_some()
    }

    /// Error priority (locked by `cli_priority_pure`): required flags in order, signer
    /// conflict, incomplete signer config, then TLS.
    fn finish(self) -> Result<WorkerCliArgs, CliParseError> {
        let signer_families = usize::from(self.test_seal_key_file.is_some())
            + usize::from(self.has_any_openbao())
            + usize::from(self.has_any_remote_kms())
            + usize::from(self.has_any_aws_kms())
            + usize::from(self.has_any_gcp_kms());
        let config_path = require(self.config_path, FLAG_CONFIG)?;
        let owner_keys_path = require(self.owner_keys_path, FLAG_OWNER_KEYS)?;
        let host = require(self.db_host, FLAG_DB_HOST)?;
        let dbname = require(self.db_name, FLAG_DB_NAME)?;
        let user = require(self.db_user, FLAG_DB_USER)?;
        if signer_families > 1 {
            return Err(CliParseError::ConflictingSealSigners);
        }
        let openbao = resolve_openbao(
            self.openbao_url,
            self.openbao_token_file,
            self.openbao_mount,
            self.openbao_ca_cert,
            self.openbao_client_cert,
            self.openbao_client_key,
            self.openbao_crl,
        )?;
        let remote_kms = resolve_remote_kms(
            self.remote_kms_url,
            self.remote_kms_token_file,
            self.remote_kms_ca_cert,
            self.remote_kms_client_cert,
            self.remote_kms_client_key,
            self.remote_kms_crl,
        )?;
        let aws_kms = resolve_aws_kms(AwsDraft {
            url: self.aws_kms_url,
            region: self.aws_kms_region,
            access_key_file: self.aws_kms_access_key_file,
            secret_key_file: self.aws_kms_secret_key_file,
            session_token_file: self.aws_kms_session_token_file,
            ca_cert: self.aws_kms_ca_cert,
            crl: self.aws_kms_crl,
            client_cert: self.aws_kms_client_cert,
            client_key: self.aws_kms_client_key,
        })?;
        let gcp_kms = resolve_gcp_kms(GcpDraft {
            url: self.gcp_kms_url,
            resource_name: self.gcp_kms_resource_name,
            token_file: self.gcp_kms_token_file,
            ca_cert: self.gcp_kms_ca_cert,
            crl: self.gcp_kms_crl,
            client_cert: self.gcp_kms_client_cert,
            client_key: self.gcp_kms_client_key,
        })?;
        let tls = resolve_db_tls(
            &host,
            self.db_ssl_mode.as_deref(),
            self.db_ssl_root_cert,
            self.db_ssl_cert,
            self.db_ssl_key,
            self.db_ssl_crl,
        )?;
        let mode = if self.once {
            RunMode::Once
        } else {
            RunMode::Polling
        };
        let db = DbCliParams {
            host,
            port: self.db_port.unwrap_or(DEFAULT_DB_PORT),
            dbname,
            user,
            password_file: self.db_password_file,
            tls,
        };
        Ok(WorkerCliArgs {
            config_path,
            owner_keys_path,
            openbao,
            remote_kms,
            aws_kms,
            gcp_kms,
            test_seal_key_file: self.test_seal_key_file,
            db,
            mode,
        })
    }
}

/// Parses command-line arguments starting with `argv[0]`.
pub fn parse_cli_args<I>(args: I) -> Result<CliOutcome, CliParseError>
where
    I: IntoIterator<Item = String>,
{
    let mut iter = args.into_iter();
    let _program = iter.next();
    let mut builder = CliBuilder::default();

    while let Some(arg) = iter.next() {
        if arg == FLAG_HELP_LONG || arg == FLAG_HELP_SHORT {
            return Ok(CliOutcome::HelpPrinted);
        }
        if arg == FLAG_ONCE {
            if builder.once {
                return Err(CliParseError::DuplicateFlag { flag: FLAG_ONCE });
            }
            builder.once = true;
            continue;
        }
        apply_value_flag(&mut builder, &arg, &mut iter)?;
    }

    builder
        .finish()
        .map(|args| CliOutcome::Parsed(Box::new(args)))
}

fn apply_value_flag<I>(
    builder: &mut CliBuilder,
    arg: &str,
    iter: &mut I,
) -> Result<(), CliParseError>
where
    I: Iterator<Item = String>,
{
    match arg {
        FLAG_CONFIG => set_path(&mut builder.config_path, FLAG_CONFIG, iter),
        FLAG_OWNER_KEYS => set_path(&mut builder.owner_keys_path, FLAG_OWNER_KEYS, iter),
        FLAG_OPENBAO_URL => set_string(&mut builder.openbao_url, FLAG_OPENBAO_URL, iter),
        FLAG_OPENBAO_TOKEN_FILE => set_path(
            &mut builder.openbao_token_file,
            FLAG_OPENBAO_TOKEN_FILE,
            iter,
        ),
        FLAG_OPENBAO_MOUNT => set_string(&mut builder.openbao_mount, FLAG_OPENBAO_MOUNT, iter),
        FLAG_OPENBAO_CA_CERT => set_path(&mut builder.openbao_ca_cert, FLAG_OPENBAO_CA_CERT, iter),
        FLAG_OPENBAO_CLIENT_CERT => set_path(
            &mut builder.openbao_client_cert,
            FLAG_OPENBAO_CLIENT_CERT,
            iter,
        ),
        FLAG_OPENBAO_CLIENT_KEY => set_path(
            &mut builder.openbao_client_key,
            FLAG_OPENBAO_CLIENT_KEY,
            iter,
        ),
        FLAG_OPENBAO_CRL => set_path(&mut builder.openbao_crl, FLAG_OPENBAO_CRL, iter),
        FLAG_REMOTE_KMS_URL => set_string(&mut builder.remote_kms_url, FLAG_REMOTE_KMS_URL, iter),
        FLAG_REMOTE_KMS_TOKEN_FILE => set_path(
            &mut builder.remote_kms_token_file,
            FLAG_REMOTE_KMS_TOKEN_FILE,
            iter,
        ),
        FLAG_REMOTE_KMS_CA_CERT => set_path(
            &mut builder.remote_kms_ca_cert,
            FLAG_REMOTE_KMS_CA_CERT,
            iter,
        ),
        FLAG_REMOTE_KMS_CRL => set_path(&mut builder.remote_kms_crl, FLAG_REMOTE_KMS_CRL, iter),
        FLAG_REMOTE_KMS_CLIENT_CERT => set_path(
            &mut builder.remote_kms_client_cert,
            FLAG_REMOTE_KMS_CLIENT_CERT,
            iter,
        ),
        FLAG_REMOTE_KMS_CLIENT_KEY => set_path(
            &mut builder.remote_kms_client_key,
            FLAG_REMOTE_KMS_CLIENT_KEY,
            iter,
        ),
        FLAG_AWS_KMS_URL => set_string(&mut builder.aws_kms_url, FLAG_AWS_KMS_URL, iter),
        FLAG_AWS_KMS_REGION => set_string(&mut builder.aws_kms_region, FLAG_AWS_KMS_REGION, iter),
        FLAG_AWS_KMS_ACCESS_KEY_FILE => set_path(
            &mut builder.aws_kms_access_key_file,
            FLAG_AWS_KMS_ACCESS_KEY_FILE,
            iter,
        ),
        FLAG_AWS_KMS_SECRET_KEY_FILE => set_path(
            &mut builder.aws_kms_secret_key_file,
            FLAG_AWS_KMS_SECRET_KEY_FILE,
            iter,
        ),
        FLAG_AWS_KMS_SESSION_TOKEN_FILE => set_path(
            &mut builder.aws_kms_session_token_file,
            FLAG_AWS_KMS_SESSION_TOKEN_FILE,
            iter,
        ),
        FLAG_AWS_KMS_CA_CERT => set_path(&mut builder.aws_kms_ca_cert, FLAG_AWS_KMS_CA_CERT, iter),
        FLAG_AWS_KMS_CRL => set_path(&mut builder.aws_kms_crl, FLAG_AWS_KMS_CRL, iter),
        FLAG_AWS_KMS_CLIENT_CERT => set_path(
            &mut builder.aws_kms_client_cert,
            FLAG_AWS_KMS_CLIENT_CERT,
            iter,
        ),
        FLAG_AWS_KMS_CLIENT_KEY => set_path(
            &mut builder.aws_kms_client_key,
            FLAG_AWS_KMS_CLIENT_KEY,
            iter,
        ),
        FLAG_GCP_KMS_URL => set_string(&mut builder.gcp_kms_url, FLAG_GCP_KMS_URL, iter),
        FLAG_GCP_KMS_RESOURCE => set_string(
            &mut builder.gcp_kms_resource_name,
            FLAG_GCP_KMS_RESOURCE,
            iter,
        ),
        FLAG_GCP_KMS_TOKEN_FILE => set_path(
            &mut builder.gcp_kms_token_file,
            FLAG_GCP_KMS_TOKEN_FILE,
            iter,
        ),
        FLAG_GCP_KMS_CA_CERT => set_path(&mut builder.gcp_kms_ca_cert, FLAG_GCP_KMS_CA_CERT, iter),
        FLAG_GCP_KMS_CRL => set_path(&mut builder.gcp_kms_crl, FLAG_GCP_KMS_CRL, iter),
        FLAG_GCP_KMS_CLIENT_CERT => set_path(
            &mut builder.gcp_kms_client_cert,
            FLAG_GCP_KMS_CLIENT_CERT,
            iter,
        ),
        FLAG_GCP_KMS_CLIENT_KEY => set_path(
            &mut builder.gcp_kms_client_key,
            FLAG_GCP_KMS_CLIENT_KEY,
            iter,
        ),
        FLAG_TEST_SEAL_KEY => set_path(&mut builder.test_seal_key_file, FLAG_TEST_SEAL_KEY, iter),
        FLAG_DB_SSL_MODE => set_string(&mut builder.db_ssl_mode, FLAG_DB_SSL_MODE, iter),
        FLAG_DB_SSL_ROOT_CERT => {
            set_path(&mut builder.db_ssl_root_cert, FLAG_DB_SSL_ROOT_CERT, iter)
        }
        FLAG_DB_SSL_CERT => set_path(&mut builder.db_ssl_cert, FLAG_DB_SSL_CERT, iter),
        FLAG_DB_SSL_KEY => set_path(&mut builder.db_ssl_key, FLAG_DB_SSL_KEY, iter),
        FLAG_DB_SSL_CRL => set_path(&mut builder.db_ssl_crl, FLAG_DB_SSL_CRL, iter),
        FLAG_DB_HOST => set_string(&mut builder.db_host, FLAG_DB_HOST, iter),
        FLAG_DB_PORT => set_port(&mut builder.db_port, iter),
        FLAG_DB_NAME => set_string(&mut builder.db_name, FLAG_DB_NAME, iter),
        FLAG_DB_USER => set_string(&mut builder.db_user, FLAG_DB_USER, iter),
        FLAG_DB_PASSWORD_FILE => {
            set_path(&mut builder.db_password_file, FLAG_DB_PASSWORD_FILE, iter)
        }
        other if other.starts_with('-') => Err(CliParseError::UnknownFlag {
            flag: other.to_owned(),
        }),
        other => Err(CliParseError::UnexpectedPositional {
            arg: other.to_owned(),
        }),
    }
}

fn next_non_empty<I>(flag: &'static str, iter: &mut I) -> Result<String, CliParseError>
where
    I: Iterator<Item = String>,
{
    let val = iter.next().ok_or(CliParseError::MissingValue { flag })?;
    if val.trim().is_empty() {
        return Err(CliParseError::EmptyValue { flag });
    }
    Ok(val)
}

fn set_string<I>(
    slot: &mut Option<String>,
    flag: &'static str,
    iter: &mut I,
) -> Result<(), CliParseError>
where
    I: Iterator<Item = String>,
{
    if slot.is_some() {
        return Err(CliParseError::DuplicateFlag { flag });
    }
    *slot = Some(next_non_empty(flag, iter)?);
    Ok(())
}

fn set_path<I>(
    slot: &mut Option<PathBuf>,
    flag: &'static str,
    iter: &mut I,
) -> Result<(), CliParseError>
where
    I: Iterator<Item = String>,
{
    if slot.is_some() {
        return Err(CliParseError::DuplicateFlag { flag });
    }
    *slot = Some(PathBuf::from(next_non_empty(flag, iter)?));
    Ok(())
}

fn set_port<I>(slot: &mut Option<u16>, iter: &mut I) -> Result<(), CliParseError>
where
    I: Iterator<Item = String>,
{
    if slot.is_some() {
        return Err(CliParseError::DuplicateFlag { flag: FLAG_DB_PORT });
    }
    let raw = next_non_empty(FLAG_DB_PORT, iter)?;
    let port: u16 = raw
        .parse()
        .map_err(|_| CliParseError::InvalidPort { raw: raw.clone() })?;
    if port < MIN_DB_PORT {
        return Err(CliParseError::InvalidPort { raw });
    }
    *slot = Some(port);
    Ok(())
}

/// Builds a `postgres::Config` without embedding secrets in `worker.conf` (ADR-0101).
pub fn build_postgres_config(db: &DbCliParams) -> Result<postgres::Config, BinaryError> {
    let mut cfg = postgres::Config::new();
    cfg.host(&db.host);
    cfg.port(db.port);
    cfg.dbname(&db.dbname);
    cfg.user(&db.user);
    if let Some(pass_path) = &db.password_file {
        let password = read_single_line_secret(pass_path)?;
        cfg.password(password);
    }
    Ok(cfg)
}

fn read_single_line_secret(path: &Path) -> Result<String, BinaryError> {
    let raw = std::fs::read_to_string(path).map_err(|err| BinaryError::PasswordReadFailed {
        io_kind: err.kind(),
    })?;
    let mut lines = raw.lines();
    let first = lines.next().ok_or(BinaryError::InvalidPasswordFile)?;
    if first.is_empty() || lines.next().is_some() {
        return Err(BinaryError::InvalidPasswordFile);
    }
    Ok(first.to_owned())
}

fn resolve_seal_signer(
    key_id: &str,
    args: &WorkerCliArgs,
) -> Result<Box<dyn SealSigner>, BinaryError> {
    if let Some(bao) = &args.openbao {
        let signer = OpenBaoSealSigner::from_paths_with_mtls(
            &bao.url,
            bao.mount.as_deref(),
            key_id,
            &bao.token_file,
            bao.ca_cert.as_deref(),
            bao.mtls_crl.crl_path.as_deref(),
            bao.mtls_crl.client_identity.as_ref(),
        )
        .map_err(BinaryError::OpenBaoInit)?;
        return Ok(Box::new(signer));
    }
    if let Some(remote) = &args.remote_kms {
        let signer = RemoteKmsSealSigner::from_paths(
            &remote.url,
            key_id,
            remote.token_file.as_deref(),
            remote.ca_cert.as_deref(),
            remote.mtls_crl.crl_path.as_deref(),
            remote.mtls_crl.client_identity.as_ref(),
        )
        .map_err(BinaryError::RemoteKmsInit)?;
        return Ok(Box::new(signer));
    }
    if let Some(aws) = &args.aws_kms {
        let signer = AwsKmsSealSigner::from_params(
            &aws.url,
            &aws.region,
            key_id,
            AwsCredentialPaths {
                access_key_file: &aws.access_key_file,
                secret_key_file: &aws.secret_key_file,
                session_token_file: aws.session_token_file.as_deref(),
            },
            AwsTlsPaths {
                ca_cert: aws.ca_cert.as_deref(),
                crl_path: aws.mtls_crl.crl_path.as_deref(),
                client_identity: aws.mtls_crl.client_identity.as_ref(),
            },
        )
        .map_err(BinaryError::AwsKmsInit)?;
        return Ok(Box::new(signer));
    }
    if let Some(gcp) = &args.gcp_kms {
        let signer = GcpKmsSealSigner::from_paths(
            &gcp.url,
            &gcp.resource_name,
            key_id,
            &gcp.token_file,
            gcp.ca_cert.as_deref(),
            gcp.mtls_crl.crl_path.as_deref(),
            gcp.mtls_crl.client_identity.as_ref(),
        )
        .map_err(BinaryError::GcpKmsInit)?;
        return Ok(Box::new(signer));
    }
    open_configured_seal_signer(key_id, args.test_seal_key_file.as_deref())
        .map_err(BinaryError::SealSigner)
}

/// Opens the PostgreSQL connection: no TLS only for `disable`, and full chain plus host name
/// verification for `verify-full` (ADR-0103). `Require` stops a silent fall back to plaintext.
fn connect_postgres(db: &DbCliParams) -> Result<Client, BinaryError> {
    let mut pg_cfg = build_postgres_config(db)?;
    let connected = match (db.tls.mode, db.tls.root_cert.as_deref()) {
        (DbSslMode::Disable, _) => pg_cfg.connect(NoTls),
        (DbSslMode::VerifyFull, Some(root_cert)) => {
            let connector = build_postgres_verify_full_connector_with_mtls(
                root_cert,
                db.tls.mtls_crl.crl_path.as_deref(),
                db.tls.mtls_crl.client_identity.as_ref(),
            )
            .map_err(BinaryError::Tls)?;
            pg_cfg.ssl_mode(SslMode::Require);
            pg_cfg.connect(connector)
        }
        (DbSslMode::VerifyFull, None) => {
            return Err(BinaryError::Tls(TlsConfigError::MissingDbSslRootCert));
        }
    };
    connected.map_err(|_| BinaryError::DatabaseConnectFailed)
}

/// Loads configuration, owner keys, seal signer, and registry, connects to PostgreSQL, and runs
/// the worker loop in `--once` or continuous polling mode (ADR-0100, ADR-0101, ADR-0102).
pub fn execute_worker<W: Write, L: Write>(
    args: &WorkerCliArgs,
    reject_sink: W,
    round_sink: L,
) -> Result<(), BinaryError> {
    let config_text = std::fs::read_to_string(&args.config_path).map_err(|err| {
        BinaryError::ConfigReadFailed {
            io_kind: err.kind(),
        }
    })?;
    let config = parse_worker_config(&config_text).map_err(BinaryError::ConfigInvalid)?;
    let owner_keys = FileOwnerKeys::load_strict_from_path(&args.owner_keys_path, &config.tenants)
        .map_err(BinaryError::OwnerKeys)?;
    let signer = resolve_seal_signer(&config.seal_key_id, args)?;
    let registry = build_type_registry(&config).map_err(BinaryError::ConfigInvalid)?;
    let mut runner = TenantLoopRunner::from_config(&config).map_err(BinaryError::ConfigInvalid)?;
    let mut round_logger = RoundLogger::new(
        round_sink,
        PendingAlarmTracker::new(config.pending_alarm.clone()),
        StuckAlarmTracker::new(config.stuck_alarm),
    );

    let mut client = connect_postgres(&args.db)?;

    let clock = SystemClock;
    let reject_log = WriterRejectLog::new(reject_sink);
    let deps = BatchDeps {
        owner_keys: &owner_keys,
        signer: signer.as_ref(),
        registry: &registry,
        clock: &clock,
        log: &reject_log,
        offline_policy: config.default_offline_policy,
        max_pending_per_tenant: config.max_pending_per_tenant,
        stuck_alarm: config.stuck_alarm,
    };

    run_mode(
        &mut runner,
        &mut client,
        &deps,
        &config,
        &args.mode,
        &mut round_logger,
    )
    .map_err(BinaryError::LoopStopped)
}

fn run_tenant_round(
    client: &mut Client,
    session: &crate::session::WorkerSession,
    worker_id: &str,
    deps: &BatchDeps<'_>,
    config: &WorkerConfig,
    qrelease_logs: &mut Vec<([u8; 16], QueueReleaseReport)>,
    qdismiss_logs: &mut Vec<([u8; 16], QueueDismissReport)>,
) -> Result<BatchReport, WorkerError> {
    let tenant_deps = BatchDeps {
        offline_policy: config.offline_policy_for(&session.tenant_id),
        ..*deps
    };
    let batch = process_batch(client, session, worker_id, &tenant_deps)?;
    let qrelease = process_quarantine_release_queue(client, session, worker_id, &tenant_deps)?;
    if qrelease.claimed > 0 || !qrelease.outcomes.is_empty() {
        qrelease_logs.push((session.tenant_id, qrelease));
    }
    let qdismiss = process_quarantine_dismiss_queue(client, session, worker_id, &tenant_deps)?;
    if qdismiss.claimed > 0 || !qdismiss.outcomes.is_empty() {
        qdismiss_logs.push((session.tenant_id, qdismiss));
    }
    Ok(batch)
}

fn run_mode<W: Write>(
    runner: &mut TenantLoopRunner,
    client: &mut Client,
    deps: &BatchDeps<'_>,
    config: &WorkerConfig,
    mode: &RunMode,
    round_logger: &mut RoundLogger<W>,
) -> Result<(), LoopStopError> {
    match mode {
        RunMode::Once => {
            let mut qrelease_logs = Vec::new();
            let mut qdismiss_logs = Vec::new();
            let outcome = runner.run_once(|session, worker_id| {
                run_tenant_round(
                    client,
                    session,
                    worker_id,
                    deps,
                    config,
                    &mut qrelease_logs,
                    &mut qdismiss_logs,
                )
            });
            let log_res = round_logger.log_once_outcome(outcome);
            if !matches!(log_res, Err(LoopStopError::RoundLogFailed { .. })) {
                for (tenant_id, report) in qrelease_logs {
                    round_logger.log_quarantine_releases(&tenant_id, &report)?;
                }
                for (tenant_id, report) in qdismiss_logs {
                    round_logger.log_quarantine_dismisses(&tenant_id, &report)?;
                }
            }
            log_res
        }
        RunMode::Polling => loop {
            let mut qrelease_logs = Vec::new();
            let mut qdismiss_logs = Vec::new();
            let round = runner.run_round(|session, worker_id| {
                run_tenant_round(
                    client,
                    session,
                    worker_id,
                    deps,
                    config,
                    &mut qrelease_logs,
                    &mut qdismiss_logs,
                )
            })?;
            round_logger.log_round(&round)?;
            for (tenant_id, report) in qrelease_logs {
                round_logger.log_quarantine_releases(&tenant_id, &report)?;
            }
            for (tenant_id, report) in qdismiss_logs {
                round_logger.log_quarantine_dismisses(&tenant_id, &report)?;
            }
            if runner.active_tenants().is_empty() {
                return Err(LoopStopError::AllTenantsEvicted { last_round: round });
            }
            std::thread::sleep(Duration::from_millis(POLL_INTERVAL_MS));
        },
    }
}

/// Top-level entry point called by `main.rs`, returning an explicit process exit code.
pub fn run_main<I, WOut, WErr>(args: I, out: &mut WOut, err_out: &mut WErr) -> u8
where
    I: IntoIterator<Item = String>,
    WOut: Write,
    WErr: Write,
{
    let parsed = match parse_cli_args(args) {
        Ok(CliOutcome::HelpPrinted) => {
            let _ = write!(out, "{}", format_usage_text());
            return EXIT_OK;
        }
        Ok(CliOutcome::Parsed(cfg)) => cfg,
        Err(err) => {
            let _ = writeln!(err_out, "{err}");
            return EXIT_CONFIG_OR_USAGE;
        }
    };

    match execute_worker(&parsed, out, &mut *err_out) {
        Ok(()) => EXIT_OK,
        Err(err) => {
            let _ = writeln!(err_out, "{err}");
            err.exit_code()
        }
    }
}
