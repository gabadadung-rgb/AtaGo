//! CLI parsing and runtime wiring for the `atago-admit` worker binary (Step 6G-4, Step 6G-5a,
//! ADR-0097, ADR-0099, ADR-0100, ADR-0101, ADR-0102).

use std::fmt;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

use postgres::config::SslMode;
use postgres::{Client, NoTls};

use crate::batch_ports::SystemClock;
use crate::config_error::ConfigError;
use crate::file_owner_keys::{FileOwnerKeys, OwnerKeyLoadError};
use crate::openbao_seal_signer::{OpenBaoInitError, OpenBaoSealSigner};
use crate::process_batch::{process_batch, BatchDeps};
use crate::reject_log::WriterRejectLog;
use crate::signer::SealSigner;
use crate::tenant_loop::{build_type_registry, LoopStopError, TenantLoopRunner};
use crate::test_seal_signer::{open_configured_seal_signer, SealSignerError};
use crate::tls_config::{
    build_postgres_verify_full_connector, check_db_host_for_mode, validate_db_tls_params,
    DbSslMode, DbTlsCliParams, TlsConfigError,
};
use crate::worker_config::parse_worker_config;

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
const FLAG_TEST_SEAL_KEY: &str = "--test-seal-key-file";
const FLAG_DB_HOST: &str = "--db-host";
const FLAG_DB_PORT: &str = "--db-port";
const FLAG_DB_NAME: &str = "--db-name";
const FLAG_DB_USER: &str = "--db-user";
const FLAG_DB_PASSWORD_FILE: &str = "--db-password-file";
const FLAG_DB_SSL_MODE: &str = "--db-ssl-mode";
const FLAG_DB_SSL_ROOT_CERT: &str = "--db-ssl-root-cert";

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
}

/// Validated command-line arguments for the worker binary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerCliArgs {
    pub config_path: PathBuf,
    pub owner_keys_path: PathBuf,
    pub openbao: Option<Box<OpenBaoCliParams>>,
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
            Self::UnknownFlag { flag } => {
                write!(f, "Opsi {flag} tidak dikenal. Proses belum dimulai.")
            }
            Self::MissingValue { flag } => {
                write!(f, "Opsi {flag} memerlukan nilai. Proses belum dimulai.")
            }
            Self::DuplicateFlag { flag } => {
                write!(
                    f,
                    "Opsi {flag} hanya boleh diberikan satu kali. Proses belum dimulai."
                )
            }
            Self::EmptyValue { flag } => {
                write!(
                    f,
                    "Nilai untuk opsi {flag} tidak boleh kosong. Proses belum dimulai."
                )
            }
            Self::InvalidPort { raw } => write!(
                f,
                "Port database '{raw}' tidak valid (harus 1..=65535). Proses belum dimulai."
            ),
            Self::UnexpectedPositional { arg } => write!(
                f,
                "Argumen posisi '{arg}' tidak didukung. Proses belum dimulai."
            ),
            Self::MissingRequiredFlag { flag } => {
                write!(
                    f,
                    "Opsi wajib {flag} belum diberikan. Proses belum dimulai."
                )
            }
            Self::InvalidTls(err) => write!(f, "{err}"),
            Self::ConflictingSealSigners => write!(
                f,
                "Opsi --test-seal-key-file tidak dapat digabung dengan opsi OpenBao. Proses belum dimulai."
            ),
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
                "Berkas konfigurasi worker gagal dibaca ({io_kind:?}). Proses belum dimulai."
            ),
            Self::ConfigInvalid(err) => write!(f, "{err}"),
            Self::OwnerKeys(err) => write!(f, "{err}"),
            Self::OpenBaoInit(err) => write!(f, "{err}"),
            Self::Tls(err) => write!(f, "{err}"),
            Self::SealSigner(err) => write!(f, "{err}"),
            Self::PasswordReadFailed { io_kind } => write!(
                f,
                "Berkas kata sandi database gagal dibaca ({io_kind:?}). Proses belum dimulai."
            ),
            Self::InvalidPasswordFile => write!(
                f,
                "Berkas kata sandi database kosong atau memuat lebih dari satu baris. Proses belum dimulai."
            ),
            Self::DatabaseConnectFailed => write!(
                f,
                "Sambungan ke database PostgreSQL gagal dibuka. Proses belum dimulai."
            ),
            Self::LoopStopped(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for BinaryError {}

/// Returns the Indonesian usage text for `--help`.
pub const fn format_usage_text() -> &'static str {
    USAGE_TEXT
}

/// Validates the TLS mode, root certificate, and host together (ADR-0103 item 3).
fn resolve_db_tls(
    host: &str,
    mode_raw: Option<&str>,
    root_cert: Option<PathBuf>,
) -> Result<DbTlsCliParams, CliParseError> {
    let mode = match mode_raw {
        Some(raw) => DbSslMode::parse(raw),
        None => Ok(DbSslMode::default()),
    }
    .map_err(CliParseError::InvalidTls)?;
    validate_db_tls_params(mode, root_cert.as_deref()).map_err(CliParseError::InvalidTls)?;
    check_db_host_for_mode(host, mode).map_err(CliParseError::InvalidTls)?;
    Ok(DbTlsCliParams { mode, root_cert })
}

#[derive(Default)]
struct CliBuilder {
    config_path: Option<PathBuf>,
    owner_keys_path: Option<PathBuf>,
    openbao_url: Option<String>,
    openbao_token_file: Option<PathBuf>,
    openbao_mount: Option<String>,
    openbao_ca_cert: Option<PathBuf>,
    test_seal_key_file: Option<PathBuf>,
    db_host: Option<String>,
    db_port: Option<u16>,
    db_name: Option<String>,
    db_user: Option<String>,
    db_password_file: Option<PathBuf>,
    db_ssl_mode: Option<String>,
    db_ssl_root_cert: Option<PathBuf>,
    once: bool,
}

impl CliBuilder {
    fn finish(self) -> Result<WorkerCliArgs, CliParseError> {
        let config_path = self
            .config_path
            .ok_or(CliParseError::MissingRequiredFlag { flag: FLAG_CONFIG })?;
        let owner_keys_path = self
            .owner_keys_path
            .ok_or(CliParseError::MissingRequiredFlag {
                flag: FLAG_OWNER_KEYS,
            })?;
        let host = self
            .db_host
            .ok_or(CliParseError::MissingRequiredFlag { flag: FLAG_DB_HOST })?;
        let dbname = self
            .db_name
            .ok_or(CliParseError::MissingRequiredFlag { flag: FLAG_DB_NAME })?;
        let user = self
            .db_user
            .ok_or(CliParseError::MissingRequiredFlag { flag: FLAG_DB_USER })?;

        let has_any_openbao = self.openbao_url.is_some()
            || self.openbao_token_file.is_some()
            || self.openbao_mount.is_some()
            || self.openbao_ca_cert.is_some();

        if self.test_seal_key_file.is_some() && has_any_openbao {
            return Err(CliParseError::ConflictingSealSigners);
        }

        let openbao = match (self.openbao_url, self.openbao_token_file) {
            (Some(url), Some(token_file)) => Some(Box::new(OpenBaoCliParams {
                url,
                token_file,
                mount: self.openbao_mount,
                ca_cert: self.openbao_ca_cert,
            })),
            (Some(_), None) => {
                return Err(CliParseError::MissingRequiredFlag {
                    flag: FLAG_OPENBAO_TOKEN_FILE,
                });
            }
            (None, Some(_)) => {
                return Err(CliParseError::MissingRequiredFlag {
                    flag: FLAG_OPENBAO_URL,
                });
            }
            (None, None) => {
                if self.openbao_mount.is_some() || self.openbao_ca_cert.is_some() {
                    return Err(CliParseError::MissingRequiredFlag {
                        flag: FLAG_OPENBAO_URL,
                    });
                }
                None
            }
        };

        let tls = resolve_db_tls(&host, self.db_ssl_mode.as_deref(), self.db_ssl_root_cert)?;
        let mode = if self.once {
            RunMode::Once
        } else {
            RunMode::Polling
        };
        Ok(WorkerCliArgs {
            config_path,
            owner_keys_path,
            openbao,
            test_seal_key_file: self.test_seal_key_file,
            db: DbCliParams {
                host,
                port: self.db_port.unwrap_or(DEFAULT_DB_PORT),
                dbname,
                user,
                password_file: self.db_password_file,
                tls,
            },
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
        FLAG_TEST_SEAL_KEY => set_path(&mut builder.test_seal_key_file, FLAG_TEST_SEAL_KEY, iter),
        FLAG_DB_SSL_MODE => set_string(&mut builder.db_ssl_mode, FLAG_DB_SSL_MODE, iter),
        FLAG_DB_SSL_ROOT_CERT => {
            set_path(&mut builder.db_ssl_root_cert, FLAG_DB_SSL_ROOT_CERT, iter)
        }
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
        let signer = OpenBaoSealSigner::from_paths(
            &bao.url,
            bao.mount.as_deref(),
            key_id,
            &bao.token_file,
            bao.ca_cert.as_deref(),
        )
        .map_err(BinaryError::OpenBaoInit)?;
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
            let connector =
                build_postgres_verify_full_connector(root_cert).map_err(BinaryError::Tls)?;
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
pub fn execute_worker<W: Write>(args: &WorkerCliArgs, reject_sink: W) -> Result<(), BinaryError> {
    let config_text = std::fs::read_to_string(&args.config_path).map_err(|err| {
        BinaryError::ConfigReadFailed {
            io_kind: err.kind(),
        }
    })?;
    let config = parse_worker_config(&config_text).map_err(BinaryError::ConfigInvalid)?;
    let owner_keys = FileOwnerKeys::load_from_path(&args.owner_keys_path, &config.tenants)
        .map_err(BinaryError::OwnerKeys)?;
    let signer = resolve_seal_signer(&config.seal_key_id, args)?;
    let registry = build_type_registry(&config).map_err(BinaryError::ConfigInvalid)?;
    let mut runner = TenantLoopRunner::from_config(&config).map_err(BinaryError::ConfigInvalid)?;

    let mut client = connect_postgres(&args.db)?;

    let clock = SystemClock;
    let reject_log = WriterRejectLog::new(reject_sink);
    let deps = BatchDeps {
        owner_keys: &owner_keys,
        signer: signer.as_ref(),
        registry: &registry,
        clock: &clock,
        log: &reject_log,
    };

    run_mode(&mut runner, &mut client, &deps, &args.mode).map_err(BinaryError::LoopStopped)
}

fn run_mode(
    runner: &mut TenantLoopRunner,
    client: &mut Client,
    deps: &BatchDeps<'_>,
    mode: &RunMode,
) -> Result<(), LoopStopError> {
    let mut run_one = |session: &crate::session::WorkerSession, worker_id: &str| {
        process_batch(client, session, worker_id, deps)
    };
    match mode {
        RunMode::Once => runner.run_once(&mut run_one).map(|_| ()),
        RunMode::Polling => Err(runner.run_polling_loop(&mut run_one, |_| {})),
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

    match execute_worker(&parsed, out) {
        Ok(()) => EXIT_OK,
        Err(err) => {
            let _ = writeln!(err_out, "{err}");
            err.exit_code()
        }
    }
}
