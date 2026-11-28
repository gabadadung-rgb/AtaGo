//! CLI parsing and runtime wiring for the `atago-server` binary (ADR-0113).

use std::fmt;
use std::io::Write;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use crate::http_transport::{build_jalur_a_router, ServerAppState};
use crate::tls_server::{
    bind_jalur_a_listener, serve_on_listener, validate_server_tls_mode, DbSslMode,
    PostgresApiConnector, ServerDbConfig, ServerTlsMode, StartupConfigError, DEFAULT_BIND_HOST,
    DEFAULT_BIND_PORT, DEFAULT_DB_PORT,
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
const FLAG_ALLOW_INSECURE_LOOPBACK: &str = "--allow-insecure-loopback-http";
const FLAG_DB_HOST: &str = "--db-host";
const FLAG_DB_PORT: &str = "--db-port";
const FLAG_DB_NAME: &str = "--db-name";
const FLAG_DB_USER: &str = "--db-user";
const FLAG_DB_PASSWORD_FILE: &str = "--db-password-file";
const FLAG_DB_SSL_MODE: &str = "--db-ssl-mode";
const FLAG_DB_SSL_ROOT_CERT: &str = "--db-ssl-root-cert";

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
  --allow-insecure-loopback-http     Izinkan HTTP polos khusus alamat loopback

Opsi database:
  --db-port <PORT>                   Port PostgreSQL (bawaan: 5432)
  --db-password-file <PATH>          Berkas satu baris kata sandi database
  --db-ssl-mode <MODE>               TLS database: disable (bawaan) atau verify-full
  --db-ssl-root-cert <PATH>          Berkas CA root untuk verify-full
  -h, --help                         Tampilkan bantuan ini
";

/// Parsed and validated CLI arguments for `atago-server`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerCliArgs {
    pub bind_addr: SocketAddr,
    pub tls_mode: ServerTlsMode,
    pub db: ServerDbConfig,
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
    allow_insecure_loopback: bool,
    db_host: Option<String>,
    db_port: Option<u16>,
    db_name: Option<String>,
    db_user: Option<String>,
    db_password_file: Option<PathBuf>,
    db_ssl_mode: Option<DbSslMode>,
    db_ssl_root_cert: Option<PathBuf>,
}

fn set_unique_string(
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

fn set_unique_path(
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

fn next_arg_value<I>(iter: &mut I, flag: &'static str) -> Result<String, ServerCliParseError>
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
    Ok(ServerCliOutcome::Run(Box::new(ServerCliArgs {
        bind_addr,
        tls_mode,
        db,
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
    let connector = match PostgresApiConnector::from_config(parsed.db) {
        Ok(c) => Arc::new(c),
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
        let (listener, acceptor) =
            bind_jalur_a_listener(parsed.bind_addr, &parsed.tls_mode).await?;
        let app = build_jalur_a_router(ServerAppState::new(connector));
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
