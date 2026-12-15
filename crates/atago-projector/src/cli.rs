//! CLI parsing and runner for `atago-projector` (ADR-0121).

use std::fmt;
use std::io::Write;
use std::path::PathBuf;

use atago_core::constants::UUID_LEN;
use postgres::{Client, Config, NoTls};

use crate::gamma1b_backfill::run_gamma1b_backfill;
use crate::worker::{run_projection_batch, DEFAULT_PROJECTION_BATCH_SIZE};

/// Exit code when `--help` is printed or batch succeeds.
pub const EXIT_OK: u8 = 0;
/// Exit code on runtime database or projection verification error.
pub const EXIT_RUNTIME_ERROR: u8 = 1;
/// Exit code on invalid CLI usage.
pub const EXIT_CONFIG_OR_USAGE: u8 = 2;

const DEFAULT_DB_PORT: u16 = 5432;
const HEX_UUID_LEN: usize = UUID_LEN * 2;

const USAGE_TEXT: &str = "Pemakaian: atago-projector --db-host <HOST> --db-name <DBNAME> --db-user <USER> --session-id <HEX32> --tenant-id <HEX32> [OPSI]

Opsi wajib:
  --db-host <HOST>           Host atau direktori soket Unix PostgreSQL
  --db-name <DBNAME>         Nama database PostgreSQL
  --db-user <USER>           Peran proyektor (atago_projector)
  --session-id <HEX32>       Identitas sesi aktif (32 karakter hex)
  --tenant-id <HEX32>        Identitas tenant target (32 karakter hex)

Opsi tambahan:
  --db-port <PORT>           Port PostgreSQL (bawaan: 5432)
  --db-password-file <PATH>  Berkas kata sandi basis data
  --batch-size <N>           Jumlah event per transaksi (bawaan: 250)
  --backfill-gamma1b         Jalankan backfill idempoten proyeksi laporan 0050 (E-260)
  -h, --help                 Tampilkan bantuan ini
";

/// Parsed CLI configuration for `atago-projector`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectorCliArgs {
    pub db_host: String,
    pub db_port: u16,
    pub db_name: String,
    pub db_user: String,
    pub db_password_file: Option<PathBuf>,
    pub session_id: [u8; UUID_LEN],
    pub tenant_id: [u8; UUID_LEN],
    pub batch_size: i64,
    pub backfill_gamma1b: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProjectorCliOutcome {
    Help,
    Run(Box<ProjectorCliArgs>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProjectorCliParseError {
    MissingRequiredFlag { flag: &'static str },
    MissingValue { flag: &'static str },
    InvalidValue { flag: &'static str },
    UnknownFlag { flag: String },
}

impl fmt::Display for ProjectorCliParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingRequiredFlag { flag } => {
                write!(f, "Opsi wajib '{flag}' belum diberikan.")
            }
            Self::MissingValue { flag } => write!(f, "Opsi '{flag}' memerlukan nilai."),
            Self::InvalidValue { flag } => write!(f, "Nilai untuk opsi '{flag}' tidak valid."),
            Self::UnknownFlag { flag } => write!(f, "Opsi '{flag}' tidak dikenali."),
        }
    }
}

impl std::error::Error for ProjectorCliParseError {}

fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_hex_uuid(raw: &str) -> Option<[u8; UUID_LEN]> {
    let clean: String = raw.trim().chars().filter(|&c| c != '-').collect();
    if clean.len() != HEX_UUID_LEN {
        return None;
    }
    let mut out = [0u8; UUID_LEN];
    let (pairs, _) = clean.as_bytes().as_chunks::<2>();
    for (dst, &[hi_b, lo_b]) in out.iter_mut().zip(pairs) {
        let hi = decode_hex_nibble(hi_b)?;
        let lo = decode_hex_nibble(lo_b)?;
        *dst = (hi << 4) | lo;
    }
    Some(out)
}

pub fn parse_projector_args<I, S>(args: I) -> Result<ProjectorCliOutcome, ProjectorCliParseError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut iter = args.into_iter();
    let mut db_host: Option<String> = None;
    let mut db_port: u16 = DEFAULT_DB_PORT;
    let mut db_name: Option<String> = None;
    let mut db_user: Option<String> = None;
    let mut db_password_file: Option<PathBuf> = None;
    let mut session_id: Option<[u8; UUID_LEN]> = None;
    let mut tenant_id: Option<[u8; UUID_LEN]> = None;
    let mut batch_size: i64 = DEFAULT_PROJECTION_BATCH_SIZE;
    let mut backfill_gamma1b = false;

    while let Some(arg) = iter.next() {
        let flag = arg.as_ref();
        match flag {
            "-h" | "--help" => return Ok(ProjectorCliOutcome::Help),
            "--db-host" => {
                let v = iter
                    .next()
                    .ok_or(ProjectorCliParseError::MissingValue { flag: "--db-host" })?;
                if v.as_ref().trim().is_empty() {
                    return Err(ProjectorCliParseError::InvalidValue { flag: "--db-host" });
                }
                db_host = Some(v.as_ref().to_owned());
            }
            "--db-port" => {
                let v = iter
                    .next()
                    .ok_or(ProjectorCliParseError::MissingValue { flag: "--db-port" })?;
                db_port = v
                    .as_ref()
                    .parse::<u16>()
                    .map_err(|_| ProjectorCliParseError::InvalidValue { flag: "--db-port" })?;
                if db_port == 0 {
                    return Err(ProjectorCliParseError::InvalidValue { flag: "--db-port" });
                }
            }
            "--db-name" => {
                let v = iter
                    .next()
                    .ok_or(ProjectorCliParseError::MissingValue { flag: "--db-name" })?;
                if v.as_ref().trim().is_empty() {
                    return Err(ProjectorCliParseError::InvalidValue { flag: "--db-name" });
                }
                db_name = Some(v.as_ref().to_owned());
            }
            "--db-user" => {
                let v = iter
                    .next()
                    .ok_or(ProjectorCliParseError::MissingValue { flag: "--db-user" })?;
                if v.as_ref().trim().is_empty() {
                    return Err(ProjectorCliParseError::InvalidValue { flag: "--db-user" });
                }
                db_user = Some(v.as_ref().to_owned());
            }
            "--db-password-file" => {
                let v = iter.next().ok_or(ProjectorCliParseError::MissingValue {
                    flag: "--db-password-file",
                })?;
                if v.as_ref().trim().is_empty() {
                    return Err(ProjectorCliParseError::InvalidValue {
                        flag: "--db-password-file",
                    });
                }
                db_password_file = Some(PathBuf::from(v.as_ref()));
            }
            "--session-id" => {
                let v = iter.next().ok_or(ProjectorCliParseError::MissingValue {
                    flag: "--session-id",
                })?;
                session_id = Some(parse_hex_uuid(v.as_ref()).ok_or(
                    ProjectorCliParseError::InvalidValue {
                        flag: "--session-id",
                    },
                )?);
            }
            "--tenant-id" => {
                let v = iter.next().ok_or(ProjectorCliParseError::MissingValue {
                    flag: "--tenant-id",
                })?;
                tenant_id = Some(parse_hex_uuid(v.as_ref()).ok_or(
                    ProjectorCliParseError::InvalidValue {
                        flag: "--tenant-id",
                    },
                )?);
            }
            "--batch-size" => {
                let v = iter.next().ok_or(ProjectorCliParseError::MissingValue {
                    flag: "--batch-size",
                })?;
                batch_size = v.as_ref().parse::<i64>().map_err(|_| {
                    ProjectorCliParseError::InvalidValue {
                        flag: "--batch-size",
                    }
                })?;
                if batch_size <= 0 {
                    return Err(ProjectorCliParseError::InvalidValue {
                        flag: "--batch-size",
                    });
                }
            }
            "--backfill-gamma1b" => {
                backfill_gamma1b = true;
            }
            other => {
                return Err(ProjectorCliParseError::UnknownFlag {
                    flag: other.to_owned(),
                });
            }
        }
    }

    Ok(ProjectorCliOutcome::Run(Box::new(ProjectorCliArgs {
        db_host: db_host
            .ok_or(ProjectorCliParseError::MissingRequiredFlag { flag: "--db-host" })?,
        db_port,
        db_name: db_name
            .ok_or(ProjectorCliParseError::MissingRequiredFlag { flag: "--db-name" })?,
        db_user: db_user
            .ok_or(ProjectorCliParseError::MissingRequiredFlag { flag: "--db-user" })?,
        db_password_file,
        session_id: session_id.ok_or(ProjectorCliParseError::MissingRequiredFlag {
            flag: "--session-id",
        })?,
        tenant_id: tenant_id.ok_or(ProjectorCliParseError::MissingRequiredFlag {
            flag: "--tenant-id",
        })?,
        batch_size,
        backfill_gamma1b,
    })))
}

fn connect_db(args: &ProjectorCliArgs) -> Result<Client, String> {
    let mut cfg = Config::new();
    cfg.host(&args.db_host)
        .port(args.db_port)
        .dbname(&args.db_name)
        .user(&args.db_user);
    if let Some(pw_path) = &args.db_password_file {
        let raw = std::fs::read_to_string(pw_path)
            .map_err(|_| "Berkas kata sandi basis data tidak dapat dibaca.".to_owned())?;
        cfg.password(raw.trim_end_matches(['\r', '\n']));
    }
    cfg.connect(NoTls)
        .map_err(|_| "Gagal terhubung ke basis data PostgreSQL.".to_owned())
}

pub fn run_projector_main<I, S, W1, W2>(args: I, stdout: &mut W1, stderr: &mut W2) -> u8
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
    W1: Write,
    W2: Write,
{
    let parsed = match parse_projector_args(args) {
        Ok(ProjectorCliOutcome::Help) => {
            let _ = write!(stdout, "{USAGE_TEXT}");
            return EXIT_OK;
        }
        Ok(ProjectorCliOutcome::Run(cfg)) => cfg,
        Err(err) => {
            let _ = writeln!(stderr, "{err}");
            return EXIT_CONFIG_OR_USAGE;
        }
    };

    let mut client = match connect_db(&parsed) {
        Ok(c) => c,
        Err(msg) => {
            let _ = writeln!(stderr, "{msg}");
            return EXIT_RUNTIME_ERROR;
        }
    };

    if parsed.backfill_gamma1b {
        return match run_gamma1b_backfill(&mut client, &parsed.session_id, &parsed.tenant_id) {
            Ok(report) => {
                let _ = writeln!(
                    stdout,
                    "OK backfill_gamma1b (sale_legs={}, return_costs={}, flagged_review={})",
                    report.sale_legs_inserted,
                    report.return_costs_inserted,
                    report.return_costs_flagged_review
                );
                EXIT_OK
            }
            Err(err) => {
                let _ = writeln!(stderr, "{err}");
                EXIT_RUNTIME_ERROR
            }
        };
    }

    match run_projection_batch(
        &mut client,
        &parsed.session_id,
        &parsed.tenant_id,
        parsed.batch_size,
    ) {
        Ok(report) => {
            let _ = writeln!(
                stdout,
                "OK projected (scanned={}, sales={}, reversals={}, skipped={}, seq={})",
                report.events_scanned,
                report.sales_projected,
                report.reversals_projected,
                report.events_skipped_or_ignored,
                report.last_ledger_seq
            );
            EXIT_OK
        }
        Err(err) => {
            let _ = writeln!(stderr, "{err}");
            EXIT_RUNTIME_ERROR
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{parse_projector_args, ProjectorCliOutcome};

    #[test]
    fn parse_projector_args_supports_backfill_gamma1b_flag() {
        let out = parse_projector_args([
            "--db-host",
            "127.0.0.1",
            "--db-name",
            "atago",
            "--db-user",
            "atago_projector",
            "--session-id",
            "019a1101000070008000000000000102",
            "--tenant-id",
            "019a1101000070008000000000000001",
            "--backfill-gamma1b",
        ]);
        match out {
            Ok(ProjectorCliOutcome::Run(cfg)) => assert!(cfg.backfill_gamma1b),
            other => unreachable!("unexpected parse outcome: {other:?}"),
        }
    }
}
