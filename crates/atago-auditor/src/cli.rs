//! CLI parser for `atago-auditor`
//! (`audit-once`, `anchor-once`, `verify-worm`, `daemon`, `archive-reject-log`, `verify-reject-logs`).

use std::path::PathBuf;

use atago_core::constants::UUID_LEN;
use zeroize::Zeroizing;

use crate::db::DbConnectParams;
use crate::error::AuditorError;
use crate::reject_log_archive::{validate_archive_date, DEFAULT_REJECT_LOG_PREFIX};
use crate::session::AuditorSession;
use crate::tls_config::{
    check_db_host_for_mode, validate_db_tls_params, validate_mtls_crl_params, DbSslMode,
    DbTlsCliParams, MtlsCrlParams, TlsConfigError,
};
use crate::worm_s3::{
    ObjectLockMode, S3EndpointConfig, S3UrlStyle, WormSecurityProfile, DEFAULT_WORM_RETAIN_DAYS,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditorCommand {
    AuditOnce,
    AnchorOnce,
    VerifyWorm,
    Daemon,
    ArchiveRejectLog,
    VerifyRejectLogs,
}

#[derive(Debug, Clone)]
pub struct AuditorCliConfig {
    pub command: AuditorCommand,
    pub db: DbConnectParams,
    pub db_mtls: MtlsCrlParams,
    pub session: AuditorSession,
    pub expected_webauthn_origin: Option<String>,
    pub s3: Option<S3EndpointConfig>,
    pub s3_mtls: MtlsCrlParams,
    pub interval_secs: u64,
    pub reject_log_file: Option<PathBuf>,
    pub archive_date: Option<String>,
}

#[derive(Default)]
struct S3Draft {
    endpoint_url: Option<String>,
    region: Option<String>,
    bucket: Option<String>,
    key_prefix: Option<String>,
    access_key_env: Option<String>,
    secret_key_env: Option<String>,
    session_token_env: Option<String>,
    ca_cert_path: Option<PathBuf>,
    crl_path: Option<PathBuf>,
    client_cert_path: Option<PathBuf>,
    client_key_path: Option<PathBuf>,
    url_style: S3UrlStyle,
    kms_key_id: Option<String>,
    lock_mode: Option<ObjectLockMode>,
    retain_days: u32,
    compatible_profile: bool,
    sse_aes256: bool,
}

pub fn parse_cli_args(args: &[String]) -> Result<AuditorCliConfig, AuditorError> {
    let first = args.first().ok_or_else(|| AuditorError::InvalidArgument {
        detail: "subperintah wajib diisi (audit-once | anchor-once | verify-worm | daemon | archive-reject-log | verify-reject-logs)"
            .to_owned(),
    })?;
    let command = match first.as_str() {
        "audit-once" => AuditorCommand::AuditOnce,
        "anchor-once" => AuditorCommand::AnchorOnce,
        "verify-worm" => AuditorCommand::VerifyWorm,
        "daemon" => AuditorCommand::Daemon,
        "archive-reject-log" => AuditorCommand::ArchiveRejectLog,
        "verify-reject-logs" => AuditorCommand::VerifyRejectLogs,
        other => {
            return Err(AuditorError::InvalidArgument {
                detail: format!("subperintah tidak dikenal: {other}"),
            });
        }
    };

    let mut db_host = "/var/run/postgresql".to_owned();
    let mut db_port: u16 = 5432;
    let mut db_name = "atago".to_owned();
    let mut db_user = "atago_auditor".to_owned();
    let mut db_password_env: Option<String> = None;
    let mut db_ssl_mode = DbSslMode::Disable;
    let mut db_ssl_root_cert: Option<PathBuf> = None;
    let mut db_ssl_crl: Option<PathBuf> = None;
    let mut db_ssl_cert: Option<PathBuf> = None;
    let mut db_ssl_key: Option<PathBuf> = None;

    let mut tenant_id: Option<[u8; UUID_LEN]> = None;
    let mut session_id: Option<[u8; UUID_LEN]> = None;
    let mut expected_webauthn_origin: Option<String> = None;
    let mut interval_secs: u64 = 3_600;
    let mut reject_log_file: Option<PathBuf> = None;
    let mut archive_date: Option<String> = None;

    let mut s3_draft = S3Draft {
        retain_days: DEFAULT_WORM_RETAIN_DAYS,
        ..S3Draft::default()
    };

    let mut idx = 1usize;
    while idx < args.len() {
        let flag = args.get(idx).ok_or_else(|| AuditorError::InvalidArgument {
            detail: "argumen CLI habis".to_owned(),
        })?;
        match flag.as_str() {
            "--db-host" => db_host = take_value(args, &mut idx, "--db-host")?,
            "--db-port" => {
                let raw = take_value(args, &mut idx, "--db-port")?;
                db_port = raw
                    .parse::<u16>()
                    .map_err(|_| AuditorError::InvalidArgument {
                        detail: format!("--db-port tidak valid: {raw}"),
                    })?;
            }
            "--db-name" => db_name = take_value(args, &mut idx, "--db-name")?,
            "--db-user" => db_user = take_value(args, &mut idx, "--db-user")?,
            "--db-password-env" => {
                db_password_env = Some(take_value(args, &mut idx, "--db-password-env")?)
            }
            "--db-ssl-mode" => {
                let raw = take_value(args, &mut idx, "--db-ssl-mode")?;
                db_ssl_mode = DbSslMode::parse(&raw).map_err(AuditorError::TlsConfig)?;
            }
            "--db-ssl-root-cert" => {
                db_ssl_root_cert = Some(PathBuf::from(take_value(
                    args,
                    &mut idx,
                    "--db-ssl-root-cert",
                )?));
            }
            "--db-ssl-crl" => {
                db_ssl_crl = Some(PathBuf::from(take_value(args, &mut idx, "--db-ssl-crl")?));
            }
            "--db-ssl-cert" => {
                db_ssl_cert = Some(PathBuf::from(take_value(args, &mut idx, "--db-ssl-cert")?));
            }
            "--db-ssl-key" => {
                db_ssl_key = Some(PathBuf::from(take_value(args, &mut idx, "--db-ssl-key")?));
            }
            "--tenant-id" => {
                let raw = take_value(args, &mut idx, "--tenant-id")?;
                tenant_id = Some(parse_uuid_hex(&raw)?);
            }
            "--session-id" => {
                let raw = take_value(args, &mut idx, "--session-id")?;
                session_id = Some(parse_uuid_hex(&raw)?);
            }
            "--expected-webauthn-origin" => {
                expected_webauthn_origin =
                    Some(take_value(args, &mut idx, "--expected-webauthn-origin")?);
            }
            "--interval-secs" => {
                let raw = take_value(args, &mut idx, "--interval-secs")?;
                interval_secs = raw
                    .parse::<u64>()
                    .map_err(|_| AuditorError::InvalidArgument {
                        detail: format!("--interval-secs tidak valid: {raw}"),
                    })?;
                if interval_secs == 0 {
                    return Err(AuditorError::InvalidArgument {
                        detail: "--interval-secs harus >= 1".to_owned(),
                    });
                }
            }
            "--reject-log-file" => {
                reject_log_file = Some(PathBuf::from(take_value(
                    args,
                    &mut idx,
                    "--reject-log-file",
                )?));
            }
            "--archive-date" => {
                let raw = take_value(args, &mut idx, "--archive-date")?;
                archive_date = Some(validate_archive_date(&raw)?);
            }
            "--worm-s3-endpoint" => {
                s3_draft.endpoint_url = Some(take_value(args, &mut idx, "--worm-s3-endpoint")?);
            }
            "--worm-s3-region" => {
                s3_draft.region = Some(take_value(args, &mut idx, "--worm-s3-region")?);
            }
            "--worm-s3-bucket" => {
                s3_draft.bucket = Some(take_value(args, &mut idx, "--worm-s3-bucket")?);
            }
            "--worm-s3-prefix" => {
                s3_draft.key_prefix = Some(take_value(args, &mut idx, "--worm-s3-prefix")?);
            }
            "--worm-s3-access-key-env" => {
                s3_draft.access_key_env =
                    Some(take_value(args, &mut idx, "--worm-s3-access-key-env")?);
            }
            "--worm-s3-secret-key-env" => {
                s3_draft.secret_key_env =
                    Some(take_value(args, &mut idx, "--worm-s3-secret-key-env")?);
            }
            "--worm-s3-session-token-env" => {
                s3_draft.session_token_env =
                    Some(take_value(args, &mut idx, "--worm-s3-session-token-env")?);
            }
            "--worm-s3-ca-cert" => {
                s3_draft.ca_cert_path = Some(PathBuf::from(take_value(
                    args,
                    &mut idx,
                    "--worm-s3-ca-cert",
                )?));
            }
            "--worm-s3-crl" => {
                s3_draft.crl_path =
                    Some(PathBuf::from(take_value(args, &mut idx, "--worm-s3-crl")?));
            }
            "--worm-s3-client-cert" => {
                s3_draft.client_cert_path = Some(PathBuf::from(take_value(
                    args,
                    &mut idx,
                    "--worm-s3-client-cert",
                )?));
            }
            "--worm-s3-client-key" => {
                s3_draft.client_key_path = Some(PathBuf::from(take_value(
                    args,
                    &mut idx,
                    "--worm-s3-client-key",
                )?));
            }
            "--worm-s3-kms-key-id" => {
                s3_draft.kms_key_id = Some(take_value(args, &mut idx, "--worm-s3-kms-key-id")?);
            }
            "--worm-s3-lock-mode" => {
                let raw = take_value(args, &mut idx, "--worm-s3-lock-mode")?;
                s3_draft.lock_mode = Some(ObjectLockMode::parse(&raw)?);
            }
            "--worm-s3-retain-days" => {
                let raw = take_value(args, &mut idx, "--worm-s3-retain-days")?;
                s3_draft.retain_days =
                    raw.parse::<u32>()
                        .map_err(|_| AuditorError::InvalidArgument {
                            detail: format!("--worm-s3-retain-days tidak valid: {raw}"),
                        })?;
            }
            "--worm-s3-virtual-hosted" => s3_draft.url_style = S3UrlStyle::VirtualHosted,
            "--worm-s3-compatible-profile" => s3_draft.compatible_profile = true,
            "--worm-s3-sse-aes256" => s3_draft.sse_aes256 = true,
            unknown => {
                return Err(AuditorError::InvalidArgument {
                    detail: format!("opsi CLI tidak dikenal: {unknown}"),
                });
            }
        }
        idx = idx.saturating_add(1);
    }

    validate_db_tls_params(db_ssl_mode, db_ssl_root_cert.as_deref())
        .map_err(AuditorError::TlsConfig)?;
    check_db_host_for_mode(&db_host, db_ssl_mode).map_err(AuditorError::TlsConfig)?;
    let db_mtls = validate_mtls_crl_params(
        db_ssl_crl.as_deref(),
        db_ssl_cert.as_deref(),
        db_ssl_key.as_deref(),
    )
    .map_err(AuditorError::TlsConfig)?;
    if db_ssl_mode == DbSslMode::Disable
        && (db_mtls.crl_path.is_some() || db_mtls.client_identity.is_some())
    {
        return Err(AuditorError::TlsConfig(
            TlsConfigError::UnexpectedCrlOrClientIdentityWhenDisabled,
        ));
    }

    let password = match db_password_env {
        Some(ref var) => Some(read_nonempty_env(var)?),
        None => None,
    };

    let tenant_id = tenant_id.ok_or_else(|| AuditorError::InvalidArgument {
        detail: "--tenant-id wajib diisi".to_owned(),
    })?;

    let needs_db_session = matches!(
        command,
        AuditorCommand::AuditOnce
            | AuditorCommand::AnchorOnce
            | AuditorCommand::VerifyWorm
            | AuditorCommand::Daemon
    );
    let resolved_session_id = if needs_db_session {
        session_id.ok_or_else(|| AuditorError::InvalidArgument {
            detail: "--session-id wajib diisi".to_owned(),
        })?
    } else {
        session_id.unwrap_or([0u8; UUID_LEN])
    };

    if command == AuditorCommand::ArchiveRejectLog {
        if reject_log_file.is_none() {
            return Err(AuditorError::InvalidArgument {
                detail: "--reject-log-file wajib diisi untuk archive-reject-log".to_owned(),
            });
        }
        if archive_date.is_none() {
            return Err(AuditorError::InvalidArgument {
                detail: "--archive-date wajib diisi untuk archive-reject-log".to_owned(),
            });
        }
    }

    let s3_mtls = validate_mtls_crl_params(
        s3_draft.crl_path.as_deref(),
        s3_draft.client_cert_path.as_deref(),
        s3_draft.client_key_path.as_deref(),
    )
    .map_err(AuditorError::TlsConfig)?;
    let s3 = finalize_s3_config(command, &s3_draft)?;

    Ok(AuditorCliConfig {
        command,
        db: DbConnectParams {
            host: db_host,
            port: db_port,
            db_name,
            user: db_user,
            password,
            tls: DbTlsCliParams {
                mode: db_ssl_mode,
                root_cert: db_ssl_root_cert,
            },
        },
        db_mtls,
        session: AuditorSession {
            session_id: resolved_session_id,
            tenant_id,
        },
        expected_webauthn_origin,
        s3,
        s3_mtls,
        interval_secs,
        reject_log_file,
        archive_date,
    })
}

fn finalize_s3_config(
    command: AuditorCommand,
    draft: &S3Draft,
) -> Result<Option<S3EndpointConfig>, AuditorError> {
    let any_s3 = draft.endpoint_url.is_some()
        || draft.region.is_some()
        || draft.bucket.is_some()
        || draft.access_key_env.is_some()
        || draft.secret_key_env.is_some();

    if !any_s3 {
        if matches!(
            command,
            AuditorCommand::AnchorOnce
                | AuditorCommand::VerifyWorm
                | AuditorCommand::Daemon
                | AuditorCommand::ArchiveRejectLog
                | AuditorCommand::VerifyRejectLogs
        ) {
            return Err(AuditorError::InvalidArgument {
                detail:
                    "konfigurasi WORM S3 wajib diisi untuk subperintah anchor/verify-worm/daemon/reject-log"
                        .to_owned(),
            });
        }
        return Ok(None);
    }

    let endpoint_url = draft
        .endpoint_url
        .clone()
        .ok_or_else(|| AuditorError::InvalidArgument {
            detail: "--worm-s3-endpoint wajib diisi".to_owned(),
        })?;
    let region = draft
        .region
        .clone()
        .ok_or_else(|| AuditorError::InvalidArgument {
            detail: "--worm-s3-region wajib diisi".to_owned(),
        })?;
    let bucket = draft
        .bucket
        .clone()
        .ok_or_else(|| AuditorError::InvalidArgument {
            detail: "--worm-s3-bucket wajib diisi".to_owned(),
        })?;
    let access_key_env =
        draft
            .access_key_env
            .as_deref()
            .ok_or_else(|| AuditorError::InvalidArgument {
                detail: "--worm-s3-access-key-env wajib diisi".to_owned(),
            })?;
    let secret_key_env =
        draft
            .secret_key_env
            .as_deref()
            .ok_or_else(|| AuditorError::InvalidArgument {
                detail: "--worm-s3-secret-key-env wajib diisi".to_owned(),
            })?;

    let access_key_id = read_nonempty_env(access_key_env)?;
    let secret_access_key = Zeroizing::new(read_nonempty_env(secret_key_env)?);
    let session_token = match draft.session_token_env.as_deref() {
        Some(var) => Some(Zeroizing::new(read_nonempty_env(var)?)),
        None => None,
    };

    let security_profile = if draft.compatible_profile {
        WormSecurityProfile::S3Compatible {
            sse_aes256: draft.sse_aes256,
            object_lock: draft.lock_mode.map(|m| (m, draft.retain_days)),
        }
    } else {
        WormSecurityProfile::StrictAwsKmsObjectLock {
            kms_key_id: draft.kms_key_id.clone(),
            lock_mode: draft.lock_mode.unwrap_or(ObjectLockMode::Compliance),
            retain_days: draft.retain_days,
        }
    };

    let default_prefix = match command {
        AuditorCommand::ArchiveRejectLog | AuditorCommand::VerifyRejectLogs => {
            DEFAULT_REJECT_LOG_PREFIX
        }
        _ => "anchors",
    };

    Ok(Some(S3EndpointConfig {
        endpoint_url,
        region,
        bucket,
        key_prefix: draft
            .key_prefix
            .clone()
            .unwrap_or_else(|| default_prefix.to_owned()),
        access_key_id,
        secret_access_key,
        session_token,
        ca_cert_path: draft.ca_cert_path.clone(),
        url_style: draft.url_style,
        security_profile,
    }))
}

fn take_value(args: &[String], idx: &mut usize, flag: &str) -> Result<String, AuditorError> {
    let next = idx.saturating_add(1);
    let val = args
        .get(next)
        .ok_or_else(|| AuditorError::InvalidArgument {
            detail: format!("nilai untuk opsi {flag} tidak ada"),
        })?;
    *idx = next;
    Ok(val.clone())
}

fn read_nonempty_env(var_name: &str) -> Result<String, AuditorError> {
    let val = std::env::var(var_name).map_err(|_| AuditorError::InvalidArgument {
        detail: format!("variabel lingkungan '{var_name}' tidak terpasang"),
    })?;
    if val.trim().is_empty() {
        return Err(AuditorError::InvalidArgument {
            detail: format!("variabel lingkungan '{var_name}' kosong"),
        });
    }
    Ok(val)
}

pub fn parse_uuid_hex(raw: &str) -> Result<[u8; UUID_LEN], AuditorError> {
    let clean: String = raw.chars().filter(|&c| c != '-').collect();
    if clean.len() != UUID_LEN * 2 {
        return Err(AuditorError::InvalidArgument {
            detail: format!("UUID '{raw}' harus 32 digit heksadesimal"),
        });
    }
    let mut out = [0u8; UUID_LEN];
    let bytes = clean.as_bytes();
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = hex_val(
            *bytes
                .get(i * 2)
                .ok_or_else(|| AuditorError::InvalidArgument {
                    detail: "UUID invalid".to_owned(),
                })?,
        )?;
        let lo = hex_val(
            *bytes
                .get(i * 2 + 1)
                .ok_or_else(|| AuditorError::InvalidArgument {
                    detail: "UUID invalid".to_owned(),
                })?,
        )?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_val(b: u8) -> Result<u8, AuditorError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(AuditorError::InvalidArgument {
            detail: "karakter hex UUID tidak valid".to_owned(),
        }),
    }
}
