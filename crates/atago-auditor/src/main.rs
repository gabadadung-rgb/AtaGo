//! Binary entrypoint for `atago-auditor`
//! (SAD v0.4.7 sections 7.5, 8.3; ADR-0130, ADR-0131).

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented,
    clippy::float_arithmetic,
    clippy::indexing_slicing,
    clippy::fallible_impl_from
)]

use std::io::Write;
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use atago_auditor::checkpoint_v6_verify::verify_all_checkpoints_v6;
use atago_auditor::cli::{parse_cli_args, AuditorCliConfig, AuditorCommand};
use atago_auditor::db::{connect_auditor_postgres_with_mtls, load_tenant_audit_snapshot_with_v6};
use atago_auditor::error::AuditorError;
use atago_auditor::reject_log_archive::{archive_reject_log, verify_reject_logs};
use atago_auditor::verifier::{
    verify_audit_snapshot_v2, verify_worm_anchors_against_report, AuditOptions,
};
use atago_auditor::worm_s3::{
    encode_worm_anchor_payload, format_worm_object_key, S3SigV4WormAnchorStore, WormAnchorStore,
};

fn current_unix_us() -> Result<u64, AuditorError> {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| AuditorError::WormAnchorError {
                detail: "jam sistem sebelum UNIX_EPOCH".to_owned(),
            })?
            .as_micros(),
    )
    .map_err(|_| AuditorError::WormAnchorError {
        detail: "timestamp mikrosekon melebihi u64".to_owned(),
    })
}

fn run_once<WOut: Write>(cfg: &AuditorCliConfig, stdout: &mut WOut) -> Result<(), AuditorError> {
    if cfg.command == AuditorCommand::ArchiveRejectLog {
        let s3_cfg = cfg
            .s3
            .as_ref()
            .ok_or_else(|| AuditorError::InvalidArgument {
                detail: "konfigurasi WORM S3 wajib diisi".to_owned(),
            })?;
        let log_path =
            cfg.reject_log_file
                .as_deref()
                .ok_or_else(|| AuditorError::InvalidArgument {
                    detail: "--reject-log-file wajib diisi".to_owned(),
                })?;
        let archive_date =
            cfg.archive_date
                .as_deref()
                .ok_or_else(|| AuditorError::InvalidArgument {
                    detail: "--archive-date wajib diisi".to_owned(),
                })?;
        let log_bytes = std::fs::read(log_path).map_err(|e| AuditorError::InvalidArgument {
            detail: format!("berkas reject log gagal dibaca: {e}"),
        })?;
        let store = S3SigV4WormAnchorStore::new_with_mtls(s3_cfg.clone(), cfg.s3_mtls.clone())?;
        let now_us = current_unix_us()?;
        let receipt = archive_reject_log(
            &store,
            &s3_cfg.key_prefix,
            &cfg.session.tenant_id,
            archive_date,
            &log_bytes,
            now_us,
        )?;
        let _ = writeln!(
            stdout,
            "REJECT_LOG ARCHIVED: key={} lines={} sha256={}",
            receipt.key, receipt.line_count, receipt.payload_sha256_hex
        );
        return Ok(());
    }

    if cfg.command == AuditorCommand::VerifyRejectLogs {
        let s3_cfg = cfg
            .s3
            .as_ref()
            .ok_or_else(|| AuditorError::InvalidArgument {
                detail: "konfigurasi WORM S3 wajib diisi".to_owned(),
            })?;
        let store = S3SigV4WormAnchorStore::new_with_mtls(s3_cfg.clone(), cfg.s3_mtls.clone())?;
        let summary = verify_reject_logs(&store, &s3_cfg.key_prefix, &cfg.session.tenant_id)?;
        let _ = writeln!(
            stdout,
            "REJECT_LOG VERIFIED: objects={} lines={} manifest_sha256={}",
            summary.checked_objects,
            summary.verified_lines,
            summary.manifest_sha256_hex.as_deref().unwrap_or("-")
        );
        return Ok(());
    }

    let mut client = connect_auditor_postgres_with_mtls(&cfg.db, &cfg.db_mtls)?;
    let (snapshot, checkpoints_v2, checkpoints_v6) =
        load_tenant_audit_snapshot_with_v6(&mut client, &cfg.session)?;
    let options = AuditOptions {
        expected_webauthn_origin: cfg.expected_webauthn_origin.clone(),
        ..AuditOptions::default()
    };
    let report = verify_audit_snapshot_v2(&snapshot, &checkpoints_v2, &options)?;
    verify_all_checkpoints_v6(&checkpoints_v6)?;

    let mut anchored_count = 0usize;
    let mut uploaded_key: Option<String> = None;

    if let Some(ref s3_cfg) = cfg.s3 {
        let store = S3SigV4WormAnchorStore::new_with_mtls(s3_cfg.clone(), cfg.s3_mtls.clone())?;
        anchored_count = verify_worm_anchors_against_report(&store, &s3_cfg.key_prefix, &report)?;

        if matches!(
            cfg.command,
            AuditorCommand::AnchorOnce | AuditorCommand::Daemon
        ) {
            if report.total_ledger_events == 0 {
                return Err(AuditorError::WormAnchorError {
                    detail: "ledger kosong; belum ada head_event_hash untuk dijangkarkan"
                        .to_owned(),
                });
            }
            let now_us = current_unix_us()?;
            let key = format_worm_object_key(
                &s3_cfg.key_prefix,
                &report.tenant_id,
                report.last_seq,
                now_us,
                &report.head_event_hash,
            )?;
            let payload = encode_worm_anchor_payload(&report.tenant_id, &report.head_event_hash);
            let receipt = store.put_anchor(&key, &payload)?;
            uploaded_key = Some(receipt.key);
        }
    }

    let _ = writeln!(
        stdout,
        "AUDIT OK: total={} offline_vault={} web_vt={} parked={} last_seq={} worm_verified={} anchored={}",
        report.total_ledger_events,
        report.offline_vault_events,
        report.web_virtual_terminal_events,
        report.parked_device_events,
        report.last_seq,
        anchored_count,
        uploaded_key.as_deref().unwrap_or("-")
    );
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cfg = match parse_cli_args(&args) {
        Ok(c) => c,
        Err(err) => {
            let mut stderr = std::io::stderr().lock();
            let _ = writeln!(stderr, "GAGAL CLI atago-auditor: {err}");
            return ExitCode::FAILURE;
        }
    };

    let mut stdout = std::io::stdout().lock();
    if cfg.command == AuditorCommand::Daemon {
        let interval = Duration::from_secs(cfg.interval_secs);
        loop {
            if let Err(err) = run_once(&cfg, &mut stdout) {
                let mut stderr = std::io::stderr().lock();
                let _ = writeln!(stderr, "GAGAL AUDIT DAEMON: {err}");
                return ExitCode::FAILURE;
            }
            std::thread::sleep(interval);
        }
    } else if let Err(err) = run_once(&cfg, &mut stdout) {
        let mut stderr = std::io::stderr().lock();
        let _ = writeln!(stderr, "GAGAL AUDIT: {err}");
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}
