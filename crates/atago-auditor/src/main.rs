//! Binary entrypoint for `atago-auditor` (SAD v0.4.7 sections 7.5, 8.3; ADR-0130).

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

use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use atago_auditor::cli::{parse_cli_args, AuditorCliConfig, AuditorCommand};
use atago_auditor::db::{connect_auditor_postgres, load_tenant_audit_snapshot};
use atago_auditor::error::AuditorError;
use atago_auditor::verifier::{
    verify_audit_snapshot, verify_worm_anchors_against_report, AuditOptions,
};
use atago_auditor::worm_s3::{
    encode_worm_anchor_payload, format_worm_object_key, S3SigV4WormAnchorStore, WormAnchorStore,
};

fn run_once(cfg: &AuditorCliConfig) -> Result<(), AuditorError> {
    let mut client = connect_auditor_postgres(&cfg.db)?;
    let snapshot = load_tenant_audit_snapshot(&mut client, &cfg.session)?;
    let options = AuditOptions {
        expected_webauthn_origin: cfg.expected_webauthn_origin.clone(),
        ..AuditOptions::default()
    };
    let report = verify_audit_snapshot(&snapshot, &options)?;

    let mut anchored_count = 0usize;
    let mut uploaded_key: Option<String> = None;

    if let Some(ref s3_cfg) = cfg.s3 {
        let store = S3SigV4WormAnchorStore::new(s3_cfg.clone())?;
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
            let now_us = u64::try_from(
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_err(|_| AuditorError::WormAnchorError {
                        detail: "jam sistem sebelum UNIX_EPOCH".to_owned(),
                    })?
                    .as_micros(),
            )
            .map_err(|_| AuditorError::WormAnchorError {
                detail: "timestamp mikrosekon melebihi u64".to_owned(),
            })?;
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

    println!(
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
            eprintln!("GAGAL CLI atago-auditor: {err}");
            return ExitCode::FAILURE;
        }
    };

    if cfg.command == AuditorCommand::Daemon {
        let interval = Duration::from_secs(cfg.interval_secs);
        loop {
            if let Err(err) = run_once(&cfg) {
                eprintln!("GAGAL AUDIT DAEMON: {err}");
                return ExitCode::FAILURE;
            }
            std::thread::sleep(interval);
        }
    } else if let Err(err) = run_once(&cfg) {
        eprintln!("GAGAL AUDIT: {err}");
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}
