//! Pure unit tests for ADR-0118 item 1.2:
//! - Mandatory `max_pending_per_tenant` and `stuck_alarm_max_age_secs` config validation
//! - Pre-seal conversion `plan_pending_as_quarantine` (`PENDING_CAPACITY_EXCEEDED`)
//! - `U3` (`sync_inbox`) stuck-row age math, inclusive threshold, transition suppression,
//!   and fail-closed `RoundLogger` stderr reporting.

use std::io::{self, Write};

use atago_admit::apply::QuarantineReason;
use atago_admit::apply_plan::{plan_pending_as_quarantine, ApplyPlan};
use atago_admit::config_error::ConfigError;
use atago_admit::error::WorkerError;
use atago_admit::pending_alarm::{PendingAlarmTracker, PendingStats};
use atago_admit::pending_sweep::SweepReport;
use atago_admit::process_batch::BatchReport;
use atago_admit::round_log::{RoundLogError, RoundLogger};
use atago_admit::stuck_alarm::{
    evaluate_stuck_alarm_state, stuck_stats_from_raw, StuckAlarmState, StuckAlarmTracker,
    StuckStats,
};
use atago_admit::tenant_loop::{RoundReport, TenantBatchOutcome};
use atago_admit::worker_config::{
    parse_worker_config, PendingAlarmThresholds, StuckAlarmThresholds,
};
use atago_core::decision::Decision;
use atago_core::ids::{EventId, Hash32};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const TENANT_A: [u8; 16] = [0x11; 16];
const TENANT_B: [u8; 16] = [0x22; 16];
const SESSION_A: [u8; 16] = [0xAA; 16];
const MICROS_PER_SEC: i64 = 1_000_000;

fn base_lines() -> Vec<String> {
    vec![
        "worker_id = worker-1".to_string(),
        "seal_key_id = seal-1".to_string(),
        "tenant = 11111111111111111111111111111111 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
        "event_type = sale schemas=1 step_up=no".to_string(),
        "pending_alarm_max_count = 10".to_string(),
        "pending_alarm_max_age_secs = 60".to_string(),
        "max_pending_per_tenant = 1000".to_string(),
        "stuck_alarm_max_age_secs = 300".to_string(),
    ]
}

fn hex(id: [u8; 16]) -> String {
    id.iter().map(|b| format!("{b:02x}")).collect()
}

fn batch_with_stuck(stuck: Result<StuckStats, WorkerError>) -> BatchReport {
    BatchReport {
        claimed: 0,
        events: Vec::new(),
        sweep: SweepReport {
            reports: Vec::new(),
            sweep_error: None,
        },
        pending_stats: Ok(PendingStats {
            count: 0,
            oldest_age_micros: None,
        }),
        stuck_stats: stuck,
        unknown_actor_rejects: 0,
    }
}

fn round_for(tenant_id: [u8; 16], report: BatchReport) -> RoundReport {
    RoundReport {
        processed: vec![TenantBatchOutcome { tenant_id, report }],
        evicted: Vec::new(),
    }
}

#[test]
fn config_requires_valid_max_pending_and_stuck_alarm_settings() {
    let mut missing_cap = base_lines();
    missing_cap.remove(6);
    assert_eq!(
        parse_worker_config(&missing_cap.join("\n")),
        Err(ConfigError::MissingMaxPendingPerTenant)
    );

    let mut missing_stuck = base_lines();
    missing_stuck.remove(7);
    assert_eq!(
        parse_worker_config(&missing_stuck.join("\n")),
        Err(ConfigError::MissingStuckAlarmMaxAgeSecs)
    );

    let mut zero_cap = base_lines();
    zero_cap[6] = "max_pending_per_tenant = 0".to_string();
    assert_eq!(
        parse_worker_config(&zero_cap.join("\n")),
        Err(ConfigError::InvalidValue { line: 7 })
    );

    let mut zero_stuck = base_lines();
    zero_stuck[7] = "stuck_alarm_max_age_secs = 0".to_string();
    assert_eq!(
        parse_worker_config(&zero_stuck.join("\n")),
        Err(ConfigError::InvalidValue { line: 8 })
    );

    let mut overflow_stuck = base_lines();
    overflow_stuck[7] = format!("stuck_alarm_max_age_secs = {}", (u64::MAX / 1_000_000) + 1);
    assert_eq!(
        parse_worker_config(&overflow_stuck.join("\n")),
        Err(ConfigError::InvalidValue { line: 8 })
    );

    let mut dup_cap = base_lines();
    dup_cap.push("max_pending_per_tenant = 500".to_string());
    assert_eq!(
        parse_worker_config(&dup_cap.join("\n")),
        Err(ConfigError::DuplicateKey { line: 9 })
    );
}

#[test]
fn plan_pending_as_quarantine_converts_pending_and_refuses_non_pending() -> TestResult {
    let head = Hash32::from_bytes([0x44; 32]);
    let parent = EventId::from_bytes([0x55; 16]);
    let pending_plan = ApplyPlan {
        journal_policy: atago_core::type_registry::JournalPolicy::Required,
        decision: Decision::PendingCausal,
        new_device_head: Some(head),
        reversal_of: Some(parent),
        quarantine_reason: None,
        rows: Vec::new(),
    };

    let converted =
        plan_pending_as_quarantine(&pending_plan, QuarantineReason::PendingCapacityExceeded)?;
    assert_eq!(converted.decision, Decision::Quarantine);
    assert_eq!(converted.new_device_head, Some(head));
    assert_eq!(converted.reversal_of, Some(parent));
    assert_eq!(
        converted.quarantine_reason,
        Some(QuarantineReason::PendingCapacityExceeded)
    );
    assert!(converted.rows.is_empty());

    let ledger_plan = ApplyPlan {
        journal_policy: atago_core::type_registry::JournalPolicy::Required,
        decision: Decision::AdmitLedger,
        new_device_head: Some(head),
        reversal_of: None,
        quarantine_reason: None,
        rows: Vec::new(),
    };
    assert_eq!(
        plan_pending_as_quarantine(&ledger_plan, QuarantineReason::PendingCapacityExceeded),
        Err(WorkerError::AdmissionInconsistent)
    );
    Ok(())
}

#[test]
fn stuck_stats_and_inclusive_threshold_handle_clock_rollback() {
    assert_eq!(
        stuck_stats_from_raw(0, Some(100 * MICROS_PER_SEC), 500 * MICROS_PER_SEC),
        StuckStats {
            count: 0,
            oldest_age_micros: None,
        }
    );

    let rollback = stuck_stats_from_raw(2, Some(600 * MICROS_PER_SEC), 500 * MICROS_PER_SEC);
    assert_eq!(rollback.count, 2);
    assert_eq!(rollback.oldest_age_micros, Some(0));
    assert_eq!(rollback.oldest_age_secs(), 0);

    let cfg = StuckAlarmThresholds { max_age_secs: 300 };
    assert_eq!(
        evaluate_stuck_alarm_state(&rollback, &cfg),
        StuckAlarmState::Normal
    );

    let below_boundary = stuck_stats_from_raw(1, Some(201 * MICROS_PER_SEC), 500 * MICROS_PER_SEC);
    assert_eq!(below_boundary.oldest_age_secs(), 299);
    assert_eq!(
        evaluate_stuck_alarm_state(&below_boundary, &cfg),
        StuckAlarmState::Normal
    );

    let exact_boundary = stuck_stats_from_raw(3, Some(200 * MICROS_PER_SEC), 500 * MICROS_PER_SEC);
    assert_eq!(exact_boundary.oldest_age_secs(), 300);
    assert_eq!(
        evaluate_stuck_alarm_state(&exact_boundary, &cfg),
        StuckAlarmState::Alarm
    );
}

#[test]
fn stuck_tracker_suppresses_repeats_and_preserves_state_on_read_error() -> TestResult {
    let pending_cfg = PendingAlarmThresholds {
        max_count: 100,
        max_age_secs: 3600,
    };
    let stuck_cfg = StuckAlarmThresholds { max_age_secs: 300 };
    let mut out = Vec::new();
    let mut logger = RoundLogger::new(
        &mut out,
        PendingAlarmTracker::new(pending_cfg),
        StuckAlarmTracker::new(stuck_cfg),
    );
    let tenant_hex = hex(TENANT_A);

    // Normal -> Normal: silent.
    logger.log_round(&round_for(
        TENANT_A,
        batch_with_stuck(Ok(StuckStats {
            count: 0,
            oldest_age_micros: None,
        })),
    ))?;
    assert!(logger.writer().is_empty());

    // Normal -> Alarm: emits STUCK_ALARM state=alarm.
    let alarm_stats = StuckStats {
        count: 4,
        oldest_age_micros: Some(412 * 1_000_000),
    };
    logger.log_round(&round_for(
        TENANT_A,
        batch_with_stuck(Ok(alarm_stats.clone())),
    ))?;

    // Alarm -> Alarm: suppressed.
    logger.log_round(&round_for(TENANT_A, batch_with_stuck(Ok(alarm_stats))))?;

    // Stats read error during Alarm: logs STUCK_ALARM_ERROR without faking recovery.
    logger.log_round(&round_for(
        TENANT_A,
        batch_with_stuck(Err(WorkerError::DatabaseUnavailable)),
    ))?;

    // Alarm -> Normal: emits recovery line.
    logger.log_round(&round_for(
        TENANT_A,
        batch_with_stuck(Ok(StuckStats {
            count: 0,
            oldest_age_micros: None,
        })),
    ))?;

    // Normal -> Normal: suppressed.
    logger.log_round(&round_for(
        TENANT_A,
        batch_with_stuck(Ok(StuckStats {
            count: 0,
            oldest_age_micros: None,
        })),
    ))?;

    let rendered = String::from_utf8(out)?;
    let lines: Vec<&str> = rendered.lines().collect();
    assert_eq!(
        lines,
        vec![
            format!("STUCK_ALARM tenant={tenant_hex} state=alarm count=4 oldest_age_secs=412"),
            format!("STUCK_ALARM_ERROR tenant={tenant_hex} reason=database_unavailable"),
            format!("STUCK_ALARM tenant={tenant_hex} state=normal count=0 oldest_age_secs=0"),
        ]
    );

    // Tenant eviction also preserves alarm state across tenants.
    let mut tracker = StuckAlarmTracker::new(stuck_cfg);
    assert!(tracker
        .observe_tenant(
            TENANT_B,
            &StuckStats {
                count: 1,
                oldest_age_micros: Some(300 * 1_000_000),
            }
        )
        .is_some());
    let evicted_round = RoundReport {
        processed: Vec::new(),
        evicted: vec![atago_admit::tenant_loop::TenantEviction {
            tenant_id: TENANT_B,
            session_id: SESSION_A,
            error: WorkerError::SessionNotActive,
        }],
    };
    assert!(tracker.observe_round(&evicted_round).is_empty());
    Ok(())
}

struct FailingWriter;

impl Write for FailingWriter {
    fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
        Err(io::Error::new(io::ErrorKind::BrokenPipe, "pipe closed"))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn stuck_alarm_write_failure_halts_fail_closed() {
    let mut logger = RoundLogger::new(
        FailingWriter,
        PendingAlarmTracker::new(PendingAlarmThresholds {
            max_count: 100,
            max_age_secs: 3600,
        }),
        StuckAlarmTracker::new(StuckAlarmThresholds { max_age_secs: 300 }),
    );
    let round = round_for(
        TENANT_A,
        batch_with_stuck(Ok(StuckStats {
            count: 1,
            oldest_age_micros: Some(305 * 1_000_000),
        })),
    );
    let err = logger
        .log_round(&round)
        .expect_err("broken stderr must fail closed");
    assert!(matches!(err, RoundLogError::WriteFailed { .. }));
}
