//! Pure tests for Step 6H-5b (ADR-0108): mandatory pending alarm thresholds, age and count
//! evaluation, per-tenant state transitions, and fail-closed stderr reporting.

use std::cell::Cell;
use std::io::{self, ErrorKind, Write};

use atago_admit::config_error::ConfigError;
use atago_admit::error::WorkerError;
use atago_admit::pending_alarm::{
    evaluate_alarm_state, stats_from_raw, AlarmState, AlarmTrigger, PendingAlarmTracker,
    PendingStats,
};
use atago_admit::pending_sweep::SweepReport;
use atago_admit::process_batch::BatchReport;
use atago_admit::round_log::RoundLogger;
use atago_admit::tenant_loop::{
    LoopStopError, RoundReport, TenantBatchOutcome, TenantEviction, TenantLoopRunner,
};
use atago_admit::worker_config::{parse_worker_config, PendingAlarmThresholds};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const TENANT_A: [u8; 16] = [0x11; 16];
const TENANT_B: [u8; 16] = [0x22; 16];
const SESSION_A: [u8; 16] = [0xa1; 16];
const SESSION_B: [u8; 16] = [0xb2; 16];
const MAX_COUNT: u64 = 5;
const MAX_AGE_SECS: u64 = 120;
const MICROS_PER_SEC: i64 = 1_000_000;

fn hex(id: [u8; 16]) -> String {
    id.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn base_config_lines() -> Vec<String> {
    vec![
        "worker_id = worker-01".to_string(),
        "seal_key_id = seal-k1".to_string(),
        format!("pending_alarm_max_count = {MAX_COUNT}"),
        format!("pending_alarm_max_age_secs = {MAX_AGE_SECS}"),
        "max_pending_per_tenant = 1000".to_string(),
        "stuck_alarm_max_age_secs = 300".to_string(),
        format!("tenant = {} {}", hex(TENANT_A), hex(SESSION_A)),
        "event_type = sale schemas=1 step_up=no".to_string(),
    ]
}

fn text_without(prefix: &str) -> String {
    let lines: Vec<String> = base_config_lines()
        .into_iter()
        .filter(|line| !line.starts_with(prefix))
        .collect();
    format!(
        "{}\n",
        lines.join(
            "
"
        )
    )
}

fn text_with_extra(extra: &str) -> String {
    let mut lines = base_config_lines();
    lines.push(extra.to_string());
    format!(
        "{}\n",
        lines.join(
            "
"
        )
    )
}

fn thresholds() -> PendingAlarmThresholds {
    PendingAlarmThresholds {
        max_count: MAX_COUNT,
        max_age_secs: MAX_AGE_SECS,
    }
}

fn quiet_batch(pending_stats: Result<PendingStats, WorkerError>) -> BatchReport {
    BatchReport {
        claimed: 0,
        events: Vec::new(),
        sweep: SweepReport {
            reports: Vec::new(),
            sweep_error: None,
        },
        pending_stats,
        stuck_stats: Ok(atago_admit::stuck_alarm::StuckStats {
            count: 0,
            oldest_age_micros: None,
        }),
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
fn config_parses_mandatory_pending_alarm_thresholds() -> TestResult {
    let text = format!(
        "{}\n",
        base_config_lines().join(
            "
"
        )
    );
    let cfg = parse_worker_config(&text)?;
    assert_eq!(cfg.pending_alarm, thresholds());
    Ok(())
}

#[test]
fn config_refuses_missing_pending_alarm_max_count() {
    let text = text_without("pending_alarm_max_count");
    assert_eq!(
        parse_worker_config(&text),
        Err(ConfigError::MissingPendingAlarmMaxCount)
    );
}

#[test]
fn config_refuses_missing_pending_alarm_max_age_secs() {
    let text = text_without("pending_alarm_max_age_secs");
    assert_eq!(
        parse_worker_config(&text),
        Err(ConfigError::MissingPendingAlarmMaxAgeSecs)
    );
}

#[test]
fn config_refuses_duplicate_or_invalid_pending_alarm_thresholds() {
    let dup_count = text_with_extra("pending_alarm_max_count = 10");
    assert_eq!(
        parse_worker_config(&dup_count),
        Err(ConfigError::DuplicateKey { line: 9 })
    );

    let dup_age = text_with_extra("pending_alarm_max_age_secs = 60");
    assert_eq!(
        parse_worker_config(&dup_age),
        Err(ConfigError::DuplicateKey { line: 9 })
    );

    let zero_count = text_without("pending_alarm_max_count")
        + "pending_alarm_max_count = 0
";
    assert_eq!(
        parse_worker_config(&zero_count),
        Err(ConfigError::InvalidValue { line: 8 })
    );

    let overflow_age = text_without("pending_alarm_max_age_secs")
        + "pending_alarm_max_age_secs = 18446744073710
";
    assert_eq!(
        parse_worker_config(&overflow_age),
        Err(ConfigError::InvalidValue { line: 8 })
    );
}

#[test]
fn stats_calculation_handles_empty_elapsed_and_clock_step_back() {
    let empty = stats_from_raw(0, None, 50 * MICROS_PER_SEC);
    assert_eq!(
        empty,
        PendingStats {
            count: 0,
            oldest_age_micros: None,
        }
    );
    assert_eq!(empty.oldest_age_secs(), 0);

    let elapsed = stats_from_raw(3, Some(10 * MICROS_PER_SEC), 25 * MICROS_PER_SEC + 999_999);
    assert_eq!(elapsed.count, 3);
    assert_eq!(elapsed.oldest_age_micros, Some(15_999_999_u64));
    assert_eq!(elapsed.oldest_age_secs(), 15);

    let step_back = stats_from_raw(2, Some(30 * MICROS_PER_SEC), 28 * MICROS_PER_SEC);
    assert_eq!(step_back.oldest_age_micros, Some(0));
    assert_eq!(step_back.oldest_age_secs(), 0);
}

#[test]
fn threshold_evaluation_uses_inclusive_boundaries() {
    let cfg = thresholds();
    let below = PendingStats {
        count: MAX_COUNT - 1,
        oldest_age_micros: Some((MAX_AGE_SECS as i64 - 1) as u64 * 1_000_000),
    };
    assert_eq!(evaluate_alarm_state(&below, &cfg), AlarmState::Normal);

    let at_count = PendingStats {
        count: MAX_COUNT,
        oldest_age_micros: Some(1_000_000),
    };
    assert_eq!(
        evaluate_alarm_state(&at_count, &cfg),
        AlarmState::Alarm(AlarmTrigger::Count)
    );

    let at_age = PendingStats {
        count: 1,
        oldest_age_micros: Some(MAX_AGE_SECS * 1_000_000),
    };
    assert_eq!(
        evaluate_alarm_state(&at_age, &cfg),
        AlarmState::Alarm(AlarmTrigger::Age)
    );

    let both = PendingStats {
        count: MAX_COUNT,
        oldest_age_micros: Some(MAX_AGE_SECS * 1_000_000),
    };
    assert_eq!(
        evaluate_alarm_state(&both, &cfg),
        AlarmState::Alarm(AlarmTrigger::CountAndAge)
    );
}

#[test]
fn logger_emits_only_on_state_transitions_and_suppresses_repeats() -> TestResult {
    let mut out = Vec::new();
    let mut logger = RoundLogger::new(
        &mut out,
        PendingAlarmTracker::new(thresholds()),
        atago_admit::stuck_alarm::StuckAlarmTracker::new(
            atago_admit::worker_config::StuckAlarmThresholds { max_age_secs: 300 },
        ),
    );
    let tenant_hex = hex(TENANT_A);

    // 1. Normal -> Normal: quiet round stays silent.
    let normal_stats = PendingStats {
        count: 2,
        oldest_age_micros: Some(30_000_000),
    };
    logger.log_round(&round_for(TENANT_A, quiet_batch(Ok(normal_stats))))?;
    assert!(logger.writer().is_empty());

    // 2. Normal -> Alarm(Count): emits alarm line.
    let count_alarm = PendingStats {
        count: 5,
        oldest_age_micros: Some(45_000_000),
    };
    logger.log_round(&round_for(TENANT_A, quiet_batch(Ok(count_alarm.clone()))))?;

    // 3. Alarm(Count) -> Alarm(Count): suppressed.
    logger.log_round(&round_for(TENANT_A, quiet_batch(Ok(count_alarm))))?;

    // 4. Escalation Alarm(Count) -> Alarm(CountAndAge): emits updated trigger line.
    let both_alarm = PendingStats {
        count: 6,
        oldest_age_micros: Some(125_000_000),
    };
    logger.log_round(&round_for(TENANT_A, quiet_batch(Ok(both_alarm))))?;

    // 5. Recovery Alarm(CountAndAge) -> Normal: emits recovery line.
    let recovered = PendingStats {
        count: 0,
        oldest_age_micros: None,
    };
    logger.log_round(&round_for(TENANT_A, quiet_batch(Ok(recovered.clone()))))?;

    // 6. Normal -> Normal: suppressed.
    logger.log_round(&round_for(TENANT_A, quiet_batch(Ok(recovered))))?;

    let text = String::from_utf8(out)?;
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(
        lines,
        vec![
            format!("PENDING_ALARM tenant={tenant_hex} state=alarm trigger=count count=5 oldest_age_secs=45"),
            format!("PENDING_ALARM tenant={tenant_hex} state=alarm trigger=count_and_age count=6 oldest_age_secs=125"),
            format!("PENDING_ALARM tenant={tenant_hex} state=normal count=0 oldest_age_secs=0"),
        ]
    );
    Ok(())
}

#[test]
fn stats_error_and_eviction_do_not_fake_alarm_recovery() -> TestResult {
    let mut out = Vec::new();
    let mut logger = RoundLogger::new(
        &mut out,
        PendingAlarmTracker::new(thresholds()),
        atago_admit::stuck_alarm::StuckAlarmTracker::new(
            atago_admit::worker_config::StuckAlarmThresholds { max_age_secs: 300 },
        ),
    );
    let tenant_a_hex = hex(TENANT_A);
    let tenant_b_hex = hex(TENANT_B);

    let alarm_stats = PendingStats {
        count: 5,
        oldest_age_micros: Some(10_000_000),
    };
    logger.log_round(&round_for(TENANT_A, quiet_batch(Ok(alarm_stats.clone()))))?;
    logger.log_round(&round_for(TENANT_B, quiet_batch(Ok(alarm_stats.clone()))))?;

    // Non-fatal stats error on Tenant A logs error without resetting its Alarm state.
    logger.log_round(&round_for(
        TENANT_A,
        quiet_batch(Err(WorkerError::DatabaseUnavailable)),
    ))?;

    // Tenant B is evicted without emitting a fake normal recovery line.
    let evicted_round = RoundReport {
        processed: Vec::new(),
        evicted: vec![TenantEviction {
            tenant_id: TENANT_B,
            session_id: SESSION_B,
            error: WorkerError::SessionNotActive,
        }],
    };
    logger.log_round(&evicted_round)?;

    // Tenant A stats succeed again still in Alarm(Count): suppressed because state stayed Alarm(Count).
    logger.log_round(&round_for(TENANT_A, quiet_batch(Ok(alarm_stats))))?;

    let text = String::from_utf8(out)?;
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(
        lines,
        vec![
            format!("PENDING_ALARM tenant={tenant_a_hex} state=alarm trigger=count count=5 oldest_age_secs=10"),
            format!("PENDING_ALARM tenant={tenant_b_hex} state=alarm trigger=count count=5 oldest_age_secs=10"),
            format!("PENDING_ALARM_ERROR tenant={tenant_a_hex} reason=database_unavailable"),
            format!("EVICT tenant={tenant_b_hex} session={} reason=session_not_active", hex(SESSION_B)),
        ]
    );
    Ok(())
}

struct FailingWriter {
    fail_on_flush: bool,
    writes: Cell<usize>,
}

impl Write for FailingWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.writes.set(self.writes.get().saturating_add(1));
        if self.fail_on_flush {
            Ok(buf.len())
        } else {
            Err(io::Error::new(ErrorKind::BrokenPipe, "broken pipe"))
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.fail_on_flush {
            Err(io::Error::new(ErrorKind::WriteZero, "flush failed"))
        } else {
            Ok(())
        }
    }
}

#[test]
fn stderr_failure_on_alarm_write_or_flush_halts_loop_fail_closed() -> TestResult {
    let text = format!(
        "{}\n",
        base_config_lines().join(
            "
"
        )
    );
    let cfg = parse_worker_config(&text)?;
    let mut runner = TenantLoopRunner::from_config(&cfg)?;

    let mut sink = FailingWriter {
        fail_on_flush: true,
        writes: Cell::new(0),
    };
    let mut logger = RoundLogger::new(
        &mut sink,
        PendingAlarmTracker::new(cfg.pending_alarm),
        atago_admit::stuck_alarm::StuckAlarmTracker::new(
            atago_admit::worker_config::StuckAlarmThresholds { max_age_secs: 300 },
        ),
    );

    let stop = runner.run_loop(
        |_session, _worker_id| {
            Ok(quiet_batch(Ok(PendingStats {
                count: MAX_COUNT,
                oldest_age_micros: Some(1_000_000),
            })))
        },
        |round| logger.log_round(round),
        |_duration| {},
    );

    assert_eq!(
        stop,
        LoopStopError::RoundLogFailed {
            io_kind: ErrorKind::WriteZero
        }
    );
    Ok(())
}
