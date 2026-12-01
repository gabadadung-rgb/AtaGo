//! Pure tests for the worker round log (Step 6H-5a, ADR-0107). The line format is locked here.

use std::cell::Cell;
use std::io::{self, ErrorKind, Write};

use atago_admit::error::WorkerError;
use atago_admit::inbox::MarkOutcome;
use atago_admit::pending_alarm::PendingStats;
use atago_admit::pending_sweep::SweepReport;
use atago_admit::process_batch::{BatchReport, EventReport};
use atago_admit::process_event::{
    Completion, EventResult, PendingEventReport, PendingResult, StuckReason,
};
use atago_admit::round_log::{
    format_round_lines, log_once_outcome, write_round_log, RoundLogError,
};
use atago_admit::tenant_loop::{
    LoopStopError, RoundReport, TenantBatchOutcome, TenantEviction, TenantLoopRunner,
};
use atago_admit::worker_config::parse_worker_config;
use atago_core::decision::RejectCode;

const TENANT: [u8; 16] = [0x11; 16];
const OTHER_TENANT: [u8; 16] = [0x22; 16];
const SESSION: [u8; 16] = [0xb2; 16];
const DEVICE: [u8; 16] = [0xd1; 16];
const PENDING_DEVICE: [u8; 16] = [0xd2; 16];
const EVENT_A: [u8; 16] = [0xe1; 16];
const EVENT_B: [u8; 16] = [0xe2; 16];
const EVENT_C: [u8; 16] = [0xe3; 16];
const PENDING_P1: [u8; 16] = [0xf1; 16];
const PENDING_P2: [u8; 16] = [0xf2; 16];

const SINGLE_TENANT_CONFIG: &str = "worker_id = worker-01\n\
seal_key_id = seal-k1\n\
pending_alarm_max_count = 10\n\
pending_alarm_max_age_secs = 60\n\
max_pending_per_tenant = 1000\n\
stuck_alarm_max_age_secs = 300\n\
tenant = 11111111111111111111111111111111 a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1\n\
event_type = sale schemas=1 step_up=no\n";

fn hex(id: [u8; 16]) -> String {
    id.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn no_sweep() -> SweepReport {
    SweepReport {
        reports: Vec::new(),
        sweep_error: None,
    }
}

fn batch(claimed: usize, events: Vec<EventReport>, sweep: SweepReport) -> BatchReport {
    BatchReport {
        claimed,
        events,
        sweep,
        pending_stats: Ok(PendingStats {
            count: 0,
            oldest_age_micros: None,
        }),
        stuck_stats: Ok(atago_admit::stuck_alarm::StuckStats {
            count: 0,
            oldest_age_micros: None,
        }),
        unknown_actor_rejects: 0,
    }
}

fn round_of(report: BatchReport) -> RoundReport {
    RoundReport {
        processed: vec![TenantBatchOutcome {
            tenant_id: TENANT,
            report,
        }],
        evicted: Vec::new(),
    }
}

fn applied() -> EventResult {
    EventResult::Done {
        completion: Completion::Applied,
        mark: MarkOutcome::Marked,
        replayed_pending: Vec::new(),
        reprocess_error: None,
    }
}

fn event(id: [u8; 16], result: EventResult) -> EventReport {
    EventReport {
        event_id: id,
        device_id: DEVICE,
        result,
    }
}

fn pending(id: [u8; 16], result: PendingResult) -> PendingEventReport {
    PendingEventReport {
        event_id: id,
        device_id: PENDING_DEVICE,
        result,
        cascaded: Vec::new(),
        cascade_error: None,
        mark_error: None,
    }
}

fn round_line(claimed: usize, events: usize, pending: usize) -> String {
    format!(
        "ROUND tenant={} claimed={claimed} events={events} pending={pending}",
        hex(TENANT)
    )
}

fn stuck_line(device: [u8; 16], event: [u8; 16], source: &str, reason: &str) -> String {
    format!(
        "STUCK tenant={} device={} event={} source={source} reason={reason}",
        hex(TENANT),
        hex(device),
        hex(event)
    )
}

fn evict_line() -> String {
    format!(
        "EVICT tenant={} session={} reason=session_not_active",
        hex(OTHER_TENANT),
        hex(SESSION)
    )
}

fn eviction() -> TenantEviction {
    TenantEviction {
        tenant_id: OTHER_TENANT,
        session_id: SESSION,
        error: WorkerError::SessionNotActive,
    }
}

struct RecordingSink {
    bytes: Vec<u8>,
    flush_points: Vec<usize>,
}

impl RecordingSink {
    fn new() -> Self {
        Self {
            bytes: Vec::new(),
            flush_points: Vec::new(),
        }
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.bytes).into_owned()
    }
}

impl Write for RecordingSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.bytes.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flush_points.push(self.bytes.len());
        Ok(())
    }
}

struct WriteFails;

impl Write for WriteFails {
    fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
        Err(io::Error::new(ErrorKind::BrokenPipe, "closed"))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct FlushFails;

impl Write for FlushFails {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Err(io::Error::new(ErrorKind::PermissionDenied, "denied"))
    }
}

#[test]
fn quiet_round_writes_nothing_and_does_not_flush() {
    let round = round_of(batch(0, Vec::new(), no_sweep()));
    assert!(format_round_lines(&round).is_empty());
    let mut sink = RecordingSink::new();
    assert_eq!(write_round_log(&mut sink, &round), Ok(()));
    assert!(sink.bytes.is_empty());
    assert!(sink.flush_points.is_empty());
}

#[test]
fn busy_round_writes_summary_then_one_line_per_stuck_row() {
    let events = vec![
        event(EVENT_A, applied()),
        event(EVENT_B, EventResult::Stuck(StuckReason::RetriesExhausted)),
        event(EVENT_C, EventResult::SkippedDeviceHalted),
    ];
    let round = round_of(batch(3, events, no_sweep()));
    assert_eq!(
        format_round_lines(&round),
        vec![
            round_line(3, 3, 0),
            stuck_line(DEVICE, EVENT_B, "event", "retries_exhausted"),
        ]
    );
}

#[test]
fn claimed_rows_without_events_still_write_the_summary() {
    let round = round_of(batch(1, Vec::new(), no_sweep()));
    assert_eq!(format_round_lines(&round), vec![round_line(1, 0, 0)]);
}

#[test]
fn sweep_pendings_and_sweep_error_are_logged_before_events() {
    let stuck = PendingResult::Stuck(StuckReason::ReprocessRejected(RejectCode::UnknownType));
    let sweep = SweepReport {
        reports: vec![pending(PENDING_P1, stuck)],
        sweep_error: Some(WorkerError::DatabaseUnavailable),
    };
    let round = round_of(batch(0, Vec::new(), sweep));
    let reason = format!("reprocess_rejected:{}", RejectCode::UnknownType.name());
    assert_eq!(
        format_round_lines(&round),
        vec![
            round_line(0, 0, 1),
            stuck_line(PENDING_DEVICE, PENDING_P1, "pending", &reason),
            format!(
                "SWEEP_ERROR tenant={} reason=database_unavailable",
                hex(TENANT)
            ),
        ]
    );
}

#[test]
fn sweep_error_alone_breaks_the_quiet_round() {
    let sweep = SweepReport {
        reports: Vec::new(),
        sweep_error: Some(WorkerError::ClockUnavailable),
    };
    let round = round_of(batch(0, Vec::new(), sweep));
    assert_eq!(
        format_round_lines(&round),
        vec![
            round_line(0, 0, 0),
            format!(
                "SWEEP_ERROR tenant={} reason=clock_unavailable",
                hex(TENANT)
            ),
        ]
    );
}

#[test]
fn nested_pendings_are_traversed_and_errors_are_named() {
    let mut inner = pending(
        PENDING_P2,
        PendingResult::Stuck(StuckReason::Lookup(WorkerError::DatabaseUnavailable)),
    );
    inner.device_id = PENDING_DEVICE;
    let mut outer = pending(PENDING_P1, PendingResult::Applied);
    outer.cascaded = vec![inner];
    outer.cascade_error = Some(WorkerError::ReprocessDepthExceeded);
    outer.mark_error = Some(WorkerError::InvalidDatabaseValue);
    let sweep = SweepReport {
        reports: vec![outer],
        sweep_error: None,
    };
    let round = round_of(batch(0, Vec::new(), sweep));
    let reprocess = |reason: &str| {
        format!(
            "REPROCESS_ERROR tenant={} event={} reason={reason}",
            hex(TENANT),
            hex(PENDING_P1)
        )
    };
    assert_eq!(
        format_round_lines(&round),
        vec![
            round_line(0, 0, 1),
            reprocess("cascade:reprocess_depth_exceeded"),
            reprocess("mark:invalid_database_value"),
            stuck_line(
                PENDING_DEVICE,
                PENDING_P2,
                "pending",
                "lookup:database_unavailable"
            ),
        ]
    );
}

#[test]
fn replayed_pendings_and_reprocess_error_follow_a_done_event() {
    let replayed = pending(
        PENDING_P1,
        PendingResult::Stuck(StuckReason::RetriesExhausted),
    );
    let result = EventResult::Done {
        completion: Completion::Applied,
        mark: MarkOutcome::Marked,
        replayed_pending: vec![replayed],
        reprocess_error: Some(WorkerError::ClockUnavailable),
    };
    let round = round_of(batch(1, vec![event(EVENT_A, result)], no_sweep()));
    assert_eq!(
        format_round_lines(&round),
        vec![
            round_line(1, 1, 0),
            stuck_line(PENDING_DEVICE, PENDING_P1, "pending", "retries_exhausted"),
            format!(
                "REPROCESS_ERROR tenant={} event={} reason=clock_unavailable",
                hex(TENANT),
                hex(EVENT_A)
            ),
        ]
    );
}

#[test]
fn database_other_codes_only_show_a_valid_sqlstate() {
    let other = |sqlstate: &str| {
        EventResult::Stuck(StuckReason::Apply(WorkerError::DatabaseOther {
            sqlstate: sqlstate.to_owned(),
        }))
    };
    let events = vec![
        event(EVENT_A, other("23P01")),
        event(EVENT_B, other("4000")),
        event(EVENT_C, other("4000a")),
    ];
    let round = round_of(batch(3, events, no_sweep()));
    assert_eq!(
        format_round_lines(&round),
        vec![
            round_line(3, 3, 0),
            stuck_line(DEVICE, EVENT_A, "event", "apply:database_other_23P01"),
            stuck_line(DEVICE, EVENT_B, "event", "apply:database_other_invalid"),
            stuck_line(DEVICE, EVENT_C, "event", "apply:database_other_invalid"),
        ]
    );
}

#[test]
fn evictions_are_written_after_the_tenant_lines() {
    let mut round = round_of(batch(1, vec![event(EVENT_A, applied())], no_sweep()));
    round.evicted.push(eviction());
    assert_eq!(
        format_round_lines(&round),
        vec![round_line(1, 1, 0), evict_line()]
    );

    let only_evicted = RoundReport {
        processed: Vec::new(),
        evicted: vec![eviction()],
    };
    assert_eq!(format_round_lines(&only_evicted), vec![evict_line()]);
}

#[test]
fn write_round_log_flushes_after_every_line() {
    let events = vec![event(
        EVENT_B,
        EventResult::Stuck(StuckReason::RetriesExhausted),
    )];
    let mut round = round_of(batch(1, events, no_sweep()));
    round.evicted.push(eviction());
    let mut sink = RecordingSink::new();
    assert_eq!(write_round_log(&mut sink, &round), Ok(()));
    let text = sink.text();
    assert_eq!(text.lines().count(), 3);
    assert!(text.ends_with('\n'));
    assert_eq!(sink.flush_points.len(), 3);
    assert_eq!(sink.flush_points.last().copied(), Some(sink.bytes.len()));
}

#[test]
fn write_and_flush_failures_are_reported_not_swallowed() {
    let round = round_of(batch(1, vec![event(EVENT_A, applied())], no_sweep()));
    assert_eq!(
        write_round_log(&mut WriteFails, &round),
        Err(RoundLogError::WriteFailed {
            io_kind: ErrorKind::BrokenPipe
        })
    );
    assert_eq!(
        write_round_log(&mut FlushFails, &round),
        Err(RoundLogError::WriteFailed {
            io_kind: ErrorKind::PermissionDenied
        })
    );
}

#[test]
fn once_mode_logs_an_ok_round_and_stays_ok() {
    let round = round_of(batch(1, vec![event(EVENT_A, applied())], no_sweep()));
    let mut sink = RecordingSink::new();
    assert_eq!(log_once_outcome(Ok(round.clone()), &mut sink), Ok(()));
    assert_eq!(
        sink.text().lines().count(),
        format_round_lines(&round).len()
    );

    let mut quiet_sink = RecordingSink::new();
    let quiet = round_of(batch(0, Vec::new(), no_sweep()));
    assert_eq!(log_once_outcome(Ok(quiet), &mut quiet_sink), Ok(()));
    assert!(quiet_sink.bytes.is_empty());
}

#[test]
fn once_mode_logs_the_evicted_round_before_returning_the_same_error() {
    let mut round = round_of(batch(1, vec![event(EVENT_A, applied())], no_sweep()));
    round.evicted.push(eviction());
    let mut sink = RecordingSink::new();
    let outcome = log_once_outcome(
        Err(LoopStopError::EvictedInOnceMode {
            round: round.clone(),
        }),
        &mut sink,
    );
    assert_eq!(
        outcome,
        Err(LoopStopError::EvictedInOnceMode {
            round: round.clone()
        })
    );
    let expected: String = format_round_lines(&round)
        .iter()
        .map(|line| format!("{line}\n"))
        .collect();
    assert_eq!(sink.text(), expected);
}

#[test]
fn once_mode_passes_a_fatal_error_through_and_a_log_failure_stops_the_process() {
    let fatal = LoopStopError::Fatal {
        tenant_id: TENANT,
        error: WorkerError::DatabaseUnavailable,
    };
    let mut sink = RecordingSink::new();
    assert_eq!(log_once_outcome(Err(fatal.clone()), &mut sink), Err(fatal));
    assert!(sink.bytes.is_empty());

    let round = round_of(batch(1, vec![event(EVENT_A, applied())], no_sweep()));
    assert_eq!(
        log_once_outcome(Ok(round), &mut WriteFails),
        Err(LoopStopError::RoundLogFailed {
            io_kind: ErrorKind::BrokenPipe
        })
    );
}

#[test]
fn run_loop_stops_without_sleeping_when_the_round_log_fails() {
    let config = parse_worker_config(SINGLE_TENANT_CONFIG).expect("config");
    let mut runner = TenantLoopRunner::from_config(&config).expect("runner");
    let batches = Cell::new(0usize);
    let mut observed = 0usize;
    let mut sleeps = 0usize;

    let stop = runner.run_loop(
        |_, _| {
            batches.set(batches.get() + 1);
            if batches.get() == 1 {
                Ok(batch(0, Vec::new(), no_sweep()))
            } else {
                Err(WorkerError::SessionNotActive)
            }
        },
        |_| {
            observed += 1;
            Err(RoundLogError::WriteFailed {
                io_kind: ErrorKind::BrokenPipe,
            })
        },
        |_| sleeps += 1,
    );

    assert_eq!(
        stop,
        LoopStopError::RoundLogFailed {
            io_kind: ErrorKind::BrokenPipe
        }
    );
    assert_eq!(observed, 1);
    assert_eq!(sleeps, 0);
}

#[test]
fn round_log_failure_is_neutral_indonesian_and_keeps_the_io_kind() {
    let error = RoundLogError::WriteFailed {
        io_kind: ErrorKind::BrokenPipe,
    };
    let stop = LoopStopError::from(error.clone());
    assert_eq!(
        stop,
        LoopStopError::RoundLogFailed {
            io_kind: ErrorKind::BrokenPipe
        }
    );
    assert!(stop.to_string().contains("Log putaran"));
    assert!(stop.to_string().contains("Proses dihentikan"));
    assert!(error.to_string().contains("Log putaran"));
}
