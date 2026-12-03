//! Round log of the worker (Step 6H-5a, ADR-0107). Turns a `RoundReport` into `key=value`
//! lines for stderr. Ids and stable reason names only: no payload, signature, or key.

use std::fmt;
use std::io::{ErrorKind, Write};

use crate::error::WorkerError;
use crate::pending_alarm::{AlarmState, AlarmTransition, PendingAlarmTracker};
use crate::process_batch::{BatchReport, EventReport};
use crate::process_event::{EventResult, PendingEventReport, PendingResult, StuckReason};
use crate::quarantine_release::{
    DismissAuthError, EventDismissOutcome, EventReleaseOutcome, QueueDismissOutcomeReport,
    QueueDismissReport, QueueReleaseOutcomeReport, QueueReleaseReport, QueueRequestStatus,
    ReleaseAuthError,
};
use crate::reject_log::hex16;
use crate::stuck_alarm::{StuckAlarmState, StuckAlarmTracker, StuckAlarmTransition};
use crate::tenant_loop::{LoopStopError, RoundReport, TenantEviction};

const KEY_ROUND: &str = "ROUND";
const KEY_STUCK: &str = "STUCK";
const KEY_EVICT: &str = "EVICT";
const KEY_SWEEP_ERROR: &str = "SWEEP_ERROR";
const KEY_REPROCESS_ERROR: &str = "REPROCESS_ERROR";
const KEY_PENDING_ALARM: &str = "PENDING_ALARM";
const KEY_PENDING_ALARM_ERROR: &str = "PENDING_ALARM_ERROR";
const KEY_STUCK_ALARM: &str = "STUCK_ALARM";
const KEY_STUCK_ALARM_ERROR: &str = "STUCK_ALARM_ERROR";
const KEY_QRELEASE: &str = "QRELEASE";
const KEY_QRELEASE_ITEM: &str = "QRELEASE_ITEM";
const KEY_QRELEASE_AUTH_REJECTED: &str = "QRELEASE_AUTH_REJECTED";
const KEY_QRELEASE_DEFERRED: &str = "QRELEASE_DEFERRED";
const KEY_QRELEASE_ERROR: &str = "QRELEASE_ERROR";
const KEY_QDISMISS: &str = "QDISMISS";
const KEY_QDISMISS_ITEM: &str = "QDISMISS_ITEM";
const KEY_QDISMISS_AUTH_REJECTED: &str = "QDISMISS_AUTH_REJECTED";
const KEY_QDISMISS_DEFERRED: &str = "QDISMISS_DEFERRED";
const STATE_ALARM: &str = "alarm";
const STATE_NORMAL: &str = "normal";
const SOURCE_EVENT: &str = "event";
const SOURCE_PENDING: &str = "pending";
/// Length of a PostgreSQL SQLSTATE code.
const SQLSTATE_LEN: usize = 5;

/// The round log could not be written (ADR-0107 decision 3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RoundLogError {
    WriteFailed { io_kind: ErrorKind },
}

impl fmt::Display for RoundLogError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self::WriteFailed { io_kind } = self;
        write!(
            f,
            "Log putaran worker gagal ditulis ({io_kind:?}). Proses dihentikan."
        )
    }
}

impl std::error::Error for RoundLogError {}

/// Log lines of one round, without trailing newlines. A quiet round gives no lines. Per
/// tenant: the summary, sweep pendings, the sweep error, then rows. Evictions come last.
pub fn format_round_lines(round: &RoundReport) -> Vec<String> {
    let mut out = Vec::new();
    for outcome in &round.processed {
        push_batch_lines(&mut out, &hex16(&outcome.tenant_id), &outcome.report);
    }
    for eviction in &round.evicted {
        out.push(format_eviction(eviction));
    }
    out
}

/// Writes every line and flushes after each one. A failed write or flush is an error.
pub fn write_round_log<W: Write>(out: &mut W, round: &RoundReport) -> Result<(), RoundLogError> {
    for line in format_round_lines(round) {
        write_line_flushed(out, &line)?;
    }
    Ok(())
}

/// `--once` mode: logs the single round, including the one inside `EvictedInOnceMode`, then
/// returns the outcome. A fatal error carries no round and writes nothing.
pub fn log_once_outcome<W: Write>(
    outcome: Result<RoundReport, LoopStopError>,
    out: &mut W,
) -> Result<(), LoopStopError> {
    match outcome {
        Ok(round) => write_round_log(out, &round).map_err(LoopStopError::from),
        Err(LoopStopError::EvictedInOnceMode { round }) => {
            write_round_log(out, &round).map_err(LoopStopError::from)?;
            Err(LoopStopError::EvictedInOnceMode { round })
        }
        Err(other) => Err(other),
    }
}

/// Stateful round and alarm logger for stderr (ADR-0107, ADR-0108, ADR-0118).
pub struct RoundLogger<W: Write> {
    out: W,
    alarm_tracker: PendingAlarmTracker,
    stuck_tracker: StuckAlarmTracker,
}

impl<W: Write> RoundLogger<W> {
    /// Creates a logger writing to `out` and tracking `PENDING_CAUSAL` and `U3` stuck alarm transitions.
    pub fn new(
        out: W,
        alarm_tracker: PendingAlarmTracker,
        stuck_tracker: StuckAlarmTracker,
    ) -> Self {
        Self {
            out,
            alarm_tracker,
            stuck_tracker,
        }
    }

    /// Borrows the underlying output sink.
    pub fn writer(&self) -> &W {
        &self.out
    }

    /// Writes round lines, any non-fatal stats errors, and any alarm state transitions,
    /// flushing after every single line.
    pub fn log_round(&mut self, round: &RoundReport) -> Result<(), RoundLogError> {
        for line in format_round_lines(round) {
            write_line_flushed(&mut self.out, &line)?;
        }
        for line in format_pending_stats_errors(round) {
            write_line_flushed(&mut self.out, &line)?;
        }
        for transition in self.alarm_tracker.observe_round(round) {
            let line = format_alarm_transition(&transition);
            write_line_flushed(&mut self.out, &line)?;
        }
        for line in format_stuck_stats_errors(round) {
            write_line_flushed(&mut self.out, &line)?;
        }
        for transition in self.stuck_tracker.observe_round(round) {
            let line = format_stuck_alarm_transition(&transition);
            write_line_flushed(&mut self.out, &line)?;
        }
        Ok(())
    }

    /// `--once` mode: logs the single round (including inside `EvictedInOnceMode`) and its
    /// alarm transitions, then returns the outcome.
    pub fn log_once_outcome(
        &mut self,
        outcome: Result<RoundReport, LoopStopError>,
    ) -> Result<(), LoopStopError> {
        match outcome {
            Ok(round) => self.log_round(&round).map_err(LoopStopError::from),
            Err(LoopStopError::EvictedInOnceMode { round }) => {
                self.log_round(&round).map_err(LoopStopError::from)?;
                Err(LoopStopError::EvictedInOnceMode { round })
            }
            Err(other) => Err(other),
        }
    }

    /// Writes `QRELEASE` lines for one tenant's quarantine release queue pass, flushing per line.
    /// Quiet queue passes (0 claimed) emit no lines.
    pub fn log_quarantine_releases(
        &mut self,
        tenant_id: &[u8; 16],
        report: &QueueReleaseReport,
    ) -> Result<(), RoundLogError> {
        for line in format_quarantine_release_lines(tenant_id, report) {
            write_line_flushed(&mut self.out, &line)?;
        }
        Ok(())
    }

    /// Writes a non-empty error line when draining a tenant's quarantine release queue fails.
    pub fn log_quarantine_release_error(
        &mut self,
        tenant_id: &[u8; 16],
        error: &WorkerError,
    ) -> Result<(), RoundLogError> {
        let line = format_quarantine_release_error_line(tenant_id, error);
        write_line_flushed(&mut self.out, &line)
    }

    /// Writes `QDISMISS` lines for one tenant's quarantine dismiss queue pass, flushing per line.
    pub fn log_quarantine_dismisses(
        &mut self,
        tenant_id: &[u8; 16],
        report: &QueueDismissReport,
    ) -> Result<(), RoundLogError> {
        for line in format_quarantine_dismiss_lines(tenant_id, report) {
            write_line_flushed(&mut self.out, &line)?;
        }
        Ok(())
    }
}

fn write_line_flushed<W: Write>(out: &mut W, line: &str) -> Result<(), RoundLogError> {
    writeln!(out, "{line}").map_err(write_failed)?;
    out.flush().map_err(write_failed)
}

fn format_pending_stats_errors(round: &RoundReport) -> Vec<String> {
    let mut lines = Vec::new();
    for outcome in &round.processed {
        if let Err(error) = &outcome.report.pending_stats {
            lines.push(format!(
                "{KEY_PENDING_ALARM_ERROR} tenant={} reason={}",
                hex16(&outcome.tenant_id),
                worker_error_code(error)
            ));
        }
    }
    lines
}

fn format_alarm_transition(transition: &AlarmTransition) -> String {
    let tenant = hex16(&transition.tenant_id);
    match transition.current {
        AlarmState::Alarm(trigger) => format!(
            "{KEY_PENDING_ALARM} tenant={tenant} state={STATE_ALARM} trigger={} count={} oldest_age_secs={}",
            trigger.as_str(),
            transition.count,
            transition.oldest_age_secs
        ),
        AlarmState::Normal => format!(
            "{KEY_PENDING_ALARM} tenant={tenant} state={STATE_NORMAL} count={} oldest_age_secs={}",
            transition.count,
            transition.oldest_age_secs
        ),
    }
}

fn format_stuck_stats_errors(round: &RoundReport) -> Vec<String> {
    let mut lines = Vec::new();
    for outcome in &round.processed {
        if let Err(error) = &outcome.report.stuck_stats {
            lines.push(format!(
                "{KEY_STUCK_ALARM_ERROR} tenant={} reason={}",
                hex16(&outcome.tenant_id),
                worker_error_code(error)
            ));
        }
    }
    lines
}

fn format_stuck_alarm_transition(transition: &StuckAlarmTransition) -> String {
    let tenant = hex16(&transition.tenant_id);
    let state = match transition.current {
        StuckAlarmState::Alarm => STATE_ALARM,
        StuckAlarmState::Normal => STATE_NORMAL,
    };
    format!(
        "{KEY_STUCK_ALARM} tenant={tenant} state={state} count={} oldest_age_secs={}",
        transition.count, transition.oldest_age_secs
    )
}

fn write_failed(error: std::io::Error) -> RoundLogError {
    RoundLogError::WriteFailed {
        io_kind: error.kind(),
    }
}

/// A batch is quiet when nothing was claimed, swept, or reported (ADR-0107 decision 2).
fn is_quiet(report: &BatchReport) -> bool {
    report.claimed == 0
        && report.events.is_empty()
        && report.sweep.reports.is_empty()
        && report.sweep.sweep_error.is_none()
        && report.unknown_actor_rejects == 0
}

fn push_batch_lines(out: &mut Vec<String>, tenant: &str, report: &BatchReport) {
    if is_quiet(report) {
        return;
    }
    let mut round_line = format!(
        "{KEY_ROUND} tenant={tenant} claimed={} events={} pending={}",
        report.claimed,
        report.events.len(),
        report.sweep.reports.len()
    );
    if report.unknown_actor_rejects > 0 {
        round_line.push_str(&format!(
            " unknown_actor_rejects={}",
            report.unknown_actor_rejects
        ));
    }
    out.push(round_line);
    for pending in &report.sweep.reports {
        push_pending_lines(out, tenant, pending);
    }
    if let Some(error) = &report.sweep.sweep_error {
        out.push(format!(
            "{KEY_SWEEP_ERROR} tenant={tenant} reason={}",
            worker_error_code(error)
        ));
    }
    for event in &report.events {
        push_event_lines(out, tenant, event);
    }
}

fn push_event_lines(out: &mut Vec<String>, tenant: &str, event: &EventReport) {
    match &event.result {
        EventResult::Stuck(reason) => out.push(stuck_line(
            tenant,
            &event.device_id,
            &event.event_id,
            SOURCE_EVENT,
            reason,
        )),
        EventResult::Done {
            replayed_pending,
            reprocess_error,
            ..
        } => {
            for pending in replayed_pending {
                push_pending_lines(out, tenant, pending);
            }
            if let Some(error) = reprocess_error {
                let reason = worker_error_code(error);
                out.push(reprocess_error_line(tenant, &event.event_id, &reason));
            }
        }
        EventResult::SkippedDeviceHalted => {}
    }
}

/// Depth is bounded by `MAX_REPROCESS_DEPTH`, which the reprocessing already enforces.
fn push_pending_lines(out: &mut Vec<String>, tenant: &str, pending: &PendingEventReport) {
    if let PendingResult::Stuck(reason) = &pending.result {
        out.push(stuck_line(
            tenant,
            &pending.device_id,
            &pending.event_id,
            SOURCE_PENDING,
            reason,
        ));
    }
    if let Some(error) = &pending.cascade_error {
        let reason = format!("cascade:{}", worker_error_code(error));
        out.push(reprocess_error_line(tenant, &pending.event_id, &reason));
    }
    if let Some(error) = &pending.mark_error {
        let reason = format!("mark:{}", worker_error_code(error));
        out.push(reprocess_error_line(tenant, &pending.event_id, &reason));
    }
    for nested in &pending.cascaded {
        push_pending_lines(out, tenant, nested);
    }
}

fn stuck_line(
    tenant: &str,
    device: &[u8; 16],
    event: &[u8; 16],
    source: &str,
    reason: &StuckReason,
) -> String {
    format!(
        "{KEY_STUCK} tenant={tenant} device={} event={} source={source} reason={}",
        hex16(device),
        hex16(event),
        stuck_reason_code(reason)
    )
}

fn reprocess_error_line(tenant: &str, event: &[u8; 16], reason: &str) -> String {
    format!(
        "{KEY_REPROCESS_ERROR} tenant={tenant} event={} reason={reason}",
        hex16(event)
    )
}

fn format_eviction(eviction: &TenantEviction) -> String {
    format!(
        "{KEY_EVICT} tenant={} session={} reason={}",
        hex16(&eviction.tenant_id),
        hex16(&eviction.session_id),
        worker_error_code(&eviction.error)
    )
}

/// Stable reason name of a stuck row. The match is closed, so a new variant fails to compile.
fn stuck_reason_code(reason: &StuckReason) -> String {
    match reason {
        StuckReason::Lookup(error) => format!("lookup:{}", worker_error_code(error)),
        StuckReason::AdmissionInconsistent => "admission_inconsistent".to_owned(),

        StuckReason::RetriesExhausted => "retries_exhausted".to_owned(),
        StuckReason::ApplyRefused(_) => "apply_refused".to_owned(),
        StuckReason::Apply(error) => format!("apply:{}", worker_error_code(error)),
        StuckReason::ApplyOther => "apply_other".to_owned(),
        StuckReason::LogFailed(error) => format!("log_failed:{}", worker_error_code(error)),
        StuckReason::ReprocessRejected(code) => {
            format!("reprocess_rejected:{}", code.name())
        }
    }
}

/// Stable reason name of a worker error. Closed match, no payload.
fn worker_error_code(error: &WorkerError) -> String {
    let code = match error {
        WorkerError::SealSignerUnavailable => "seal_signer_unavailable",
        WorkerError::OwnerKeyUnavailable => "owner_key_unavailable",
        WorkerError::DatabaseUnavailable => "database_unavailable",
        WorkerError::DatabasePermissionDenied => "database_permission_denied",
        WorkerError::DatabaseOther { sqlstate } => return database_other_code(sqlstate),
        WorkerError::SessionNotActive => "session_not_active",
        WorkerError::SessionTenantMismatch => "session_tenant_mismatch",
        WorkerError::InvalidWorkerId => "invalid_worker_id",
        WorkerError::InvalidDatabaseValue => "invalid_database_value",
        WorkerError::AdmissionInconsistent => "admission_inconsistent",
        WorkerError::ReprocessDepthExceeded => "reprocess_depth_exceeded",
        WorkerError::ClockUnavailable => "clock_unavailable",
        WorkerError::RejectLogFailed => "reject_log_failed",
    };
    code.to_owned()
}

/// Only a well-formed SQLSTATE is shown, as in `WorkerError`'s own `Display`.
fn database_other_code(sqlstate: &str) -> String {
    let valid = sqlstate.len() == SQLSTATE_LEN && sqlstate.bytes().all(is_sqlstate_byte);
    if valid {
        format!("database_other_{sqlstate}")
    } else {
        "database_other_invalid".to_owned()
    }
}

fn is_sqlstate_byte(byte: u8) -> bool {
    byte.is_ascii_uppercase() || byte.is_ascii_digit()
}

/// Formats `QRELEASE` log lines for one tenant's quarantine release queue pass.
/// Empty when nothing was claimed or processed. IDs and stable reason names only.
pub fn format_quarantine_release_lines(
    tenant_id: &[u8; 16],
    report: &QueueReleaseReport,
) -> Vec<String> {
    if report.claimed == 0 && report.outcomes.is_empty() {
        return Vec::new();
    }
    let tenant = hex16(tenant_id);
    let mut out = vec![format!(
        "{KEY_QRELEASE} tenant={tenant} claimed={} outcomes={}",
        report.claimed,
        report.outcomes.len()
    )];
    for outcome in &report.outcomes {
        match outcome {
            QueueReleaseOutcomeReport::Processed {
                release_id,
                final_status,
                results,
            } => {
                let mut released = 0usize;
                let mut already_applied = 0usize;
                let mut deferred = 0usize;
                let mut rejected = 0usize;
                for r in results {
                    match r.outcome {
                        EventReleaseOutcome::Released { .. } => released += 1,
                        EventReleaseOutcome::AlreadyApplied => already_applied += 1,
                        EventReleaseOutcome::DeferredLimitExceeded => deferred += 1,
                        _ => rejected += 1,
                    }
                }
                out.push(format!(
                    "{KEY_QRELEASE_ITEM} tenant={tenant} release={} status={} items={} released={released} already_applied={already_applied} deferred={deferred} rejected={rejected}",
                    hex16(release_id),
                    queue_request_status_label(*final_status),
                    results.len()
                ));
                for r in results {
                    if let EventReleaseOutcome::Released {
                        replayed_pending,
                        reprocess_error,
                    } = &r.outcome
                    {
                        for pending in replayed_pending {
                            push_pending_lines(&mut out, &tenant, pending);
                        }
                        if let Some(err) = reprocess_error {
                            out.push(reprocess_error_line(
                                &tenant,
                                &r.event_id,
                                &worker_error_code(err),
                            ));
                        }
                    }
                }
            }
            QueueReleaseOutcomeReport::AuthRejected {
                release_id,
                error,
                final_status,
            } => {
                out.push(format!(
                    "{KEY_QRELEASE_AUTH_REJECTED} tenant={tenant} release={} status={} reason={}",
                    hex16(release_id),
                    queue_request_status_label(*final_status),
                    release_auth_error_log_code(error)
                ));
            }
            QueueReleaseOutcomeReport::ClaimReleasedTransient { release_id, error } => {
                out.push(format!(
                    "{KEY_QRELEASE_DEFERRED} tenant={tenant} release={} reason={}",
                    hex16(release_id),
                    release_auth_error_log_code(error)
                ));
            }
        }
    }
    out
}

/// Formats one line for a quarantine release queue failure (IDs and stable reason code only).
pub fn format_quarantine_release_error_line(tenant_id: &[u8; 16], error: &WorkerError) -> String {
    format!(
        "{KEY_QRELEASE_ERROR} tenant={} reason={}",
        hex16(tenant_id),
        worker_error_code(error)
    )
}

fn queue_request_status_label(status: QueueRequestStatus) -> &'static str {
    match status {
        QueueRequestStatus::Pending => "pending",
        QueueRequestStatus::Completed => "completed",
        QueueRequestStatus::Rejected => "rejected",
    }
}

fn release_auth_error_log_code(error: &ReleaseAuthError) -> String {
    match error {
        ReleaseAuthError::EmptyEventList => "empty_event_list".to_owned(),
        ReleaseAuthError::InvalidTimestamp => "invalid_timestamp".to_owned(),
        ReleaseAuthError::FutureIssuedAt => "future_issued_at".to_owned(),
        ReleaseAuthError::OwnerKeyUnavailable => "owner_key_unavailable".to_owned(),
        ReleaseAuthError::MissingActorOrCert => "missing_actor_or_cert".to_owned(),
        ReleaseAuthError::ForbiddenOrBadSignature => "forbidden_or_bad_signature".to_owned(),
        ReleaseAuthError::Worker(w) => worker_error_code(w),
    }
}

/// Formats `QDISMISS` log lines for one tenant's quarantine dismiss queue pass.
pub fn format_quarantine_dismiss_lines(
    tenant_id: &[u8; 16],
    report: &QueueDismissReport,
) -> Vec<String> {
    if report.claimed == 0 && report.outcomes.is_empty() {
        return Vec::new();
    }
    let tenant = hex16(tenant_id);
    let mut out = vec![format!(
        "{KEY_QDISMISS} tenant={tenant} claimed={} outcomes={}",
        report.claimed,
        report.outcomes.len()
    )];
    for outcome in &report.outcomes {
        match outcome {
            QueueDismissOutcomeReport::Processed {
                dismiss_id,
                final_status,
                results,
            } => {
                let mut dismissed = 0usize;
                let mut already = 0usize;
                let mut rejected = 0usize;
                for r in results {
                    match r.outcome {
                        EventDismissOutcome::Dismissed => dismissed += 1,
                        EventDismissOutcome::AlreadyDismissed => already += 1,
                        _ => rejected += 1,
                    }
                }
                out.push(format!(
                    "{KEY_QDISMISS_ITEM} tenant={tenant} dismiss={} status={} items={} dismissed={dismissed} already_dismissed={already} rejected={rejected}",
                    hex16(dismiss_id),
                    queue_request_status_label(*final_status),
                    results.len()
                ));
            }
            QueueDismissOutcomeReport::AuthRejected {
                dismiss_id,
                error,
                final_status,
            } => {
                out.push(format!(
                    "{KEY_QDISMISS_AUTH_REJECTED} tenant={tenant} dismiss={} status={} reason={}",
                    hex16(dismiss_id),
                    queue_request_status_label(*final_status),
                    dismiss_auth_error_log_code(error)
                ));
            }
            QueueDismissOutcomeReport::ClaimReleasedTransient { dismiss_id, error } => {
                out.push(format!(
                    "{KEY_QDISMISS_DEFERRED} tenant={tenant} dismiss={} reason={}",
                    hex16(dismiss_id),
                    dismiss_auth_error_log_code(error)
                ));
            }
        }
    }
    out
}

fn dismiss_auth_error_log_code(error: &DismissAuthError) -> String {
    match error {
        DismissAuthError::EmptyEventList => "empty_event_list".to_owned(),
        DismissAuthError::InvalidTimestamp => "invalid_timestamp".to_owned(),
        DismissAuthError::FutureIssuedAt => "future_issued_at".to_owned(),
        DismissAuthError::NonDismissibleReason => "non_dismissible_reason".to_owned(),
        DismissAuthError::OwnerKeyUnavailable => "owner_key_unavailable".to_owned(),
        DismissAuthError::MissingActorOrCert => "missing_actor_or_cert".to_owned(),
        DismissAuthError::ForbiddenOrBadSignature => "forbidden_or_bad_signature".to_owned(),
        DismissAuthError::Worker(w) => worker_error_code(w),
    }
}

#[cfg(test)]
mod qrelease_tests {
    use super::*;
    use crate::quarantine_release::EventReleaseReport;

    #[test]
    fn quiet_queue_release_report_emits_no_lines() {
        let lines = format_quarantine_release_lines(&[0x11; 16], &QueueReleaseReport::default());
        assert!(lines.is_empty());
    }

    #[test]
    fn active_queue_release_report_emits_ids_and_codes() {
        let report = QueueReleaseReport {
            claimed: 2,
            outcomes: vec![
                QueueReleaseOutcomeReport::Processed {
                    release_id: [0x22; 16],
                    final_status: QueueRequestStatus::Pending,
                    results: vec![EventReleaseReport {
                        event_id: [0x33; 16],
                        outcome: EventReleaseOutcome::DeferredLimitExceeded,
                    }],
                },
                QueueReleaseOutcomeReport::AuthRejected {
                    release_id: [0x44; 16],
                    error: ReleaseAuthError::ForbiddenOrBadSignature,
                    final_status: QueueRequestStatus::Rejected,
                },
            ],
        };
        let lines = format_quarantine_release_lines(&[0x11; 16], &report);
        assert_eq!(lines.len(), 3);
        let expected_head = format!(
            "QRELEASE tenant={} claimed=2 outcomes=2",
            hex16(&[0x11; 16])
        );
        assert_eq!(lines.first(), Some(&expected_head));
        assert!(lines.get(1).is_some_and(|l| l.contains("QRELEASE_ITEM")
            && l.contains("status=pending")
            && l.contains("deferred=1")));
        assert!(lines
            .get(2)
            .is_some_and(|l| l.contains("QRELEASE_AUTH_REJECTED")
                && l.contains("reason=forbidden_or_bad_signature")));
    }
}
