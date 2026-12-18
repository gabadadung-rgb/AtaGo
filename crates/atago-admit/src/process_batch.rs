//! The batch loop: claim -> for each row: gather -> admit -> plan -> apply -> mark
//! (Step 6D-3, ADR-0085). Never loops internally; the caller polls with a pause.

use std::collections::BTreeSet;

use atago_core::admit::admit_with_outcome;
use atago_core::clock_drift_check::OfflinePolicy;
use atago_core::decision::{Decision, RejectCode};
use atago_core::type_registry::TypeRegistry;
use postgres::Client;

use crate::admit_input::{build_admit_input, AdmitContext};
use crate::admit_material::{gather_material, AdmitMaterial};
use crate::apply::QuarantineReason;
use crate::apply_plan::{plan_disposition, plan_pending_as_quarantine, ApplyPlan, Disposition};
use crate::batch_ports::{RejectLog, ServerClock};
use crate::constants::stale_before_micros;
use crate::error::WorkerError;
use crate::inbox::{claim_batch, mark_processed, mark_reject_processed, InboxRow, MarkOutcome};
use crate::journal_plan::normalize_journal_plan;
use crate::lookup_event::read_event_already_recorded;
use crate::owner_keys::TrustedOwnerKeys;
use crate::pending_alarm::{read_pending_stats, PendingStats};
use crate::pending_reprocess::reprocess_pendings_for;
use crate::pending_sweep::{sweep_orphan_pendings, SweepReport};
use crate::process::apply_with_duplicate_reversal_fallback;
use crate::process_event::{
    completion_from_apply, is_batch_fatal, Completion, EventResult, PendingEventReport, StuckReason,
};
use crate::quarantine_ttl::{expire_pending_causal_beyond_ttl, expire_quarantined_beyond_ttl};
use crate::session::{begin_worker_tx, WorkerSession};
use crate::signer::SealSigner;
use crate::stale_horizon::expire_stale_devices;
use crate::stuck_alarm::{read_stuck_stats, StuckStats};
use crate::worker_config::StuckAlarmThresholds;

/// Everything the batch loop needs besides the client.
#[derive(Clone, Copy)]
pub struct BatchDeps<'a> {
    pub owner_keys: &'a dyn TrustedOwnerKeys,
    pub signer: &'a dyn SealSigner,
    pub registry: &'a TypeRegistry,
    pub clock: &'a dyn ServerClock,
    pub log: &'a dyn RejectLog,
    pub offline_policy: OfflinePolicy,
    pub max_pending_per_tenant: u64,
    pub stuck_alarm: StuckAlarmThresholds,
}

/// One row's result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventReport {
    pub event_id: [u8; 16],
    pub device_id: [u8; 16],
    pub result: EventResult,
}

/// Report of one `process_batch` pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchReport {
    pub claimed: usize,
    pub events: Vec<EventReport>,
    /// Orphaned pendings swept at the start of the pass (ADR-0087).
    pub sweep: SweepReport,
    /// Aggregate `PENDING_CAUSAL` count and oldest age for this tenant (ADR-0108).
    pub pending_stats: Result<PendingStats, WorkerError>,
    /// Aggregate `U3` (`sync_inbox`) stuck row count and oldest age for this tenant (ADR-0118).
    pub stuck_stats: Result<StuckStats, WorkerError>,
    /// Rejected events caused by an unknown actor record (`material.actor.is_none()`, ADR-0029).
    pub unknown_actor_rejects: u64,
}

/// Pendings reprocessed after an `Applied` event, and why that could not run, if it could not.
type Replay = (Vec<PendingEventReport>, Option<WorkerError>);

/// One pass: claim up to `CLAIM_BATCH_LIMIT` rows and process them. `Err` means the batch
/// was aborted at the session or connection level; the caller retries after `POLL_INTERVAL_MS`.
pub fn process_batch(
    client: &mut Client,
    session: &WorkerSession,
    worker_id: &str,
    deps: &BatchDeps<'_>,
) -> Result<BatchReport, WorkerError> {
    // Promote STALE devices past the 90-day grace horizon permanently to REVOKED before
    // sweeping or claiming inbox rows (ADR-0118 item 1.2, Opsi A).
    let now_start = deps.clock.now_micros()?;
    expire_stale_devices(client, session, now_start)?;

    // Sweep first so an old orphan does not wait behind new inbox rows (ADR-0087). A
    // batch-fatal error stops the pass; any other sweep error is carried in the report.
    let sweep = sweep_orphan_pendings(client, session, deps)?;
    // Enforce 90-day absolute TTL on releasable quarantines and remaining orphan pendings
    // so stale rows never permanently stall Checkpoint V6 compaction (ADR-0134).
    let _ = expire_quarantined_beyond_ttl(client, session, now_start)?;
    let _ = expire_pending_causal_beyond_ttl(client, session, now_start)?;
    let rows = claim_step(client, session, worker_id, deps.clock)?;
    let claimed = rows.len();
    let mut halted_devices: BTreeSet<[u8; 16]> = BTreeSet::new();
    let mut events = Vec::with_capacity(claimed);
    let mut unknown_actor_rejects = 0u64;

    for row in &rows {
        let (result, is_unknown_actor_reject) =
            process_row(client, session, worker_id, row, deps, &mut halted_devices)?;
        if is_unknown_actor_reject {
            unknown_actor_rejects = unknown_actor_rejects.saturating_add(1);
        }
        events.push(EventReport {
            event_id: row.event_id,
            device_id: row.device_id,
            result,
        });
    }

    let pending_stats = collect_pending_stats(client, session, deps.clock)?;
    let stuck_stats = collect_stuck_stats(client, session, deps.clock, &deps.stuck_alarm)?;

    Ok(BatchReport {
        claimed,
        events,
        sweep,
        pending_stats,
        stuck_stats,
        unknown_actor_rejects,
    })
}

fn collect_pending_stats(
    client: &mut Client,
    session: &WorkerSession,
    clock: &dyn ServerClock,
) -> Result<Result<PendingStats, WorkerError>, WorkerError> {
    let now = clock.now_micros()?;
    let mut tx = begin_worker_tx(client, session)?;
    let result = read_pending_stats(&mut tx, now);
    match &result {
        Ok(_) => tx.commit()?,
        Err(_) => tx.rollback()?,
    }
    match result {
        Ok(stats) => Ok(Ok(stats)),
        Err(error) if is_batch_fatal(&error) => Err(error),
        Err(error) => Ok(Err(error)),
    }
}

fn collect_stuck_stats(
    client: &mut Client,
    session: &WorkerSession,
    clock: &dyn ServerClock,
    thresholds: &StuckAlarmThresholds,
) -> Result<Result<StuckStats, WorkerError>, WorkerError> {
    let now = clock.now_micros()?;
    let mut tx = begin_worker_tx(client, session)?;
    let result = read_stuck_stats(&mut tx, now, thresholds);
    match &result {
        Ok(_) => tx.commit()?,
        Err(_) => tx.rollback()?,
    }
    match result {
        Ok(stats) => Ok(Ok(stats)),
        Err(error) if is_batch_fatal(&error) => Err(error),
        Err(error) => Ok(Err(error)),
    }
}

fn claim_step(
    client: &mut Client,
    session: &WorkerSession,
    worker_id: &str,
    clock: &dyn ServerClock,
) -> Result<Vec<InboxRow>, WorkerError> {
    let now = clock.now_micros()?;
    let stale = stale_before_micros(now).ok_or(WorkerError::InvalidDatabaseValue)?;
    let mut tx = begin_worker_tx(client, session)?;
    let rows = claim_batch(&mut tx, worker_id, now, stale)?;
    tx.commit()?;
    Ok(rows)
}

fn process_row(
    client: &mut Client,
    session: &WorkerSession,
    worker_id: &str,
    row: &InboxRow,
    deps: &BatchDeps<'_>,
    halted_devices: &mut BTreeSet<[u8; 16]>,
) -> Result<(EventResult, bool), WorkerError> {
    if halted_devices.contains(&row.device_id) {
        return Ok((EventResult::SkippedDeviceHalted, false));
    }
    let (result, is_unknown_actor_reject) =
        decide_and_finish(client, session, worker_id, row, deps)?;
    if matches!(result, EventResult::Stuck(_)) {
        halted_devices.insert(row.device_id);
    }
    Ok((result, is_unknown_actor_reject))
}

/// Returns `true` when `admit()` failed closed with `BadActorSig` because no actor record
/// existed for the event (ADR-0029), distinguishing unknown-actor spikes from valid actors
/// with forged signatures.
pub const fn is_unknown_actor_reject(actor_missing: bool, code: RejectCode) -> bool {
    actor_missing && matches!(code, RejectCode::BadActorSig)
}

fn decide_and_finish(
    client: &mut Client,
    session: &WorkerSession,
    worker_id: &str,
    row: &InboxRow,
    deps: &BatchDeps<'_>,
) -> Result<(EventResult, bool), WorkerError> {
    if let Some(done) = finish_if_already_recorded(client, session, worker_id, row, deps)? {
        return Ok((done, false));
    }
    let material = match read_material(client, session, row, deps.owner_keys)? {
        Ok(material) => material,
        Err(error) => return stuck_or_fatal(error).map(|r| (r, false)),
    };
    let actor_missing = material.actor.is_none();
    let ctx = AdmitContext {
        registry: deps.registry,
        clock_now_micros: deps.clock.now_micros()?,
        offline_policy: deps.offline_policy,
    };
    let outcome = admit_with_outcome(&build_admit_input(row, &material, &ctx));
    let disposition = match plan_disposition(outcome, row, deps.registry) {
        Ok(d) => d,
        Err(error) => return stuck_or_fatal(error).map(|r| (r, false)),
    };
    match &disposition {
        Disposition::Reject(code) => {
            let res = finish_reject(client, session, worker_id, row, deps, *code)?;
            let counted = matches!(res, EventResult::Done { .. })
                && is_unknown_actor_reject(actor_missing, *code);
            Ok((res, counted))
        }
        Disposition::Apply(_) => {
            finish_apply(client, session, worker_id, row, deps, &disposition).map(|r| (r, false))
        }
    }
}

/// SAD 7.3 item 5 before `admit()` (ADR-0090). A row whose event is already in the ledger,
/// pending causal queue, or quarantine was recorded by a worker that stopped before marking it.
/// It is finished as `AlreadyApplied`: no `admit()`, no seal, no apply, no reject log. A failing
/// lookup is never read as "absent".
fn finish_if_already_recorded(
    client: &mut Client,
    session: &WorkerSession,
    worker_id: &str,
    row: &InboxRow,
    deps: &BatchDeps<'_>,
) -> Result<Option<EventResult>, WorkerError> {
    match event_already_recorded(client, session, row)? {
        Ok(false) => Ok(None),
        Ok(true) => {
            let mark = mark_done(client, session, worker_id, row, deps.clock)?;
            Ok(Some(EventResult::Done {
                completion: Completion::AlreadyApplied,
                mark,
                replayed_pending: Vec::new(),
                reprocess_error: None,
            }))
        }
        Err(error) => stuck_or_fatal(error).map(Some),
    }
}

/// Read-only lookup in a fresh transaction, with the same error split as `read_material`.
fn event_already_recorded(
    client: &mut Client,
    session: &WorkerSession,
    row: &InboxRow,
) -> Result<Result<bool, WorkerError>, WorkerError> {
    let mut tx = begin_worker_tx(client, session)?;
    let result = read_event_already_recorded(&mut tx, &row.event_id);
    match &result {
        Ok(_) => tx.commit()?,
        Err(_) => tx.rollback()?,
    }
    Ok(result)
}

/// Read-only pass: gather via a fresh transaction. On `Err` from begin/commit/rollback the
/// session is broken and the whole batch aborts. On `Err` from gather, only this event is stuck.
pub(crate) fn read_material(
    client: &mut Client,
    session: &WorkerSession,
    row: &InboxRow,
    owner_keys: &dyn TrustedOwnerKeys,
) -> Result<Result<AdmitMaterial, WorkerError>, WorkerError> {
    let mut tx = begin_worker_tx(client, session)?;
    let result = gather_material(&mut tx, row, owner_keys);
    match &result {
        Ok(_) => tx.commit()?,
        Err(_) => tx.rollback()?,
    }
    Ok(result)
}

fn stuck_or_fatal(error: WorkerError) -> Result<EventResult, WorkerError> {
    if is_batch_fatal(&error) {
        Err(error)
    } else {
        Ok(EventResult::Stuck(StuckReason::Lookup(error)))
    }
}

fn stuck_from_reason(reason: StuckReason) -> Result<EventResult, WorkerError> {
    if let StuckReason::Apply(error) = &reason {
        if is_batch_fatal(error) {
            return Err(error.clone());
        }
    }
    Ok(EventResult::Stuck(reason))
}

fn finish_reject(
    client: &mut Client,
    session: &WorkerSession,
    worker_id: &str,
    row: &InboxRow,
    deps: &BatchDeps<'_>,
    code: RejectCode,
) -> Result<EventResult, WorkerError> {
    if let Err(error) = deps.log.record_reject(&row.tenant_id, &row.event_id, code) {
        return Ok(EventResult::Stuck(StuckReason::LogFailed(error)));
    }
    let mark = mark_reject_done(client, session, worker_id, row, deps.clock, code)?;
    Ok(EventResult::Done {
        completion: Completion::Rejected(code),
        mark,
        replayed_pending: Vec::new(),
        reprocess_error: None,
    })
}

fn finish_apply(
    client: &mut Client,
    session: &WorkerSession,
    worker_id: &str,
    row: &InboxRow,
    deps: &BatchDeps<'_>,
    disposition: &Disposition,
) -> Result<EventResult, WorkerError> {
    let raw_plan = match disposition {
        Disposition::Apply(plan) => plan,
        Disposition::Reject(_) => {
            return Ok(EventResult::Stuck(StuckReason::AdmissionInconsistent))
        }
    };
    let Ok(normalized) = normalize_journal_plan(raw_plan) else {
        return Ok(EventResult::Stuck(StuckReason::AdmissionInconsistent));
    };
    let plan = match enforce_pending_capacity(client, session, deps, &normalized) {
        Ok(p) => p,
        Err(WorkerError::AdmissionInconsistent) => {
            return Ok(EventResult::Stuck(StuckReason::AdmissionInconsistent));
        }
        Err(error) => return stuck_or_fatal(error),
    };
    let applied = apply_with_duplicate_reversal_fallback(client, session, row, &plan, deps.signer);
    let (effective, result) = match applied {
        Ok(pair) => pair,
        Err(reason) => return Ok(EventResult::Stuck(reason)),
    };
    let completion = match completion_from_apply(&effective, result) {
        Ok(c) => c,
        Err(reason) => return stuck_from_reason(reason),
    };
    let mark = mark_done(client, session, worker_id, row, deps.clock)?;
    let (replayed_pending, reprocess_error) =
        replay_pendings(client, session, deps, &row.event_id, completion)?;
    Ok(EventResult::Done {
        completion,
        mark,
        replayed_pending,
        reprocess_error,
    })
}

/// ADR-0078: only an `Applied` event can release pendings. A batch-fatal error stops the pass;
/// any other error is returned to the caller in the report instead of being dropped.
fn replay_pendings(
    client: &mut Client,
    session: &WorkerSession,
    deps: &BatchDeps<'_>,
    event_id: &[u8; 16],
    completion: Completion,
) -> Result<Replay, WorkerError> {
    if !matches!(completion, Completion::Applied) {
        return Ok((Vec::new(), None));
    }
    match reprocess_pendings_for(client, session, deps, event_id, 0) {
        Ok(list) => Ok((list, None)),
        Err(error) if is_batch_fatal(&error) => Err(error),
        Err(error) => Ok((Vec::new(), Some(error))),
    }
}

fn mark_done(
    client: &mut Client,
    session: &WorkerSession,
    worker_id: &str,
    row: &InboxRow,
    clock: &dyn ServerClock,
) -> Result<MarkOutcome, WorkerError> {
    let now = clock.now_micros()?;
    let mut tx = begin_worker_tx(client, session)?;
    let outcome = mark_processed(&mut tx, &row.event_id, worker_id, now)?;
    tx.commit()?;
    Ok(outcome)
}

fn mark_reject_done(
    client: &mut Client,
    session: &WorkerSession,
    worker_id: &str,
    row: &InboxRow,
    clock: &dyn ServerClock,
    code: RejectCode,
) -> Result<MarkOutcome, WorkerError> {
    let now = clock.now_micros()?;
    let mut tx = begin_worker_tx(client, session)?;
    let outcome =
        mark_reject_processed(&mut tx, &row.event_id, &row.device_id, code, worker_id, now)?;
    tx.commit()?;
    Ok(outcome)
}

/// Redirects `PENDING_CAUSAL` to `QUARANTINE (PENDING_CAPACITY_EXCEEDED)` before requesting
/// a KMS process seal when active pending rows for the tenant have reached `max_pending_per_tenant`
/// (ADR-0118 item 1.2).
fn enforce_pending_capacity(
    client: &mut Client,
    session: &WorkerSession,
    deps: &BatchDeps<'_>,
    plan: &ApplyPlan,
) -> Result<ApplyPlan, WorkerError> {
    if plan.decision != Decision::PendingCausal {
        return Ok(plan.clone());
    }
    let now = deps.clock.now_micros()?;
    let mut tx = begin_worker_tx(client, session)?;
    let stats_res = read_pending_stats(&mut tx, now);
    match &stats_res {
        Ok(_) => tx.commit()?,
        Err(_) => tx.rollback()?,
    }
    let stats = stats_res?;
    if stats.count >= deps.max_pending_per_tenant {
        plan_pending_as_quarantine(plan, QuarantineReason::PendingCapacityExceeded)
    } else {
        Ok(plan.clone())
    }
}
