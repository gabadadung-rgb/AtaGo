//! Pending-causal reprocessing (ADR-0078, SAD 7.4).
//!
//! Triggered after `ADMIT_LEDGER` succeeds: any `pending_causal_events` row whose
//! `reversal_of` equals the applied event is looked up in `sync_inbox`, run through
//! `admit()` again, and applied with `new_device_head = None` (migration 0011).
//!
//! Two rules matter here. K1: the device head given to `admit()` is the event's own
//! `device_prev_hash`, because the stored head moved past it when it was parked (ADR-0083).
//! A reject on reprocess is `Stuck`, never a final REJECT: the device chain already moved on.
//! A failure of one pending never stops the parent batch, and no error is dropped silently.

use atago_core::admit::admit_with_outcome;
use atago_core::clock_drift_check::AdmissionMode;
use atago_core::decision::Decision;
use postgres::{Client, Row};

use crate::admit_input::{build_admit_input_with_mode, AdmitContext};
use crate::admit_material::for_pending_reprocess;
use crate::apply_plan::{plan_disposition_for_reprocess, ApplyPlan, Disposition};
use crate::constants::depth_allowed;
use crate::error::WorkerError;
use crate::inbox::{read_inbox_by_event_id, InboxRow};
use crate::journal_plan::normalize_journal_plan;
use crate::pending_sweep::note_attempt;
use crate::pg_error::map_pg_error;
use crate::process::apply_with_duplicate_reversal_fallback;
use crate::process_batch::{read_material, BatchDeps};
use crate::process_event::{
    completion_from_apply, is_batch_fatal, Completion, PendingEventReport, PendingResult,
    StuckReason,
};
use crate::session::{begin_worker_tx, VerifiedTx, WorkerSession};

/// A pending row that must be re-admitted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingRow {
    pub tenant_id: [u8; 16],
    pub event_id: [u8; 16],
    pub device_id: [u8; 16],
    pub reversal_of: [u8; 16],
    pub parked_at_us: i64,
}

fn fixed<const N: usize>(bytes: Vec<u8>) -> Result<[u8; N], WorkerError> {
    bytes
        .try_into()
        .map_err(|_| WorkerError::InvalidDatabaseValue)
}

/// Lists every `pending_causal_events` row of the verified tenant waiting on `parent_event_id`.
pub fn list_pending_for_parent(
    tx: &mut VerifiedTx<'_>,
    parent_event_id: &[u8; 16],
) -> Result<Vec<PendingRow>, WorkerError> {
    let tenant_id = tx.tenant_id();
    let tenant_bytes: &[u8] = &tenant_id;
    let parent_bytes: &[u8] = parent_event_id;

    let rows = tx
        .transaction()
        .query(
            "SELECT uuid_send(tenant_id), uuid_send(event_id), uuid_send(device_id), \
                    uuid_send(reversal_of), TRUNC(EXTRACT(EPOCH FROM parked_at) * 1000000)::bigint \
             FROM atago.pending_causal_events \
             WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
               AND reversal_of = encode($2::bytea, 'hex')::uuid",
            &[&tenant_bytes, &parent_bytes],
        )
        .map_err(|error| map_pg_error(&error))?;

    decode_pending_rows(&rows)
}

/// Decodes rows of `SELECT tenant_id, event_id, device_id, reversal_of` (each via `uuid_send`).
pub(crate) fn decode_pending_rows(rows: &[Row]) -> Result<Vec<PendingRow>, WorkerError> {
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(PendingRow {
            tenant_id: fixed(
                row.try_get(0)
                    .map_err(|_| WorkerError::InvalidDatabaseValue)?,
            )?,
            event_id: fixed(
                row.try_get(1)
                    .map_err(|_| WorkerError::InvalidDatabaseValue)?,
            )?,
            device_id: fixed(
                row.try_get(2)
                    .map_err(|_| WorkerError::InvalidDatabaseValue)?,
            )?,
            reversal_of: fixed(
                row.try_get(3)
                    .map_err(|_| WorkerError::InvalidDatabaseValue)?,
            )?,
            parked_at_us: {
                let parked: i64 = row
                    .try_get(4)
                    .map_err(|_| WorkerError::InvalidDatabaseValue)?;
                if parked < 0 {
                    return Err(WorkerError::InvalidDatabaseValue);
                }
                parked
            },
        });
    }
    Ok(out)
}

fn list_pending(
    client: &mut Client,
    session: &WorkerSession,
    parent_event_id: &[u8; 16],
) -> Result<Vec<PendingRow>, WorkerError> {
    let mut tx = begin_worker_tx(client, session)?;
    let rows = list_pending_for_parent(&mut tx, parent_event_id)?;
    tx.commit()?;
    Ok(rows)
}

/// Reprocesses every pending waiting on `parent_event_id`, recursing into any pending that
/// itself becomes `Applied`. `Err` is returned for a batch-fatal error, for a failure to list
/// the pendings, and for a chain deeper than `MAX_REPROCESS_DEPTH` levels.
pub fn reprocess_pendings_for(
    client: &mut Client,
    session: &WorkerSession,
    deps: &BatchDeps<'_>,
    parent_event_id: &[u8; 16],
    depth: u8,
) -> Result<Vec<PendingEventReport>, WorkerError> {
    if !depth_allowed(depth) {
        return Err(WorkerError::ReprocessDepthExceeded);
    }
    let pending = list_pending(client, session, parent_event_id)?;
    let mut reports = Vec::with_capacity(pending.len());
    for row in &pending {
        reports.push(report_for(client, session, deps, row, depth)?);
    }
    Ok(reports)
}

pub(crate) fn report_for(
    client: &mut Client,
    session: &WorkerSession,
    deps: &BatchDeps<'_>,
    row: &PendingRow,
    depth: u8,
) -> Result<PendingEventReport, WorkerError> {
    let result = match reprocess_one(client, session, deps, row) {
        Ok(result) => result,
        Err(error) if is_batch_fatal(&error) => return Err(error),
        Err(error) => PendingResult::Stuck(StuckReason::Lookup(error)),
    };
    let mark_error = note_if_stuck(client, session, deps, row, &result)?;
    let (cascaded, cascade_error) = cascade_after(client, session, deps, row, &result, depth)?;
    Ok(PendingEventReport {
        event_id: row.event_id,
        device_id: row.device_id,
        result,
        cascaded,
        cascade_error,
        mark_error,
    })
}

/// A pending left `Stuck` gets its attempt time recorded (ADR-0087), so a sweep can rotate
/// and rest it. A recording failure is carried in the report; only a batch-fatal one stops.
fn note_if_stuck(
    client: &mut Client,
    session: &WorkerSession,
    deps: &BatchDeps<'_>,
    row: &PendingRow,
    result: &PendingResult,
) -> Result<Option<WorkerError>, WorkerError> {
    if !matches!(result, PendingResult::Stuck(_)) {
        return Ok(None);
    }
    let now = deps.clock.now_micros()?;
    match note_attempt(client, session, &row.event_id, now) {
        Ok(()) => Ok(None),
        Err(error) if is_batch_fatal(&error) => Err(error),
        Err(error) => Ok(Some(error)),
    }
}

type Cascade = (Vec<PendingEventReport>, Option<WorkerError>);

/// Only a pending that became `Applied` can release further pendings.
fn cascade_after(
    client: &mut Client,
    session: &WorkerSession,
    deps: &BatchDeps<'_>,
    row: &PendingRow,
    result: &PendingResult,
    depth: u8,
) -> Result<Cascade, WorkerError> {
    if !matches!(result, PendingResult::Applied) {
        return Ok((Vec::new(), None));
    }
    let next = depth.saturating_add(1);
    match reprocess_pendings_for(client, session, deps, &row.event_id, next) {
        Ok(list) => Ok((list, None)),
        Err(error) if is_batch_fatal(&error) => Err(error),
        Err(error) => Ok((Vec::new(), Some(error))),
    }
}

fn read_pending_inbox(
    client: &mut Client,
    session: &WorkerSession,
    pending: &PendingRow,
) -> Result<Option<InboxRow>, WorkerError> {
    let mut tx = begin_worker_tx(client, session)?;
    let row = read_inbox_by_event_id(&mut tx, &pending.event_id)?;
    tx.commit()?;
    Ok(row)
}

fn stuck(reason: StuckReason) -> PendingResult {
    PendingResult::Stuck(reason)
}

/// A non-fatal error becomes a `Stuck` result for this pending; a batch-fatal one stops the pass.
fn stuck_lookup(error: WorkerError) -> Result<PendingResult, WorkerError> {
    if is_batch_fatal(&error) {
        Err(error)
    } else {
        Ok(stuck(StuckReason::Lookup(error)))
    }
}

fn reprocess_one(
    client: &mut Client,
    session: &WorkerSession,
    deps: &BatchDeps<'_>,
    pending: &PendingRow,
) -> Result<PendingResult, WorkerError> {
    let Some(inbox) = read_pending_inbox(client, session, pending)? else {
        return Ok(stuck(StuckReason::Lookup(
            WorkerError::InvalidDatabaseValue,
        )));
    };
    if inbox.device_id != pending.device_id || inbox.tenant_id != pending.tenant_id {
        return Ok(stuck(StuckReason::AdmissionInconsistent));
    }
    let material = match read_material(client, session, &inbox, deps.owner_keys)? {
        Ok(found) => for_pending_reprocess(found, &inbox),
        Err(error) => return stuck_lookup(error),
    };
    let ctx = AdmitContext {
        registry: deps.registry,
        clock_now_micros: deps.clock.now_micros()?,
        offline_policy: deps.offline_policy,
    };
    let mode = AdmissionMode::PendingReprocess {
        parked_at_micros: pending.parked_at_us,
    };
    let outcome = admit_with_outcome(&build_admit_input_with_mode(&inbox, &material, &ctx, mode));
    match plan_disposition_for_reprocess(outcome, &inbox, deps.registry) {
        Err(error) => stuck_lookup(error),
        Ok(Disposition::Reject(code)) => Ok(stuck(StuckReason::ReprocessRejected(code))),
        Ok(Disposition::Apply(plan)) => apply_pending_plan(client, session, deps, &inbox, &plan),
    }
}

fn apply_pending_plan(
    client: &mut Client,
    session: &WorkerSession,
    deps: &BatchDeps<'_>,
    inbox: &InboxRow,
    plan: &ApplyPlan,
) -> Result<PendingResult, WorkerError> {
    if matches!(plan.decision, Decision::PendingCausal) {
        return Ok(stuck(StuckReason::AdmissionInconsistent));
    }
    let Ok(effective_plan) = normalize_journal_plan(plan) else {
        return Ok(stuck(StuckReason::AdmissionInconsistent));
    };
    let applied = apply_with_duplicate_reversal_fallback(
        client,
        session,
        inbox,
        &effective_plan,
        deps.signer,
    );
    let (effective, result) = match applied {
        Ok(pair) => pair,
        Err(reason) => return Ok(stuck(reason)),
    };
    match completion_from_apply(&effective, result) {
        Ok(completion) => Ok(pending_result_of(completion)),
        Err(StuckReason::Apply(error)) if is_batch_fatal(&error) => Err(error),
        Err(reason) => Ok(stuck(reason)),
    }
}

fn pending_result_of(completion: Completion) -> PendingResult {
    match completion {
        Completion::Applied | Completion::AlreadyApplied => PendingResult::Applied,
        Completion::Quarantined => PendingResult::Quarantined,
        Completion::Rejected(_) | Completion::PendingRecorded => {
            PendingResult::Stuck(StuckReason::AdmissionInconsistent)
        }
    }
}
