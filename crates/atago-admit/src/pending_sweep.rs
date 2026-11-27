//! Orphan-pending sweep (ADR-0087, SAD 7.4). This file holds the pure schedule rule; the
//! database parts are added in the next step.

use postgres::Client;

use crate::constants::{SWEEP_LIMIT, SWEEP_RETRY_AFTER_MICROS};
use crate::error::WorkerError;
use crate::pending_reprocess::{decode_pending_rows, report_for, PendingRow};
use crate::pg_error::map_pg_error;
use crate::process_batch::BatchDeps;
use crate::process_event::{is_batch_fatal, PendingEventReport};
use crate::session::{begin_worker_tx, VerifiedTx, WorkerSession};

/// True when a pending may be reprocessed now. A pending never attempted is due. One attempted
/// at least `SWEEP_RETRY_AFTER_MICROS` ago is due. A clock that went backwards, or a difference
/// that overflows, is not due, so a broken clock cannot trigger repeated ML-DSA verification.
pub const fn sweep_due(last_attempt_at_us: Option<i64>, now_us: i64) -> bool {
    match last_attempt_at_us {
        None => true,
        Some(last) => match now_us.checked_sub(last) {
            Some(elapsed) => elapsed >= SWEEP_RETRY_AFTER_MICROS,
            None => false,
        },
    }
}

/// Newest `last_attempt_at_us` that is still due at `now_us`: a pending is due when its mark is
/// `<=` this value (or NULL). `None` when the subtraction would overflow, in which case nothing
/// is swept. Agrees with `sweep_due` for every mark the database can hold (>= 0).
pub const fn sweep_cutoff(now_us: i64) -> Option<i64> {
    now_us.checked_sub(SWEEP_RETRY_AFTER_MICROS)
}

/// Result of one orphan sweep. An error never hides what was done before it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SweepReport {
    pub reports: Vec<PendingEventReport>,
    /// Why the list of orphans could not be read, if it could not (never swallowed).
    pub sweep_error: Option<WorkerError>,
}

/// Lists pendings of the verified tenant whose parent is already in the ledger (the meaning of
/// "found" in SAD 5.5 item 5) and that are due at `cutoff`: never attempted first, then oldest
/// attempt, then oldest parked. The cooldown is filtered here so resting pendings do not use
/// up `limit` and starve the ones behind them.
pub fn list_orphan_pendings(
    tx: &mut VerifiedTx<'_>,
    cutoff: i64,
    limit: usize,
) -> Result<Vec<PendingRow>, WorkerError> {
    let tenant_id = tx.tenant_id();
    let tenant_bytes: &[u8] = &tenant_id;
    let max = i64::try_from(limit).map_err(|_| WorkerError::InvalidDatabaseValue)?;
    let rows = tx
        .transaction()
        .query(
            "SELECT uuid_send(p.tenant_id), uuid_send(p.event_id), uuid_send(p.device_id), \
                    uuid_send(p.reversal_of), TRUNC(EXTRACT(EPOCH FROM p.parked_at) * 1000000)::bigint \
             FROM atago.pending_causal_events p \
             WHERE p.tenant_id = encode($1::bytea, 'hex')::uuid \
               AND (p.last_attempt_at_us IS NULL OR p.last_attempt_at_us <= $2::bigint) \
               AND EXISTS (SELECT 1 FROM atago.append_only_ledger l \
                           WHERE l.tenant_id = p.tenant_id AND l.event_id = p.reversal_of) \
             ORDER BY p.last_attempt_at_us NULLS FIRST, p.parked_at, p.event_id \
             LIMIT $3::bigint",
            &[&tenant_bytes, &cutoff, &max],
        )
        .map_err(|error| map_pg_error(&error))?;
    decode_pending_rows(&rows)
}

/// Records, through the only writer (`atago.note_pending_attempt`, migration 0012), that a
/// pending was attempted at `now_us`.
pub(crate) fn note_attempt(
    client: &mut Client,
    session: &WorkerSession,
    event_id: &[u8; 16],
    now_us: i64,
) -> Result<(), WorkerError> {
    let mut tx = begin_worker_tx(client, session)?;
    let tenant_id = tx.tenant_id();
    let tenant_bytes: &[u8] = &tenant_id;
    let event_bytes: &[u8] = event_id;
    tx.transaction()
        .execute(
            "SELECT atago.note_pending_attempt(encode($1::bytea, 'hex')::uuid, \
                    encode($2::bytea, 'hex')::uuid, $3::bigint)",
            &[&tenant_bytes, &event_bytes, &now_us],
        )
        .map_err(|error| map_pg_error(&error))?;
    tx.commit()
}

fn list_due(
    client: &mut Client,
    session: &WorkerSession,
    cutoff: i64,
) -> Result<Vec<PendingRow>, WorkerError> {
    let mut tx = begin_worker_tx(client, session)?;
    let rows = list_orphan_pendings(&mut tx, cutoff, SWEEP_LIMIT)?;
    tx.commit()?;
    Ok(rows)
}

/// One sweep: reprocesses up to `SWEEP_LIMIT` orphaned pendings that are due. Each goes through
/// the same path as a parent arrival (`report_for`: rule K1, `Stuck` on reject, attempt time
/// recorded when stuck). `Err` only for a batch-fatal error; any other failure to list is
/// carried in `sweep_error`.
pub fn sweep_orphan_pendings(
    client: &mut Client,
    session: &WorkerSession,
    deps: &BatchDeps<'_>,
) -> Result<SweepReport, WorkerError> {
    let none = SweepReport {
        reports: Vec::new(),
        sweep_error: None,
    };
    let now = deps.clock.now_micros()?;
    let Some(cutoff) = sweep_cutoff(now) else {
        return Ok(none);
    };
    let pending = match list_due(client, session, cutoff) {
        Ok(rows) => rows,
        Err(error) if is_batch_fatal(&error) => return Err(error),
        Err(error) => {
            return Ok(SweepReport {
                sweep_error: Some(error),
                ..none
            })
        }
    };
    let mut reports = Vec::with_capacity(pending.len());
    for row in &pending {
        reports.push(report_for(client, session, deps, row, 0)?);
    }
    Ok(SweepReport {
        reports,
        sweep_error: None,
    })
}
