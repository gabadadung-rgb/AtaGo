//! Verified read-only PostgreSQL boundary for Owner reports (`atago_owner_reader`, E-249).
//!
//! Session verification and every report query share one `REPEATABLE READ READ ONLY`
//! transaction, so there is no gap between the OWNER check and the cost (HPP) read.

use std::time::{SystemTime, UNIX_EPOCH};

use atago_core::constants::UUID_LEN;
use postgres::{Client, IsolationLevel, Row, Transaction};

use crate::api_error::{map_lane_b_pg_error, ServerError};
use crate::lane_b_session::LaneBSession;

/// Hard ceiling of source rows one report may load; larger inputs are rejected, never truncated.
pub const MAX_REPORT_SOURCE_ROWS: usize = 100_000;

/// Transaction already verified against `atago.current_lane_b_session()` (active OWNER session).
pub struct VerifiedOwnerReadTx<'c> {
    transaction: Transaction<'c>,
    tenant_id: [u8; UUID_LEN],
    device_id: [u8; UUID_LEN],
    actor_id: [u8; UUID_LEN],
}

impl<'c> VerifiedOwnerReadTx<'c> {
    /// Authenticated tenant UUID bytes of the verified OWNER session.
    pub const fn tenant_id(&self) -> [u8; UUID_LEN] {
        self.tenant_id
    }

    /// Authenticated device UUID bytes of the verified OWNER session.
    pub const fn device_id(&self) -> [u8; UUID_LEN] {
        self.device_id
    }

    /// Authenticated actor UUID bytes of the verified OWNER session.
    pub const fn actor_id(&self) -> [u8; UUID_LEN] {
        self.actor_id
    }

    /// Underlying read-only transaction for report queries.
    pub fn transaction(&mut self) -> &mut Transaction<'c> {
        &mut self.transaction
    }

    /// Ends the read transaction (nothing was written; commit releases the snapshot).
    pub fn commit(self) -> Result<(), ServerError> {
        self.transaction
            .commit()
            .map_err(|e| map_lane_b_pg_error(&e))
    }

    /// Rolls the read transaction back.
    pub fn rollback(self) -> Result<(), ServerError> {
        self.transaction
            .rollback()
            .map_err(|e| map_lane_b_pg_error(&e))
    }
}

/// Executes Owner report reads under a verified OWNER session (`atago_owner_reader`).
pub trait OwnerReportConnector: Send + Sync + 'static {
    /// Opens a verified read-only snapshot, runs `op`, and ends the transaction.
    fn run_owner_read(
        &self,
        session: &LaneBSession,
        op: &mut (dyn FnMut(&mut VerifiedOwnerReadTx<'_>) -> Result<(), ServerError> + Send),
    ) -> Result<(), ServerError>;
}

/// Remaining row allowance shared across every source query of one Owner report.
pub(crate) struct RowBudget {
    max: usize,
    left: usize,
}

impl RowBudget {
    pub(crate) const fn new(max: usize) -> Self {
        Self { max, left: max }
    }

    /// `LIMIT` that lets exactly one row past the allowance through, so overflow is detectable.
    pub(crate) fn query_limit(&self) -> Result<i64, ServerError> {
        let probe = self.left.saturating_add(1);
        i64::try_from(probe).map_err(|_| ServerError::InvalidDatabaseValue)
    }

    pub(crate) fn spend(&mut self, rows: usize) -> Result<(), ServerError> {
        self.left = self
            .left
            .checked_sub(rows)
            .ok_or(ServerError::ReportSourceTooLarge { max: self.max })?;
        Ok(())
    }
}

pub(crate) fn hex_uuid(id: &[u8; UUID_LEN]) -> String {
    id.iter().map(|b| format!("{b:02x}")).collect()
}

pub(crate) fn col<'a, T: postgres::types::FromSql<'a>>(
    row: &'a Row,
    idx: usize,
) -> Result<T, ServerError> {
    row.try_get(idx)
        .map_err(|_| ServerError::InvalidDatabaseValue)
}

pub(crate) fn run_budgeted_query(
    tx: &mut VerifiedOwnerReadTx<'_>,
    budget: &mut RowBudget,
    sql: &str,
    params: &[&(dyn postgres::types::ToSql + Sync)],
) -> Result<Vec<Row>, ServerError> {
    let rows = tx
        .transaction()
        .query(sql, params)
        .map_err(|e| map_lane_b_pg_error(&e))?;
    budget.spend(rows.len())?;
    Ok(rows)
}

pub(crate) fn uuid_column(row: &Row, idx: usize) -> Result<[u8; UUID_LEN], ServerError> {
    let raw: Vec<u8> = row
        .try_get(idx)
        .map_err(|_| ServerError::InvalidDatabaseValue)?;
    <[u8; UUID_LEN]>::try_from(raw).map_err(|_| ServerError::InvalidDatabaseValue)
}

/// Starts a `REPEATABLE READ READ ONLY` transaction bound to `app.current_session_id` and
/// verifies an active, unfrozen OWNER session plus tenant and device header matching.
pub fn begin_owner_read_tx<'c>(
    client: &'c mut Client,
    session: &LaneBSession,
) -> Result<VerifiedOwnerReadTx<'c>, ServerError> {
    let mut tx = client
        .build_transaction()
        .isolation_level(IsolationLevel::RepeatableRead)
        .read_only(true)
        .start()
        .map_err(|e| map_lane_b_pg_error(&e))?;
    let sid_bytes: &[u8] = &session.session_id;
    tx.query_one(
        "SELECT set_config('app.current_session_id', encode($1::bytea, 'hex'), true)",
        &[&sid_bytes],
    )
    .map_err(|e| map_lane_b_pg_error(&e))?;
    let row = tx
        .query_opt(
            "SELECT uuid_send(tenant_id), uuid_send(device_id), uuid_send(actor_id) \
             FROM atago.current_lane_b_session()",
            &[],
        )
        .map_err(|e| map_lane_b_pg_error(&e))?
        .ok_or(ServerError::SessionNotActive)?;
    let (tenant_id, device_id, actor_id) = (
        uuid_column(&row, 0)?,
        uuid_column(&row, 1)?,
        uuid_column(&row, 2)?,
    );
    if tenant_id != session.tenant_id {
        return Err(ServerError::SessionTenantMismatch);
    }
    if device_id != session.device_id {
        return Err(ServerError::DeviceSessionMismatch);
    }
    Ok(VerifiedOwnerReadTx {
        transaction: tx,
        tenant_id,
        device_id,
        actor_id,
    })
}

pub(crate) fn read_server_now_micros(tx: &mut VerifiedOwnerReadTx<'_>) -> Result<i64, ServerError> {
    let row = tx
        .transaction()
        .query_one("SELECT clock_timestamp()", &[])
        .map_err(|e| map_lane_b_pg_error(&e))?;
    let ts: SystemTime = row
        .try_get(0)
        .map_err(|_| ServerError::InvalidDatabaseValue)?;
    let elapsed = ts
        .duration_since(UNIX_EPOCH)
        .map_err(|_| ServerError::InvalidDatabaseValue)?;
    i64::try_from(elapsed.as_micros()).map_err(|_| ServerError::InvalidDatabaseValue)
}
