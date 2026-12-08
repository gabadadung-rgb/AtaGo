//! Capture live Fase 12B-2 projection tables into V5 checkpoint rows (`SPEC-12B2-005`).
//! Canonical rows are built by `atago-core`; this module only reads columns. `closed_shift_ids`
//! keeps its stored order (`WITH ORDINALITY`) and the business date is read as ISO text.

use atago_core::checkpoint_12b1a::EpochCheckpointMasterRow;
use atago_core::checkpoint_12b2_flow_rows::{
    daily_close_master_row, treasury_movement_master_row, DailyCloseRow, TreasuryMovementRow,
};
use atago_core::checkpoint_12b2_rows::{
    cashier_shift_master_row, treasury_balance_master_row, CashierShiftRow, TreasuryBalanceRow,
};
use atago_core::constants::UUID_LEN;
use postgres::types::FromSql;
use postgres::{Row, Transaction};

use crate::checkpoint_v3_capture::{i64_as_u64, uuid16};
use crate::error::{map_pg_error, ProjectorError};

type RowBuilder = fn(&Row) -> Result<EpochCheckpointMasterRow, ProjectorError>;

const SQL_SHIFTS: &str = "SELECT uuid_send(shift_id), uuid_send(location_id), \
     uuid_send(opened_by_actor_id), opening_cash_minor, status, expected_cash_minor, \
     counted_cash_minor, variance_direction, variance_minor, total_payout_minor, needs_review, \
     uuid_send(opened_event_id), uuid_send(closed_event_id), opened_at_us, closed_at_us \
     FROM atago.cashier_shifts WHERE tenant_id = encode($1::bytea, 'hex')::uuid";

const SQL_BALANCES: &str = "SELECT uuid_send(location_id), account_code, balance_minor, \
     needs_review, uuid_send(last_event_id) \
     FROM atago.treasury_account_balances WHERE tenant_id = encode($1::bytea, 'hex')::uuid";

const SQL_MOVEMENTS: &str = "SELECT uuid_send(event_id), event_type, uuid_send(location_id), \
     uuid_send(ref_id), debit_account, credit_account, amount_minor, expense_category, \
     external_ref, note, occurred_at_us \
     FROM atago.treasury_movements WHERE tenant_id = encode($1::bytea, 'hex')::uuid";

const SQL_DAILY_CLOSES: &str = "SELECT uuid_send(location_id), \
     to_char(business_date_utc::timestamp, 'YYYY-MM-DD'), \
     ARRAY(SELECT uuid_send(t.u) FROM unnest(closed_shift_ids) WITH ORDINALITY AS t(u, n) \
           ORDER BY t.n), \
     total_net_sales_minor, needs_review, win_occurred_at_us, win_actor_id, win_event_id \
     FROM atago.daily_closes WHERE tenant_id = encode($1::bytea, 'hex')::uuid";

fn col<'a, T: FromSql<'a>>(row: &'a Row, idx: usize) -> Result<T, ProjectorError> {
    row.try_get(idx)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)
}

fn opt_uuid16(row: &Row, idx: usize) -> Result<Option<[u8; UUID_LEN]>, ProjectorError> {
    let raw: Option<Vec<u8>> = col(row, idx)?;
    raw.map(|bytes| {
        <[u8; UUID_LEN]>::try_from(bytes).map_err(|_| ProjectorError::InvalidDatabaseValue)
    })
    .transpose()
}

fn opt_u64(row: &Row, idx: usize) -> Result<Option<u64>, ProjectorError> {
    let raw: Option<i64> = col(row, idx)?;
    raw.map(i64_as_u64).transpose()
}

fn core_error<T>(result: Result<T, atago_core::error::DomainError>) -> Result<T, ProjectorError> {
    result.map_err(|_| ProjectorError::InvalidDatabaseValue)
}

fn shift_master_row(row: &Row) -> Result<EpochCheckpointMasterRow, ProjectorError> {
    let status: String = col(row, 4)?;
    let direction: Option<String> = col(row, 7)?;
    let live = CashierShiftRow {
        shift_id: uuid16(row, 0)?,
        location_id: uuid16(row, 1)?,
        opened_by_actor_id: opt_uuid16(row, 2)?,
        opening_cash_minor: opt_u64(row, 3)?,
        status: &status,
        expected_cash_minor: opt_u64(row, 5)?,
        counted_cash_minor: opt_u64(row, 6)?,
        variance_direction: direction.as_deref(),
        variance_minor: opt_u64(row, 8)?,
        total_payout_minor: i64_as_u64(col(row, 9)?)?,
        needs_review: col(row, 10)?,
        opened_event_id: opt_uuid16(row, 11)?,
        closed_event_id: opt_uuid16(row, 12)?,
        opened_at_us: opt_u64(row, 13)?,
        closed_at_us: opt_u64(row, 14)?,
    };
    core_error(cashier_shift_master_row(&live))
}

fn balance_master_row(row: &Row) -> Result<EpochCheckpointMasterRow, ProjectorError> {
    let account: String = col(row, 1)?;
    let live = TreasuryBalanceRow {
        location_id: uuid16(row, 0)?,
        account_code: &account,
        balance_minor: col(row, 2)?,
        needs_review: col(row, 3)?,
        last_event_id: uuid16(row, 4)?,
    };
    core_error(treasury_balance_master_row(&live))
}

fn movement_master_row(row: &Row) -> Result<EpochCheckpointMasterRow, ProjectorError> {
    let event_type: String = col(row, 1)?;
    let debit: String = col(row, 4)?;
    let credit: String = col(row, 5)?;
    let category: String = col(row, 7)?;
    let external_ref: String = col(row, 8)?;
    let note: String = col(row, 9)?;
    let live = TreasuryMovementRow {
        event_id: uuid16(row, 0)?,
        event_type: &event_type,
        location_id: uuid16(row, 2)?,
        ref_id: uuid16(row, 3)?,
        debit_account: &debit,
        credit_account: &credit,
        amount_minor: i64_as_u64(col(row, 6)?)?,
        expense_category: &category,
        external_ref: &external_ref,
        note: &note,
        occurred_at_us: i64_as_u64(col(row, 10)?)?,
    };
    core_error(treasury_movement_master_row(&live))
}

fn daily_close_from_row(row: &Row) -> Result<EpochCheckpointMasterRow, ProjectorError> {
    let date: String = col(row, 1)?;
    let raw_ids: Vec<Vec<u8>> = col(row, 2)?;
    let shift_ids = raw_ids
        .into_iter()
        .map(|bytes| {
            <[u8; UUID_LEN]>::try_from(bytes).map_err(|_| ProjectorError::InvalidDatabaseValue)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let live = DailyCloseRow {
        location_id: uuid16(row, 0)?,
        business_date_utc: &date,
        closed_shift_ids: &shift_ids,
        total_net_sales_minor: i64_as_u64(col(row, 3)?)?,
        needs_review: col(row, 4)?,
        win_occurred_at_us: i64_as_u64(col(row, 5)?)?,
        win_actor_id: uuid16(row, 6)?,
        win_event_id: uuid16(row, 7)?,
    };
    core_error(daily_close_master_row(&live))
}

fn capture_table(
    tx: &mut Transaction<'_>,
    sql: &str,
    tenant: &[u8],
    build: RowBuilder,
) -> Result<Vec<EpochCheckpointMasterRow>, ProjectorError> {
    let rows = tx.query(sql, &[&tenant]).map_err(|e| map_pg_error(&e))?;
    rows.iter().map(build).collect()
}

/// Reads the live shift, treasury, and daily close rows of `tenant`, sorted by `(table, key)`.
pub(crate) fn capture_live_v5_rows(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
) -> Result<Vec<EpochCheckpointMasterRow>, ProjectorError> {
    let mut rows = capture_table(tx, SQL_SHIFTS, tenant, shift_master_row)?;
    rows.extend(capture_table(tx, SQL_BALANCES, tenant, balance_master_row)?);
    rows.extend(capture_table(
        tx,
        SQL_MOVEMENTS,
        tenant,
        movement_master_row,
    )?);
    rows.extend(capture_table(
        tx,
        SQL_DAILY_CLOSES,
        tenant,
        daily_close_from_row,
    )?);
    rows.sort_by(|a, b| {
        (a.table_name.as_str(), a.key.as_slice()).cmp(&(b.table_name.as_str(), b.key.as_slice()))
    });
    Ok(rows)
}
