//! Captures the 7 mutable Fase 12B-3 projection tables into canonical V6 snapshot rows
//! (ADR-0168 D1, D2).

use atago_core::checkpoint_12b1a::EpochCheckpointMasterRow;
use atago_core::checkpoint_12b3_rows::{
    ar_open_invoice_master_row, container_location_balance_master_row,
    customer_advance_balance_master_row, customer_container_balance_master_row,
    customer_credit_policy_master_row, daily_account_rollup_master_row,
    supplier_container_balance_master_row, ArOpenInvoiceRow, ContainerLocationBalanceRow,
    CustomerAdvanceBalanceRow, CustomerContainerBalanceRow, CustomerCreditPolicyRow,
    DailyAccountRollupRow, SupplierContainerBalanceRow,
};
use postgres::types::FromSql;
use postgres::{Row, Transaction};

use crate::checkpoint_v3_capture::{i64_as_u64, uuid16};
use crate::error::{map_pg_error, ProjectorError};

type RowBuilder = fn(&Row) -> Result<EpochCheckpointMasterRow, ProjectorError>;

const SQL_CREDIT_POLICIES: &str = "SELECT uuid_send(customer_id), price_tier_code, \
     credit_limit_minor, warning_threshold_bps, max_container_loan_scaled, credit_status, \
     win_occurred_at_us, win_actor_id, win_event_id \
     FROM atago.customer_credit_policies WHERE tenant_id = encode($1::bytea, 'hex')::uuid";

const SQL_ADVANCE_BALANCES: &str = "SELECT uuid_send(customer_id), balance_minor, \
     needs_review, uuid_send(last_event_id) \
     FROM atago.customer_advance_balances WHERE tenant_id = encode($1::bytea, 'hex')::uuid";

const SQL_AR_OPEN_INVOICES: &str = "SELECT uuid_send(sale_event_id), uuid_send(customer_id), \
     uuid_send(location_id), occurred_at_us, original_minor, remaining_minor, status, \
     needs_review, uuid_send(last_event_id) \
     FROM atago.ar_open_invoices WHERE tenant_id = encode($1::bytea, 'hex')::uuid";

const SQL_CONTAINER_LOC_BALANCES: &str = "SELECT uuid_send(location_id), \
     uuid_send(container_item_id), full_qty::text, empty_qty::text, needs_review, \
     uuid_send(last_event_id) \
     FROM atago.container_location_balances WHERE tenant_id = encode($1::bytea, 'hex')::uuid";

const SQL_CONTAINER_CUST_BALANCES: &str = "SELECT uuid_send(customer_id), \
     uuid_send(container_item_id), loaned_qty::text, deposit_qty::text, deposit_minor, \
     needs_review, uuid_send(last_event_id) \
     FROM atago.customer_container_balances WHERE tenant_id = encode($1::bytea, 'hex')::uuid";

const SQL_CONTAINER_SUP_BALANCES: &str = "SELECT uuid_send(supplier_id), \
     uuid_send(container_item_id), sent_empty_qty::text, received_full_qty::text, \
     needs_review, uuid_send(last_event_id) \
     FROM atago.supplier_container_balances WHERE tenant_id = encode($1::bytea, 'hex')::uuid";

const SQL_DAILY_ROLLUPS: &str = "SELECT uuid_send(location_id), \
     to_char(business_date_utc::timestamp, 'YYYY-MM-DD'), account_code, \
     debit_minor, credit_minor, entry_count \
     FROM atago.daily_account_rollups WHERE tenant_id = encode($1::bytea, 'hex')::uuid";

fn col<'a, T: FromSql<'a>>(row: &'a Row, idx: usize) -> Result<T, ProjectorError> {
    row.try_get(idx)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)
}

fn i32_as_u64(v: i32) -> Result<u64, ProjectorError> {
    u64::try_from(v).map_err(|_| ProjectorError::InvalidDatabaseValue)
}

fn core_err<T>(res: Result<T, atago_core::error::DomainError>) -> Result<T, ProjectorError> {
    res.map_err(|_| ProjectorError::InvalidDatabaseValue)
}

fn credit_policy_row(row: &Row) -> Result<EpochCheckpointMasterRow, ProjectorError> {
    let tier: String = col(row, 1)?;
    let status: String = col(row, 5)?;
    core_err(customer_credit_policy_master_row(
        &CustomerCreditPolicyRow {
            customer_id: uuid16(row, 0)?,
            price_tier_code: &tier,
            credit_limit_minor: i64_as_u64(col(row, 2)?)?,
            warning_threshold_bps: i32_as_u64(col(row, 3)?)?,
            max_container_loan_scaled: i64_as_u64(col(row, 4)?)?,
            credit_status: &status,
            win_occurred_at_us: i64_as_u64(col(row, 6)?)?,
            win_actor_id: uuid16(row, 7)?,
            win_event_id: uuid16(row, 8)?,
        },
    ))
}

fn advance_balance_row(row: &Row) -> Result<EpochCheckpointMasterRow, ProjectorError> {
    core_err(customer_advance_balance_master_row(
        &CustomerAdvanceBalanceRow {
            customer_id: uuid16(row, 0)?,
            balance_minor: col(row, 1)?,
            needs_review: col(row, 2)?,
            last_event_id: uuid16(row, 3)?,
        },
    ))
}

fn ar_open_invoice_row(row: &Row) -> Result<EpochCheckpointMasterRow, ProjectorError> {
    let status: String = col(row, 6)?;
    core_err(ar_open_invoice_master_row(&ArOpenInvoiceRow {
        sale_event_id: uuid16(row, 0)?,
        customer_id: uuid16(row, 1)?,
        location_id: uuid16(row, 2)?,
        occurred_at_us: i64_as_u64(col(row, 3)?)?,
        original_minor: i64_as_u64(col(row, 4)?)?,
        remaining_minor: i64_as_u64(col(row, 5)?)?,
        status: &status,
        needs_review: col(row, 7)?,
        last_event_id: uuid16(row, 8)?,
    }))
}

fn container_loc_row(row: &Row) -> Result<EpochCheckpointMasterRow, ProjectorError> {
    let full_qty: String = col(row, 2)?;
    let empty_qty: String = col(row, 3)?;
    core_err(container_location_balance_master_row(
        &ContainerLocationBalanceRow {
            location_id: uuid16(row, 0)?,
            container_item_id: uuid16(row, 1)?,
            full_qty: &full_qty,
            empty_qty: &empty_qty,
            needs_review: col(row, 4)?,
            last_event_id: uuid16(row, 5)?,
        },
    ))
}

fn container_cust_row(row: &Row) -> Result<EpochCheckpointMasterRow, ProjectorError> {
    let loaned_qty: String = col(row, 2)?;
    let deposit_qty: String = col(row, 3)?;
    core_err(customer_container_balance_master_row(
        &CustomerContainerBalanceRow {
            customer_id: uuid16(row, 0)?,
            container_item_id: uuid16(row, 1)?,
            loaned_qty: &loaned_qty,
            deposit_qty: &deposit_qty,
            deposit_minor: col(row, 4)?,
            needs_review: col(row, 5)?,
            last_event_id: uuid16(row, 6)?,
        },
    ))
}

fn container_sup_row(row: &Row) -> Result<EpochCheckpointMasterRow, ProjectorError> {
    let sent_empty_qty: String = col(row, 2)?;
    let received_full_qty: String = col(row, 3)?;
    core_err(supplier_container_balance_master_row(
        &SupplierContainerBalanceRow {
            supplier_id: uuid16(row, 0)?,
            container_item_id: uuid16(row, 1)?,
            sent_empty_qty: &sent_empty_qty,
            received_full_qty: &received_full_qty,
            needs_review: col(row, 4)?,
            last_event_id: uuid16(row, 5)?,
        },
    ))
}

fn daily_rollup_row(row: &Row) -> Result<EpochCheckpointMasterRow, ProjectorError> {
    let date: String = col(row, 1)?;
    let account: String = col(row, 2)?;
    core_err(daily_account_rollup_master_row(&DailyAccountRollupRow {
        location_id: uuid16(row, 0)?,
        business_date_utc: &date,
        account_code: &account,
        debit_minor: i64_as_u64(col(row, 3)?)?,
        credit_minor: i64_as_u64(col(row, 4)?)?,
        entry_count: i64_as_u64(col(row, 5)?)?,
    }))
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

/// Reads all 7 mutable Fase 12B-3 tables of `tenant`, sorted by `(table_name, key)`.
pub(crate) fn capture_live_v6_rows(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
) -> Result<Vec<EpochCheckpointMasterRow>, ProjectorError> {
    let specs: [(&str, RowBuilder); 7] = [
        (SQL_CREDIT_POLICIES, credit_policy_row),
        (SQL_ADVANCE_BALANCES, advance_balance_row),
        (SQL_AR_OPEN_INVOICES, ar_open_invoice_row),
        (SQL_CONTAINER_LOC_BALANCES, container_loc_row),
        (SQL_CONTAINER_CUST_BALANCES, container_cust_row),
        (SQL_CONTAINER_SUP_BALANCES, container_sup_row),
        (SQL_DAILY_ROLLUPS, daily_rollup_row),
    ];
    let mut all = Vec::new();
    for (sql, builder) in specs {
        all.extend(capture_table(tx, sql, tenant, builder)?);
    }
    all.sort_by(|a, b| {
        (a.table_name.as_str(), a.key.as_slice()).cmp(&(b.table_name.as_str(), b.key.as_slice()))
    });
    Ok(all)
}
