//! Deterministic `<= epoch.last_server_seq` queries and streaming digests for the 7 immutable
//! append-only Fase 12B-3 tables (ADR-0168 D2, D3; SPEC-12B3-036).

use atago_core::checkpoint_12b1a::EpochCheckpointMasterRow;
use atago_core::checkpoint_12b3::{
    EpochCheckpointV6AppendDigests, V6_APPEND_AR_SETTLEMENTS, V6_APPEND_AR_SETTLEMENT_ALLOCATIONS,
    V6_APPEND_CONTAINER_MOVEMENTS, V6_APPEND_CUSTOMER_ADVANCE_MOVEMENTS,
    V6_APPEND_SALES_RETURN_LINES, V6_APPEND_SALE_STOCK_ALLOCATIONS,
    V6_APPEND_SUPPLIER_AP_SETTLEMENTS,
};
use atago_core::checkpoint_12b3_append_rows::{
    ar_settlement_allocation_master_row, ar_settlement_master_row, container_movement_master_row,
    customer_advance_movement_master_row, sale_stock_allocation_master_row,
    sales_return_line_master_row, supplier_ap_settlement_master_row, ArSettlementAllocationRow,
    ArSettlementRow, ContainerMovementRow, CustomerAdvanceMovementRow, SaleStockAllocationRow,
    SalesReturnLineRow, SupplierApSettlementRow,
};
use atago_core::checkpoint_12b3_digest::{compute_append_table_digest, AppendOnlyTableDigest};
use atago_core::constants::UUID_LEN;
use postgres::types::FromSql;
use postgres::{Row, Transaction};

use crate::checkpoint_v3_capture::{i64_as_u64, uuid16};
use crate::error::{map_pg_error, ProjectorError};

type RowBuilder = fn(&Row) -> Result<EpochCheckpointMasterRow, ProjectorError>;

const SQL_SALE_ALLOCS: &str =
    "SELECT uuid_send(t.sale_event_id), t.line_no, uuid_send(t.item_id), \
     uuid_send(t.location_id), t.batch_code, to_char(t.expiry_date::timestamp, 'YYYY-MM-DD'), \
     t.qty::text, t.cost_minor, t.costed, t.needs_review \
     FROM atago.sale_stock_allocations t \
     JOIN atago.append_only_ledger l \
       ON l.tenant_id = t.tenant_id AND l.event_id = t.sale_event_id \
     WHERE t.tenant_id = encode($1::bytea, 'hex')::uuid AND l.seq <= $2 \
     ORDER BY t.sale_event_id, t.line_no, t.item_id, t.batch_code, t.expiry_date";

const SQL_SALES_RETURN_LINES: &str = "SELECT uuid_send(t.return_event_id), t.return_line_no, \
     uuid_send(t.original_sale_event_id), uuid_send(t.item_id), uuid_send(t.location_id), \
     t.base_qty_scaled::text, t.refund_minor, t.restock, t.needs_review \
     FROM atago.sales_return_lines t \
     JOIN atago.append_only_ledger l \
       ON l.tenant_id = t.tenant_id AND l.event_id = t.return_event_id \
     WHERE t.tenant_id = encode($1::bytea, 'hex')::uuid AND l.seq <= $2 \
     ORDER BY t.return_event_id, t.return_line_no";

const SQL_ADVANCE_MOVEMENTS: &str = "SELECT uuid_send(t.event_id), t.event_type, \
     uuid_send(t.customer_id), uuid_send(t.location_id), t.delta_minor, t.method_code, \
     t.note, t.occurred_at_us \
     FROM atago.customer_advance_movements t \
     JOIN atago.append_only_ledger l \
       ON l.tenant_id = t.tenant_id AND l.event_id = t.event_id \
     WHERE t.tenant_id = encode($1::bytea, 'hex')::uuid AND l.seq <= $2 \
     ORDER BY t.event_id";

const SQL_SUPPLIER_AP_SETTLEMENTS: &str = "SELECT uuid_send(t.event_id), t.event_type, \
     uuid_send(t.ref_id), uuid_send(t.supplier_id), uuid_send(t.location_id), t.liability_type, \
     t.amount_minor, t.counter_account, t.reason_code, t.external_ref, t.note, t.occurred_at_us \
     FROM atago.supplier_ap_settlements t \
     JOIN atago.append_only_ledger l \
       ON l.tenant_id = t.tenant_id AND l.event_id = t.event_id \
     WHERE t.tenant_id = encode($1::bytea, 'hex')::uuid AND l.seq <= $2 \
     ORDER BY t.event_id";

const SQL_AR_SETTLEMENTS: &str = "SELECT uuid_send(t.event_id), t.event_type, \
     uuid_send(t.customer_id), uuid_send(t.location_id), t.allocation_mode, t.method_code, \
     t.reason_code, t.allow_advance_credit, t.paid_minor, t.ar_minor, t.advance_minor, \
     t.applied_minor, t.unapplied_minor, t.needs_review, t.note, t.occurred_at_us \
     FROM atago.ar_settlements t \
     JOIN atago.append_only_ledger l \
       ON l.tenant_id = t.tenant_id AND l.event_id = t.event_id \
     WHERE t.tenant_id = encode($1::bytea, 'hex')::uuid AND l.seq <= $2 \
     ORDER BY t.event_id";

const SQL_AR_SETTLEMENT_ALLOCS: &str = "SELECT uuid_send(t.settlement_event_id), t.alloc_seq, \
     uuid_send(t.sale_event_id), uuid_send(t.customer_id), t.allocated_minor, \
     t.remaining_after_minor, t.occurred_at_us \
     FROM atago.ar_settlement_allocations t \
     JOIN atago.append_only_ledger l \
       ON l.tenant_id = t.tenant_id AND l.event_id = t.settlement_event_id \
     WHERE t.tenant_id = encode($1::bytea, 'hex')::uuid AND l.seq <= $2 \
     ORDER BY t.settlement_event_id, t.alloc_seq";

const SQL_CONTAINER_MOVEMENTS: &str = "SELECT uuid_send(t.event_id), t.line_no, t.event_type, \
     uuid_send(t.location_id), uuid_send(t.customer_id), uuid_send(t.supplier_id), \
     uuid_send(t.container_item_id), t.full_delta::text, t.empty_delta::text, t.loan_delta::text, \
     t.deposit_qty_delta::text, t.deposit_minor_delta, t.sent_empty_delta::text, \
     t.received_full_delta::text, t.line_cost_minor, t.needs_review, t.occurred_at_us \
     FROM atago.container_movements t \
     JOIN atago.append_only_ledger l \
       ON l.tenant_id = t.tenant_id AND l.event_id = t.event_id \
     WHERE t.tenant_id = encode($1::bytea, 'hex')::uuid AND l.seq <= $2 \
     ORDER BY t.event_id, t.line_no";

fn col<'a, T: FromSql<'a>>(row: &'a Row, idx: usize) -> Result<T, ProjectorError> {
    row.try_get(idx)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)
}

fn i32_as_u32(v: i32) -> Result<u32, ProjectorError> {
    u32::try_from(v).map_err(|_| ProjectorError::InvalidDatabaseValue)
}

fn opt_uuid16(row: &Row, idx: usize) -> Result<Option<[u8; UUID_LEN]>, ProjectorError> {
    let raw: Option<Vec<u8>> = col(row, idx)?;
    raw.map(|b| <[u8; UUID_LEN]>::try_from(b).map_err(|_| ProjectorError::InvalidDatabaseValue))
        .transpose()
}

fn core_err<T>(res: Result<T, atago_core::error::DomainError>) -> Result<T, ProjectorError> {
    res.map_err(|_| ProjectorError::InvalidDatabaseValue)
}

fn sale_alloc_row(row: &Row) -> Result<EpochCheckpointMasterRow, ProjectorError> {
    let batch: String = col(row, 4)?;
    let expiry: String = col(row, 5)?;
    let qty: String = col(row, 6)?;
    core_err(sale_stock_allocation_master_row(&SaleStockAllocationRow {
        sale_event_id: uuid16(row, 0)?,
        line_no: i32_as_u32(col(row, 1)?)?,
        item_id: uuid16(row, 2)?,
        location_id: uuid16(row, 3)?,
        batch_code: &batch,
        expiry_date: &expiry,
        qty: &qty,
        cost_minor: i64_as_u64(col(row, 7)?)?,
        costed: col(row, 8)?,
        needs_review: col(row, 9)?,
    }))
}

fn sales_return_row(row: &Row) -> Result<EpochCheckpointMasterRow, ProjectorError> {
    let qty: String = col(row, 5)?;
    core_err(sales_return_line_master_row(&SalesReturnLineRow {
        return_event_id: uuid16(row, 0)?,
        return_line_no: i32_as_u32(col(row, 1)?)?,
        original_sale_event_id: uuid16(row, 2)?,
        item_id: uuid16(row, 3)?,
        location_id: uuid16(row, 4)?,
        base_qty_scaled: &qty,
        refund_minor: i64_as_u64(col(row, 6)?)?,
        restock: col(row, 7)?,
        needs_review: col(row, 8)?,
    }))
}

fn advance_movement_row(row: &Row) -> Result<EpochCheckpointMasterRow, ProjectorError> {
    let ev_type: String = col(row, 1)?;
    let method: String = col(row, 5)?;
    let note: String = col(row, 6)?;
    core_err(customer_advance_movement_master_row(
        &CustomerAdvanceMovementRow {
            event_id: uuid16(row, 0)?,
            event_type: &ev_type,
            customer_id: uuid16(row, 2)?,
            location_id: uuid16(row, 3)?,
            delta_minor: col(row, 4)?,
            method_code: &method,
            note: &note,
            occurred_at_us: i64_as_u64(col(row, 7)?)?,
        },
    ))
}

fn supplier_ap_row(row: &Row) -> Result<EpochCheckpointMasterRow, ProjectorError> {
    let ev_type: String = col(row, 1)?;
    let liability: String = col(row, 5)?;
    let counter: String = col(row, 7)?;
    let reason: String = col(row, 8)?;
    let ext_ref: String = col(row, 9)?;
    let note: String = col(row, 10)?;
    core_err(supplier_ap_settlement_master_row(
        &SupplierApSettlementRow {
            event_id: uuid16(row, 0)?,
            event_type: &ev_type,
            ref_id: uuid16(row, 2)?,
            supplier_id: uuid16(row, 3)?,
            location_id: uuid16(row, 4)?,
            liability_type: &liability,
            amount_minor: i64_as_u64(col(row, 6)?)?,
            counter_account: &counter,
            reason_code: &reason,
            external_ref: &ext_ref,
            note: &note,
            occurred_at_us: i64_as_u64(col(row, 11)?)?,
        },
    ))
}

fn ar_settlement_row(row: &Row) -> Result<EpochCheckpointMasterRow, ProjectorError> {
    let ev_type: String = col(row, 1)?;
    let mode: String = col(row, 4)?;
    let method: String = col(row, 5)?;
    let reason: String = col(row, 6)?;
    let note: String = col(row, 14)?;
    core_err(ar_settlement_master_row(&ArSettlementRow {
        event_id: uuid16(row, 0)?,
        event_type: &ev_type,
        customer_id: uuid16(row, 2)?,
        location_id: uuid16(row, 3)?,
        allocation_mode: &mode,
        method_code: &method,
        reason_code: &reason,
        allow_advance_credit: col(row, 7)?,
        paid_minor: i64_as_u64(col(row, 8)?)?,
        ar_minor: i64_as_u64(col(row, 9)?)?,
        advance_minor: i64_as_u64(col(row, 10)?)?,
        applied_minor: i64_as_u64(col(row, 11)?)?,
        unapplied_minor: i64_as_u64(col(row, 12)?)?,
        needs_review: col(row, 13)?,
        note: &note,
        occurred_at_us: i64_as_u64(col(row, 15)?)?,
    }))
}

fn ar_alloc_row(row: &Row) -> Result<EpochCheckpointMasterRow, ProjectorError> {
    core_err(ar_settlement_allocation_master_row(
        &ArSettlementAllocationRow {
            settlement_event_id: uuid16(row, 0)?,
            alloc_seq: i32_as_u32(col(row, 1)?)?,
            sale_event_id: uuid16(row, 2)?,
            customer_id: uuid16(row, 3)?,
            allocated_minor: i64_as_u64(col(row, 4)?)?,
            remaining_after_minor: i64_as_u64(col(row, 5)?)?,
            occurred_at_us: i64_as_u64(col(row, 6)?)?,
        },
    ))
}

fn container_movement_row(row: &Row) -> Result<EpochCheckpointMasterRow, ProjectorError> {
    let ev_type: String = col(row, 2)?;
    let full_d: String = col(row, 7)?;
    let empty_d: String = col(row, 8)?;
    let loan_d: String = col(row, 9)?;
    let dep_q: String = col(row, 10)?;
    let sent_e: String = col(row, 12)?;
    let recv_f: String = col(row, 13)?;
    core_err(container_movement_master_row(&ContainerMovementRow {
        event_id: uuid16(row, 0)?,
        line_no: i32_as_u32(col(row, 1)?)?,
        event_type: &ev_type,
        location_id: uuid16(row, 3)?,
        customer_id: opt_uuid16(row, 4)?,
        supplier_id: opt_uuid16(row, 5)?,
        container_item_id: uuid16(row, 6)?,
        full_delta: &full_d,
        empty_delta: &empty_d,
        loan_delta: &loan_d,
        deposit_qty_delta: &dep_q,
        deposit_minor_delta: col(row, 11)?,
        sent_empty_delta: &sent_e,
        received_full_delta: &recv_f,
        line_cost_minor: i64_as_u64(col(row, 14)?)?,
        needs_review: col(row, 15)?,
        occurred_at_us: i64_as_u64(col(row, 16)?)?,
    }))
}

fn digest_table(
    tx: &mut Transaction<'_>,
    table_name: &'static str,
    sql: &str,
    tenant: &[u8],
    last_server_seq: i64,
    build: RowBuilder,
) -> Result<AppendOnlyTableDigest, ProjectorError> {
    let rows = tx
        .query(sql, &[&tenant, &last_server_seq])
        .map_err(|e| map_pg_error(&e))?;
    let master_rows = rows
        .iter()
        .map(build)
        .collect::<Result<Vec<_>, ProjectorError>>()?;
    core_err(compute_append_table_digest(table_name, &master_rows))
}

/// Computes deterministic digests of all 7 append-only 12B-3 tables up to `last_server_seq`.
pub(crate) fn capture_v6_append_digests(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    last_server_seq: i64,
) -> Result<EpochCheckpointV6AppendDigests, ProjectorError> {
    Ok(EpochCheckpointV6AppendDigests {
        sale_stock_allocations: digest_table(
            tx,
            V6_APPEND_SALE_STOCK_ALLOCATIONS,
            SQL_SALE_ALLOCS,
            tenant,
            last_server_seq,
            sale_alloc_row,
        )?,
        sales_return_lines: digest_table(
            tx,
            V6_APPEND_SALES_RETURN_LINES,
            SQL_SALES_RETURN_LINES,
            tenant,
            last_server_seq,
            sales_return_row,
        )?,
        customer_advance_movements: digest_table(
            tx,
            V6_APPEND_CUSTOMER_ADVANCE_MOVEMENTS,
            SQL_ADVANCE_MOVEMENTS,
            tenant,
            last_server_seq,
            advance_movement_row,
        )?,
        supplier_ap_settlements: digest_table(
            tx,
            V6_APPEND_SUPPLIER_AP_SETTLEMENTS,
            SQL_SUPPLIER_AP_SETTLEMENTS,
            tenant,
            last_server_seq,
            supplier_ap_row,
        )?,
        ar_settlements: digest_table(
            tx,
            V6_APPEND_AR_SETTLEMENTS,
            SQL_AR_SETTLEMENTS,
            tenant,
            last_server_seq,
            ar_settlement_row,
        )?,
        ar_settlement_allocations: digest_table(
            tx,
            V6_APPEND_AR_SETTLEMENT_ALLOCATIONS,
            SQL_AR_SETTLEMENT_ALLOCS,
            tenant,
            last_server_seq,
            ar_alloc_row,
        )?,
        container_movements: digest_table(
            tx,
            V6_APPEND_CONTAINER_MOVEMENTS,
            SQL_CONTAINER_MOVEMENTS,
            tenant,
            last_server_seq,
            container_movement_row,
        )?,
    })
}
