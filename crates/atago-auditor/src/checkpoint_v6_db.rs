//! Read-only PostgreSQL loader for Checkpoint Epoch V6, 7 append-only table digests
//! (`<= epoch.last_server_seq`), and `daily_account_rollups` vs `ledger_entries` totals
//! (ADR-0168 D1..D13).

use std::collections::BTreeSet;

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
use atago_core::constants::{HASH_LEN, UUID_LEN};
use postgres::types::FromSql;
use postgres::{Row, Transaction};

use crate::checkpoint_v6_verify::{
    AuditCheckpointV6Input, AuditEpochCheckpointV6, AuditLedgerRollupTotals,
};
use crate::error::AuditorError;

type AppendRowBuilder = fn(&Row) -> Result<EpochCheckpointMasterRow, AuditorError>;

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

fn db_err(err: postgres::Error) -> AuditorError {
    AuditorError::DatabaseError {
        detail: err.to_string(),
    }
}

fn col<'a, T: FromSql<'a>>(row: &'a Row, idx: usize) -> Result<T, AuditorError> {
    row.try_get(idx).map_err(db_err)
}

fn fixed_bytes<const N: usize>(row: &Row, idx: usize) -> Result<[u8; N], AuditorError> {
    let raw: Vec<u8> = col(row, idx)?;
    <[u8; N]>::try_from(raw).map_err(|_| AuditorError::DatabaseError {
        detail: format!("panjang bytea kolom {idx} tidak sama dengan {N}"),
    })
}

fn opt_fixed_bytes<const N: usize>(row: &Row, idx: usize) -> Result<Option<[u8; N]>, AuditorError> {
    let raw: Option<Vec<u8>> = col(row, idx)?;
    raw.map(|b| {
        <[u8; N]>::try_from(b).map_err(|_| AuditorError::DatabaseError {
            detail: format!("panjang bytea opsional kolom {idx} tidak sama dengan {N}"),
        })
    })
    .transpose()
}

fn i32_as_u32(v: i32) -> Result<u32, AuditorError> {
    u32::try_from(v).map_err(|_| AuditorError::DatabaseError {
        detail: "nilai integer 32-bit negatif tidak valid".to_owned(),
    })
}

fn i64_as_u64(v: i64) -> Result<u64, AuditorError> {
    u64::try_from(v).map_err(|_| AuditorError::DatabaseError {
        detail: "nilai integer 64-bit negatif tidak valid".to_owned(),
    })
}

fn parse_i128(raw: &str) -> Result<i128, AuditorError> {
    raw.parse::<i128>()
        .map_err(|_| AuditorError::DatabaseError {
            detail: format!("nilai agregat numerik tidak valid: {raw}"),
        })
}

fn core_err<T>(res: Result<T, atago_core::error::DomainError>) -> Result<T, AuditorError> {
    res.map_err(|_| AuditorError::EpochCheckpointViolation {
        detail: "baris append-only 12B-3 gagal dikodekan kanonik".to_owned(),
    })
}

fn sale_alloc_row(row: &Row) -> Result<EpochCheckpointMasterRow, AuditorError> {
    let batch: String = col(row, 4)?;
    let expiry: String = col(row, 5)?;
    let qty: String = col(row, 6)?;
    core_err(sale_stock_allocation_master_row(&SaleStockAllocationRow {
        sale_event_id: fixed_bytes::<UUID_LEN>(row, 0)?,
        line_no: i32_as_u32(col(row, 1)?)?,
        item_id: fixed_bytes::<UUID_LEN>(row, 2)?,
        location_id: fixed_bytes::<UUID_LEN>(row, 3)?,
        batch_code: &batch,
        expiry_date: &expiry,
        qty: &qty,
        cost_minor: i64_as_u64(col(row, 7)?)?,
        costed: col(row, 8)?,
        needs_review: col(row, 9)?,
    }))
}

fn sales_return_row(row: &Row) -> Result<EpochCheckpointMasterRow, AuditorError> {
    let qty: String = col(row, 5)?;
    core_err(sales_return_line_master_row(&SalesReturnLineRow {
        return_event_id: fixed_bytes::<UUID_LEN>(row, 0)?,
        return_line_no: i32_as_u32(col(row, 1)?)?,
        original_sale_event_id: fixed_bytes::<UUID_LEN>(row, 2)?,
        item_id: fixed_bytes::<UUID_LEN>(row, 3)?,
        location_id: fixed_bytes::<UUID_LEN>(row, 4)?,
        base_qty_scaled: &qty,
        refund_minor: i64_as_u64(col(row, 6)?)?,
        restock: col(row, 7)?,
        needs_review: col(row, 8)?,
    }))
}

fn advance_movement_row(row: &Row) -> Result<EpochCheckpointMasterRow, AuditorError> {
    let ev_type: String = col(row, 1)?;
    let method: String = col(row, 5)?;
    let note: String = col(row, 6)?;
    core_err(customer_advance_movement_master_row(
        &CustomerAdvanceMovementRow {
            event_id: fixed_bytes::<UUID_LEN>(row, 0)?,
            event_type: &ev_type,
            customer_id: fixed_bytes::<UUID_LEN>(row, 2)?,
            location_id: fixed_bytes::<UUID_LEN>(row, 3)?,
            delta_minor: col(row, 4)?,
            method_code: &method,
            note: &note,
            occurred_at_us: i64_as_u64(col(row, 7)?)?,
        },
    ))
}

fn supplier_ap_row(row: &Row) -> Result<EpochCheckpointMasterRow, AuditorError> {
    let ev_type: String = col(row, 1)?;
    let liability: String = col(row, 5)?;
    let counter: String = col(row, 7)?;
    let reason: String = col(row, 8)?;
    let ext_ref: String = col(row, 9)?;
    let note: String = col(row, 10)?;
    core_err(supplier_ap_settlement_master_row(
        &SupplierApSettlementRow {
            event_id: fixed_bytes::<UUID_LEN>(row, 0)?,
            event_type: &ev_type,
            ref_id: fixed_bytes::<UUID_LEN>(row, 2)?,
            supplier_id: fixed_bytes::<UUID_LEN>(row, 3)?,
            location_id: fixed_bytes::<UUID_LEN>(row, 4)?,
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

fn ar_settlement_row(row: &Row) -> Result<EpochCheckpointMasterRow, AuditorError> {
    let ev_type: String = col(row, 1)?;
    let mode: String = col(row, 4)?;
    let method: String = col(row, 5)?;
    let reason: String = col(row, 6)?;
    let note: String = col(row, 14)?;
    core_err(ar_settlement_master_row(&ArSettlementRow {
        event_id: fixed_bytes::<UUID_LEN>(row, 0)?,
        event_type: &ev_type,
        customer_id: fixed_bytes::<UUID_LEN>(row, 2)?,
        location_id: fixed_bytes::<UUID_LEN>(row, 3)?,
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

fn ar_alloc_row(row: &Row) -> Result<EpochCheckpointMasterRow, AuditorError> {
    core_err(ar_settlement_allocation_master_row(
        &ArSettlementAllocationRow {
            settlement_event_id: fixed_bytes::<UUID_LEN>(row, 0)?,
            alloc_seq: i32_as_u32(col(row, 1)?)?,
            sale_event_id: fixed_bytes::<UUID_LEN>(row, 2)?,
            customer_id: fixed_bytes::<UUID_LEN>(row, 3)?,
            allocated_minor: i64_as_u64(col(row, 4)?)?,
            remaining_after_minor: i64_as_u64(col(row, 5)?)?,
            occurred_at_us: i64_as_u64(col(row, 6)?)?,
        },
    ))
}

fn container_movement_row(row: &Row) -> Result<EpochCheckpointMasterRow, AuditorError> {
    let ev_type: String = col(row, 2)?;
    let full_d: String = col(row, 7)?;
    let empty_d: String = col(row, 8)?;
    let loan_d: String = col(row, 9)?;
    let dep_q: String = col(row, 10)?;
    let sent_e: String = col(row, 12)?;
    let recv_f: String = col(row, 13)?;
    core_err(container_movement_master_row(&ContainerMovementRow {
        event_id: fixed_bytes::<UUID_LEN>(row, 0)?,
        line_no: i32_as_u32(col(row, 1)?)?,
        event_type: &ev_type,
        location_id: fixed_bytes::<UUID_LEN>(row, 3)?,
        customer_id: opt_fixed_bytes::<UUID_LEN>(row, 4)?,
        supplier_id: opt_fixed_bytes::<UUID_LEN>(row, 5)?,
        container_item_id: fixed_bytes::<UUID_LEN>(row, 6)?,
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

fn digest_append_table(
    tx: &mut Transaction<'_>,
    table_name: &'static str,
    sql: &str,
    tenant_bytes: &[u8],
    last_server_seq: i64,
    build: AppendRowBuilder,
) -> Result<AppendOnlyTableDigest, AuditorError> {
    let rows = tx
        .query(sql, &[&tenant_bytes, &last_server_seq])
        .map_err(db_err)?;
    let master_rows = rows
        .iter()
        .map(build)
        .collect::<Result<Vec<_>, AuditorError>>()?;
    core_err(compute_append_table_digest(table_name, &master_rows))
}

fn load_v6_append_digests(
    tx: &mut Transaction<'_>,
    tenant_bytes: &[u8],
    last_server_seq: i64,
) -> Result<EpochCheckpointV6AppendDigests, AuditorError> {
    Ok(EpochCheckpointV6AppendDigests {
        sale_stock_allocations: digest_append_table(
            tx,
            V6_APPEND_SALE_STOCK_ALLOCATIONS,
            SQL_SALE_ALLOCS,
            tenant_bytes,
            last_server_seq,
            sale_alloc_row,
        )?,
        sales_return_lines: digest_append_table(
            tx,
            V6_APPEND_SALES_RETURN_LINES,
            SQL_SALES_RETURN_LINES,
            tenant_bytes,
            last_server_seq,
            sales_return_row,
        )?,
        customer_advance_movements: digest_append_table(
            tx,
            V6_APPEND_CUSTOMER_ADVANCE_MOVEMENTS,
            SQL_ADVANCE_MOVEMENTS,
            tenant_bytes,
            last_server_seq,
            advance_movement_row,
        )?,
        supplier_ap_settlements: digest_append_table(
            tx,
            V6_APPEND_SUPPLIER_AP_SETTLEMENTS,
            SQL_SUPPLIER_AP_SETTLEMENTS,
            tenant_bytes,
            last_server_seq,
            supplier_ap_row,
        )?,
        ar_settlements: digest_append_table(
            tx,
            V6_APPEND_AR_SETTLEMENTS,
            SQL_AR_SETTLEMENTS,
            tenant_bytes,
            last_server_seq,
            ar_settlement_row,
        )?,
        ar_settlement_allocations: digest_append_table(
            tx,
            V6_APPEND_AR_SETTLEMENT_ALLOCATIONS,
            SQL_AR_SETTLEMENT_ALLOCS,
            tenant_bytes,
            last_server_seq,
            ar_alloc_row,
        )?,
        container_movements: digest_append_table(
            tx,
            V6_APPEND_CONTAINER_MOVEMENTS,
            SQL_CONTAINER_MOVEMENTS,
            tenant_bytes,
            last_server_seq,
            container_movement_row,
        )?,
    })
}

fn load_v6_mutable_rows(
    tx: &mut Transaction<'_>,
    tenant_bytes: &[u8],
    projector_name: &str,
    epoch_seq_i64: i64,
) -> Result<Vec<EpochCheckpointMasterRow>, AuditorError> {
    let rows = tx
        .query(
            "SELECT table_name, row_key, canonical_row \
             FROM atago.projection_epoch_checkpoint_v6_rows \
             WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
               AND projector_name = $2 \
               AND epoch_seq = $3 \
             ORDER BY table_name COLLATE \"C\", row_key",
            &[&tenant_bytes, &projector_name, &epoch_seq_i64],
        )
        .map_err(db_err)?;
    rows.iter()
        .map(|row| {
            Ok(EpochCheckpointMasterRow {
                table_name: col(row, 0)?,
                key: col(row, 1)?,
                canonical_row: col(row, 2)?,
            })
        })
        .collect()
}

fn load_rollup_totals(
    tx: &mut Transaction<'_>,
    tenant_bytes: &[u8],
    has_v6_checkpoints: bool,
) -> Result<Option<AuditLedgerRollupTotals>, AuditorError> {
    let rollup_row = tx
        .query_one(
            "SELECT COUNT(*)::bigint, \
                    COALESCE(SUM(debit_minor), 0)::text, \
                    COALESCE(SUM(credit_minor), 0)::text, \
                    COALESCE(SUM(entry_count), 0)::text \
             FROM atago.daily_account_rollups \
             WHERE tenant_id = encode($1::bytea, 'hex')::uuid",
            &[&tenant_bytes],
        )
        .map_err(db_err)?;
    let rollup_bucket_count: i64 = col(&rollup_row, 0)?;
    if !has_v6_checkpoints && rollup_bucket_count == 0 {
        return Ok(None);
    }

    let ledger_row = tx
        .query_one(
            "SELECT COALESCE(SUM(CASE WHEN side = 'DEBIT' THEN amount_minor ELSE 0 END), 0)::text, \
                    COALESCE(SUM(CASE WHEN side = 'CREDIT' THEN amount_minor ELSE 0 END), 0)::text, \
                    COUNT(*)::text \
             FROM atago.ledger_entries \
             WHERE tenant_id = encode($1::bytea, 'hex')::uuid",
            &[&tenant_bytes],
        )
        .map_err(db_err)?;

    Ok(Some(AuditLedgerRollupTotals {
        ledger_debit_minor: parse_i128(&col::<String>(&ledger_row, 0)?)?,
        ledger_credit_minor: parse_i128(&col::<String>(&ledger_row, 1)?)?,
        ledger_entry_count: parse_i128(&col::<String>(&ledger_row, 2)?)?,
        rollup_debit_minor: parse_i128(&col::<String>(&rollup_row, 1)?)?,
        rollup_credit_minor: parse_i128(&col::<String>(&rollup_row, 2)?)?,
        rollup_entry_count: parse_i128(&col::<String>(&rollup_row, 3)?)?,
    }))
}

/// Loads all V6 epoch checkpoints, ordered ledger `(seq, event_hash)` pairs, and daily rollup
/// reconciliation totals inside an existing read-only auditor transaction.
pub(crate) fn load_checkpoint_v6_audit_in_tx(
    tx: &mut Transaction<'_>,
    tenant_bytes: &[u8],
) -> Result<AuditCheckpointV6Input, AuditorError> {
    let cp_db = tx
        .query(
            "SELECT projector_name, epoch_seq, last_server_seq, snapshot_hash_v5, \
                    snapshot_hash_v6, mmr_leaf_count, mmr_root, mmr_peaks \
             FROM atago.projection_epoch_checkpoints \
             WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
             ORDER BY projector_name ASC, epoch_seq ASC",
            &[&tenant_bytes],
        )
        .map_err(db_err)?;

    let mut checkpoints_v6 = Vec::new();
    let mut seen_v6_projectors: BTreeSet<String> = BTreeSet::new();

    for row in &cp_db {
        let projector_name: String = col(row, 0)?;
        let epoch_seq_i64: i64 = col(row, 1)?;
        let epoch_seq = i64_as_u64(epoch_seq_i64)?;
        let last_server_seq: i64 = col(row, 2)?;
        let opt_v5 = opt_fixed_bytes::<HASH_LEN>(row, 3)?;
        let opt_v6 = opt_fixed_bytes::<HASH_LEN>(row, 4)?;
        let opt_leaf_count: Option<i64> = col(row, 5)?;
        let opt_mmr_root = opt_fixed_bytes::<HASH_LEN>(row, 6)?;
        let opt_mmr_peaks: Option<Vec<u8>> = col(row, 7)?;
        let rows = load_v6_mutable_rows(tx, tenant_bytes, &projector_name, epoch_seq_i64)?;

        match (opt_v6, opt_leaf_count, opt_mmr_root, opt_mmr_peaks) {
            (Some(snapshot_hash_v6), Some(leaf_i64), Some(mmr_root), Some(mmr_peaks_bytes)) => {
                let snapshot_hash_v5 = opt_v5.ok_or_else(|| {
                    AuditorError::EpochCheckpointViolation {
                        detail: format!(
                            "checkpoint V6 {projector_name} epoch {epoch_seq} tanpa snapshot_hash_v5"
                        ),
                    }
                })?;
                seen_v6_projectors.insert(projector_name.clone());
                let append_digests = load_v6_append_digests(tx, tenant_bytes, last_server_seq)?;
                checkpoints_v6.push(AuditEpochCheckpointV6 {
                    projector_name,
                    epoch_seq,
                    last_server_seq,
                    snapshot_hash_v5,
                    snapshot_hash_v6,
                    mmr_leaf_count: i64_as_u64(leaf_i64)?,
                    mmr_root,
                    mmr_peaks_bytes,
                    rows,
                    append_digests,
                });
            }
            (None, None, None, None) => {
                if seen_v6_projectors.contains(&projector_name) {
                    return Err(AuditorError::EpochCheckpointViolation {
                        detail: format!(
                            "downgrade checkpoint terdeteksi pada {projector_name} epoch {epoch_seq}"
                        ),
                    });
                }
                if !rows.is_empty() {
                    return Err(AuditorError::EpochCheckpointViolation {
                        detail: format!(
                            "checkpoint {projector_name} epoch {epoch_seq} memuat baris V6 tanpa snapshot_hash_v6"
                        ),
                    });
                }
            }
            _ => {
                return Err(AuditorError::EpochCheckpointViolation {
                    detail: format!(
                        "kolom V6/MMR parsial tidak konsisten pada {projector_name} epoch {epoch_seq}"
                    ),
                });
            }
        }
    }

    let ledger_rows = tx
        .query(
            "SELECT seq, event_hash \
             FROM atago.append_only_ledger \
             WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
             ORDER BY seq ASC",
            &[&tenant_bytes],
        )
        .map_err(db_err)?;
    let mut ledger_events = Vec::with_capacity(ledger_rows.len());
    for row in &ledger_rows {
        ledger_events.push((col::<i64>(row, 0)?, fixed_bytes::<HASH_LEN>(row, 1)?));
    }

    let rollup_totals = load_rollup_totals(tx, tenant_bytes, !checkpoints_v6.is_empty())?;
    Ok(AuditCheckpointV6Input {
        checkpoints_v6,
        ledger_events,
        rollup_totals,
    })
}
