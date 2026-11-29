//! PostgreSQL projection worker running under role `atago_projector` with `FORCE RLS`
//! (SAD 7.5; ADR-0120, ADR-0121).

use atago_core::constants::{DIRECTION_CREDIT, DIRECTION_DEBIT, UUID_LEN};
use atago_core::ids::{EventId, ItemId};
use atago_core::journal_rows::{JournalRow, JournalSide};
use atago_core::payload_shape::decode_payload;
use atago_core::pos_m1::{
    parse_sale_payload, parse_sale_reversal_payload, verify_reversal_matches_parent_sale,
    EVENT_TYPE_SALE, EVENT_TYPE_SALE_REVERSAL,
};
use postgres::{Client, Row, Transaction};

use crate::error::{map_pg_error, ProjectorError};
use crate::pncounter::{
    verify_ledger_entries_match, verify_ledger_reversal_entries, PROJECTOR_NAME_POS_M1,
};

/// Default batch size per projection transaction.
pub const DEFAULT_PROJECTION_BATCH_SIZE: i64 = 250;

/// Summary of a single incremental projection batch run.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProjectionBatchReport {
    pub events_scanned: usize,
    pub sales_projected: usize,
    pub reversals_projected: usize,
    pub events_skipped_or_ignored: usize,
    pub last_ledger_seq: i64,
}

fn uuid_from_row(row: &Row, idx: usize) -> Result<[u8; UUID_LEN], ProjectorError> {
    let raw: Vec<u8> = row
        .try_get(idx)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    <[u8; UUID_LEN]>::try_from(raw).map_err(|_| ProjectorError::InvalidDatabaseValue)
}

fn load_event_journal_rows(
    tx: &mut Transaction<'_>,
    tenant_bytes: &[u8],
    event_bytes: &[u8],
) -> Result<Vec<JournalRow>, ProjectorError> {
    let rows = tx
        .query(
            "SELECT uuid_send(entry_id), account_code, side, amount_minor              FROM atago.ledger_entries              WHERE tenant_id = encode($1::bytea, 'hex')::uuid                AND event_id = encode($2::bytea, 'hex')::uuid              ORDER BY line_no ASC",
            &[&tenant_bytes, &event_bytes],
        )
        .map_err(|e| map_pg_error(&e))?;

    let mut out = Vec::with_capacity(rows.len());
    for row in &rows {
        let entry_id = uuid_from_row(row, 0)?;
        let account_code: String = row
            .try_get(1)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let side_str: String = row
            .try_get(2)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let amount_minor: i64 = row
            .try_get(3)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let side = match side_str.as_str() {
            DIRECTION_DEBIT => JournalSide::Debit,
            DIRECTION_CREDIT => JournalSide::Credit,
            _ => return Err(ProjectorError::InvalidDatabaseValue),
        };
        out.push(JournalRow {
            entry_id,
            account_code,
            side,
            amount_minor,
        });
    }
    Ok(out)
}

fn apply_sale_item_delta(
    tx: &mut Transaction<'_>,
    tenant_bytes: &[u8],
    item_id: &ItemId,
    qty_scaled: u64,
) -> Result<(), ProjectorError> {
    let item_bytes: &[u8] = item_id.as_bytes();
    let qty_i64 = i64::try_from(qty_scaled).map_err(|_| ProjectorError::NumericOverflow)?;
    tx.execute(
        "INSERT INTO atago.cashier_catalog_projections (             tenant_id, item_id, stock_qty, oversell_flag, updated_at         ) VALUES (             encode($1::bytea, 'hex')::uuid,              encode($2::bytea, 'hex')::uuid,              -($3::bigint::numeric / 10000),              true,              now()         )          ON CONFLICT (tenant_id, item_id) DO UPDATE SET              stock_qty = atago.cashier_catalog_projections.stock_qty - ($3::bigint::numeric / 10000),              oversell_flag = (atago.cashier_catalog_projections.stock_qty - ($3::bigint::numeric / 10000)) < 0,              updated_at = now()",
        &[&tenant_bytes, &item_bytes, &qty_i64],
    )
    .map_err(|e| map_pg_error(&e))?;
    Ok(())
}

fn apply_reversal_item_delta(
    tx: &mut Transaction<'_>,
    tenant_bytes: &[u8],
    item_id: &ItemId,
    qty_scaled: u64,
) -> Result<(), ProjectorError> {
    let item_bytes: &[u8] = item_id.as_bytes();
    let qty_i64 = i64::try_from(qty_scaled).map_err(|_| ProjectorError::NumericOverflow)?;
    let updated = tx
        .execute(
            "UPDATE atago.cashier_catalog_projections              SET stock_qty = stock_qty + ($3::bigint::numeric / 10000),                  oversell_flag = (stock_qty + ($3::bigint::numeric / 10000)) < 0,                  updated_at = now()              WHERE tenant_id = encode($1::bytea, 'hex')::uuid                AND item_id = encode($2::bytea, 'hex')::uuid",
            &[&tenant_bytes, &item_bytes, &qty_i64],
        )
        .map_err(|e| map_pg_error(&e))?;
    if updated != 1 {
        return Err(ProjectorError::InvalidReversalTarget);
    }
    Ok(())
}

fn project_sale_event(
    tx: &mut Transaction<'_>,
    tenant_bytes: &[u8],
    event_id: &EventId,
    payload: &[u8],
    ledger_entries: &[JournalRow],
) -> Result<(), ProjectorError> {
    let sale = parse_sale_payload(payload).map_err(|_| ProjectorError::MalformedEventPayload)?;
    verify_ledger_entries_match(&sale.entries, ledger_entries)?;

    for line in &sale.items {
        apply_sale_item_delta(tx, tenant_bytes, &line.item_id, line.qty_scaled)?;
    }

    let event_bytes: &[u8] = event_id.as_bytes();
    tx.execute(
        "INSERT INTO atago.projected_events (             tenant_id, event_id, event_type, status, reversed_by_event_id         ) VALUES (             encode($1::bytea, 'hex')::uuid,              encode($2::bytea, 'hex')::uuid,              $3, 'ACTIVE', NULL         )",
        &[&tenant_bytes, &event_bytes, &EVENT_TYPE_SALE],
    )
    .map_err(|e| map_pg_error(&e))?;
    Ok(())
}

fn project_sale_reversal_event(
    tx: &mut Transaction<'_>,
    tenant_bytes: &[u8],
    event_id: &EventId,
    payload: &[u8],
    ledger_entries: &[JournalRow],
) -> Result<(), ProjectorError> {
    let reversal =
        parse_sale_reversal_payload(payload).map_err(|_| ProjectorError::MalformedEventPayload)?;
    verify_ledger_entries_match(&reversal.entries, ledger_entries)?;

    let parent_bytes: &[u8] = reversal.reversal_of.as_bytes();
    let parent_state = tx
        .query_opt(
            "SELECT event_type, status              FROM atago.projected_events              WHERE tenant_id = encode($1::bytea, 'hex')::uuid                AND event_id = encode($2::bytea, 'hex')::uuid              FOR UPDATE",
            &[&tenant_bytes, &parent_bytes],
        )
        .map_err(|e| map_pg_error(&e))?;

    let Some(state_row) = parent_state else {
        return Err(ProjectorError::InvalidReversalTarget);
    };
    let parent_type: String = state_row
        .try_get(0)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    let parent_status: String = state_row
        .try_get(1)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)?;

    if parent_type != EVENT_TYPE_SALE {
        return Err(ProjectorError::InvalidReversalTarget);
    }
    if parent_status == "REVERSED" {
        return Err(ProjectorError::DuplicateReversal);
    }
    if parent_status != "ACTIVE" {
        return Err(ProjectorError::InvalidReversalTarget);
    }

    let parent_ledger_row = tx
        .query_opt(
            "SELECT payload              FROM atago.append_only_ledger              WHERE tenant_id = encode($1::bytea, 'hex')::uuid                AND event_id = encode($2::bytea, 'hex')::uuid",
            &[&tenant_bytes, &parent_bytes],
        )
        .map_err(|e| map_pg_error(&e))?
        .ok_or(ProjectorError::InvalidReversalTarget)?;

    let parent_payload: Vec<u8> = parent_ledger_row
        .try_get(0)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    let parent_sale =
        parse_sale_payload(&parent_payload).map_err(|_| ProjectorError::InvalidReversalTarget)?;
    let parent_entries = load_event_journal_rows(tx, tenant_bytes, parent_bytes)?;

    verify_reversal_matches_parent_sale(&parent_sale, &reversal)
        .map_err(|_| ProjectorError::JournalEntriesMismatch)?;
    verify_ledger_reversal_entries(&parent_entries, ledger_entries)?;

    for line in &parent_sale.items {
        apply_reversal_item_delta(tx, tenant_bytes, &line.item_id, line.qty_scaled)?;
    }

    let event_bytes: &[u8] = event_id.as_bytes();
    let updated = tx
        .execute(
            "UPDATE atago.projected_events              SET status = 'REVERSED',                  reversed_by_event_id = encode($3::bytea, 'hex')::uuid              WHERE tenant_id = encode($1::bytea, 'hex')::uuid                AND event_id = encode($2::bytea, 'hex')::uuid                AND status = 'ACTIVE'",
            &[&tenant_bytes, &parent_bytes, &event_bytes],
        )
        .map_err(|e| map_pg_error(&e))?;
    if updated != 1 {
        return Err(ProjectorError::DuplicateReversal);
    }

    tx.execute(
        "INSERT INTO atago.projected_events (             tenant_id, event_id, event_type, status, reversed_by_event_id         ) VALUES (             encode($1::bytea, 'hex')::uuid,              encode($2::bytea, 'hex')::uuid,              $3, 'ACTIVE', NULL         )",
        &[&tenant_bytes, &event_bytes, &EVENT_TYPE_SALE_REVERSAL],
    )
    .map_err(|e| map_pg_error(&e))?;
    Ok(())
}

/// Runs one incremental projection batch for a single tenant inside a session-scoped RLS
/// transaction as `atago_projector`. Any verification failure rolls back the entire batch.
pub fn run_projection_batch(
    client: &mut Client,
    session_id: &[u8; UUID_LEN],
    tenant_id: &[u8; UUID_LEN],
    batch_limit: i64,
) -> Result<ProjectionBatchReport, ProjectorError> {
    if batch_limit <= 0 {
        return Err(ProjectorError::InvalidDatabaseValue);
    }

    let mut tx = client.transaction().map_err(|e| map_pg_error(&e))?;
    let sid_bytes: &[u8] = session_id;
    let _: String = tx
        .query_one(
            "SELECT set_config('app.current_session_id', encode($1::bytea, 'hex'), true)",
            &[&sid_bytes],
        )
        .map_err(|e| map_pg_error(&e))?
        .try_get(0)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)?;

    let current_tenant_row = tx
        .query_one("SELECT uuid_send(atago.current_tenant())", &[])
        .map_err(|e| map_pg_error(&e))?;
    let raw_current: Option<Vec<u8>> = current_tenant_row
        .try_get(0)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    let Some(actual_tenant_vec) = raw_current else {
        return Err(ProjectorError::SessionTenantMismatch);
    };
    let actual_tenant = <[u8; UUID_LEN]>::try_from(actual_tenant_vec)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    if &actual_tenant != tenant_id {
        return Err(ProjectorError::SessionTenantMismatch);
    }

    let tenant_bytes: &[u8] = tenant_id;
    let offset_opt = tx
        .query_opt(
            "SELECT last_ledger_seq              FROM atago.projection_offsets              WHERE tenant_id = encode($1::bytea, 'hex')::uuid                AND projector_name = $2              FOR UPDATE",
            &[&tenant_bytes, &PROJECTOR_NAME_POS_M1],
        )
        .map_err(|e| map_pg_error(&e))?;

    let start_seq: i64 = match offset_opt {
        Some(row) => row
            .try_get(0)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?,
        None => 0,
    };
    if start_seq < 0 {
        return Err(ProjectorError::InvalidDatabaseValue);
    }

    let ledger_rows = tx
        .query(
            "SELECT seq, uuid_send(event_id), payload              FROM atago.append_only_ledger              WHERE tenant_id = encode($1::bytea, 'hex')::uuid                AND seq > $2              ORDER BY seq ASC              LIMIT $3",
            &[&tenant_bytes, &start_seq, &batch_limit],
        )
        .map_err(|e| map_pg_error(&e))?;

    let mut report = ProjectionBatchReport {
        last_ledger_seq: start_seq,
        ..ProjectionBatchReport::default()
    };

    for row in &ledger_rows {
        let seq: i64 = row
            .try_get(0)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let event_raw = uuid_from_row(row, 1)?;
        let event_id = EventId::from_bytes(event_raw);
        let payload: Vec<u8> = row
            .try_get(2)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;

        report.events_scanned = report.events_scanned.saturating_add(1);
        report.last_ledger_seq = seq;

        let event_bytes: &[u8] = event_id.as_bytes();
        let already = tx
            .query_opt(
                "SELECT 1                  FROM atago.projected_events                  WHERE tenant_id = encode($1::bytea, 'hex')::uuid                    AND event_id = encode($2::bytea, 'hex')::uuid",
                &[&tenant_bytes, &event_bytes],
            )
            .map_err(|e| map_pg_error(&e))?
            .is_some();

        if already {
            report.events_skipped_or_ignored = report.events_skipped_or_ignored.saturating_add(1);
            continue;
        }

        let (_, view) =
            decode_payload(&payload).map_err(|_| ProjectorError::MalformedEventPayload)?;
        let entries = load_event_journal_rows(&mut tx, tenant_bytes, event_bytes)?;

        match view.event_type {
            EVENT_TYPE_SALE => {
                project_sale_event(&mut tx, tenant_bytes, &event_id, &payload, &entries)?;
                report.sales_projected = report.sales_projected.saturating_add(1);
            }
            EVENT_TYPE_SALE_REVERSAL => {
                project_sale_reversal_event(&mut tx, tenant_bytes, &event_id, &payload, &entries)?;
                report.reversals_projected = report.reversals_projected.saturating_add(1);
            }
            _ => {
                report.events_skipped_or_ignored =
                    report.events_skipped_or_ignored.saturating_add(1);
            }
        }
    }

    if !ledger_rows.is_empty() {
        tx.execute(
            "INSERT INTO atago.projection_offsets (                 tenant_id, projector_name, last_ledger_seq, updated_at             ) VALUES (                 encode($1::bytea, 'hex')::uuid, $2, $3, now()             )              ON CONFLICT (tenant_id, projector_name) DO UPDATE SET                  last_ledger_seq = EXCLUDED.last_ledger_seq,                  updated_at = now()",
            &[&tenant_bytes, &PROJECTOR_NAME_POS_M1, &report.last_ledger_seq],
        )
        .map_err(|e| map_pg_error(&e))?;
    }

    tx.commit().map_err(|e| map_pg_error(&e))?;
    Ok(report)
}
