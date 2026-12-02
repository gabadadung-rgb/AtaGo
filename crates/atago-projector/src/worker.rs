//! PostgreSQL projection worker running under role `atago_projector` with `FORCE RLS`
//! (SAD 7.5; ADR-0120, ADR-0121, ADR-0134).

use std::collections::BTreeMap;
use std::str::FromStr;

use atago_core::constants::{DIRECTION_CREDIT, DIRECTION_DEBIT, HASH_LEN, UUID_LEN};
use atago_core::epoch_checkpoint::{
    compute_candidate_frontier_us, decide_epoch_seal, EpochCheckpointItem, EpochCheckpointSale,
    EpochCheckpointSaleState, EpochFrontierInput, EpochSealDecision,
};
use atago_core::ids::{EventId, Hash32, ItemId};
use atago_core::journal_rows::{JournalRow, JournalSide};
use atago_core::payload_shape::decode_payload;
use atago_core::pos_m1::{
    parse_sale_payload, parse_sale_reversal_payload, verify_reversal_matches_parent_sale,
    EVENT_TYPE_SALE, EVENT_TYPE_SALE_REVERSAL,
};
use postgres::{Client, Row, Transaction};

use crate::checkpoint::{
    build_sealed_checkpoint_incremental, fold_from_epoch_and_tail, verify_checkpoint_snapshot,
    EpochFoldEvent, FrontierBounds, SealCheckpointParams, SealedEpochCheckpoint,
};
use crate::error::{map_pg_error, ProjectorError};
use crate::pncounter::{
    verify_ledger_entries_match, verify_ledger_reversal_entries, CatalogStockReducer,
    PROJECTOR_NAME_POS_M1,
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

fn hash32_from_row(row: &Row, idx: usize) -> Result<Hash32, ProjectorError> {
    let raw: Vec<u8> = row
        .try_get(idx)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    let arr = <[u8; HASH_LEN]>::try_from(raw).map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    Ok(Hash32::from_bytes(arr))
}

fn begin_projector_tx<'a>(
    client: &'a mut Client,
    session_id: &[u8; UUID_LEN],
    tenant_id: &[u8; UUID_LEN],
) -> Result<Transaction<'a>, ProjectorError> {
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
    Ok(tx)
}

fn load_event_journal_rows(
    tx: &mut Transaction<'_>,
    tenant_bytes: &[u8],
    event_bytes: &[u8],
) -> Result<Vec<JournalRow>, ProjectorError> {
    let rows = tx
        .query(
            "SELECT uuid_send(entry_id), account_code, side, amount_minor \
             FROM atago.ledger_entries \
             WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
               AND event_id = encode($2::bytea, 'hex')::uuid \
             ORDER BY line_no ASC",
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

fn load_ledger_events_in_range(
    tx: &mut Transaction<'_>,
    tenant_bytes: &[u8],
    after_seq: i64,
    up_to_seq_inclusive: Option<i64>,
) -> Result<Vec<EpochFoldEvent>, ProjectorError> {
    let ledger_rows = match up_to_seq_inclusive {
        Some(max_seq) => tx
            .query(
                "SELECT seq, uuid_send(event_id), payload \
                 FROM atago.append_only_ledger \
                 WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
                   AND seq > $2 AND seq <= $3 \
                 ORDER BY seq ASC",
                &[&tenant_bytes, &after_seq, &max_seq],
            )
            .map_err(|e| map_pg_error(&e))?,
        None => tx
            .query(
                "SELECT seq, uuid_send(event_id), payload \
                 FROM atago.append_only_ledger \
                 WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
                   AND seq > $2 \
                 ORDER BY seq ASC",
                &[&tenant_bytes, &after_seq],
            )
            .map_err(|e| map_pg_error(&e))?,
    };

    let mut entry_map: BTreeMap<EventId, Vec<JournalRow>> = BTreeMap::new();
    let entry_rows = match up_to_seq_inclusive {
        Some(max_seq) => tx
            .query(
                "SELECT uuid_send(le.event_id), uuid_send(le.entry_id), le.account_code, le.side, le.amount_minor \
                 FROM atago.ledger_entries le \
                 JOIN atago.append_only_ledger l \
                   ON l.tenant_id = le.tenant_id AND l.event_id = le.event_id \
                 WHERE l.tenant_id = encode($1::bytea, 'hex')::uuid \
                   AND l.seq > $2 AND l.seq <= $3 \
                 ORDER BY l.seq ASC, le.line_no ASC",
                &[&tenant_bytes, &after_seq, &max_seq],
            )
            .map_err(|e| map_pg_error(&e))?,
        None => tx
            .query(
                "SELECT uuid_send(le.event_id), uuid_send(le.entry_id), le.account_code, le.side, le.amount_minor \
                 FROM atago.ledger_entries le \
                 JOIN atago.append_only_ledger l \
                   ON l.tenant_id = le.tenant_id AND l.event_id = le.event_id \
                 WHERE l.tenant_id = encode($1::bytea, 'hex')::uuid \
                   AND l.seq > $2 \
                 ORDER BY l.seq ASC, le.line_no ASC",
                &[&tenant_bytes, &after_seq],
            )
            .map_err(|e| map_pg_error(&e))?,
    };

    for er in &entry_rows {
        let ev_id = EventId::from_bytes(uuid_from_row(er, 0)?);
        let entry_id = uuid_from_row(er, 1)?;
        let account_code: String = er
            .try_get(2)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let side_str: String = er
            .try_get(3)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let amount_minor: i64 = er
            .try_get(4)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let side = match side_str.as_str() {
            DIRECTION_DEBIT => JournalSide::Debit,
            DIRECTION_CREDIT => JournalSide::Credit,
            _ => return Err(ProjectorError::InvalidDatabaseValue),
        };
        entry_map.entry(ev_id).or_default().push(JournalRow {
            entry_id,
            account_code,
            side,
            amount_minor,
        });
    }

    let mut out = Vec::with_capacity(ledger_rows.len());
    for row in &ledger_rows {
        let seq: i64 = row
            .try_get(0)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let event_id = EventId::from_bytes(uuid_from_row(row, 1)?);
        let payload: Vec<u8> = row
            .try_get(2)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let ledger_entries = entry_map.remove(&event_id).unwrap_or_default();
        out.push(EpochFoldEvent {
            seq,
            event_id,
            payload,
            ledger_entries,
        });
    }
    Ok(out)
}

fn load_latest_checkpoint_in_tx(
    tx: &mut Transaction<'_>,
    tenant_id: &[u8; UUID_LEN],
) -> Result<Option<SealedEpochCheckpoint>, ProjectorError> {
    let tenant_bytes: &[u8] = tenant_id;
    let Some(hdr) = tx
        .query_opt(
            "SELECT projector_name, epoch_seq, frontier_us, offline_window_us, \
                    last_server_seq, snapshot_hash, sealed_at_us \
             FROM atago.projection_epoch_checkpoints \
             WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
               AND projector_name = $2 \
             ORDER BY epoch_seq DESC \
             LIMIT 1",
            &[&tenant_bytes, &PROJECTOR_NAME_POS_M1],
        )
        .map_err(|e| map_pg_error(&e))?
    else {
        return Ok(None);
    };

    let projector_name: String = hdr
        .try_get(0)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    let epoch_seq_i64: i64 = hdr
        .try_get(1)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    let epoch_seq =
        u64::try_from(epoch_seq_i64).map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    let frontier_us: i64 = hdr
        .try_get(2)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    let offline_window_us: i64 = hdr
        .try_get(3)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    let last_server_seq: i64 = hdr
        .try_get(4)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    let snapshot_hash = hash32_from_row(&hdr, 5)?;
    let sealed_at_us: i64 = hdr
        .try_get(6)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)?;

    let item_rows = tx
        .query(
            "SELECT uuid_send(item_id), positive_scaled::text, negative_scaled::text, \
                    net_stock_scaled, oversell_flag \
             FROM atago.projection_epoch_checkpoint_items \
             WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
               AND projector_name = $2 \
               AND epoch_seq = $3 \
             ORDER BY item_id ASC",
            &[&tenant_bytes, &projector_name, &epoch_seq_i64],
        )
        .map_err(|e| map_pg_error(&e))?;

    let mut items = Vec::with_capacity(item_rows.len());
    for r in &item_rows {
        let item_id = ItemId::from_bytes(uuid_from_row(r, 0)?);
        let pos_str: String = r
            .try_get(1)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let neg_str: String = r
            .try_get(2)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let positive_scaled =
            u128::from_str(&pos_str).map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let negative_scaled =
            u128::from_str(&neg_str).map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let net_stock_scaled: i64 = r
            .try_get(3)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let oversell_flag: bool = r
            .try_get(4)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        items.push(EpochCheckpointItem {
            item_id,
            positive_scaled,
            negative_scaled,
            net_stock_scaled,
            oversell_flag,
        });
    }

    let sale_rows = tx
        .query(
            "SELECT uuid_send(sale_event_id), sale_state, sale_payload \
             FROM atago.projection_epoch_checkpoint_sales \
             WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
               AND projector_name = $2 \
               AND epoch_seq = $3 \
             ORDER BY sale_event_id ASC",
            &[&tenant_bytes, &projector_name, &epoch_seq_i64],
        )
        .map_err(|e| map_pg_error(&e))?;

    let mut sales = Vec::with_capacity(sale_rows.len());
    for r in &sale_rows {
        let sale_event_id = EventId::from_bytes(uuid_from_row(r, 0)?);
        let state_str: String = r
            .try_get(1)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let state = EpochCheckpointSaleState::parse(&state_str)
            .ok_or(ProjectorError::InvalidDatabaseValue)?;
        let sale_payload: Option<Vec<u8>> = r
            .try_get(2)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        sales.push(EpochCheckpointSale {
            sale_event_id,
            state,
            sale_payload,
        });
    }

    let cp = SealedEpochCheckpoint {
        tenant_id: *tenant_id,
        projector_name,
        epoch_seq,
        frontier_us,
        offline_window_us,
        last_server_seq,
        snapshot_hash,
        sealed_at_us,
        items,
        sales,
    };
    verify_checkpoint_snapshot(&cp)?;
    Ok(Some(cp))
}

/// Loads and verifies the latest sealed epoch checkpoint for `tenant_id`, if one exists.
pub fn load_latest_epoch_checkpoint(
    client: &mut Client,
    session_id: &[u8; UUID_LEN],
    tenant_id: &[u8; UUID_LEN],
) -> Result<Option<SealedEpochCheckpoint>, ProjectorError> {
    let mut tx = begin_projector_tx(client, session_id, tenant_id)?;
    let cp = load_latest_checkpoint_in_tx(&mut tx, tenant_id)?;
    tx.commit().map_err(|e| map_pg_error(&e))?;
    Ok(cp)
}

/// Reads safe frontier bounds (`min_pending`, `min_releasable_quarantine`, `max_ledger_seq`) via
/// `atago.read_frontier_bounds(tenant_id)` and attempts to seal the next monotonic epoch
/// checkpoint. Returns `Ok(None)` without mutating anything when monotonicity requires holding.
pub fn seal_projection_epoch_checkpoint(
    client: &mut Client,
    session_id: &[u8; UUID_LEN],
    tenant_id: &[u8; UUID_LEN],
    now_us: i64,
    offline_window_us: i64,
) -> Result<Option<SealedEpochCheckpoint>, ProjectorError> {
    if now_us < 0 || offline_window_us < 0 {
        return Err(ProjectorError::InvalidDatabaseValue);
    }
    let mut tx = begin_projector_tx(client, session_id, tenant_id)?;
    let tenant_bytes: &[u8] = tenant_id;

    let bounds_row = tx
        .query_one(
            "SELECT min_pending_occurred_at_us, \
                    min_releasable_quarantine_occurred_at_us, \
                    max_ledger_seq \
             FROM atago.read_frontier_bounds(encode($1::bytea, 'hex')::uuid)",
            &[&tenant_bytes],
        )
        .map_err(|e| map_pg_error(&e))?;
    let bounds = FrontierBounds {
        min_pending_occurred_at_us: bounds_row
            .try_get(0)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?,
        min_releasable_quarantine_occurred_at_us: bounds_row
            .try_get(1)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?,
        max_ledger_seq: bounds_row
            .try_get(2)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?,
    };

    let prev_cp = load_latest_checkpoint_in_tx(&mut tx, tenant_id)?;
    let raw_cand = compute_candidate_frontier_us(EpochFrontierInput {
        now_us,
        offline_window_us,
        min_pending_occurred_at_us: bounds.min_pending_occurred_at_us,
        min_releasable_quarantine_occurred_at_us: bounds.min_releasable_quarantine_occurred_at_us,
    });
    let prev_coords = prev_cp
        .as_ref()
        .map(|cp| (cp.frontier_us, cp.last_server_seq));

    let EpochSealDecision::Seal {
        frontier_us,
        last_server_seq,
    } = decide_epoch_seal(prev_coords, raw_cand, bounds.max_ledger_seq)
    else {
        tx.commit().map_err(|e| map_pg_error(&e))?;
        return Ok(None);
    };

    let prev_seq = prev_cp.as_ref().map_or(0, |cp| cp.last_server_seq);
    let delta_events =
        load_ledger_events_in_range(&mut tx, tenant_bytes, prev_seq, Some(last_server_seq))?;
    let next_epoch = prev_cp
        .as_ref()
        .map_or(1, |cp| cp.epoch_seq.saturating_add(1));

    let new_cp = build_sealed_checkpoint_incremental(
        &SealCheckpointParams {
            tenant_id: *tenant_id,
            epoch_seq: next_epoch,
            frontier_us,
            offline_window_us,
            target_last_server_seq: last_server_seq,
            sealed_at_us: now_us,
        },
        prev_cp.as_ref(),
        &delta_events,
    )?;

    let epoch_seq_i64 =
        i64::try_from(new_cp.epoch_seq).map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    let hash_bytes: &[u8] = new_cp.snapshot_hash.as_bytes();
    tx.execute(
        "INSERT INTO atago.projection_epoch_checkpoints ( \
             tenant_id, projector_name, epoch_seq, frontier_us, offline_window_us, \
             last_server_seq, snapshot_hash, sealed_at_us \
         ) VALUES ( \
             encode($1::bytea, 'hex')::uuid, $2, $3, $4, $5, $6, $7, $8 \
         )",
        &[
            &tenant_bytes,
            &new_cp.projector_name,
            &epoch_seq_i64,
            &new_cp.frontier_us,
            &new_cp.offline_window_us,
            &new_cp.last_server_seq,
            &hash_bytes,
            &new_cp.sealed_at_us,
        ],
    )
    .map_err(|e| map_pg_error(&e))?;

    for item in &new_cp.items {
        let item_bytes: &[u8] = item.item_id.as_bytes();
        let pos_text = item.positive_scaled.to_string();
        let neg_text = item.negative_scaled.to_string();
        tx.execute(
            "INSERT INTO atago.projection_epoch_checkpoint_items ( \
                 tenant_id, projector_name, epoch_seq, item_id, \
                 positive_scaled, negative_scaled, net_stock_scaled, oversell_flag \
             ) VALUES ( \
                 encode($1::bytea, 'hex')::uuid, $2, $3, encode($4::bytea, 'hex')::uuid, \
                 $5::text::numeric(39,0), $6::text::numeric(39,0), $7, $8 \
             )",
            &[
                &tenant_bytes,
                &new_cp.projector_name,
                &epoch_seq_i64,
                &item_bytes,
                &pos_text,
                &neg_text,
                &item.net_stock_scaled,
                &item.oversell_flag,
            ],
        )
        .map_err(|e| map_pg_error(&e))?;
    }

    for sale in &new_cp.sales {
        let sale_bytes: &[u8] = sale.sale_event_id.as_bytes();
        let state_str = sale.state.as_str();
        let payload_opt: Option<&[u8]> = sale.sale_payload.as_deref();
        tx.execute(
            "INSERT INTO atago.projection_epoch_checkpoint_sales ( \
                 tenant_id, projector_name, epoch_seq, sale_event_id, sale_state, sale_payload \
             ) VALUES ( \
                 encode($1::bytea, 'hex')::uuid, $2, $3, encode($4::bytea, 'hex')::uuid, $5, $6 \
             )",
            &[
                &tenant_bytes,
                &new_cp.projector_name,
                &epoch_seq_i64,
                &sale_bytes,
                &state_str,
                &payload_opt,
            ],
        )
        .map_err(|e| map_pg_error(&e))?;
    }

    tx.commit().map_err(|e| map_pg_error(&e))?;
    Ok(Some(new_cp))
}

/// Rebuilds the pure PN-Counter stock reducer from the latest verified epoch checkpoint (if any)
/// plus only tail ledger events with `seq > checkpoint.last_server_seq`.
pub fn replay_from_checkpoint_and_tail(
    client: &mut Client,
    session_id: &[u8; UUID_LEN],
    tenant_id: &[u8; UUID_LEN],
) -> Result<CatalogStockReducer, ProjectorError> {
    let mut tx = begin_projector_tx(client, session_id, tenant_id)?;
    let tenant_bytes: &[u8] = tenant_id;
    let cp = load_latest_checkpoint_in_tx(&mut tx, tenant_id)?;
    let start_seq = cp.as_ref().map_or(0, |c| c.last_server_seq);
    let tail = load_ledger_events_in_range(&mut tx, tenant_bytes, start_seq, None)?;
    tx.commit().map_err(|e| map_pg_error(&e))?;
    fold_from_epoch_and_tail(cp.as_ref(), &tail)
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
        "INSERT INTO atago.cashier_catalog_projections ( \
            tenant_id, item_id, stock_qty, oversell_flag, updated_at \
        ) VALUES ( \
            encode($1::bytea, 'hex')::uuid, \
            encode($2::bytea, 'hex')::uuid, \
            -($3::bigint::numeric / 10000), \
            true, \
            now() \
        ) \
         ON CONFLICT (tenant_id, item_id) DO UPDATE SET \
             stock_qty = atago.cashier_catalog_projections.stock_qty - ($3::bigint::numeric / 10000), \
             oversell_flag = (atago.cashier_catalog_projections.stock_qty - ($3::bigint::numeric / 10000)) < 0, \
             updated_at = now()",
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
            "UPDATE atago.cashier_catalog_projections \
             SET stock_qty = stock_qty + ($3::bigint::numeric / 10000), \
                 oversell_flag = (stock_qty + ($3::bigint::numeric / 10000)) < 0, \
                 updated_at = now() \
             WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
               AND item_id = encode($2::bytea, 'hex')::uuid",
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
        "INSERT INTO atago.projected_events ( \
            tenant_id, event_id, event_type, status, reversed_by_event_id \
        ) VALUES ( \
            encode($1::bytea, 'hex')::uuid, \
            encode($2::bytea, 'hex')::uuid, \
            $3, 'ACTIVE', NULL \
        )",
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
            "SELECT event_type, status \
             FROM atago.projected_events \
             WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
               AND event_id = encode($2::bytea, 'hex')::uuid \
             FOR UPDATE",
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
            "SELECT payload \
             FROM atago.append_only_ledger \
             WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
               AND event_id = encode($2::bytea, 'hex')::uuid",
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
            "UPDATE atago.projected_events \
             SET status = 'REVERSED', \
                 reversed_by_event_id = encode($3::bytea, 'hex')::uuid \
             WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
               AND event_id = encode($2::bytea, 'hex')::uuid \
               AND status = 'ACTIVE'",
            &[&tenant_bytes, &parent_bytes, &event_bytes],
        )
        .map_err(|e| map_pg_error(&e))?;
    if updated != 1 {
        return Err(ProjectorError::DuplicateReversal);
    }

    tx.execute(
        "INSERT INTO atago.projected_events ( \
            tenant_id, event_id, event_type, status, reversed_by_event_id \
        ) VALUES ( \
            encode($1::bytea, 'hex')::uuid, \
            encode($2::bytea, 'hex')::uuid, \
            $3, 'ACTIVE', NULL \
        )",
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

    let mut tx = begin_projector_tx(client, session_id, tenant_id)?;
    let tenant_bytes: &[u8] = tenant_id;
    let offset_opt = tx
        .query_opt(
            "SELECT last_ledger_seq \
             FROM atago.projection_offsets \
             WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
               AND projector_name = $2 \
             FOR UPDATE",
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
            "SELECT seq, uuid_send(event_id), payload \
             FROM atago.append_only_ledger \
             WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
               AND seq > $2 \
             ORDER BY seq ASC \
             LIMIT $3",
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
                "SELECT 1 \
                 FROM atago.projected_events \
                 WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
                   AND event_id = encode($2::bytea, 'hex')::uuid",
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
            "INSERT INTO atago.projection_offsets ( \
                tenant_id, projector_name, last_ledger_seq, updated_at \
            ) VALUES ( \
                encode($1::bytea, 'hex')::uuid, $2, $3, now() \
            ) \
             ON CONFLICT (tenant_id, projector_name) DO UPDATE SET \
                 last_ledger_seq = EXCLUDED.last_ledger_seq, \
                 updated_at = now()",
            &[
                &tenant_bytes,
                &PROJECTOR_NAME_POS_M1,
                &report.last_ledger_seq,
            ],
        )
        .map_err(|e| map_pg_error(&e))?;
    }

    tx.commit().map_err(|e| map_pg_error(&e))?;
    Ok(report)
}
