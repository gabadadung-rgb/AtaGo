//! PostgreSQL projection worker running under role `atago_projector` with `FORCE RLS`
//! (SAD 7.5; ADR-0120, ADR-0121, ADR-0134, ADR-0135).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::str::FromStr;

use atago_core::catalog_lww::{
    parse_catalog_item_upsert_payload, parse_catalog_price_update_payload, LwwWatermark,
    EVENT_TYPE_CATALOG_ITEM_UPSERT, EVENT_TYPE_CATALOG_PRICE_UPDATE,
};
use atago_core::checkpoint_12b1a::{compute_checkpoint_snapshot_hash_v3, EpochCheckpointV3State};
use atago_core::constants::{
    DIRECTION_CREDIT, DIRECTION_DEBIT, EXT_NS_AR_CREDIT, EXT_NS_CONTAINER, EXT_NS_INVENTORY,
    EXT_NS_RETURNS, EXT_NS_SEMBAKO_PACK, EXT_NS_SHIFT_CASH, HASH_LEN, UUID_LEN,
};
use atago_core::daily_rollup::RollupLocationScope;
use atago_core::epoch_checkpoint::{
    compute_candidate_frontier_us, decide_epoch_seal, EpochCheckpointCatalogEntry,
    EpochCheckpointCostEntry, EpochCheckpointItem, EpochCheckpointJournalEvent,
    EpochCheckpointJournalRow, EpochCheckpointSale, EpochCheckpointSaleState, EpochFrontierInput,
    EpochSealDecision, EpochSnapshotHeader,
};
use atago_core::ids::{EventId, Hash32, ItemId};
use atago_core::journal_rows::{extract_journal_rows, JournalRow, JournalSide};
use atago_core::payload_shape::decode_payload;
use atago_core::pos_m1::{
    parse_sale_payload, parse_sale_reversal_payload, verify_reversal_matches_parent_sale,
    EVENT_TYPE_SALE, EVENT_TYPE_SALE_REVERSAL,
};
use atago_core::quick_sku_create::{
    parse_quick_sku_create_payload, QuickSkuCreateSpec, EVENT_TYPE_QUICK_SKU_CREATE,
};
use atago_core::reversal_check::{extract_reversal_parent, verify_general_reversal_journal};
use atago_core::sales_return::EVENT_TYPE_SALES_RETURN;
use atago_core::tender_saga_takeover::{
    parse_tender_saga_takeover, EVENT_TYPE_TENDER_SAGA_TAKEOVER,
};
use postgres::{Client, IsolationLevel, Row, Transaction};

use crate::checkpoint::{
    build_sealed_checkpoint_incremental, build_sealed_checkpoint_v2_incremental,
    fold_from_epoch_and_tail, fold_v2_from_epoch_and_tail, verify_checkpoint_snapshot,
    verify_checkpoint_v2_snapshot, verify_checkpoint_v3_snapshot, EpochFoldEvent, FrontierBounds,
    FullEpochFoldEvent, FullTenantReducer, SealCheckpointParams, SealedEpochCheckpoint,
    SealedEpochCheckpointV2, SealedEpochCheckpointV3,
};
use crate::checkpoint_header::{insert_checkpoint_header, CheckpointHashes};
use crate::checkpoint_v3_capture::capture_live_v3_state;
use crate::checkpoint_v3_store::{load_v3_state, persist_v3_state};
use crate::daily_rollup_writer::{apply_daily_account_rollups, extract_strict_location_scope};
use crate::error::{map_pg_error, ProjectorError};
use crate::lww_projector::{CatalogLwwRow, CostLwwRow};
use crate::pncounter::{
    verify_ledger_entries_match, verify_ledger_reversal_entries, CatalogStockReducer,
    PROJECTOR_NAME_POS_M1,
};
use crate::sale_reversal_v2::{parent_is_schema_two, project_sale_reversal_v2};
use crate::sale_stock_writer::{is_sale_v2_event, project_sale_v2_event};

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
    pub catalog_events_projected: usize,
    pub general_journals_projected: usize,
    pub master_events_projected: usize,
    pub stock_events_projected: usize,
    pub digital_payments_projected: usize,
    pub ppob_events_projected: usize,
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

fn event_id_from_row(row: &Row, idx: usize) -> Result<EventId, ProjectorError> {
    Ok(EventId::from_bytes(uuid_from_row(row, idx)?))
}

pub(crate) fn begin_projector_tx<'a>(
    client: &'a mut Client,
    session_id: &[u8; UUID_LEN],
    tenant_id: &[u8; UUID_LEN],
) -> Result<Transaction<'a>, ProjectorError> {
    let mut tx = client.transaction().map_err(|e| map_pg_error(&e))?;
    configure_projector_tx(&mut tx, session_id, tenant_id)?;
    Ok(tx)
}

pub(crate) fn begin_projector_snapshot_tx<'a>(
    client: &'a mut Client,
    session_id: &[u8; UUID_LEN],
    tenant_id: &[u8; UUID_LEN],
) -> Result<Transaction<'a>, ProjectorError> {
    let mut tx = client
        .build_transaction()
        .isolation_level(IsolationLevel::RepeatableRead)
        .start()
        .map_err(|e| map_pg_error(&e))?;
    configure_projector_tx(&mut tx, session_id, tenant_id)?;
    Ok(tx)
}

fn configure_projector_tx(
    tx: &mut Transaction<'_>,
    session_id: &[u8; UUID_LEN],
    tenant_id: &[u8; UUID_LEN],
) -> Result<(), ProjectorError> {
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
    Ok(())
}

pub(crate) fn load_event_journal_rows(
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

fn load_ledger_full_events_in_range(
    tx: &mut Transaction<'_>,
    tenant_bytes: &[u8],
    after_seq: i64,
    up_to_seq_inclusive: Option<i64>,
) -> Result<Vec<FullEpochFoldEvent>, ProjectorError> {
    let ledger_rows = match up_to_seq_inclusive {
        Some(max_seq) => tx
            .query(
                "SELECT seq, occurred_at_us, uuid_send(event_id), payload \
                 FROM atago.append_only_ledger \
                 WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
                   AND seq > $2 AND seq <= $3 \
                 ORDER BY seq ASC",
                &[&tenant_bytes, &after_seq, &max_seq],
            )
            .map_err(|e| map_pg_error(&e))?,
        None => tx
            .query(
                "SELECT seq, occurred_at_us, uuid_send(event_id), payload \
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
        let ev_id = event_id_from_row(er, 0)?;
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
        let occurred_at_us: i64 = row
            .try_get(1)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let event_id = event_id_from_row(row, 2)?;
        let payload: Vec<u8> = row
            .try_get(3)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let ledger_entries = entry_map.remove(&event_id).unwrap_or_default();
        out.push(FullEpochFoldEvent {
            seq,
            occurred_at_us,
            event_id,
            payload,
            ledger_entries,
        });
    }
    Ok(out)
}

fn opt_hash32_from_row(row: &Row, idx: usize) -> Result<Option<Hash32>, ProjectorError> {
    let raw: Option<Vec<u8>> = row
        .try_get(idx)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    match raw {
        Some(bytes) => {
            let arr = <[u8; HASH_LEN]>::try_from(bytes)
                .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
            Ok(Some(Hash32::from_bytes(arr)))
        }
        None => Ok(None),
    }
}

fn load_v1_checkpoint_parts(
    tx: &mut Transaction<'_>,
    tenant_id: &[u8; UUID_LEN],
    hdr: &Row,
) -> Result<(SealedEpochCheckpoint, Option<Hash32>, Option<Hash32>), ProjectorError> {
    let tenant_bytes: &[u8] = tenant_id;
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
    let snapshot_hash = hash32_from_row(hdr, 5)?;
    let sealed_at_us: i64 = hdr
        .try_get(6)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    let snapshot_hash_v2 = opt_hash32_from_row(hdr, 7)?;
    let snapshot_hash_v3 = opt_hash32_from_row(hdr, 8)?;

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
        let sale_event_id = event_id_from_row(r, 0)?;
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
    Ok((cp, snapshot_hash_v2, snapshot_hash_v3))
}

const CHECKPOINT_HEADER_SELECT: &str = "SELECT projector_name, epoch_seq, frontier_us, \
    offline_window_us, last_server_seq, snapshot_hash, sealed_at_us, snapshot_hash_v2, \
    snapshot_hash_v3 \
 FROM atago.projection_epoch_checkpoints \
 WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
   AND projector_name = $2 \
 ORDER BY epoch_seq DESC \
 LIMIT 1";

fn load_latest_checkpoint_in_tx(
    tx: &mut Transaction<'_>,
    tenant_id: &[u8; UUID_LEN],
) -> Result<Option<SealedEpochCheckpoint>, ProjectorError> {
    let tenant_bytes: &[u8] = tenant_id;
    let Some(hdr) = tx
        .query_opt(
            CHECKPOINT_HEADER_SELECT,
            &[&tenant_bytes, &PROJECTOR_NAME_POS_M1],
        )
        .map_err(|e| map_pg_error(&e))?
    else {
        return Ok(None);
    };
    let (cp, _, _) = load_v1_checkpoint_parts(tx, tenant_id, &hdr)?;
    Ok(Some(cp))
}

fn load_latest_checkpoint_v2_in_tx(
    tx: &mut Transaction<'_>,
    tenant_id: &[u8; UUID_LEN],
) -> Result<Option<SealedEpochCheckpointV2>, ProjectorError> {
    let tenant_bytes: &[u8] = tenant_id;
    let Some(hdr) = tx
        .query_opt(
            CHECKPOINT_HEADER_SELECT,
            &[&tenant_bytes, &PROJECTOR_NAME_POS_M1],
        )
        .map_err(|e| map_pg_error(&e))?
    else {
        return Ok(None);
    };

    let (base, opt_hash_v2, _) = load_v1_checkpoint_parts(tx, tenant_id, &hdr)?;
    let Some(snapshot_hash_v2) = opt_hash_v2 else {
        return Err(ProjectorError::CheckpointIntegrityViolation {
            detail: "checkpoint terbaru belum memiliki snapshot_hash_v2".to_owned(),
        });
    };
    let epoch_seq_i64 =
        i64::try_from(base.epoch_seq).map_err(|_| ProjectorError::InvalidDatabaseValue)?;

    let cat_rows = tx
        .query(
            "SELECT uuid_send(item_id), sku, sku_hlc_us, sku_event_id, \
                    item_name, item_name_hlc_us, item_name_event_id, \
                    selling_price_minor, price_hlc_us, price_event_id, \
                    is_active, is_active_hlc_us, is_active_event_id \
             FROM atago.projection_epoch_checkpoint_catalog \
             WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
               AND projector_name = $2 \
               AND epoch_seq = $3 \
             ORDER BY item_id ASC",
            &[&tenant_bytes, &base.projector_name, &epoch_seq_i64],
        )
        .map_err(|e| map_pg_error(&e))?;

    let mut catalog_entries = Vec::with_capacity(cat_rows.len());
    for r in &cat_rows {
        catalog_entries.push(EpochCheckpointCatalogEntry {
            item_id: ItemId::from_bytes(uuid_from_row(r, 0)?),
            sku: r
                .try_get(1)
                .map_err(|_| ProjectorError::InvalidDatabaseValue)?,
            sku_hlc_us: r
                .try_get(2)
                .map_err(|_| ProjectorError::InvalidDatabaseValue)?,
            sku_event_id: event_id_from_row(r, 3)?,
            item_name: r
                .try_get(4)
                .map_err(|_| ProjectorError::InvalidDatabaseValue)?,
            item_name_hlc_us: r
                .try_get(5)
                .map_err(|_| ProjectorError::InvalidDatabaseValue)?,
            item_name_event_id: event_id_from_row(r, 6)?,
            selling_price_minor: r
                .try_get(7)
                .map_err(|_| ProjectorError::InvalidDatabaseValue)?,
            price_hlc_us: r
                .try_get(8)
                .map_err(|_| ProjectorError::InvalidDatabaseValue)?,
            price_event_id: event_id_from_row(r, 9)?,
            is_active: r
                .try_get(10)
                .map_err(|_| ProjectorError::InvalidDatabaseValue)?,
            is_active_hlc_us: r
                .try_get(11)
                .map_err(|_| ProjectorError::InvalidDatabaseValue)?,
            is_active_event_id: event_id_from_row(r, 12)?,
        });
    }

    let cost_rows = tx
        .query(
            "SELECT uuid_send(item_id), cost_price_minor, selling_price_minor, margin_minor, payout_minor, \
                    cost_hlc_us, cost_event_id, price_hlc_us, price_event_id, payout_hlc_us, payout_event_id \
             FROM atago.projection_epoch_checkpoint_costs \
             WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
               AND projector_name = $2 \
               AND epoch_seq = $3 \
             ORDER BY item_id ASC",
            &[&tenant_bytes, &base.projector_name, &epoch_seq_i64],
        )
        .map_err(|e| map_pg_error(&e))?;

    let mut cost_entries = Vec::with_capacity(cost_rows.len());
    for r in &cost_rows {
        cost_entries.push(EpochCheckpointCostEntry {
            item_id: ItemId::from_bytes(uuid_from_row(r, 0)?),
            cost_price_minor: r
                .try_get(1)
                .map_err(|_| ProjectorError::InvalidDatabaseValue)?,
            selling_price_minor: r
                .try_get(2)
                .map_err(|_| ProjectorError::InvalidDatabaseValue)?,
            margin_minor: r
                .try_get(3)
                .map_err(|_| ProjectorError::InvalidDatabaseValue)?,
            payout_minor: r
                .try_get(4)
                .map_err(|_| ProjectorError::InvalidDatabaseValue)?,
            cost_hlc_us: r
                .try_get(5)
                .map_err(|_| ProjectorError::InvalidDatabaseValue)?,
            cost_event_id: event_id_from_row(r, 6)?,
            price_hlc_us: r
                .try_get(7)
                .map_err(|_| ProjectorError::InvalidDatabaseValue)?,
            price_event_id: event_id_from_row(r, 8)?,
            payout_hlc_us: r
                .try_get(9)
                .map_err(|_| ProjectorError::InvalidDatabaseValue)?,
            payout_event_id: event_id_from_row(r, 10)?,
        });
    }

    let j_hdrs = tx
        .query(
            "SELECT uuid_send(event_id), journal_state \
             FROM atago.projection_epoch_checkpoint_journals \
             WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
               AND projector_name = $2 \
               AND epoch_seq = $3 \
             ORDER BY event_id ASC",
            &[&tenant_bytes, &base.projector_name, &epoch_seq_i64],
        )
        .map_err(|e| map_pg_error(&e))?;

    let j_lines = tx
        .query(
            "SELECT uuid_send(j.event_id), elem.val->>'account_code', elem.val->>'direction', \
                    (elem.val->>'amount_minor')::bigint \
             FROM atago.projection_epoch_checkpoint_journals j \
             CROSS JOIN LATERAL jsonb_array_elements(j.entries) WITH ORDINALITY AS elem(val, ord) \
             WHERE j.tenant_id = encode($1::bytea, 'hex')::uuid \
               AND j.projector_name = $2 \
               AND j.epoch_seq = $3 \
             ORDER BY j.event_id ASC, elem.ord ASC",
            &[&tenant_bytes, &base.projector_name, &epoch_seq_i64],
        )
        .map_err(|e| map_pg_error(&e))?;

    let mut lines_by_event: BTreeMap<EventId, Vec<EpochCheckpointJournalRow>> = BTreeMap::new();
    for line in &j_lines {
        let ev_id = event_id_from_row(line, 0)?;
        let account_code: String = line
            .try_get(1)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let direction: String = line
            .try_get(2)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let amount_minor: i64 = line
            .try_get(3)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        lines_by_event
            .entry(ev_id)
            .or_default()
            .push(EpochCheckpointJournalRow {
                account_code,
                direction,
                amount_minor,
            });
    }

    let mut journal_events = Vec::with_capacity(j_hdrs.len());
    for h in &j_hdrs {
        let ev_id = event_id_from_row(h, 0)?;
        let state_str: String = h
            .try_get(1)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let state = EpochCheckpointSaleState::parse(&state_str)
            .ok_or(ProjectorError::InvalidDatabaseValue)?;
        let entries = lines_by_event.remove(&ev_id).unwrap_or_default();
        journal_events.push(EpochCheckpointJournalEvent {
            event_id: ev_id,
            state,
            entries,
        });
    }

    let cp_v2 = SealedEpochCheckpointV2 {
        base,
        snapshot_hash_v2,
        catalog_entries,
        cost_entries,
        journal_events,
    };
    verify_checkpoint_v2_snapshot(&cp_v2)?;
    Ok(Some(cp_v2))
}

fn read_frontier_bounds_in_tx(
    tx: &mut Transaction<'_>,
    tenant_bytes: &[u8],
) -> Result<FrontierBounds, ProjectorError> {
    let bounds_row = tx
        .query_one(
            "SELECT min_pending_occurred_at_us, \
                    min_releasable_quarantine_occurred_at_us, \
                    max_ledger_seq \
             FROM atago.read_frontier_bounds(encode($1::bytea, 'hex')::uuid)",
            &[&tenant_bytes],
        )
        .map_err(|e| map_pg_error(&e))?;
    Ok(FrontierBounds {
        min_pending_occurred_at_us: bounds_row
            .try_get(0)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?,
        min_releasable_quarantine_occurred_at_us: bounds_row
            .try_get(1)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?,
        max_ledger_seq: bounds_row
            .try_get(2)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?,
    })
}

pub(crate) fn insert_v1_checkpoint_rows(
    tx: &mut Transaction<'_>,
    tenant_bytes: &[u8],
    base: &SealedEpochCheckpoint,
    hashes: CheckpointHashes<'_>,
) -> Result<i64, ProjectorError> {
    let epoch_seq_i64 =
        i64::try_from(base.epoch_seq).map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    insert_checkpoint_header(tx, tenant_bytes, base, epoch_seq_i64, hashes)?;

    for item in &base.items {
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
                &base.projector_name,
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

    for sale in &base.sales {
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
                &base.projector_name,
                &epoch_seq_i64,
                &sale_bytes,
                &state_str,
                &payload_opt,
            ],
        )
        .map_err(|e| map_pg_error(&e))?;
    }
    Ok(epoch_seq_i64)
}

pub(crate) fn push_json_escaped(out: &mut String, raw: &str) {
    out.push('"');
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn journal_rows_to_json(rows: &[EpochCheckpointJournalRow]) -> String {
    let mut out = String::from("[");
    for (idx, r) in rows.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"account_code\":");
        push_json_escaped(&mut out, &r.account_code);
        out.push_str(",\"direction\":");
        push_json_escaped(&mut out, &r.direction);
        out.push_str(",\"amount_minor\":");
        let _ = write!(out, "{}", r.amount_minor);
        out.push('}');
    }
    out.push(']');
    out
}

/// Loads and verifies the latest V1 sealed epoch checkpoint for `tenant_id`, if one exists.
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

/// Loads and verifies the latest V2 sealed epoch checkpoint for `tenant_id`, if one exists.
pub fn load_latest_epoch_checkpoint_v2(
    client: &mut Client,
    session_id: &[u8; UUID_LEN],
    tenant_id: &[u8; UUID_LEN],
) -> Result<Option<SealedEpochCheckpointV2>, ProjectorError> {
    let mut tx = begin_projector_tx(client, session_id, tenant_id)?;
    let cp = load_latest_checkpoint_v2_in_tx(&mut tx, tenant_id)?;
    tx.commit().map_err(|e| map_pg_error(&e))?;
    Ok(cp)
}

/// Seals the next monotonic V1 epoch checkpoint when permitted by `DualCoordinateConsistency`.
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
    let bounds = read_frontier_bounds_in_tx(&mut tx, tenant_bytes)?;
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
    let delta_full =
        load_ledger_full_events_in_range(&mut tx, tenant_bytes, prev_seq, Some(last_server_seq))?;
    let delta_v1: Vec<EpochFoldEvent> = delta_full
        .into_iter()
        .map(|ev| EpochFoldEvent {
            seq: ev.seq,
            event_id: ev.event_id,
            payload: ev.payload,
            ledger_entries: ev.ledger_entries,
        })
        .collect();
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
        &delta_v1,
    )?;

    let _ = insert_v1_checkpoint_rows(&mut tx, tenant_bytes, &new_cp, CheckpointHashes::default())?;
    tx.commit().map_err(|e| map_pg_error(&e))?;
    Ok(Some(new_cp))
}

/// Seals the next monotonic V2 epoch checkpoint covering stock, catalog/cost LWW, and general journals.
pub fn seal_projection_epoch_checkpoint_v2(
    client: &mut Client,
    session_id: &[u8; UUID_LEN],
    tenant_id: &[u8; UUID_LEN],
    now_us: i64,
    offline_window_us: i64,
) -> Result<Option<SealedEpochCheckpointV2>, ProjectorError> {
    if now_us < 0 || offline_window_us < 0 {
        return Err(ProjectorError::InvalidDatabaseValue);
    }
    let mut tx = begin_projector_tx(client, session_id, tenant_id)?;
    let tenant_bytes: &[u8] = tenant_id;
    let bounds = read_frontier_bounds_in_tx(&mut tx, tenant_bytes)?;
    let prev_cp = load_latest_checkpoint_v2_in_tx(&mut tx, tenant_id)?;
    let raw_cand = compute_candidate_frontier_us(EpochFrontierInput {
        now_us,
        offline_window_us,
        min_pending_occurred_at_us: bounds.min_pending_occurred_at_us,
        min_releasable_quarantine_occurred_at_us: bounds.min_releasable_quarantine_occurred_at_us,
    });
    let prev_coords = prev_cp
        .as_ref()
        .map(|cp| (cp.base.frontier_us, cp.base.last_server_seq));

    let EpochSealDecision::Seal {
        frontier_us,
        last_server_seq,
    } = decide_epoch_seal(prev_coords, raw_cand, bounds.max_ledger_seq)
    else {
        tx.commit().map_err(|e| map_pg_error(&e))?;
        return Ok(None);
    };

    let prev_seq = prev_cp.as_ref().map_or(0, |cp| cp.base.last_server_seq);
    let delta_full =
        load_ledger_full_events_in_range(&mut tx, tenant_bytes, prev_seq, Some(last_server_seq))?;
    let next_epoch = prev_cp
        .as_ref()
        .map_or(1, |cp| cp.base.epoch_seq.saturating_add(1));

    let new_cp = build_sealed_checkpoint_v2_incremental(
        &SealCheckpointParams {
            tenant_id: *tenant_id,
            epoch_seq: next_epoch,
            frontier_us,
            offline_window_us,
            target_last_server_seq: last_server_seq,
            sealed_at_us: now_us,
        },
        prev_cp.as_ref(),
        &delta_full,
    )?;

    let epoch_seq_i64 = insert_v1_checkpoint_rows(
        &mut tx,
        tenant_bytes,
        &new_cp.base,
        CheckpointHashes {
            v2: Some(&new_cp.snapshot_hash_v2),
            ..CheckpointHashes::default()
        },
    )?;

    for c in &new_cp.catalog_entries {
        let item_b: &[u8] = c.item_id.as_bytes();
        let sku_ev_b: &[u8] = c.sku_event_id.as_bytes();
        let name_ev_b: &[u8] = c.item_name_event_id.as_bytes();
        let price_ev_b: &[u8] = c.price_event_id.as_bytes();
        let active_ev_b: &[u8] = c.is_active_event_id.as_bytes();
        let sku_opt = c.sku.as_deref();
        let name_opt = c.item_name.as_deref();
        tx.execute(
            "INSERT INTO atago.projection_epoch_checkpoint_catalog ( \
                 tenant_id, projector_name, epoch_seq, item_id, \
                 sku, sku_hlc_us, sku_event_id, \
                 item_name, item_name_hlc_us, item_name_event_id, \
                 selling_price_minor, price_hlc_us, price_event_id, \
                 is_active, is_active_hlc_us, is_active_event_id \
             ) VALUES ( \
                 encode($1::bytea, 'hex')::uuid, $2, $3, encode($4::bytea, 'hex')::uuid, \
                 $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16 \
             )",
            &[
                &tenant_bytes,
                &new_cp.base.projector_name,
                &epoch_seq_i64,
                &item_b,
                &sku_opt,
                &c.sku_hlc_us,
                &sku_ev_b,
                &name_opt,
                &c.item_name_hlc_us,
                &name_ev_b,
                &c.selling_price_minor,
                &c.price_hlc_us,
                &price_ev_b,
                &c.is_active,
                &c.is_active_hlc_us,
                &active_ev_b,
            ],
        )
        .map_err(|e| map_pg_error(&e))?;
    }

    for cost in &new_cp.cost_entries {
        let item_b: &[u8] = cost.item_id.as_bytes();
        let cost_ev_b: &[u8] = cost.cost_event_id.as_bytes();
        let price_ev_b: &[u8] = cost.price_event_id.as_bytes();
        let payout_ev_b: &[u8] = cost.payout_event_id.as_bytes();
        tx.execute(
            "INSERT INTO atago.projection_epoch_checkpoint_costs ( \
                 tenant_id, projector_name, epoch_seq, item_id, \
                 cost_price_minor, selling_price_minor, margin_minor, payout_minor, \
                 cost_hlc_us, cost_event_id, price_hlc_us, price_event_id, payout_hlc_us, payout_event_id \
             ) VALUES ( \
                 encode($1::bytea, 'hex')::uuid, $2, $3, encode($4::bytea, 'hex')::uuid, \
                 $5, $6, $7, $8, $9, $10, $11, $12, $13, $14 \
             )",
            &[
                &tenant_bytes,
                &new_cp.base.projector_name,
                &epoch_seq_i64,
                &item_b,
                &cost.cost_price_minor,
                &cost.selling_price_minor,
                &cost.margin_minor,
                &cost.payout_minor,
                &cost.cost_hlc_us,
                &cost_ev_b,
                &cost.price_hlc_us,
                &price_ev_b,
                &cost.payout_hlc_us,
                &payout_ev_b,
            ],
        )
        .map_err(|e| map_pg_error(&e))?;
    }

    for jev in &new_cp.journal_events {
        let ev_b: &[u8] = jev.event_id.as_bytes();
        let state_str = jev.state.as_str();
        let entries_json = journal_rows_to_json(&jev.entries);
        tx.execute(
            "INSERT INTO atago.projection_epoch_checkpoint_journals ( \
                 tenant_id, projector_name, epoch_seq, event_id, journal_state, entries \
             ) VALUES ( \
                 encode($1::bytea, 'hex')::uuid, $2, $3, encode($4::bytea, 'hex')::uuid, \
                 $5, $6::text::jsonb \
             )",
            &[
                &tenant_bytes,
                &new_cp.base.projector_name,
                &epoch_seq_i64,
                &ev_b,
                &state_str,
                &entries_json,
            ],
        )
        .map_err(|e| map_pg_error(&e))?;
    }

    tx.commit().map_err(|e| map_pg_error(&e))?;
    Ok(Some(new_cp))
}

pub(crate) fn build_v3_from_v2_and_live(
    tx: &mut Transaction<'_>,
    tenant_bytes: &[u8],
    v2: SealedEpochCheckpointV2,
) -> Result<SealedEpochCheckpointV3, ProjectorError> {
    let (master_rows, stock_balances, stock_cost_balances) =
        capture_live_v3_state(tx, tenant_bytes)?;
    let base = &v2.base;
    let last_seq_u64 =
        u64::try_from(base.last_server_seq).map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    let snapshot_hash_v3 = compute_checkpoint_snapshot_hash_v3(
        &EpochSnapshotHeader {
            tenant_id: &base.tenant_id,
            projector_name: &base.projector_name,
            epoch_seq: base.epoch_seq,
            frontier_us: base.frontier_us,
            offline_window_us: base.offline_window_us,
            last_server_seq: last_seq_u64,
        },
        &base.items,
        &base.sales,
        &v2.catalog_entries,
        &v2.cost_entries,
        &v2.journal_events,
        &EpochCheckpointV3State {
            master_rows: &master_rows,
            stock_balances: &stock_balances,
            stock_cost_balances: &stock_cost_balances,
        },
    )
    .map_err(|_| ProjectorError::CheckpointIntegrityViolation {
        detail: "gagal menghitung snapshot_hash_v3 checkpoint".to_owned(),
    })?;
    let cp = SealedEpochCheckpointV3 {
        v2,
        snapshot_hash_v3,
        master_rows,
        stock_balances,
        stock_cost_balances,
    };
    verify_checkpoint_v3_snapshot(&cp)?;
    Ok(cp)
}

pub(crate) fn persist_v2_child_rows(
    tx: &mut Transaction<'_>,
    tenant_bytes: &[u8],
    epoch_seq_i64: i64,
    new_cp: &SealedEpochCheckpointV2,
) -> Result<(), ProjectorError> {
    for c in &new_cp.catalog_entries {
        let item_b: &[u8] = c.item_id.as_bytes();
        let sku_ev_b: &[u8] = c.sku_event_id.as_bytes();
        let name_ev_b: &[u8] = c.item_name_event_id.as_bytes();
        let price_ev_b: &[u8] = c.price_event_id.as_bytes();
        let active_ev_b: &[u8] = c.is_active_event_id.as_bytes();
        let sku_opt = c.sku.as_deref();
        let name_opt = c.item_name.as_deref();
        tx.execute(
            "INSERT INTO atago.projection_epoch_checkpoint_catalog ( \
                 tenant_id, projector_name, epoch_seq, item_id, \
                 sku, sku_hlc_us, sku_event_id, \
                 item_name, item_name_hlc_us, item_name_event_id, \
                 selling_price_minor, price_hlc_us, price_event_id, \
                 is_active, is_active_hlc_us, is_active_event_id \
             ) VALUES ( \
                 encode($1::bytea, 'hex')::uuid, $2, $3, encode($4::bytea, 'hex')::uuid, \
                 $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16 \
             )",
            &[
                &tenant_bytes,
                &new_cp.base.projector_name,
                &epoch_seq_i64,
                &item_b,
                &sku_opt,
                &c.sku_hlc_us,
                &sku_ev_b,
                &name_opt,
                &c.item_name_hlc_us,
                &name_ev_b,
                &c.selling_price_minor,
                &c.price_hlc_us,
                &price_ev_b,
                &c.is_active,
                &c.is_active_hlc_us,
                &active_ev_b,
            ],
        )
        .map_err(|e| map_pg_error(&e))?;
    }
    persist_v2_cost_and_journal_rows(tx, tenant_bytes, epoch_seq_i64, new_cp)
}

fn persist_v2_cost_and_journal_rows(
    tx: &mut Transaction<'_>,
    tenant_bytes: &[u8],
    epoch_seq_i64: i64,
    new_cp: &SealedEpochCheckpointV2,
) -> Result<(), ProjectorError> {
    for cost in &new_cp.cost_entries {
        let item_b: &[u8] = cost.item_id.as_bytes();
        let cost_ev_b: &[u8] = cost.cost_event_id.as_bytes();
        let price_ev_b: &[u8] = cost.price_event_id.as_bytes();
        let payout_ev_b: &[u8] = cost.payout_event_id.as_bytes();
        tx.execute(
            "INSERT INTO atago.projection_epoch_checkpoint_costs ( \
                 tenant_id, projector_name, epoch_seq, item_id, \
                 cost_price_minor, selling_price_minor, margin_minor, payout_minor, \
                 cost_hlc_us, cost_event_id, price_hlc_us, price_event_id, payout_hlc_us, payout_event_id \
             ) VALUES ( \
                 encode($1::bytea, 'hex')::uuid, $2, $3, encode($4::bytea, 'hex')::uuid, \
                 $5, $6, $7, $8, $9, $10, $11, $12, $13, $14 \
             )",
            &[
                &tenant_bytes,
                &new_cp.base.projector_name,
                &epoch_seq_i64,
                &item_b,
                &cost.cost_price_minor,
                &cost.selling_price_minor,
                &cost.margin_minor,
                &cost.payout_minor,
                &cost.cost_hlc_us,
                &cost_ev_b,
                &cost.price_hlc_us,
                &price_ev_b,
                &cost.payout_hlc_us,
                &payout_ev_b,
            ],
        )
        .map_err(|e| map_pg_error(&e))?;
    }
    for jev in &new_cp.journal_events {
        let ev_b: &[u8] = jev.event_id.as_bytes();
        let state_str = jev.state.as_str();
        let entries_json = journal_rows_to_json(&jev.entries);
        tx.execute(
            "INSERT INTO atago.projection_epoch_checkpoint_journals ( \
                 tenant_id, projector_name, epoch_seq, event_id, journal_state, entries \
             ) VALUES ( \
                 encode($1::bytea, 'hex')::uuid, $2, $3, encode($4::bytea, 'hex')::uuid, \
                 $5, $6::text::jsonb \
             )",
            &[
                &tenant_bytes,
                &new_cp.base.projector_name,
                &epoch_seq_i64,
                &ev_b,
                &state_str,
                &entries_json,
            ],
        )
        .map_err(|e| map_pg_error(&e))?;
    }
    Ok(())
}

pub(crate) fn load_latest_checkpoint_v3_in_tx(
    tx: &mut Transaction<'_>,
    tenant_id: &[u8; UUID_LEN],
) -> Result<Option<SealedEpochCheckpointV3>, ProjectorError> {
    let tenant_bytes: &[u8] = tenant_id;
    let Some(hdr) = tx
        .query_opt(
            CHECKPOINT_HEADER_SELECT,
            &[&tenant_bytes, &PROJECTOR_NAME_POS_M1],
        )
        .map_err(|e| map_pg_error(&e))?
    else {
        return Ok(None);
    };
    let snapshot_hash_v3 = match opt_hash32_from_row(&hdr, 8)? {
        Some(hash) => hash,
        None => return Ok(None),
    };
    let Some(v2) = load_latest_checkpoint_v2_in_tx(tx, tenant_id)? else {
        return Ok(None);
    };
    let epoch_seq_i64 =
        i64::try_from(v2.base.epoch_seq).map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    let (master_rows, stock_balances, stock_cost_balances) =
        load_v3_state(tx, tenant_bytes, &v2.base.projector_name, epoch_seq_i64)?;
    let cp = SealedEpochCheckpointV3 {
        v2,
        snapshot_hash_v3,
        master_rows,
        stock_balances,
        stock_cost_balances,
    };
    verify_checkpoint_v3_snapshot(&cp)?;
    Ok(Some(cp))
}

/// Loads and verifies the latest V3 sealed epoch checkpoint for `tenant_id`, if one exists.
pub fn load_latest_epoch_checkpoint_v3(
    client: &mut Client,
    session_id: &[u8; UUID_LEN],
    tenant_id: &[u8; UUID_LEN],
) -> Result<Option<SealedEpochCheckpointV3>, ProjectorError> {
    let mut tx = begin_projector_tx(client, session_id, tenant_id)?;
    let cp = load_latest_checkpoint_v3_in_tx(&mut tx, tenant_id)?;
    tx.commit().map_err(|e| map_pg_error(&e))?;
    Ok(cp)
}

/// Seals the next monotonic V3 epoch checkpoint, capturing live master/stock/MAC state.
pub fn seal_projection_epoch_checkpoint_v3(
    client: &mut Client,
    session_id: &[u8; UUID_LEN],
    tenant_id: &[u8; UUID_LEN],
    now_us: i64,
    offline_window_us: i64,
) -> Result<Option<SealedEpochCheckpointV3>, ProjectorError> {
    if now_us < 0 || offline_window_us < 0 {
        return Err(ProjectorError::InvalidDatabaseValue);
    }
    let mut tx = begin_projector_snapshot_tx(client, session_id, tenant_id)?;
    let tenant_bytes: &[u8] = tenant_id;
    let Some(new_v2) = build_next_v2_in_tx(&mut tx, tenant_id, now_us, offline_window_us)? else {
        tx.commit().map_err(|e| map_pg_error(&e))?;
        return Ok(None);
    };
    let new_cp = build_v3_from_v2_and_live(&mut tx, tenant_bytes, new_v2)?;
    let epoch_seq_i64 = insert_v1_checkpoint_rows(
        &mut tx,
        tenant_bytes,
        &new_cp.v2.base,
        CheckpointHashes {
            v2: Some(&new_cp.v2.snapshot_hash_v2),
            v3: Some(&new_cp.snapshot_hash_v3),
            ..CheckpointHashes::default()
        },
    )?;
    persist_v2_child_rows(&mut tx, tenant_bytes, epoch_seq_i64, &new_cp.v2)?;
    persist_v3_state(
        &mut tx,
        tenant_bytes,
        &new_cp.v2.base.projector_name,
        epoch_seq_i64,
        &new_cp,
    )?;
    tx.commit().map_err(|e| map_pg_error(&e))?;
    Ok(Some(new_cp))
}

/// Picks the checkpoint a V3 or V4 sealer builds on: the latest V3 when present, otherwise V2.
fn previous_v2_for_seal(
    tx: &mut Transaction<'_>,
    tenant_id: &[u8; UUID_LEN],
) -> Result<Option<SealedEpochCheckpointV2>, ProjectorError> {
    match load_latest_checkpoint_v3_in_tx(tx, tenant_id)? {
        Some(v3) => Ok(Some(v3.v2)),
        None => load_latest_checkpoint_v2_in_tx(tx, tenant_id),
    }
}

const SQL_PROJECTED_SEQ_CEILING: &str = "SELECT last_ledger_seq \
     FROM atago.projection_offsets \
     WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND projector_name = $2";

/// Highest ledger `seq` the projector has already folded into the live tables (`0` when it has
/// never run). Read inside the snapshot transaction, so it matches the tables captured there.
fn projected_seq_ceiling_in_tx(
    tx: &mut Transaction<'_>,
    tenant_bytes: &[u8],
) -> Result<i64, ProjectorError> {
    let row = tx
        .query_opt(
            SQL_PROJECTED_SEQ_CEILING,
            &[&tenant_bytes, &PROJECTOR_NAME_POS_M1],
        )
        .map_err(|e| map_pg_error(&e))?;
    let seq: i64 = match row {
        Some(r) => r
            .try_get(0)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?,
        None => 0,
    };
    if seq < 0 {
        return Err(ProjectorError::InvalidDatabaseValue);
    }
    Ok(seq)
}

/// Builds the next V2 checkpoint inside `tx`, or `None` when no new epoch may be sealed yet.
/// Only the V3-V5 sealers call this; they also snapshot live tables, so the sealed
/// `last_server_seq` is capped at the projected position (`SPEC-12B1B-014`, SAD 3.2).
pub(crate) fn build_next_v2_in_tx(
    tx: &mut Transaction<'_>,
    tenant_id: &[u8; UUID_LEN],
    now_us: i64,
    offline_window_us: i64,
) -> Result<Option<SealedEpochCheckpointV2>, ProjectorError> {
    let tenant_bytes: &[u8] = tenant_id;
    let bounds = read_frontier_bounds_in_tx(tx, tenant_bytes)?;
    let seq_ceiling = bounds
        .max_ledger_seq
        .min(projected_seq_ceiling_in_tx(tx, tenant_bytes)?);
    let prev_cp = previous_v2_for_seal(tx, tenant_id)?;
    let raw_cand = compute_candidate_frontier_us(EpochFrontierInput {
        now_us,
        offline_window_us,
        min_pending_occurred_at_us: bounds.min_pending_occurred_at_us,
        min_releasable_quarantine_occurred_at_us: bounds.min_releasable_quarantine_occurred_at_us,
    });
    let prev_coords = prev_cp
        .as_ref()
        .map(|cp| (cp.base.frontier_us, cp.base.last_server_seq));
    let EpochSealDecision::Seal {
        frontier_us,
        last_server_seq,
    } = decide_epoch_seal(prev_coords, raw_cand, seq_ceiling)
    else {
        return Ok(None);
    };
    let new_v2 = build_v2_through(
        tx,
        tenant_id,
        prev_cp.as_ref(),
        (frontier_us, last_server_seq),
        (now_us, offline_window_us),
    )?;
    Ok(Some(new_v2))
}

/// Builds the next V2 checkpoint from `prev_cp` up to the decided `(frontier_us, last_server_seq)`.
fn build_v2_through(
    tx: &mut Transaction<'_>,
    tenant_id: &[u8; UUID_LEN],
    prev_cp: Option<&SealedEpochCheckpointV2>,
    (frontier_us, last_server_seq): (i64, i64),
    (now_us, offline_window_us): (i64, i64),
) -> Result<SealedEpochCheckpointV2, ProjectorError> {
    let tenant_bytes: &[u8] = tenant_id;
    let prev_seq = prev_cp.map_or(0, |cp| cp.base.last_server_seq);
    let delta_full =
        load_ledger_full_events_in_range(tx, tenant_bytes, prev_seq, Some(last_server_seq))?;
    let next_epoch = prev_cp.map_or(1, |cp| cp.base.epoch_seq.saturating_add(1));
    build_sealed_checkpoint_v2_incremental(
        &SealCheckpointParams {
            tenant_id: *tenant_id,
            epoch_seq: next_epoch,
            frontier_us,
            offline_window_us,
            target_last_server_seq: last_server_seq,
            sealed_at_us: now_us,
        },
        prev_cp,
        &delta_full,
    )
}

/// Rebuilds the pure PN-Counter stock reducer from the latest verified V1 epoch checkpoint plus tail.
pub fn replay_from_checkpoint_and_tail(
    client: &mut Client,
    session_id: &[u8; UUID_LEN],
    tenant_id: &[u8; UUID_LEN],
) -> Result<CatalogStockReducer, ProjectorError> {
    let mut tx = begin_projector_tx(client, session_id, tenant_id)?;
    let tenant_bytes: &[u8] = tenant_id;
    let cp = load_latest_checkpoint_in_tx(&mut tx, tenant_id)?;
    let start_seq = cp.as_ref().map_or(0, |c| c.last_server_seq);
    let tail_full = load_ledger_full_events_in_range(&mut tx, tenant_bytes, start_seq, None)?;
    tx.commit().map_err(|e| map_pg_error(&e))?;
    let tail_v1: Vec<EpochFoldEvent> = tail_full
        .into_iter()
        .map(|ev| EpochFoldEvent {
            seq: ev.seq,
            event_id: ev.event_id,
            payload: ev.payload,
            ledger_entries: ev.ledger_entries,
        })
        .collect();
    fold_from_epoch_and_tail(cp.as_ref(), &tail_v1)
}

/// Rebuilds the [`FullTenantReducer`] from the latest verified V2 epoch checkpoint plus tail.
pub fn replay_v2_from_checkpoint_and_tail(
    client: &mut Client,
    session_id: &[u8; UUID_LEN],
    tenant_id: &[u8; UUID_LEN],
) -> Result<FullTenantReducer, ProjectorError> {
    let mut tx = begin_projector_tx(client, session_id, tenant_id)?;
    let tenant_bytes: &[u8] = tenant_id;
    let cp = load_latest_checkpoint_v2_in_tx(&mut tx, tenant_id)?;
    let start_seq = cp.as_ref().map_or(0, |c| c.base.last_server_seq);
    let tail = load_ledger_full_events_in_range(&mut tx, tenant_bytes, start_seq, None)?;
    tx.commit().map_err(|e| map_pg_error(&e))?;
    fold_v2_from_epoch_and_tail(cp.as_ref(), &tail)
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

/// Sends a `sale_reversal` to the schema-2 path when its parent is a schema-2 `sale` or a
/// `sale_authorized`; every other parent keeps the schema-1 path unchanged.
fn route_sale_reversal(
    tx: &mut Transaction<'_>,
    tenant_bytes: &[u8],
    occurred_at_us: i64,
    event_id: &EventId,
    payload: &[u8],
    ledger_entries: &[JournalRow],
) -> Result<RollupLocationScope, ProjectorError> {
    if parent_is_schema_two(tx, tenant_bytes, payload)? {
        let loc = project_sale_reversal_v2(
            tx,
            tenant_bytes,
            occurred_at_us,
            event_id,
            payload,
            ledger_entries,
        )?;
        return Ok(RollupLocationScope::StrictBranch(loc));
    }
    project_sale_reversal_event(tx, tenant_bytes, event_id, payload, ledger_entries)?;
    Ok(RollupLocationScope::LegacyUnscoped)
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

#[allow(clippy::too_many_arguments)]
fn apply_catalog_lww_to_db(
    tx: &mut Transaction<'_>,
    tenant_bytes: &[u8],
    occurred_at_us: i64,
    event_id: &EventId,
    event_type: &str,
    item_id: ItemId,
    sku: Option<&str>,
    item_name: Option<&str>,
    selling_price_minor: Option<i64>,
    cost_price_minor: Option<i64>,
    payout_minor: Option<i64>,
    is_active: Option<bool>,
) -> Result<(), ProjectorError> {
    if occurred_at_us < 0 {
        return Err(ProjectorError::MalformedEventPayload);
    }
    let item_bytes: &[u8] = item_id.as_bytes();
    let existing_cat = tx
        .query_opt(
            "SELECT sku, sku_hlc_us, sku_event_id, \
                    item_name, item_name_hlc_us, item_name_event_id, \
                    selling_price_minor, selling_price_minor_hlc_us, selling_price_minor_event_id, \
                    is_active, is_active_hlc_us, is_active_event_id \
             FROM atago.cashier_catalog_projections \
             WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
               AND item_id = encode($2::bytea, 'hex')::uuid \
             FOR UPDATE",
            &[&tenant_bytes, &item_bytes],
        )
        .map_err(|e| map_pg_error(&e))?;

    let mut cat_row = match existing_cat {
        Some(r) => CatalogLwwRow {
            sku: r
                .try_get(0)
                .map_err(|_| ProjectorError::InvalidDatabaseValue)?,
            sku_wm: LwwWatermark {
                hlc_us: r
                    .try_get(1)
                    .map_err(|_| ProjectorError::InvalidDatabaseValue)?,
                event_id: event_id_from_row(&r, 2)?,
            },
            item_name: r
                .try_get(3)
                .map_err(|_| ProjectorError::InvalidDatabaseValue)?,
            item_name_wm: LwwWatermark {
                hlc_us: r
                    .try_get(4)
                    .map_err(|_| ProjectorError::InvalidDatabaseValue)?,
                event_id: event_id_from_row(&r, 5)?,
            },
            selling_price_minor: r
                .try_get(6)
                .map_err(|_| ProjectorError::InvalidDatabaseValue)?,
            price_wm: LwwWatermark {
                hlc_us: r
                    .try_get(7)
                    .map_err(|_| ProjectorError::InvalidDatabaseValue)?,
                event_id: event_id_from_row(&r, 8)?,
            },
            is_active: r
                .try_get(9)
                .map_err(|_| ProjectorError::InvalidDatabaseValue)?,
            is_active_wm: LwwWatermark {
                hlc_us: r
                    .try_get(10)
                    .map_err(|_| ProjectorError::InvalidDatabaseValue)?,
                event_id: event_id_from_row(&r, 11)?,
            },
        },
        None => CatalogLwwRow::default(),
    };
    cat_row.apply_fields(
        occurred_at_us,
        *event_id,
        sku,
        item_name,
        selling_price_minor,
        is_active,
    );

    let sku_ev_b: &[u8] = cat_row.sku_wm.event_id.as_bytes();
    let name_ev_b: &[u8] = cat_row.item_name_wm.event_id.as_bytes();
    let price_ev_b: &[u8] = cat_row.price_wm.event_id.as_bytes();
    let active_ev_b: &[u8] = cat_row.is_active_wm.event_id.as_bytes();
    let sku_opt = cat_row.sku.as_deref();
    let name_opt = cat_row.item_name.as_deref();

    tx.execute(
        "INSERT INTO atago.cashier_catalog_projections ( \
             tenant_id, item_id, \
             sku, sku_hlc_us, sku_event_id, \
             item_name, item_name_hlc_us, item_name_event_id, \
             selling_price_minor, selling_price_minor_hlc_us, selling_price_minor_event_id, \
             is_active, is_active_hlc_us, is_active_event_id, \
             updated_at \
         ) VALUES ( \
             encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, \
             $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, now() \
         ) \
         ON CONFLICT (tenant_id, item_id) DO UPDATE SET \
             sku = EXCLUDED.sku, \
             sku_hlc_us = EXCLUDED.sku_hlc_us, \
             sku_event_id = EXCLUDED.sku_event_id, \
             item_name = EXCLUDED.item_name, \
             item_name_hlc_us = EXCLUDED.item_name_hlc_us, \
             item_name_event_id = EXCLUDED.item_name_event_id, \
             selling_price_minor = EXCLUDED.selling_price_minor, \
             selling_price_minor_hlc_us = EXCLUDED.selling_price_minor_hlc_us, \
             selling_price_minor_event_id = EXCLUDED.selling_price_minor_event_id, \
             is_active = EXCLUDED.is_active, \
             is_active_hlc_us = EXCLUDED.is_active_hlc_us, \
             is_active_event_id = EXCLUDED.is_active_event_id, \
             updated_at = now()",
        &[
            &tenant_bytes,
            &item_bytes,
            &sku_opt,
            &cat_row.sku_wm.hlc_us,
            &sku_ev_b,
            &name_opt,
            &cat_row.item_name_wm.hlc_us,
            &name_ev_b,
            &cat_row.selling_price_minor,
            &cat_row.price_wm.hlc_us,
            &price_ev_b,
            &cat_row.is_active,
            &cat_row.is_active_wm.hlc_us,
            &active_ev_b,
        ],
    )
    .map_err(|e| map_pg_error(&e))?;

    let existing_cost = tx
        .query_opt(
            "SELECT cost_price_minor, cost_hlc_us, cost_event_id, \
                    selling_price_minor, price_hlc_us, price_event_id, \
                    margin_minor, payout_minor, payout_hlc_us, payout_event_id \
             FROM atago.item_cost_projections \
             WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
               AND item_id = encode($2::bytea, 'hex')::uuid \
             FOR UPDATE",
            &[&tenant_bytes, &item_bytes],
        )
        .map_err(|e| map_pg_error(&e))?;

    if existing_cost.is_some()
        || cost_price_minor.is_some()
        || selling_price_minor.is_some()
        || payout_minor.is_some()
    {
        let mut cost_row = match existing_cost {
            Some(r) => CostLwwRow {
                cost_price_minor: r
                    .try_get(0)
                    .map_err(|_| ProjectorError::InvalidDatabaseValue)?,
                cost_wm: LwwWatermark {
                    hlc_us: r
                        .try_get(1)
                        .map_err(|_| ProjectorError::InvalidDatabaseValue)?,
                    event_id: event_id_from_row(&r, 2)?,
                },
                selling_price_minor: r
                    .try_get(3)
                    .map_err(|_| ProjectorError::InvalidDatabaseValue)?,
                price_wm: LwwWatermark {
                    hlc_us: r
                        .try_get(4)
                        .map_err(|_| ProjectorError::InvalidDatabaseValue)?,
                    event_id: event_id_from_row(&r, 5)?,
                },
                margin_minor: r
                    .try_get(6)
                    .map_err(|_| ProjectorError::InvalidDatabaseValue)?,
                payout_minor: r
                    .try_get(7)
                    .map_err(|_| ProjectorError::InvalidDatabaseValue)?,
                payout_wm: LwwWatermark {
                    hlc_us: r
                        .try_get(8)
                        .map_err(|_| ProjectorError::InvalidDatabaseValue)?,
                    event_id: event_id_from_row(&r, 9)?,
                },
            },
            None => CostLwwRow::default(),
        };
        cost_row.apply_fields(
            occurred_at_us,
            *event_id,
            cost_price_minor,
            selling_price_minor,
            payout_minor,
        )?;
        let cost_ev_b: &[u8] = cost_row.cost_wm.event_id.as_bytes();
        let cprice_ev_b: &[u8] = cost_row.price_wm.event_id.as_bytes();
        let payout_ev_b: &[u8] = cost_row.payout_wm.event_id.as_bytes();
        tx.execute(
            "INSERT INTO atago.item_cost_projections ( \
                 tenant_id, item_id, \
                 cost_price_minor, selling_price_minor, margin_minor, payout_minor, \
                 cost_hlc_us, cost_event_id, price_hlc_us, price_event_id, \
                 payout_hlc_us, payout_event_id, updated_at \
             ) VALUES ( \
                 encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, \
                 $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, now() \
             ) \
             ON CONFLICT (tenant_id, item_id) DO UPDATE SET \
                 cost_price_minor = EXCLUDED.cost_price_minor, \
                 selling_price_minor = EXCLUDED.selling_price_minor, \
                 margin_minor = EXCLUDED.margin_minor, \
                 payout_minor = EXCLUDED.payout_minor, \
                 cost_hlc_us = EXCLUDED.cost_hlc_us, \
                 cost_event_id = EXCLUDED.cost_event_id, \
                 price_hlc_us = EXCLUDED.price_hlc_us, \
                 price_event_id = EXCLUDED.price_event_id, \
                 payout_hlc_us = EXCLUDED.payout_hlc_us, \
                 payout_event_id = EXCLUDED.payout_event_id, \
                 updated_at = now()",
            &[
                &tenant_bytes,
                &item_bytes,
                &cost_row.cost_price_minor,
                &cost_row.selling_price_minor,
                &cost_row.margin_minor,
                &cost_row.payout_minor,
                &cost_row.cost_wm.hlc_us,
                &cost_ev_b,
                &cost_row.price_wm.hlc_us,
                &cprice_ev_b,
                &cost_row.payout_wm.hlc_us,
                &payout_ev_b,
            ],
        )
        .map_err(|e| map_pg_error(&e))?;
    }

    let event_bytes: &[u8] = event_id.as_bytes();
    tx.execute(
        "INSERT INTO atago.projected_events ( \
             tenant_id, event_id, event_type, status, reversed_by_event_id \
         ) VALUES ( \
             encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, 'ACTIVE', NULL \
         )",
        &[&tenant_bytes, &event_bytes, &event_type],
    )
    .map_err(|e| map_pg_error(&e))?;
    Ok(())
}

fn record_quick_sku_noop_projected_event(
    tx: &mut Transaction<'_>,
    tenant_bytes: &[u8],
    event_id: &EventId,
) -> Result<(), ProjectorError> {
    let event_bytes: &[u8] = event_id.as_bytes();
    tx.execute(
        "INSERT INTO atago.projected_events ( \
             tenant_id, event_id, event_type, status, reversed_by_event_id \
         ) VALUES ( \
             encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, 'ACTIVE', NULL \
         )",
        &[&tenant_bytes, &event_bytes, &EVENT_TYPE_QUICK_SKU_CREATE],
    )
    .map_err(|e| map_pg_error(&e))?;
    Ok(())
}

fn apply_quick_sku_create_to_db(
    tx: &mut Transaction<'_>,
    tenant_bytes: &[u8],
    occurred_at_us: i64,
    event_id: &EventId,
    spec: &QuickSkuCreateSpec,
) -> Result<(), ProjectorError> {
    if occurred_at_us < 0 {
        return Err(ProjectorError::MalformedEventPayload);
    }
    let item_bytes: &[u8] = spec.item_id.as_bytes();
    let exists = tx
        .query_opt(
            "SELECT 1 FROM atago.cashier_catalog_projections \
             WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
               AND item_id = encode($2::bytea, 'hex')::uuid \
             FOR UPDATE",
            &[&tenant_bytes, &item_bytes],
        )
        .map_err(|e| map_pg_error(&e))?;
    if exists.is_some() {
        return record_quick_sku_noop_projected_event(tx, tenant_bytes, event_id);
    }
    apply_catalog_lww_to_db(
        tx,
        tenant_bytes,
        occurred_at_us,
        event_id,
        EVENT_TYPE_QUICK_SKU_CREATE,
        spec.item_id,
        Some(&spec.sku),
        Some(&spec.item_name),
        Some(spec.selling_price_minor),
        None,
        None,
        Some(true),
    )
}

fn project_general_journal_event(
    tx: &mut Transaction<'_>,
    tenant_bytes: &[u8],
    event_id: &EventId,
    event_type: &str,
    reversal_of: Option<EventId>,
    ledger_entries: &[JournalRow],
) -> Result<bool, ProjectorError> {
    let event_bytes: &[u8] = event_id.as_bytes();
    let Some(parent_id) = reversal_of else {
        tx.execute(
            "INSERT INTO atago.projected_events ( \
                 tenant_id, event_id, event_type, status, reversed_by_event_id \
             ) VALUES ( \
                 encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, 'ACTIVE', NULL \
             )",
            &[&tenant_bytes, &event_bytes, &event_type],
        )
        .map_err(|e| map_pg_error(&e))?;
        return Ok(false);
    };

    if parent_id == *event_id {
        return Err(ProjectorError::InvalidReversalTarget);
    }
    let parent_bytes: &[u8] = parent_id.as_bytes();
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

    if parent_type == EVENT_TYPE_SALE
        || parent_type == EVENT_TYPE_SALE_REVERSAL
        || parent_type == EVENT_TYPE_CATALOG_ITEM_UPSERT
        || parent_type == EVENT_TYPE_CATALOG_PRICE_UPDATE
        || parent_type == EVENT_TYPE_QUICK_SKU_CREATE
        || crate::stock_writer::is_stock_event_type(&parent_type)
        || crate::shift_treasury_writer::is_shift_treasury_event_type(&parent_type)
        || crate::ar_credit_writer::is_ar_credit_event_type(&parent_type)
        || crate::container_writer::is_container_event_type(&parent_type)
        || crate::digital_payment_writer::is_digital_payment_event_type(&parent_type)
        || crate::ppob_writer::is_ppob_event_type(&parent_type)
        || parent_type == EVENT_TYPE_TENDER_SAGA_TAKEOVER
    {
        return Err(ProjectorError::InvalidReversalTarget);
    }
    if parent_status == "REVERSED" {
        return Err(ProjectorError::DuplicateReversal);
    }
    if parent_status != "ACTIVE" {
        return Err(ProjectorError::InvalidReversalTarget);
    }

    let parent_ledger = tx
        .query_opt(
            "SELECT reversal_of IS NOT NULL, journal_policy \
             FROM atago.append_only_ledger \
             WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
               AND event_id = encode($2::bytea, 'hex')::uuid",
            &[&tenant_bytes, &parent_bytes],
        )
        .map_err(|e| map_pg_error(&e))?
        .ok_or(ProjectorError::InvalidReversalTarget)?;
    let parent_is_reversal: bool = parent_ledger
        .try_get(0)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    let parent_policy: String = parent_ledger
        .try_get(1)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    if parent_is_reversal || parent_policy != "REQUIRED" {
        return Err(ProjectorError::InvalidReversalTarget);
    }

    let parent_entries = load_event_journal_rows(tx, tenant_bytes, parent_bytes)?;
    verify_general_reversal_journal(&parent_entries, ledger_entries)
        .map_err(|_| ProjectorError::JournalEntriesMismatch)?;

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
             encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, 'ACTIVE', NULL \
         )",
        &[&tenant_bytes, &event_bytes, &event_type],
    )
    .map_err(|e| map_pg_error(&e))?;
    Ok(true)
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
            "SELECT seq, uuid_send(event_id), occurred_at_us, payload, journal_policy \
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
        let event_id = event_id_from_row(row, 1)?;
        let occurred_at_us: i64 = row
            .try_get(2)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let payload: Vec<u8> = row
            .try_get(3)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let journal_policy: String = row
            .try_get(4)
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

        let (root, view) =
            decode_payload(&payload).map_err(|_| ProjectorError::MalformedEventPayload)?;
        let entries = load_event_journal_rows(&mut tx, tenant_bytes, event_bytes)?;

        match view.event_type {
            sale_v2_type if is_sale_v2_event(sale_v2_type, view.schema) => {
                let scope = extract_strict_location_scope(&root, EXT_NS_SEMBAKO_PACK)?;
                project_sale_v2_event(
                    &mut tx,
                    tenant_bytes,
                    occurred_at_us,
                    &event_id,
                    sale_v2_type,
                    &payload,
                    &entries,
                )?;
                apply_daily_account_rollups(
                    &mut tx,
                    tenant_bytes,
                    scope,
                    occurred_at_us,
                    &entries,
                )?;
                report.sales_projected = report.sales_projected.saturating_add(1);
            }
            EVENT_TYPE_SALE => {
                project_sale_event(&mut tx, tenant_bytes, &event_id, &payload, &entries)?;
                apply_daily_account_rollups(
                    &mut tx,
                    tenant_bytes,
                    RollupLocationScope::LegacyUnscoped,
                    occurred_at_us,
                    &entries,
                )?;
                report.sales_projected = report.sales_projected.saturating_add(1);
            }
            EVENT_TYPE_SALE_REVERSAL => {
                let scope = route_sale_reversal(
                    &mut tx,
                    tenant_bytes,
                    occurred_at_us,
                    &event_id,
                    &payload,
                    &entries,
                )?;
                apply_daily_account_rollups(
                    &mut tx,
                    tenant_bytes,
                    scope,
                    occurred_at_us,
                    &entries,
                )?;
                report.reversals_projected = report.reversals_projected.saturating_add(1);
            }
            EVENT_TYPE_SALES_RETURN => {
                let rev_of = extract_reversal_parent(&root)
                    .map_err(|_| ProjectorError::MalformedEventPayload)?;
                if rev_of.is_some() {
                    return Err(ProjectorError::MalformedEventPayload);
                }
                let payload_rows = extract_journal_rows(&root)
                    .map_err(|_| ProjectorError::MalformedEventPayload)?;
                if journal_policy != "REQUIRED" || payload_rows.is_empty() || entries.is_empty() {
                    return Err(ProjectorError::JournalEntriesMismatch);
                }
                let scope = extract_strict_location_scope(&root, EXT_NS_RETURNS)?;
                crate::sales_return_writer::project_sales_return_event(
                    &mut tx,
                    tenant_bytes,
                    occurred_at_us,
                    &event_id,
                    &payload,
                    &entries,
                )?;
                apply_daily_account_rollups(
                    &mut tx,
                    tenant_bytes,
                    scope,
                    occurred_at_us,
                    &entries,
                )?;
                report.reversals_projected = report.reversals_projected.saturating_add(1);
            }
            EVENT_TYPE_CATALOG_ITEM_UPSERT => {
                let rev_of = extract_reversal_parent(&root)
                    .map_err(|_| ProjectorError::MalformedEventPayload)?;
                if rev_of.is_some() {
                    return Err(ProjectorError::MalformedEventPayload);
                }
                let payload_rows = extract_journal_rows(&root)
                    .map_err(|_| ProjectorError::MalformedEventPayload)?;
                if journal_policy != "FORBIDDEN" || !payload_rows.is_empty() || !entries.is_empty()
                {
                    return Err(ProjectorError::JournalEntriesMismatch);
                }
                let parsed = parse_catalog_item_upsert_payload(&payload)
                    .map_err(|_| ProjectorError::MalformedEventPayload)?;
                apply_catalog_lww_to_db(
                    &mut tx,
                    tenant_bytes,
                    occurred_at_us,
                    &event_id,
                    EVENT_TYPE_CATALOG_ITEM_UPSERT,
                    parsed.item_id,
                    parsed.sku.as_deref(),
                    parsed.item_name.as_deref(),
                    parsed.selling_price_minor,
                    parsed.cost_price_minor,
                    parsed.payout_minor,
                    parsed.is_active,
                )?;
                report.catalog_events_projected = report.catalog_events_projected.saturating_add(1);
            }
            EVENT_TYPE_QUICK_SKU_CREATE => {
                let rev_of = extract_reversal_parent(&root)
                    .map_err(|_| ProjectorError::MalformedEventPayload)?;
                if rev_of.is_some() {
                    return Err(ProjectorError::MalformedEventPayload);
                }
                let payload_rows = extract_journal_rows(&root)
                    .map_err(|_| ProjectorError::MalformedEventPayload)?;
                if journal_policy != "FORBIDDEN" || !payload_rows.is_empty() || !entries.is_empty()
                {
                    return Err(ProjectorError::JournalEntriesMismatch);
                }
                let parsed = parse_quick_sku_create_payload(&payload)
                    .map_err(|_| ProjectorError::MalformedEventPayload)?;
                apply_quick_sku_create_to_db(
                    &mut tx,
                    tenant_bytes,
                    occurred_at_us,
                    &event_id,
                    &parsed,
                )?;
                report.catalog_events_projected = report.catalog_events_projected.saturating_add(1);
            }
            EVENT_TYPE_CATALOG_PRICE_UPDATE => {
                let rev_of = extract_reversal_parent(&root)
                    .map_err(|_| ProjectorError::MalformedEventPayload)?;
                if rev_of.is_some() {
                    return Err(ProjectorError::MalformedEventPayload);
                }
                let payload_rows = extract_journal_rows(&root)
                    .map_err(|_| ProjectorError::MalformedEventPayload)?;
                if journal_policy != "FORBIDDEN" || !payload_rows.is_empty() || !entries.is_empty()
                {
                    return Err(ProjectorError::JournalEntriesMismatch);
                }
                let parsed = parse_catalog_price_update_payload(&payload)
                    .map_err(|_| ProjectorError::MalformedEventPayload)?;
                apply_catalog_lww_to_db(
                    &mut tx,
                    tenant_bytes,
                    occurred_at_us,
                    &event_id,
                    EVENT_TYPE_CATALOG_PRICE_UPDATE,
                    parsed.item_id,
                    None,
                    None,
                    parsed.selling_price_minor,
                    parsed.cost_price_minor,
                    parsed.payout_minor,
                    parsed.is_active,
                )?;
                report.catalog_events_projected = report.catalog_events_projected.saturating_add(1);
            }
            master_type if crate::master_writer::is_master_event_type(master_type) => {
                let rev_of = extract_reversal_parent(&root)
                    .map_err(|_| ProjectorError::MalformedEventPayload)?;
                if rev_of.is_some() {
                    return Err(ProjectorError::MalformedEventPayload);
                }
                let payload_rows = extract_journal_rows(&root)
                    .map_err(|_| ProjectorError::MalformedEventPayload)?;
                if journal_policy != "FORBIDDEN" || !payload_rows.is_empty() || !entries.is_empty()
                {
                    return Err(ProjectorError::JournalEntriesMismatch);
                }
                crate::master_writer::project_master_event(
                    &mut tx,
                    tenant_bytes,
                    occurred_at_us,
                    &event_id,
                    master_type,
                    &payload,
                )?;
                report.master_events_projected = report.master_events_projected.saturating_add(1);
            }
            bom_type if crate::bom_writer::is_bom_event_type(bom_type) => {
                let rev_of = extract_reversal_parent(&root)
                    .map_err(|_| ProjectorError::MalformedEventPayload)?;
                if rev_of.is_some() {
                    return Err(ProjectorError::MalformedEventPayload);
                }
                let payload_rows = extract_journal_rows(&root)
                    .map_err(|_| ProjectorError::MalformedEventPayload)?;
                if journal_policy != "FORBIDDEN" || !payload_rows.is_empty() || !entries.is_empty()
                {
                    return Err(ProjectorError::JournalEntriesMismatch);
                }
                crate::bom_writer::project_bom_event(
                    &mut tx,
                    tenant_bytes,
                    occurred_at_us,
                    &event_id,
                    &payload,
                )?;
                report.master_events_projected = report.master_events_projected.saturating_add(1);
            }
            stock_type if crate::stock_writer::is_stock_event_type(stock_type) => {
                let rev_of = extract_reversal_parent(&root)
                    .map_err(|_| ProjectorError::MalformedEventPayload)?;
                if rev_of.is_some() {
                    return Err(ProjectorError::MalformedEventPayload);
                }
                let payload_rows = extract_journal_rows(&root)
                    .map_err(|_| ProjectorError::MalformedEventPayload)?;
                let rollup_scope = if crate::stock_writer::expects_journal(stock_type) {
                    if journal_policy != "REQUIRED" || payload_rows.is_empty() || entries.is_empty()
                    {
                        return Err(ProjectorError::JournalEntriesMismatch);
                    }
                    verify_ledger_entries_match(&payload_rows, &entries)?;
                    Some(extract_strict_location_scope(&root, EXT_NS_INVENTORY)?)
                } else if journal_policy != "FORBIDDEN"
                    || !payload_rows.is_empty()
                    || !entries.is_empty()
                {
                    return Err(ProjectorError::JournalEntriesMismatch);
                } else {
                    None
                };
                crate::stock_writer::project_stock_event(
                    &mut tx,
                    tenant_bytes,
                    stock_type,
                    &event_id,
                    &payload,
                )?;
                if let Some(scope) = rollup_scope {
                    apply_daily_account_rollups(
                        &mut tx,
                        tenant_bytes,
                        scope,
                        occurred_at_us,
                        &entries,
                    )?;
                }
                report.stock_events_projected = report.stock_events_projected.saturating_add(1);
            }
            st_type if crate::shift_treasury_writer::is_shift_treasury_event_type(st_type) => {
                let rev_of = extract_reversal_parent(&root)
                    .map_err(|_| ProjectorError::MalformedEventPayload)?;
                if rev_of.is_some() {
                    return Err(ProjectorError::MalformedEventPayload);
                }
                let payload_rows = extract_journal_rows(&root)
                    .map_err(|_| ProjectorError::MalformedEventPayload)?;
                let rollup_scope = if crate::shift_treasury_writer::expects_journal(st_type) {
                    if journal_policy != "REQUIRED" || payload_rows.is_empty() || entries.is_empty()
                    {
                        return Err(ProjectorError::JournalEntriesMismatch);
                    }
                    verify_ledger_entries_match(&payload_rows, &entries)?;
                    Some(extract_strict_location_scope(&root, EXT_NS_SHIFT_CASH)?)
                } else if journal_policy != "FORBIDDEN"
                    || !payload_rows.is_empty()
                    || !entries.is_empty()
                {
                    return Err(ProjectorError::JournalEntriesMismatch);
                } else {
                    None
                };
                crate::shift_treasury_writer::project_shift_treasury_event(
                    &mut tx,
                    tenant_bytes,
                    st_type,
                    occurred_at_us,
                    &event_id,
                    &payload,
                )?;
                if let Some(scope) = rollup_scope {
                    apply_daily_account_rollups(
                        &mut tx,
                        tenant_bytes,
                        scope,
                        occurred_at_us,
                        &entries,
                    )?;
                }
            }
            ar_type if crate::ar_credit_writer::is_ar_credit_event_type(ar_type) => {
                let rev_of = extract_reversal_parent(&root)
                    .map_err(|_| ProjectorError::MalformedEventPayload)?;
                if rev_of.is_some() {
                    return Err(ProjectorError::MalformedEventPayload);
                }
                let payload_rows = extract_journal_rows(&root)
                    .map_err(|_| ProjectorError::MalformedEventPayload)?;
                let rollup_scope = if crate::ar_credit_writer::expects_journal(ar_type) {
                    if journal_policy != "REQUIRED" || payload_rows.is_empty() || entries.is_empty()
                    {
                        return Err(ProjectorError::JournalEntriesMismatch);
                    }
                    verify_ledger_entries_match(&payload_rows, &entries)?;
                    Some(extract_strict_location_scope(&root, EXT_NS_AR_CREDIT)?)
                } else if journal_policy != "FORBIDDEN"
                    || !payload_rows.is_empty()
                    || !entries.is_empty()
                {
                    return Err(ProjectorError::JournalEntriesMismatch);
                } else {
                    None
                };
                let input = crate::ar_credit_writer::ArCreditEventInput {
                    occurred_at_us,
                    event_id: &event_id,
                    payload: &payload,
                    ledger_entries: &entries,
                };
                crate::ar_credit_writer::project_ar_credit_event(
                    &mut tx,
                    tenant_bytes,
                    ar_type,
                    &input,
                )?;
                if let Some(scope) = rollup_scope {
                    apply_daily_account_rollups(
                        &mut tx,
                        tenant_bytes,
                        scope,
                        occurred_at_us,
                        &entries,
                    )?;
                }
            }
            c_type if crate::container_writer::is_container_event_type(c_type) => {
                let rev_of = extract_reversal_parent(&root)
                    .map_err(|_| ProjectorError::MalformedEventPayload)?;
                if rev_of.is_some() {
                    return Err(ProjectorError::MalformedEventPayload);
                }
                let payload_rows = extract_journal_rows(&root)
                    .map_err(|_| ProjectorError::MalformedEventPayload)?;
                let rollup_scope = if crate::container_writer::expects_journal(c_type) {
                    if journal_policy != "REQUIRED" || payload_rows.is_empty() || entries.is_empty()
                    {
                        return Err(ProjectorError::JournalEntriesMismatch);
                    }
                    verify_ledger_entries_match(&payload_rows, &entries)?;
                    Some(extract_strict_location_scope(&root, EXT_NS_CONTAINER)?)
                } else if journal_policy != "FORBIDDEN"
                    || !payload_rows.is_empty()
                    || !entries.is_empty()
                {
                    return Err(ProjectorError::JournalEntriesMismatch);
                } else {
                    None
                };
                let input = crate::container_writer::ContainerEventInput {
                    occurred_at_us,
                    event_id: &event_id,
                    payload: &payload,
                    ledger_entries: &entries,
                };
                crate::container_writer::project_container_event(
                    &mut tx,
                    tenant_bytes,
                    c_type,
                    &input,
                )?;
                if let Some(scope) = rollup_scope {
                    apply_daily_account_rollups(
                        &mut tx,
                        tenant_bytes,
                        scope,
                        occurred_at_us,
                        &entries,
                    )?;
                }
            }
            dp_type if crate::digital_payment_writer::is_digital_payment_event_type(dp_type) => {
                let input = crate::digital_payment_writer::DigitalPaymentEventInput {
                    occurred_at_us,
                    event_id: &event_id,
                    payload: &payload,
                    ledger_entries: &entries,
                    journal_policy: &journal_policy,
                };
                crate::digital_payment_writer::project_digital_payment_settled(
                    &mut tx,
                    tenant_bytes,
                    &root,
                    &input,
                )?;
                report.digital_payments_projected =
                    report.digital_payments_projected.saturating_add(1);
            }
            ppob_type if crate::ppob_writer::is_ppob_event_type(ppob_type) => {
                let input = crate::ppob_writer::PpobEventInput {
                    event_type: ppob_type,
                    occurred_at_us,
                    event_id: &event_id,
                    payload: &payload,
                    ledger_entries: &entries,
                    journal_policy: &journal_policy,
                };
                crate::ppob_writer::project_ppob_event(&mut tx, tenant_bytes, &root, &input)?;
                report.ppob_events_projected = report.ppob_events_projected.saturating_add(1);
            }
            EVENT_TYPE_TENDER_SAGA_TAKEOVER => {
                let payload_rows = extract_journal_rows(&root)
                    .map_err(|_| ProjectorError::MalformedEventPayload)?;
                let reversal_of = extract_reversal_parent(&root)
                    .map_err(|_| ProjectorError::MalformedEventPayload)?;
                if journal_policy != "FORBIDDEN" || !payload_rows.is_empty() || !entries.is_empty()
                {
                    return Err(ProjectorError::JournalEntriesMismatch);
                }
                if reversal_of.is_some() {
                    return Err(ProjectorError::InvalidReversalTarget);
                }
                let _ = parse_tender_saga_takeover(&payload)
                    .map_err(|_| ProjectorError::MalformedEventPayload)?;
                let event_bytes: &[u8] = event_id.as_bytes();
                tx.execute(
                    "INSERT INTO atago.projected_events ( \
                         tenant_id, event_id, event_type, status, reversed_by_event_id \
                     ) VALUES ( \
                         encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, 'ACTIVE', NULL \
                     )",
                    &[&tenant_bytes, &event_bytes, &EVENT_TYPE_TENDER_SAGA_TAKEOVER],
                )
                .map_err(|e| map_pg_error(&e))?;
                report.events_skipped_or_ignored =
                    report.events_skipped_or_ignored.saturating_add(1);
            }
            other_type => {
                let payload_rows = extract_journal_rows(&root)
                    .map_err(|_| ProjectorError::MalformedEventPayload)?;
                verify_ledger_entries_match(&payload_rows, &entries)?;
                let reversal_of = extract_reversal_parent(&root)
                    .map_err(|_| ProjectorError::MalformedEventPayload)?;
                if journal_policy == "FORBIDDEN" {
                    if !entries.is_empty() {
                        return Err(ProjectorError::JournalEntriesMismatch);
                    }
                    if reversal_of.is_some() {
                        return Err(ProjectorError::InvalidReversalTarget);
                    }
                    report.events_skipped_or_ignored =
                        report.events_skipped_or_ignored.saturating_add(1);
                } else {
                    if entries.is_empty() {
                        return Err(ProjectorError::JournalEntriesMismatch);
                    }
                    let is_rev = project_general_journal_event(
                        &mut tx,
                        tenant_bytes,
                        &event_id,
                        other_type,
                        reversal_of,
                        &entries,
                    )?;
                    apply_daily_account_rollups(
                        &mut tx,
                        tenant_bytes,
                        RollupLocationScope::LegacyUnscoped,
                        occurred_at_us,
                        &entries,
                    )?;
                    if is_rev {
                        report.reversals_projected = report.reversals_projected.saturating_add(1);
                    }
                    report.general_journals_projected =
                        report.general_journals_projected.saturating_add(1);
                }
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
