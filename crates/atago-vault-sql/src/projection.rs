//! Deterministic full-fold local catalog & stock projection cache rebuild
//! (ADR-0121 Irisan E, ADR-0134 Fase 9D-2, ADR-0135 Fase 10A).

use std::collections::{BTreeMap, BTreeSet};

use atago_core::catalog_lww::{
    is_newer_lww, parse_any_catalog_lww_payload, LwwWatermark, EVENT_TYPE_CATALOG_ITEM_UPSERT,
    EVENT_TYPE_CATALOG_PRICE_UPDATE,
};
use atago_core::cbor::{decode_deterministic, CborValue};
use atago_core::constants::{HASH_LEN, KEY_OCCURRED_AT, KEY_PAYLOAD, UUID_LEN};
use atago_core::epoch_checkpoint::{
    compute_checkpoint_snapshot_hash, EpochCheckpointCatalogEntry, EpochCheckpointItem,
    EpochCheckpointSale, EpochCheckpointSaleState, EpochSnapshotHeader,
};
use atago_core::error::DomainError;
use atago_core::ids::{DeviceId, EventId, ItemId};
use atago_core::payload_shape::decode_payload;
use atago_core::pos_m1::{
    parse_sale_payload, parse_sale_reversal_payload, verify_reversal_matches_parent_sale,
    DecodedSale, EVENT_TYPE_SALE, EVENT_TYPE_SALE_REVERSAL,
};
use rusqlite::{params, OptionalExtension, Transaction, TransactionBehavior};

use crate::record::verify_tx_device_id;
use crate::recovery::OutboxStatus;
use crate::snapshot::{write_catalog_snapshot, CatalogItem, CatalogSnapshot};
use crate::{map_statement_error, LocalDb};

/// Server snapshot item used as the base of `rebuild_projection_cache`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogCacheSnapshotItem {
    pub item_id: ItemId,
    pub sku: Option<String>,
    pub item_name: Option<String>,
    pub selling_price_minor: Option<i64>,
    pub stock_qty_scaled: i64,
    pub is_active: bool,
}

/// Server snapshot item carrying per-attribute LWW watermarks (`ADR-0135`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LwwCatalogSnapshotItem {
    pub item: CatalogCacheSnapshotItem,
    pub sku_wm: LwwWatermark,
    pub item_name_wm: LwwWatermark,
    pub price_wm: LwwWatermark,
    pub is_active_wm: LwwWatermark,
}

/// Materialized local catalog & stock row persisted in SQLCipher `catalog_projection_cache`.
/// Strictly omits `cost_price_minor`, `margin_minor`, and `payout_minor` (`SAD §8.2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalCatalogCacheRow {
    pub item_id: ItemId,
    pub sku: Option<String>,
    pub item_name: Option<String>,
    pub selling_price_minor: Option<i64>,
    pub stock_qty_scaled: i64,
    pub oversell_flag: bool,
    pub is_active: bool,
}

/// Summary returned by [`GuardedDb::rebuild_projection_cache`] and LWW variants.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RebuildCacheReport {
    pub snapshot_items_loaded: usize,
    pub local_events_applied: usize,
    pub peer_events_applied: usize,
    pub excluded_events_count: usize,
}

/// Verified epoch checkpoint snapshot + catalog metadata used as base for `rebuild_projection_cache_from_epoch`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogCacheEpochCheckpoint {
    pub tenant_id: [u8; UUID_LEN],
    pub projector_name: String,
    pub epoch_seq: u64,
    pub frontier_us: i64,
    pub offline_window_us: i64,
    pub last_server_seq: i64,
    pub snapshot_hash: [u8; HASH_LEN],
    pub metadata: Vec<CatalogCacheSnapshotItem>,
    pub checkpoint_items: Vec<EpochCheckpointItem>,
    pub checkpoint_sales: Vec<EpochCheckpointSale>,
}

/// Epoch checkpoint carrying cashier-safe V2 LWW catalog entries without any HPP/cost entries (`ADR-0135`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LwwCatalogEpochCheckpoint {
    pub base: CatalogCacheEpochCheckpoint,
    pub catalog_lww: Vec<EpochCheckpointCatalogEntry>,
}

/// Admitted ledger event in the server tail (`seq > checkpoint.last_server_seq`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerTailEvent {
    pub seq: i64,
    pub event_id: EventId,
    pub payload: Vec<u8>,
}

/// Admitted ledger event in the server tail carrying `occurred_at_us` for `StrictLww` folding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LwwServerTailEvent {
    pub seq: i64,
    pub event_id: EventId,
    pub occurred_at_us: i64,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct LwwCacheItemState {
    row: LocalCatalogCacheRow,
    sku_wm: LwwWatermark,
    item_name_wm: LwwWatermark,
    price_wm: LwwWatermark,
    is_active_wm: LwwWatermark,
}

impl LwwCacheItemState {
    fn empty(item_id: ItemId) -> Self {
        Self {
            row: LocalCatalogCacheRow {
                item_id,
                sku: None,
                item_name: None,
                selling_price_minor: None,
                stock_qty_scaled: 0,
                oversell_flag: false,
                is_active: true,
            },
            sku_wm: LwwWatermark::default(),
            item_name_wm: LwwWatermark::default(),
            price_wm: LwwWatermark::default(),
            is_active_wm: LwwWatermark::default(),
        }
    }

    fn from_snapshot(snap: &LwwCatalogSnapshotItem) -> Self {
        Self {
            row: LocalCatalogCacheRow {
                item_id: snap.item.item_id,
                sku: snap.item.sku.clone(),
                item_name: snap.item.item_name.clone(),
                selling_price_minor: snap.item.selling_price_minor,
                stock_qty_scaled: snap.item.stock_qty_scaled,
                oversell_flag: snap.item.stock_qty_scaled < 0,
                is_active: snap.item.is_active,
            },
            sku_wm: snap.sku_wm,
            item_name_wm: snap.item_name_wm,
            price_wm: snap.price_wm,
            is_active_wm: snap.is_active_wm,
        }
    }
}

const ORIGIN_LOCAL: i64 = 0;
const ORIGIN_PEER: i64 = 1;

const SQL_MERGED_FOLD_EVENTS: &str = "
    SELECT 0, le.event_id, le.cbor, le.created_at, so.status, 0
    FROM local_events le
    LEFT JOIN sync_outbox so ON so.event_id = le.event_id
    UNION ALL
    SELECT 1, pe.event_id, pe.envelope_cbor, pe.occurred_at, NULL, pe.clock_warning
    FROM peer_replicated_events pe
    ORDER BY 4 ASC, 2 ASC
";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EventOrigin {
    Local(OutboxStatus),
    Peer,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EventApplyOutcome {
    Applied,
    AlreadyApplied,
    Excluded,
}

struct FoldState {
    items: BTreeMap<ItemId, LwwCacheItemState>,
    known_sales: BTreeMap<EventId, DecodedSale>,
    reversed_sales: BTreeSet<EventId>,
    server_reversed_sales: BTreeSet<EventId>,
    seen_event_ids: BTreeSet<EventId>,
    applied_event_ids: BTreeSet<EventId>,
}

impl FoldState {
    fn new() -> Self {
        Self {
            items: BTreeMap::new(),
            known_sales: BTreeMap::new(),
            reversed_sales: BTreeSet::new(),
            server_reversed_sales: BTreeSet::new(),
            seen_event_ids: BTreeSet::new(),
            applied_event_ids: BTreeSet::new(),
        }
    }
}

pub(crate) fn extract_envelope_payload_and_occurred_at(
    raw_cbor: &[u8],
) -> Result<(Vec<u8>, i64), DomainError> {
    let root = decode_deterministic(raw_cbor).map_err(|_| DomainError::DatabaseCorrupt)?;
    let CborValue::Map(entries) = root else {
        return Err(DomainError::DatabaseCorrupt);
    };
    let mut payload_opt: Option<Vec<u8>> = None;
    let mut occurred_opt: Option<i64> = None;
    for (k, v) in entries {
        if k == KEY_PAYLOAD {
            if let CborValue::Bytes(raw) = v {
                payload_opt = Some(raw.to_vec());
            }
        } else if k == KEY_OCCURRED_AT {
            if let CborValue::Uint(ts) = v {
                occurred_opt = Some(i64::try_from(ts).map_err(|_| DomainError::DatabaseCorrupt)?);
            }
        }
    }
    match (payload_opt, occurred_opt) {
        (Some(payload), Some(ts)) if ts >= 0 => Ok((payload, ts)),
        _ => Err(DomainError::DatabaseCorrupt),
    }
}

fn should_fold_status(status: OutboxStatus) -> bool {
    matches!(
        status,
        OutboxStatus::Acked | OutboxStatus::Pending | OutboxStatus::Sent
    )
}

fn apply_sale_to_state(
    state: &mut FoldState,
    event_id: EventId,
    payload: &[u8],
) -> Result<(), DomainError> {
    let sale = parse_sale_payload(payload)?;
    for line in &sale.items {
        let delta = i64::try_from(line.qty_scaled).map_err(|_| DomainError::InvalidPosPayload)?;
        let entry = state
            .items
            .entry(line.item_id)
            .or_insert_with(|| LwwCacheItemState::empty(line.item_id));
        entry.row.stock_qty_scaled = entry
            .row
            .stock_qty_scaled
            .checked_sub(delta)
            .ok_or(DomainError::InvalidPosPayload)?;
        entry.row.oversell_flag = entry.row.stock_qty_scaled < 0;
    }
    state.known_sales.insert(event_id, sale);
    Ok(())
}

fn apply_reversal_to_state(
    state: &mut FoldState,
    payload: &[u8],
    allow_already_reversed_from_server: bool,
    allow_orphan_peer: bool,
) -> Result<EventApplyOutcome, DomainError> {
    let reversal = parse_sale_reversal_payload(payload)?;
    if allow_already_reversed_from_server
        && state.server_reversed_sales.contains(&reversal.reversal_of)
    {
        return Ok(EventApplyOutcome::AlreadyApplied);
    }
    if state.reversed_sales.contains(&reversal.reversal_of) {
        if allow_orphan_peer {
            return Ok(EventApplyOutcome::Excluded);
        }
        return Err(DomainError::InvalidPosPayload);
    }
    let Some(parent_sale) = state.known_sales.remove(&reversal.reversal_of) else {
        if allow_orphan_peer {
            return Ok(EventApplyOutcome::Excluded);
        }
        return Err(DomainError::InvalidPosPayload);
    };
    verify_reversal_matches_parent_sale(&parent_sale, &reversal)?;
    for line in &parent_sale.items {
        let delta = i64::try_from(line.qty_scaled).map_err(|_| DomainError::InvalidPosPayload)?;
        let entry = state
            .items
            .entry(line.item_id)
            .or_insert_with(|| LwwCacheItemState::empty(line.item_id));
        entry.row.stock_qty_scaled = entry
            .row
            .stock_qty_scaled
            .checked_add(delta)
            .ok_or(DomainError::InvalidPosPayload)?;
        entry.row.oversell_flag = entry.row.stock_qty_scaled < 0;
    }
    state.reversed_sales.insert(reversal.reversal_of);
    Ok(EventApplyOutcome::Applied)
}

fn apply_catalog_lww_to_state(
    state: &mut FoldState,
    event_id: EventId,
    occurred_at_us: i64,
    payload: &[u8],
) -> Result<(), DomainError> {
    let patch = parse_any_catalog_lww_payload(payload)?;
    let entry = state
        .items
        .entry(patch.item_id)
        .or_insert_with(|| LwwCacheItemState::empty(patch.item_id));
    if let Some(sku) = patch.sku {
        if is_newer_lww(occurred_at_us, &event_id, &entry.sku_wm) {
            entry.row.sku = Some(sku);
            entry.sku_wm = LwwWatermark {
                hlc_us: occurred_at_us,
                event_id,
            };
        }
    }
    if let Some(item_name) = patch.item_name {
        if is_newer_lww(occurred_at_us, &event_id, &entry.item_name_wm) {
            entry.row.item_name = Some(item_name);
            entry.item_name_wm = LwwWatermark {
                hlc_us: occurred_at_us,
                event_id,
            };
        }
    }
    if let Some(selling_price_minor) = patch.selling_price_minor {
        if is_newer_lww(occurred_at_us, &event_id, &entry.price_wm) {
            entry.row.selling_price_minor = Some(selling_price_minor);
            entry.price_wm = LwwWatermark {
                hlc_us: occurred_at_us,
                event_id,
            };
        }
    }
    if let Some(is_active) = patch.is_active {
        if is_newer_lww(occurred_at_us, &event_id, &entry.is_active_wm) {
            entry.row.is_active = is_active;
            entry.is_active_wm = LwwWatermark {
                hlc_us: occurred_at_us,
                event_id,
            };
        }
    }
    Ok(())
}

fn apply_event_payload_to_state(
    state: &mut FoldState,
    event_id: EventId,
    occurred_at_opt: Option<i64>,
    payload: &[u8],
    allow_already_reversed_from_server: bool,
    allow_orphan_peer: bool,
) -> Result<EventApplyOutcome, DomainError> {
    let (_, view) = decode_payload(payload).map_err(|_| DomainError::DatabaseCorrupt)?;
    match view.event_type {
        EVENT_TYPE_SALE => {
            apply_sale_to_state(state, event_id, payload)?;
            Ok(EventApplyOutcome::Applied)
        }
        EVENT_TYPE_SALE_REVERSAL => apply_reversal_to_state(
            state,
            payload,
            allow_already_reversed_from_server,
            allow_orphan_peer,
        ),
        EVENT_TYPE_CATALOG_ITEM_UPSERT | EVENT_TYPE_CATALOG_PRICE_UPDATE => {
            if let Some(occurred_at_us) = occurred_at_opt {
                apply_catalog_lww_to_state(state, event_id, occurred_at_us, payload)?;
            }
            Ok(EventApplyOutcome::Applied)
        }
        _ => Ok(EventApplyOutcome::Applied),
    }
}

fn apply_epoch_base(
    state: &mut FoldState,
    cp: &CatalogCacheEpochCheckpoint,
) -> Result<(i64, usize), DomainError> {
    let seq_u64 = u64::try_from(cp.last_server_seq).map_err(|_| DomainError::DatabaseCorrupt)?;
    let expected_hash = compute_checkpoint_snapshot_hash(
        &EpochSnapshotHeader {
            tenant_id: &cp.tenant_id,
            projector_name: &cp.projector_name,
            epoch_seq: cp.epoch_seq,
            frontier_us: cp.frontier_us,
            offline_window_us: cp.offline_window_us,
            last_server_seq: seq_u64,
        },
        &cp.checkpoint_items,
        &cp.checkpoint_sales,
    )?;
    if expected_hash.as_bytes() != &cp.snapshot_hash {
        return Err(DomainError::DatabaseCorrupt);
    }

    let mut meta_by_id: BTreeMap<ItemId, &CatalogCacheSnapshotItem> = BTreeMap::new();
    for m in &cp.metadata {
        meta_by_id.insert(m.item_id, m);
        state.items.insert(
            m.item_id,
            LwwCacheItemState::from_snapshot(&LwwCatalogSnapshotItem {
                item: m.clone(),
                sku_wm: LwwWatermark::default(),
                item_name_wm: LwwWatermark::default(),
                price_wm: LwwWatermark::default(),
                is_active_wm: LwwWatermark::default(),
            }),
        );
    }
    for cp_item in &cp.checkpoint_items {
        let meta = meta_by_id.get(&cp_item.item_id).copied();
        let entry = state
            .items
            .entry(cp_item.item_id)
            .or_insert_with(|| LwwCacheItemState::empty(cp_item.item_id));
        entry.row.sku = meta.and_then(|m| m.sku.clone());
        entry.row.item_name = meta.and_then(|m| m.item_name.clone());
        entry.row.selling_price_minor = meta.and_then(|m| m.selling_price_minor);
        entry.row.stock_qty_scaled = cp_item.net_stock_scaled;
        entry.row.oversell_flag = cp_item.oversell_flag;
        entry.row.is_active = meta.is_none_or(|m| m.is_active);
    }
    for cp_sale in &cp.checkpoint_sales {
        match (cp_sale.state, cp_sale.sale_payload.as_deref()) {
            (EpochCheckpointSaleState::Active, Some(payload)) => {
                let sale = parse_sale_payload(payload)?;
                state.known_sales.insert(cp_sale.sale_event_id, sale);
            }
            (EpochCheckpointSaleState::Reversed, None) => {
                state.reversed_sales.insert(cp_sale.sale_event_id);
                state.server_reversed_sales.insert(cp_sale.sale_event_id);
            }
            _ => return Err(DomainError::DatabaseCorrupt),
        }
    }
    Ok((cp.last_server_seq, cp.checkpoint_items.len()))
}

fn record_nonzero_event(seen: &mut BTreeSet<EventId>, id: EventId) {
    if id != EventId::from_bytes([0u8; UUID_LEN]) {
        seen.insert(id);
    }
}

fn apply_epoch_catalog_lww(state: &mut FoldState, entries: &[EpochCheckpointCatalogEntry]) {
    let default_wm = LwwWatermark::default();
    for cat in entries {
        let st = state
            .items
            .entry(cat.item_id)
            .or_insert_with(|| LwwCacheItemState::empty(cat.item_id));
        if st.sku_wm == default_wm || is_newer_lww(cat.sku_hlc_us, &cat.sku_event_id, &st.sku_wm) {
            st.row.sku = cat.sku.clone();
            st.sku_wm = LwwWatermark {
                hlc_us: cat.sku_hlc_us,
                event_id: cat.sku_event_id,
            };
        }
        if st.item_name_wm == default_wm
            || is_newer_lww(
                cat.item_name_hlc_us,
                &cat.item_name_event_id,
                &st.item_name_wm,
            )
        {
            st.row.item_name = cat.item_name.clone();
            st.item_name_wm = LwwWatermark {
                hlc_us: cat.item_name_hlc_us,
                event_id: cat.item_name_event_id,
            };
        }
        if st.price_wm == default_wm
            || is_newer_lww(cat.price_hlc_us, &cat.price_event_id, &st.price_wm)
        {
            st.row.selling_price_minor = cat.selling_price_minor;
            st.price_wm = LwwWatermark {
                hlc_us: cat.price_hlc_us,
                event_id: cat.price_event_id,
            };
        }
        if st.is_active_wm == default_wm
            || is_newer_lww(
                cat.is_active_hlc_us,
                &cat.is_active_event_id,
                &st.is_active_wm,
            )
        {
            st.row.is_active = cat.is_active;
            st.is_active_wm = LwwWatermark {
                hlc_us: cat.is_active_hlc_us,
                event_id: cat.is_active_event_id,
            };
        }
        record_nonzero_event(&mut state.seen_event_ids, cat.sku_event_id);
        record_nonzero_event(&mut state.seen_event_ids, cat.item_name_event_id);
        record_nonzero_event(&mut state.seen_event_ids, cat.price_event_id);
        record_nonzero_event(&mut state.seen_event_ids, cat.is_active_event_id);
    }
}

struct DecodedMergedRow {
    origin: EventOrigin,
    event_id: EventId,
    cbor: Vec<u8>,
    row_occurred_at_us: i64,
    clock_warning: bool,
}

fn decode_merged_row(row: &rusqlite::Row<'_>) -> Result<DecodedMergedRow, DomainError> {
    let origin_raw: i64 = row.get(0).map_err(map_statement_error)?;
    let id_bytes: Vec<u8> = row.get(1).map_err(map_statement_error)?;
    let cbor: Vec<u8> = row.get(2).map_err(map_statement_error)?;
    let row_occurred_at_us: i64 = row.get(3).map_err(map_statement_error)?;
    let status_opt: Option<i64> = row.get(4).map_err(map_statement_error)?;
    let clock_warning_raw: i64 = row.get(5).map_err(map_statement_error)?;

    let raw_id = <[u8; UUID_LEN]>::try_from(id_bytes.as_slice())
        .map_err(|_| DomainError::DatabaseCorrupt)?;
    let event_id = EventId::from_bytes(raw_id);
    let origin = match origin_raw {
        ORIGIN_LOCAL => {
            let raw_status = status_opt.ok_or(DomainError::DatabaseCorrupt)?;
            EventOrigin::Local(OutboxStatus::from_i64(raw_status)?)
        }
        ORIGIN_PEER => EventOrigin::Peer,
        _ => return Err(DomainError::DatabaseCorrupt),
    };
    Ok(DecodedMergedRow {
        origin,
        event_id,
        cbor,
        row_occurred_at_us,
        clock_warning: clock_warning_raw != 0,
    })
}

fn should_exclude_before_fold(
    row: &DecodedMergedRow,
    quarantined_unreleased_ids: &BTreeSet<EventId>,
) -> bool {
    if quarantined_unreleased_ids.contains(&row.event_id) {
        return true;
    }
    match row.origin {
        EventOrigin::Local(status) => !should_fold_status(status),
        EventOrigin::Peer => row.clock_warning,
    }
}

fn already_covered_by_fold_or_epoch(
    state: &FoldState,
    event_id: &EventId,
    skip_known_sales_and_seen: bool,
) -> bool {
    if state.applied_event_ids.contains(event_id) {
        return true;
    }
    skip_known_sales_and_seen
        && (state.seen_event_ids.contains(event_id)
            || state.known_sales.contains_key(event_id)
            || state.reversed_sales.contains(event_id))
}

fn record_applied_origin(report: &mut RebuildCacheReport, origin: EventOrigin) {
    match origin {
        EventOrigin::Local(_) => {
            report.local_events_applied = report.local_events_applied.saturating_add(1);
        }
        EventOrigin::Peer => {
            report.peer_events_applied = report.peer_events_applied.saturating_add(1);
        }
    }
}

fn apply_merged_row(
    state: &mut FoldState,
    report: &mut RebuildCacheReport,
    row: &DecodedMergedRow,
    skip_known_sales_and_seen: bool,
) -> Result<(), DomainError> {
    let (payload, occurred_at_us) = extract_envelope_payload_and_occurred_at(&row.cbor)?;
    if row.row_occurred_at_us != occurred_at_us {
        return Err(DomainError::DatabaseCorrupt);
    }
    let (allow_dup_rev_from_server, allow_orphan_peer) = match row.origin {
        EventOrigin::Local(status) => (
            skip_known_sales_and_seen && status == OutboxStatus::Acked,
            false,
        ),
        EventOrigin::Peer => (skip_known_sales_and_seen, true),
    };
    match apply_event_payload_to_state(
        state,
        row.event_id,
        Some(occurred_at_us),
        &payload,
        allow_dup_rev_from_server,
        allow_orphan_peer,
    )? {
        EventApplyOutcome::Applied => {
            state.applied_event_ids.insert(row.event_id);
            record_applied_origin(report, row.origin);
        }
        EventApplyOutcome::AlreadyApplied => {
            state.applied_event_ids.insert(row.event_id);
        }
        EventApplyOutcome::Excluded => {
            report.excluded_events_count = report.excluded_events_count.saturating_add(1);
        }
    }
    Ok(())
}

fn fold_merged_events(
    tx: &Transaction<'_>,
    state: &mut FoldState,
    quarantined_unreleased_ids: &BTreeSet<EventId>,
    snapshot_items_loaded: usize,
    skip_known_sales_and_seen: bool,
) -> Result<RebuildCacheReport, DomainError> {
    let mut stmt = tx
        .prepare(SQL_MERGED_FOLD_EVENTS)
        .map_err(map_statement_error)?;
    let mut rows = stmt.query([]).map_err(map_statement_error)?;
    let mut report = RebuildCacheReport {
        snapshot_items_loaded,
        local_events_applied: 0,
        peer_events_applied: 0,
        excluded_events_count: 0,
    };
    while let Some(row) = rows.next().map_err(map_statement_error)? {
        let decoded = decode_merged_row(row)?;
        if should_exclude_before_fold(&decoded, quarantined_unreleased_ids) {
            report.excluded_events_count = report.excluded_events_count.saturating_add(1);
            continue;
        }
        if already_covered_by_fold_or_epoch(state, &decoded.event_id, skip_known_sales_and_seen) {
            continue;
        }
        apply_merged_row(state, &mut report, &decoded, skip_known_sales_and_seen)?;
    }
    Ok(report)
}

fn write_projection_cache_rows(tx: &Transaction<'_>, state: &FoldState) -> Result<(), DomainError> {
    tx.execute("DELETE FROM catalog_projection_cache", [])
        .map_err(map_statement_error)?;
    for item in state.items.values() {
        let row = &item.row;
        tx.execute(
            "INSERT INTO catalog_projection_cache ( \
                item_id, sku, item_name, selling_price_minor, stock_qty_scaled, oversell_flag, is_active \
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                row.item_id.as_bytes().as_slice(),
                row.sku.as_deref(),
                row.item_name.as_deref(),
                row.selling_price_minor,
                row.stock_qty_scaled,
                i64::from(row.oversell_flag),
                i64::from(row.is_active),
            ],
        )
        .map_err(map_statement_error)?;
    }
    Ok(())
}

/// Builds the cashier-safe snapshot in `item_id` order (`BTreeMap` iteration).
fn catalog_snapshot_of(state: &FoldState) -> CatalogSnapshot {
    let items = state
        .items
        .values()
        .map(|LwwCacheItemState { row, .. }| CatalogItem {
            item_id: *row.item_id.as_bytes(),
            sku: row.sku.clone(),
            item_name: row.item_name.clone(),
            selling_price_minor: row.selling_price_minor,
            stock_qty_scaled: row.stock_qty_scaled,
            oversell_flag: row.oversell_flag,
            is_active: row.is_active,
        })
        .collect();
    CatalogSnapshot { items }
}

fn fold_local_events_and_write_cache(
    tx: &Transaction<'_>,
    state: &mut FoldState,
    quarantined_unreleased_ids: &BTreeSet<EventId>,
    snapshot_items_loaded: usize,
    skip_known_sales_and_seen: bool,
) -> Result<RebuildCacheReport, DomainError> {
    let report = fold_merged_events(
        tx,
        state,
        quarantined_unreleased_ids,
        snapshot_items_loaded,
        skip_known_sales_and_seen,
    )?;
    write_projection_cache_rows(tx, state)?;
    write_catalog_snapshot(tx, &catalog_snapshot_of(state))?;
    Ok(report)
}

pub(crate) fn rebuild_catalog_projection_cache(
    db: &LocalDb,
    device_id: &DeviceId,
    snapshot: &[CatalogCacheSnapshotItem],
    quarantined_unreleased_ids: &BTreeSet<EventId>,
) -> Result<RebuildCacheReport, DomainError> {
    let wrapped: Vec<LwwCatalogSnapshotItem> = snapshot
        .iter()
        .cloned()
        .map(|item| LwwCatalogSnapshotItem {
            item,
            sku_wm: LwwWatermark::default(),
            item_name_wm: LwwWatermark::default(),
            price_wm: LwwWatermark::default(),
            is_active_wm: LwwWatermark::default(),
        })
        .collect();
    rebuild_catalog_projection_cache_with_lww(db, device_id, &wrapped, quarantined_unreleased_ids)
}

pub(crate) fn rebuild_catalog_projection_cache_with_lww(
    db: &LocalDb,
    device_id: &DeviceId,
    snapshot: &[LwwCatalogSnapshotItem],
    quarantined_unreleased_ids: &BTreeSet<EventId>,
) -> Result<RebuildCacheReport, DomainError> {
    let tx = Transaction::new_unchecked(&db.conn, TransactionBehavior::Immediate)
        .map_err(map_statement_error)?;
    verify_tx_device_id(&tx, device_id)?;

    let mut state = FoldState::new();
    for snap in snapshot {
        state
            .items
            .insert(snap.item.item_id, LwwCacheItemState::from_snapshot(snap));
    }
    let report = fold_local_events_and_write_cache(
        &tx,
        &mut state,
        quarantined_unreleased_ids,
        snapshot.len(),
        false,
    )?;
    tx.commit().map_err(map_statement_error)?;
    Ok(report)
}

pub(crate) fn rebuild_catalog_projection_cache_from_epoch(
    db: &LocalDb,
    device_id: &DeviceId,
    checkpoint: Option<&CatalogCacheEpochCheckpoint>,
    server_tail: &[ServerTailEvent],
    quarantined_unreleased_ids: &BTreeSet<EventId>,
) -> Result<RebuildCacheReport, DomainError> {
    let tx = Transaction::new_unchecked(&db.conn, TransactionBehavior::Immediate)
        .map_err(map_statement_error)?;
    verify_tx_device_id(&tx, device_id)?;

    let mut state = FoldState::new();
    let (base_seq, snapshot_items_loaded) = match checkpoint {
        Some(cp) => apply_epoch_base(&mut state, cp)?,
        None => (0, 0),
    };
    let mut prev_tail_seq = base_seq;
    for ev in server_tail {
        if ev.seq <= prev_tail_seq {
            return Err(DomainError::DatabaseCorrupt);
        }
        prev_tail_seq = ev.seq;
        state.seen_event_ids.insert(ev.event_id);
        let _ =
            apply_event_payload_to_state(&mut state, ev.event_id, None, &ev.payload, false, false)?;
    }
    state.server_reversed_sales = state.reversed_sales.clone();

    let report = fold_local_events_and_write_cache(
        &tx,
        &mut state,
        quarantined_unreleased_ids,
        snapshot_items_loaded,
        true,
    )?;
    tx.commit().map_err(map_statement_error)?;
    Ok(report)
}

pub(crate) fn rebuild_catalog_projection_cache_from_epoch_lww(
    db: &LocalDb,
    device_id: &DeviceId,
    checkpoint: Option<&LwwCatalogEpochCheckpoint>,
    server_tail: &[LwwServerTailEvent],
    quarantined_unreleased_ids: &BTreeSet<EventId>,
) -> Result<RebuildCacheReport, DomainError> {
    let tx = Transaction::new_unchecked(&db.conn, TransactionBehavior::Immediate)
        .map_err(map_statement_error)?;
    verify_tx_device_id(&tx, device_id)?;

    let mut state = FoldState::new();
    let (base_seq, mut snapshot_items_loaded) = match checkpoint {
        Some(cp) => {
            let (seq, items_cnt) = apply_epoch_base(&mut state, &cp.base)?;
            apply_epoch_catalog_lww(&mut state, &cp.catalog_lww);
            (seq, items_cnt.max(state.items.len()))
        }
        None => (0, 0),
    };
    if snapshot_items_loaded == 0 && !state.items.is_empty() {
        snapshot_items_loaded = state.items.len();
    }

    let mut prev_tail_seq = base_seq;
    for ev in server_tail {
        if ev.seq <= prev_tail_seq || ev.occurred_at_us < 0 {
            return Err(DomainError::DatabaseCorrupt);
        }
        prev_tail_seq = ev.seq;
        state.seen_event_ids.insert(ev.event_id);
        let _ = apply_event_payload_to_state(
            &mut state,
            ev.event_id,
            Some(ev.occurred_at_us),
            &ev.payload,
            false,
            false,
        )?;
    }
    state.server_reversed_sales = state.reversed_sales.clone();

    let report = fold_local_events_and_write_cache(
        &tx,
        &mut state,
        quarantined_unreleased_ids,
        snapshot_items_loaded,
        true,
    )?;
    tx.commit().map_err(map_statement_error)?;
    Ok(report)
}

pub(crate) fn read_catalog_cache_item(
    db: &LocalDb,
    item_id: &ItemId,
) -> Result<Option<LocalCatalogCacheRow>, DomainError> {
    type RawRow = (
        Vec<u8>,
        Option<String>,
        Option<String>,
        Option<i64>,
        i64,
        i64,
        i64,
    );
    let row: Option<RawRow> = db
        .conn
        .query_row(
            "SELECT item_id, sku, item_name, selling_price_minor, stock_qty_scaled, oversell_flag, is_active \
             FROM catalog_projection_cache WHERE item_id = ?1",
            params![item_id.as_bytes().as_slice()],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                ))
            },
        )
        .optional()
        .map_err(map_statement_error)?;

    match row {
        None => Ok(None),
        Some((raw_id, sku, item_name, price, stock, oversell, active)) => {
            let id_arr = <[u8; UUID_LEN]>::try_from(raw_id.as_slice())
                .map_err(|_| DomainError::DatabaseCorrupt)?;
            Ok(Some(LocalCatalogCacheRow {
                item_id: ItemId::from_bytes(id_arr),
                sku,
                item_name,
                selling_price_minor: price,
                stock_qty_scaled: stock,
                oversell_flag: oversell != 0,
                is_active: active != 0,
            }))
        }
    }
}

pub(crate) fn list_active_complete_catalog_cache(
    db: &LocalDb,
) -> Result<Vec<LocalCatalogCacheRow>, DomainError> {
    let mut stmt = db
        .conn
        .prepare(
            "SELECT item_id, sku, item_name, selling_price_minor, stock_qty_scaled, oversell_flag, is_active \
             FROM catalog_projection_cache \
             WHERE sku IS NOT NULL \
               AND item_name IS NOT NULL \
               AND selling_price_minor IS NOT NULL \
               AND is_active = 1 \
             ORDER BY item_id ASC",
        )
        .map_err(map_statement_error)?;
    let rows = stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, Option<String>>(1)?,
                r.get::<_, Option<String>>(2)?,
                r.get::<_, Option<i64>>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, i64>(5)?,
                r.get::<_, i64>(6)?,
            ))
        })
        .map_err(map_statement_error)?;

    let mut out = Vec::new();
    for item in rows {
        let (raw_id, sku, item_name, price, stock, oversell, active) =
            item.map_err(map_statement_error)?;
        let id_arr = <[u8; UUID_LEN]>::try_from(raw_id.as_slice())
            .map_err(|_| DomainError::DatabaseCorrupt)?;
        out.push(LocalCatalogCacheRow {
            item_id: ItemId::from_bytes(id_arr),
            sku,
            item_name,
            selling_price_minor: price,
            stock_qty_scaled: stock,
            oversell_flag: oversell != 0,
            is_active: active != 0,
        });
    }
    Ok(out)
}
