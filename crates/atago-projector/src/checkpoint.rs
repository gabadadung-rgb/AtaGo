//! Sealed epoch checkpoint fold, verification, and tail composition (ADR-0134 Fase 9D-2).

use std::collections::{BTreeMap, BTreeSet};

use atago_core::catalog_lww::{EVENT_TYPE_CATALOG_ITEM_UPSERT, EVENT_TYPE_CATALOG_PRICE_UPDATE};
use atago_core::checkpoint_12b1a::{
    compute_checkpoint_snapshot_hash_v3, EpochCheckpointMasterRow, EpochCheckpointStockBalance,
    EpochCheckpointStockCostBalance, EpochCheckpointV3State,
};
use atago_core::constants::{DIRECTION_CREDIT, DIRECTION_DEBIT, UUID_LEN};
use atago_core::epoch_checkpoint::{
    compute_checkpoint_snapshot_hash, compute_checkpoint_snapshot_hash_v2,
    EpochCheckpointCatalogEntry, EpochCheckpointCostEntry, EpochCheckpointItem,
    EpochCheckpointJournalEvent, EpochCheckpointJournalRow, EpochCheckpointSale,
    EpochCheckpointSaleState, EpochSnapshotHeader,
};
use atago_core::ids::{EventId, Hash32, ItemId};
use atago_core::journal_rows::{extract_journal_rows, JournalRow, JournalSide};
use atago_core::payload_shape::decode_payload;
use atago_core::pos_m1::{
    parse_sale_payload, DecodedSale, EVENT_TYPE_SALE, EVENT_TYPE_SALE_REVERSAL,
};
use atago_core::quick_sku_create::EVENT_TYPE_QUICK_SKU_CREATE;
use atago_core::reversal_check::{extract_reversal_parent, verify_general_reversal_journal};

use crate::error::ProjectorError;
use crate::lww_projector::CatalogCostReducer;
use crate::pncounter::{
    verify_ledger_entries_match, CatalogStockReducer, StockPnCounter, PROJECTOR_NAME_POS_M1,
};

/// Bounds returned by `atago.read_frontier_bounds(tenant_id)`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FrontierBounds {
    pub min_pending_occurred_at_us: Option<i64>,
    pub min_releasable_quarantine_occurred_at_us: Option<i64>,
    pub max_ledger_seq: i64,
}

/// Verified sealed epoch checkpoint loaded from or ready to be sealed into PostgreSQL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedEpochCheckpoint {
    pub tenant_id: [u8; UUID_LEN],
    pub projector_name: String,
    pub epoch_seq: u64,
    pub frontier_us: i64,
    pub offline_window_us: i64,
    pub last_server_seq: i64,
    pub snapshot_hash: Hash32,
    pub sealed_at_us: i64,
    pub items: Vec<EpochCheckpointItem>,
    pub sales: Vec<EpochCheckpointSale>,
}

/// Ledger event record for pure checkpoint construction or `checkpoint + tail` reduction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpochFoldEvent {
    pub seq: i64,
    pub event_id: EventId,
    pub payload: Vec<u8>,
    pub ledger_entries: Vec<JournalRow>,
}

/// Rebuilds a [`CatalogStockReducer`] strictly from an optional verified checkpoint plus sorted
/// tail events (`seq > last_server_seq`).
pub fn fold_from_epoch_and_tail(
    checkpoint: Option<&SealedEpochCheckpoint>,
    tail: &[EpochFoldEvent],
) -> Result<CatalogStockReducer, ProjectorError> {
    let mut base_seq: i64 = 0;
    let mut reducer = match checkpoint {
        None => CatalogStockReducer::new(),
        Some(cp) => {
            verify_checkpoint_snapshot(cp)?;
            base_seq = cp.last_server_seq;
            reducer_from_verified_checkpoint(cp)?
        }
    };

    let mut last_seq = base_seq;
    for ev in tail {
        if ev.seq <= last_seq {
            return Err(ProjectorError::CheckpointIntegrityViolation {
                detail: format!(
                    "urutan seq tail tidak naik monotonik terhadap dasar {last_seq}: {}",
                    ev.seq
                ),
            });
        }
        reducer.apply_event(ev.event_id, &ev.payload, &ev.ledger_entries)?;
        last_seq = ev.seq;
    }

    Ok(reducer)
}

/// Verifies checkpoint metadata and canonical BLAKE3 `snapshot_hash`.
pub fn verify_checkpoint_snapshot(cp: &SealedEpochCheckpoint) -> Result<(), ProjectorError> {
    if cp.epoch_seq == 0 || cp.frontier_us < 0 || cp.offline_window_us < 0 || cp.last_server_seq < 0
    {
        return Err(ProjectorError::CheckpointIntegrityViolation {
            detail: "koordinat checkpoint negatif atau epoch_seq nol".to_owned(),
        });
    }
    let last_seq_u64 =
        u64::try_from(cp.last_server_seq).map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    let expected_hash = compute_checkpoint_snapshot_hash(
        &EpochSnapshotHeader {
            tenant_id: &cp.tenant_id,
            projector_name: &cp.projector_name,
            epoch_seq: cp.epoch_seq,
            frontier_us: cp.frontier_us,
            offline_window_us: cp.offline_window_us,
            last_server_seq: last_seq_u64,
        },
        &cp.items,
        &cp.sales,
    )
    .map_err(|_| ProjectorError::CheckpointIntegrityViolation {
        detail: "format item/sale checkpoint tidak valid untuk hash kanonik".to_owned(),
    })?;

    if expected_hash != cp.snapshot_hash {
        return Err(ProjectorError::CheckpointIntegrityViolation {
            detail: "snapshot_hash checkpoint tidak cocok dengan isi item/sale".to_owned(),
        });
    }

    for item in &cp.items {
        let counter = StockPnCounter {
            positive_scaled: item.positive_scaled,
            negative_scaled: item.negative_scaled,
        };
        let net_i128 = counter.net_scaled()?;
        let net_i64 = i64::try_from(net_i128).map_err(|_| ProjectorError::NumericOverflow)?;
        if net_i64 != item.net_stock_scaled || counter.oversell_flag() != item.oversell_flag {
            return Err(ProjectorError::CheckpointIntegrityViolation {
                detail: "inkonsistensi net_stock_scaled/oversell_flag terhadap P/N counter"
                    .to_owned(),
            });
        }
    }

    Ok(())
}

fn reducer_from_verified_checkpoint(
    cp: &SealedEpochCheckpoint,
) -> Result<CatalogStockReducer, ProjectorError> {
    let mut counters = BTreeMap::new();
    for item in &cp.items {
        counters.insert(
            item.item_id,
            StockPnCounter {
                positive_scaled: item.positive_scaled,
                negative_scaled: item.negative_scaled,
            },
        );
    }

    let mut active_sales: BTreeMap<EventId, DecodedSale> = BTreeMap::new();
    let mut reversed_sales: BTreeSet<EventId> = BTreeSet::new();
    for sale in &cp.sales {
        match (sale.state, sale.sale_payload.as_deref()) {
            (EpochCheckpointSaleState::Active, Some(raw_payload)) => {
                let decoded = parse_sale_payload(raw_payload)
                    .map_err(|_| ProjectorError::MalformedEventPayload)?;
                active_sales.insert(sale.sale_event_id, decoded);
            }
            (EpochCheckpointSaleState::Reversed, None) => {
                reversed_sales.insert(sale.sale_event_id);
            }
            _ => {
                return Err(ProjectorError::CheckpointIntegrityViolation {
                    detail: "status sale checkpoint tidak konsisten dengan keberadaan sale_payload"
                        .to_owned(),
                });
            }
        }
    }

    CatalogStockReducer::from_epoch_state(counters, active_sales, reversed_sales)
}

/// Parameters for sealing a new [`SealedEpochCheckpoint`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SealCheckpointParams {
    pub tenant_id: [u8; UUID_LEN],
    pub epoch_seq: u64,
    pub frontier_us: i64,
    pub offline_window_us: i64,
    pub target_last_server_seq: i64,
    pub sealed_at_us: i64,
}

/// Incrementally seals a new [`SealedEpochCheckpoint`] starting from `prev_checkpoint` (if any)
/// plus the delta ledger events covering `(prev.last_server_seq + 1)..=target_last_server_seq`.
pub fn build_sealed_checkpoint_incremental(
    params: &SealCheckpointParams,
    prev_checkpoint: Option<&SealedEpochCheckpoint>,
    delta_events: &[EpochFoldEvent],
) -> Result<SealedEpochCheckpoint, ProjectorError> {
    let tenant_id = params.tenant_id;
    let epoch_seq = params.epoch_seq;
    let frontier_us = params.frontier_us;
    let offline_window_us = params.offline_window_us;
    let target_last_server_seq = params.target_last_server_seq;
    let sealed_at_us = params.sealed_at_us;
    let prev_seq = prev_checkpoint.map_or(0, |cp| cp.last_server_seq);
    if target_last_server_seq < prev_seq || frontier_us < 0 || offline_window_us < 0 {
        return Err(ProjectorError::CheckpointIntegrityViolation {
            detail: "parameter penyegelan epoch tidak valid".to_owned(),
        });
    }

    let mut reducer = fold_from_epoch_and_tail(prev_checkpoint, &[])?;
    let mut active_payloads: BTreeMap<EventId, Vec<u8>> = BTreeMap::new();
    if let Some(cp) = prev_checkpoint {
        for sale in &cp.sales {
            if sale.state == EpochCheckpointSaleState::Active {
                if let Some(raw) = sale.sale_payload.as_ref() {
                    active_payloads.insert(sale.sale_event_id, raw.clone());
                }
            }
        }
    }

    let mut last_seen = prev_seq;
    for ev in delta_events {
        if ev.seq <= last_seen || ev.seq > target_last_server_seq {
            return Err(ProjectorError::CheckpointIntegrityViolation {
                detail: format!(
                    "event delta seq {} berada di luar jendela ({prev_seq}..={target_last_server_seq})",
                    ev.seq
                ),
            });
        }
        let prev_reversed: BTreeSet<EventId> = if let Ok((_, view)) = decode_payload(&ev.payload) {
            if view.event_type == EVENT_TYPE_SALE_REVERSAL {
                reducer.reversed_sales().clone()
            } else {
                BTreeSet::new()
            }
        } else {
            BTreeSet::new()
        };

        reducer.apply_event(ev.event_id, &ev.payload, &ev.ledger_entries)?;
        if let Ok((_, view)) = decode_payload(&ev.payload) {
            if view.event_type == EVENT_TYPE_SALE {
                active_payloads.insert(ev.event_id, ev.payload.clone());
            } else if view.event_type == EVENT_TYPE_SALE_REVERSAL {
                for rev_id in reducer.reversed_sales() {
                    if !prev_reversed.contains(rev_id) {
                        active_payloads.remove(rev_id);
                    }
                }
            }
        }
        last_seen = ev.seq;
    }

    let mut items = Vec::with_capacity(reducer.counters().len());
    for (item_id, counter) in reducer.counters() {
        let net_i128 = counter.net_scaled()?;
        let net_stock_scaled =
            i64::try_from(net_i128).map_err(|_| ProjectorError::NumericOverflow)?;
        items.push(EpochCheckpointItem {
            item_id: *item_id,
            positive_scaled: counter.positive_scaled,
            negative_scaled: counter.negative_scaled,
            net_stock_scaled,
            oversell_flag: counter.oversell_flag(),
        });
    }

    let mut sales = Vec::with_capacity(
        active_payloads
            .len()
            .saturating_add(reducer.reversed_sales().len()),
    );
    for (sale_id, payload) in &active_payloads {
        sales.push(EpochCheckpointSale {
            sale_event_id: *sale_id,
            state: EpochCheckpointSaleState::Active,
            sale_payload: Some(payload.clone()),
        });
    }
    for reversed_id in reducer.reversed_sales() {
        sales.push(EpochCheckpointSale {
            sale_event_id: *reversed_id,
            state: EpochCheckpointSaleState::Reversed,
            sale_payload: None,
        });
    }

    let seq_u64 =
        u64::try_from(target_last_server_seq).map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    let snapshot_hash = compute_checkpoint_snapshot_hash(
        &EpochSnapshotHeader {
            tenant_id: &tenant_id,
            projector_name: PROJECTOR_NAME_POS_M1,
            epoch_seq,
            frontier_us,
            offline_window_us,
            last_server_seq: seq_u64,
        },
        &items,
        &sales,
    )
    .map_err(|_| ProjectorError::CheckpointIntegrityViolation {
        detail: "gagal menghitung snapshot_hash checkpoint".to_owned(),
    })?;

    Ok(SealedEpochCheckpoint {
        tenant_id,
        projector_name: PROJECTOR_NAME_POS_M1.to_owned(),
        epoch_seq,
        frontier_us,
        offline_window_us,
        last_server_seq: target_last_server_seq,
        snapshot_hash,
        sealed_at_us,
        items,
        sales,
    })
}

/// Compares two reducers for exact PN-Counter + sale-set parity across every tracked item.
pub fn reducers_match_bit_identical(a: &CatalogStockReducer, b: &CatalogStockReducer) -> bool {
    a.counters() == b.counters()
        && a.active_sales() == b.active_sales()
        && a.reversed_sales() == b.reversed_sales()
}

/// Ensures `ItemId` map order stays deterministic (helper for callers building `BTreeMap`).
pub fn collect_counters_map(items: &[EpochCheckpointItem]) -> BTreeMap<ItemId, StockPnCounter> {
    let mut out = BTreeMap::new();
    for item in items {
        out.insert(
            item.item_id,
            StockPnCounter {
                positive_scaled: item.positive_scaled,
                negative_scaled: item.negative_scaled,
            },
        );
    }
    out
}

/// Full ledger event record for V2 epoch compaction (`stock` + `LWW` + general non-POS journals).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FullEpochFoldEvent {
    pub seq: i64,
    pub occurred_at_us: i64,
    pub event_id: EventId,
    pub payload: Vec<u8>,
    pub ledger_entries: Vec<JournalRow>,
}

/// Outcome of applying one event into [`FullTenantReducer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FullReductionDisposition {
    Applied,
    AlreadyApplied,
}

/// Pure full-tenant reducer unifying stock PN-Counters, catalog/cost LWW, and general non-POS journals.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct FullTenantReducer {
    pub stock: CatalogStockReducer,
    pub lww: CatalogCostReducer,
    applied_events: BTreeSet<EventId>,
    active_journals: BTreeMap<EventId, Vec<JournalRow>>,
    reversal_journals: BTreeMap<EventId, Vec<JournalRow>>,
    reversed_journals: BTreeSet<EventId>,
}

impl FullTenantReducer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn active_journals(&self) -> &BTreeMap<EventId, Vec<JournalRow>> {
        &self.active_journals
    }

    pub fn reversal_journals(&self) -> &BTreeMap<EventId, Vec<JournalRow>> {
        &self.reversal_journals
    }

    pub fn reversed_journals(&self) -> &BTreeSet<EventId> {
        &self.reversed_journals
    }

    /// Initializes a full reducer directly from a verified [`SealedEpochCheckpointV2`].
    pub fn from_verified_v2(cp: &SealedEpochCheckpointV2) -> Result<Self, ProjectorError> {
        let stock = reducer_from_verified_checkpoint(&cp.base)?;
        let lww = CatalogCostReducer::from_epoch_state(&cp.catalog_entries, &cp.cost_entries)?;
        let mut active_journals = BTreeMap::new();
        let mut reversed_journals = BTreeSet::new();

        for ev in &cp.journal_events {
            match ev.state {
                EpochCheckpointSaleState::Active => {
                    let mut rows = Vec::with_capacity(ev.entries.len());
                    for (idx, r) in ev.entries.iter().enumerate() {
                        let side = match r.direction.as_str() {
                            DIRECTION_DEBIT => JournalSide::Debit,
                            DIRECTION_CREDIT => JournalSide::Credit,
                            _ => {
                                return Err(ProjectorError::CheckpointIntegrityViolation {
                                    detail: "arah jurnal checkpoint V2 tidak valid".to_owned(),
                                })
                            }
                        };
                        let mut synth_id = [0u8; UUID_LEN];
                        let idx_bytes = u64::try_from(idx.saturating_add(1))
                            .map_err(|_| ProjectorError::InvalidDatabaseValue)?
                            .to_be_bytes();
                        if let Some(tail) = synth_id.get_mut(8..16) {
                            tail.copy_from_slice(&idx_bytes);
                        }
                        rows.push(JournalRow {
                            entry_id: synth_id,
                            account_code: r.account_code.clone(),
                            side,
                            amount_minor: r.amount_minor,
                        });
                    }
                    active_journals.insert(ev.event_id, rows);
                }
                EpochCheckpointSaleState::Reversed => {
                    if !ev.entries.is_empty() {
                        return Err(ProjectorError::CheckpointIntegrityViolation {
                            detail: "event REVERSED checkpoint V2 tidak boleh membawa baris jurnal"
                                .to_owned(),
                        });
                    }
                    reversed_journals.insert(ev.event_id);
                }
            }
        }

        Ok(Self {
            stock,
            lww,
            applied_events: BTreeSet::new(),
            active_journals,
            reversal_journals: BTreeMap::new(),
            reversed_journals,
        })
    }

    /// Applies one ledger event deterministically across POS stock, catalog/cost LWW, and general journals.
    pub fn apply_event(
        &mut self,
        occurred_at_us: i64,
        event_id: EventId,
        payload_bytes: &[u8],
        ledger_entries: &[JournalRow],
    ) -> Result<FullReductionDisposition, ProjectorError> {
        if self.applied_events.contains(&event_id) {
            return Ok(FullReductionDisposition::AlreadyApplied);
        }
        let (root, view) =
            decode_payload(payload_bytes).map_err(|_| ProjectorError::MalformedEventPayload)?;

        match view.event_type {
            EVENT_TYPE_SALE | EVENT_TYPE_SALE_REVERSAL => {
                self.stock
                    .apply_event(event_id, payload_bytes, ledger_entries)?;
                self.applied_events.insert(event_id);
                Ok(FullReductionDisposition::Applied)
            }
            EVENT_TYPE_CATALOG_ITEM_UPSERT
            | EVENT_TYPE_CATALOG_PRICE_UPDATE
            | EVENT_TYPE_QUICK_SKU_CREATE => {
                let reversal_of = extract_reversal_parent(&root)
                    .map_err(|_| ProjectorError::MalformedEventPayload)?;
                if reversal_of.is_some() {
                    return Err(ProjectorError::MalformedEventPayload);
                }
                let payload_rows = extract_journal_rows(&root)
                    .map_err(|_| ProjectorError::MalformedEventPayload)?;
                if !payload_rows.is_empty() || !ledger_entries.is_empty() {
                    return Err(ProjectorError::JournalEntriesMismatch);
                }
                self.lww
                    .apply_event(occurred_at_us, event_id, payload_bytes)?;
                self.applied_events.insert(event_id);
                Ok(FullReductionDisposition::Applied)
            }
            _ => {
                let payload_rows = extract_journal_rows(&root)
                    .map_err(|_| ProjectorError::MalformedEventPayload)?;
                verify_ledger_entries_match(&payload_rows, ledger_entries)?;
                let reversal_of = extract_reversal_parent(&root)
                    .map_err(|_| ProjectorError::MalformedEventPayload)?;
                match reversal_of {
                    None => {
                        if !ledger_entries.is_empty() {
                            self.active_journals
                                .insert(event_id, ledger_entries.to_vec());
                        }
                        self.applied_events.insert(event_id);
                        Ok(FullReductionDisposition::Applied)
                    }
                    Some(parent_id) => {
                        if ledger_entries.is_empty() {
                            return Err(ProjectorError::JournalEntriesMismatch);
                        }
                        if parent_id == event_id {
                            return Err(ProjectorError::InvalidReversalTarget);
                        }
                        if self.reversed_journals.contains(&parent_id) {
                            return Err(ProjectorError::DuplicateReversal);
                        }
                        if self.reversal_journals.contains_key(&parent_id) {
                            return Err(ProjectorError::InvalidReversalTarget);
                        }
                        let parent_entries = self
                            .active_journals
                            .get(&parent_id)
                            .ok_or(ProjectorError::InvalidReversalTarget)?;
                        verify_general_reversal_journal(parent_entries, ledger_entries)
                            .map_err(|_| ProjectorError::JournalEntriesMismatch)?;
                        self.active_journals.remove(&parent_id);
                        self.reversed_journals.insert(parent_id);
                        self.reversal_journals
                            .insert(event_id, ledger_entries.to_vec());
                        self.applied_events.insert(event_id);
                        Ok(FullReductionDisposition::Applied)
                    }
                }
            }
        }
    }

    /// Exports non-POS journal state as sorted [`EpochCheckpointJournalEvent`] rows for V2 sealing.
    pub fn to_epoch_journal_events(&self) -> Vec<EpochCheckpointJournalEvent> {
        let mut by_id: BTreeMap<EventId, EpochCheckpointJournalEvent> = BTreeMap::new();
        for (ev_id, rows) in self
            .active_journals
            .iter()
            .chain(self.reversal_journals.iter())
        {
            let entries = rows
                .iter()
                .map(|r| EpochCheckpointJournalRow {
                    account_code: r.account_code.clone(),
                    direction: r.side.label().to_owned(),
                    amount_minor: r.amount_minor,
                })
                .collect();
            by_id.insert(
                *ev_id,
                EpochCheckpointJournalEvent {
                    event_id: *ev_id,
                    state: EpochCheckpointSaleState::Active,
                    entries,
                },
            );
        }
        for rev_id in &self.reversed_journals {
            by_id.insert(
                *rev_id,
                EpochCheckpointJournalEvent {
                    event_id: *rev_id,
                    state: EpochCheckpointSaleState::Reversed,
                    entries: Vec::new(),
                },
            );
        }
        by_id.into_values().collect()
    }
}

/// Verified V2 sealed epoch checkpoint covering stock, catalog LWW, item cost LWW, and general journals.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedEpochCheckpointV2 {
    pub base: SealedEpochCheckpoint,
    pub snapshot_hash_v2: Hash32,
    pub catalog_entries: Vec<EpochCheckpointCatalogEntry>,
    pub cost_entries: Vec<EpochCheckpointCostEntry>,
    pub journal_events: Vec<EpochCheckpointJournalEvent>,
}

/// V3 sealed checkpoint includes the complete Fase 12B-1A master, stock, and MAC state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedEpochCheckpointV3 {
    pub v2: SealedEpochCheckpointV2,
    pub snapshot_hash_v3: Hash32,
    pub master_rows: Vec<EpochCheckpointMasterRow>,
    pub stock_balances: Vec<EpochCheckpointStockBalance>,
    pub stock_cost_balances: Vec<EpochCheckpointStockCostBalance>,
}

/// Verifies a V3 snapshot digest over all V2 and Fase 12B-1A state.
pub fn verify_checkpoint_v3_snapshot(cp: &SealedEpochCheckpointV3) -> Result<(), ProjectorError> {
    verify_checkpoint_v2_snapshot(&cp.v2)?;
    let base = &cp.v2.base;
    let last_seq_u64 =
        u64::try_from(base.last_server_seq).map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    let expected = compute_checkpoint_snapshot_hash_v3(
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
        &cp.v2.catalog_entries,
        &cp.v2.cost_entries,
        &cp.v2.journal_events,
        &EpochCheckpointV3State {
            master_rows: &cp.master_rows,
            stock_balances: &cp.stock_balances,
            stock_cost_balances: &cp.stock_cost_balances,
        },
    )
    .map_err(|_| ProjectorError::CheckpointIntegrityViolation {
        detail: "format checkpoint V3 tidak valid untuk hash kanonik".to_owned(),
    })?;
    if expected != cp.snapshot_hash_v3 {
        return Err(ProjectorError::CheckpointIntegrityViolation {
            detail: "snapshot_hash_v3 tidak cocok dengan isi checkpoint".to_owned(),
        });
    }
    Ok(())
}

/// Verifies base V1 checkpoint integrity plus V2 canonical BLAKE3 digest and margin parity.
pub fn verify_checkpoint_v2_snapshot(cp: &SealedEpochCheckpointV2) -> Result<(), ProjectorError> {
    verify_checkpoint_snapshot(&cp.base)?;
    let _ = CatalogCostReducer::from_epoch_state(&cp.catalog_entries, &cp.cost_entries)?;
    let last_seq_u64 =
        u64::try_from(cp.base.last_server_seq).map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    let expected_v2 = compute_checkpoint_snapshot_hash_v2(
        &EpochSnapshotHeader {
            tenant_id: &cp.base.tenant_id,
            projector_name: &cp.base.projector_name,
            epoch_seq: cp.base.epoch_seq,
            frontier_us: cp.base.frontier_us,
            offline_window_us: cp.base.offline_window_us,
            last_server_seq: last_seq_u64,
        },
        &cp.base.items,
        &cp.base.sales,
        &cp.catalog_entries,
        &cp.cost_entries,
        &cp.journal_events,
    )
    .map_err(|_| ProjectorError::CheckpointIntegrityViolation {
        detail: "format checkpoint V2 tidak valid untuk hash kanonik".to_owned(),
    })?;
    if expected_v2 != cp.snapshot_hash_v2 {
        return Err(ProjectorError::CheckpointIntegrityViolation {
            detail: "snapshot_hash_v2 tidak cocok dengan isi checkpoint V2".to_owned(),
        });
    }
    Ok(())
}

/// Rebuilds a [`FullTenantReducer`] strictly from an optional verified V2 checkpoint plus sorted tail events.
pub fn fold_v2_from_epoch_and_tail(
    checkpoint: Option<&SealedEpochCheckpointV2>,
    tail: &[FullEpochFoldEvent],
) -> Result<FullTenantReducer, ProjectorError> {
    let mut base_seq: i64 = 0;
    let mut reducer = match checkpoint {
        None => FullTenantReducer::new(),
        Some(cp) => {
            verify_checkpoint_v2_snapshot(cp)?;
            base_seq = cp.base.last_server_seq;
            FullTenantReducer::from_verified_v2(cp)?
        }
    };

    let mut last_seq = base_seq;
    for ev in tail {
        if ev.seq <= last_seq {
            return Err(ProjectorError::CheckpointIntegrityViolation {
                detail: format!(
                    "urutan seq tail V2 tidak naik monotonik terhadap dasar {last_seq}: {}",
                    ev.seq
                ),
            });
        }
        reducer.apply_event(
            ev.occurred_at_us,
            ev.event_id,
            &ev.payload,
            &ev.ledger_entries,
        )?;
        last_seq = ev.seq;
    }

    Ok(reducer)
}

/// Incrementally seals a [`SealedEpochCheckpointV2`] from optional `prev_checkpoint` plus delta events.
pub fn build_sealed_checkpoint_v2_incremental(
    params: &SealCheckpointParams,
    prev_checkpoint: Option<&SealedEpochCheckpointV2>,
    delta_events: &[FullEpochFoldEvent],
) -> Result<SealedEpochCheckpointV2, ProjectorError> {
    let v1_delta: Vec<EpochFoldEvent> = delta_events
        .iter()
        .map(|ev| EpochFoldEvent {
            seq: ev.seq,
            event_id: ev.event_id,
            payload: ev.payload.clone(),
            ledger_entries: ev.ledger_entries.clone(),
        })
        .collect();
    let prev_base = prev_checkpoint.map(|cp| &cp.base);
    let base = build_sealed_checkpoint_incremental(params, prev_base, &v1_delta)?;

    let prev_seq = prev_checkpoint.map_or(0, |cp| cp.base.last_server_seq);
    for ev in delta_events {
        if ev.seq <= prev_seq || ev.seq > params.target_last_server_seq {
            return Err(ProjectorError::CheckpointIntegrityViolation {
                detail: format!(
                    "event delta V2 seq {} berada di luar jendela ({prev_seq}..={})",
                    ev.seq, params.target_last_server_seq
                ),
            });
        }
    }

    let full = fold_v2_from_epoch_and_tail(prev_checkpoint, delta_events)?;
    let catalog_entries = full.lww.to_epoch_catalog_entries();
    let cost_entries = full.lww.to_epoch_cost_entries();
    let journal_events = full.to_epoch_journal_events();

    let seq_u64 =
        u64::try_from(base.last_server_seq).map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    let snapshot_hash_v2 = compute_checkpoint_snapshot_hash_v2(
        &EpochSnapshotHeader {
            tenant_id: &base.tenant_id,
            projector_name: &base.projector_name,
            epoch_seq: base.epoch_seq,
            frontier_us: base.frontier_us,
            offline_window_us: base.offline_window_us,
            last_server_seq: seq_u64,
        },
        &base.items,
        &base.sales,
        &catalog_entries,
        &cost_entries,
        &journal_events,
    )
    .map_err(|_| ProjectorError::CheckpointIntegrityViolation {
        detail: "gagal menghitung snapshot_hash_v2 checkpoint".to_owned(),
    })?;

    Ok(SealedEpochCheckpointV2 {
        base,
        snapshot_hash_v2,
        catalog_entries,
        cost_entries,
        journal_events,
    })
}

fn normalized_journal_map(
    a: &BTreeMap<EventId, Vec<JournalRow>>,
    b: &BTreeMap<EventId, Vec<JournalRow>>,
) -> BTreeMap<EventId, Vec<(String, u8, i64)>> {
    let side_rank = |s: JournalSide| match s {
        JournalSide::Debit => 0u8,
        JournalSide::Credit => 1u8,
    };
    let mut out = BTreeMap::new();
    for (ev_id, rows) in a.iter().chain(b.iter()) {
        let mut norm: Vec<(String, u8, i64)> = rows
            .iter()
            .map(|r| (r.account_code.clone(), side_rank(r.side), r.amount_minor))
            .collect();
        norm.sort();
        out.insert(*ev_id, norm);
    }
    out
}

/// Compares two [`FullTenantReducer`] states for exact parity across stock, catalog/cost LWW, and journals.
pub fn full_reducers_match_bit_identical(a: &FullTenantReducer, b: &FullTenantReducer) -> bool {
    reducers_match_bit_identical(&a.stock, &b.stock)
        && a.lww.catalog() == b.lww.catalog()
        && a.lww.costs() == b.lww.costs()
        && a.reversed_journals == b.reversed_journals
        && normalized_journal_map(&a.active_journals, &a.reversal_journals)
            == normalized_journal_map(&b.active_journals, &b.reversal_journals)
}

#[cfg(test)]
mod tests {
    use super::*;
    use atago_core::cbor::{encode, CborValue};
    use atago_core::constants::{KEY_ACTOR_ID, MIN_SCHEMA_VERSION, QUARANTINE_TTL_MICROS};
    use atago_core::epoch_checkpoint::{
        compute_candidate_frontier_us, decide_epoch_seal, is_beyond_quarantine_ttl,
        EpochFrontierInput, EpochSealDecision,
    };
    use atago_core::ids::ActorId;
    use atago_core::payload::encode_validated_payload;
    use atago_core::pos_m1::{
        encode_sale_payload, encode_sale_reversal_payload, parse_sale_payload,
        parse_sale_reversal_payload, SaleItemLine, SaleJournalIds, SaleReversalSpec, SaleSpec,
    };

    type PropResult = Result<(), Box<dyn std::error::Error>>;

    struct SplitMix64 {
        state: u64,
    }

    impl SplitMix64 {
        fn new(seed: u64) -> Self {
            Self { state: seed }
        }

        fn next_u64(&mut self) -> u64 {
            self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }

        fn gen_range(&mut self, upper: u64) -> u64 {
            if upper == 0 {
                0
            } else {
                self.next_u64() % upper
            }
        }
    }

    fn make_id(tag: u8, counter: u64) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[0] = tag;
        let bytes = counter.to_be_bytes();
        out[8..16].copy_from_slice(&bytes);
        out
    }

    fn make_noop_event(
        actor: ActorId,
        seq: i64,
        counter: u64,
    ) -> Result<EpochFoldEvent, Box<dyn std::error::Error>> {
        let body = encode(&CborValue::Map(vec![(
            KEY_ACTOR_ID,
            CborValue::Bytes(actor.as_bytes()),
        )]))?;
        let payload = encode_validated_payload(MIN_SCHEMA_VERSION, "shift_open", &body, &actor)?;
        Ok(EpochFoldEvent {
            seq,
            event_id: EventId::from_bytes(make_id(0x30, counter)),
            payload,
            ledger_entries: Vec::new(),
        })
    }

    #[test]
    fn property_checkpoint_plus_tail_matches_full_fold_bit_identical() -> PropResult {
        let tenant = make_id(0x11, 1);
        let actor = ActorId::from_bytes(make_id(0x22, 1));
        let item_pool = [
            ItemId::from_bytes(make_id(0x55, 1)),
            ItemId::from_bytes(make_id(0x55, 2)),
            ItemId::from_bytes(make_id(0x55, 3)),
            ItemId::from_bytes(make_id(0x55, 4)),
        ];

        for seed in 1_u64..=48 {
            let mut rng = SplitMix64::new(seed.wrapping_mul(0x517c_c1b7_2722_0a95));
            let mut now_us: i64 = 20_000_000_000_000;
            let mut offline_window_us: i64 = 86_400_000_000;
            let mut full_ledger: Vec<EpochFoldEvent> = Vec::new();
            let mut parked_pending_occurred: Vec<i64> = Vec::new();
            let mut active_quarantine_occurred: Vec<i64> = Vec::new();
            let mut open_sales: Vec<(EventId, ItemId, u64, i64)> = Vec::new();
            let mut latest_cp: Option<SealedEpochCheckpoint> = None;
            let mut id_counter: u64 = 1;

            for step in 0..36 {
                now_us += i64::try_from(rng.gen_range(5_000_000_000) + 1_000_000)?;
                if step % 9 == 0 {
                    // Sesekali tingkatkan offline_window_us > 90d untuk menguji monotonic hold.
                    let widen_days = i64::try_from(90 + rng.gen_range(15))?;
                    offline_window_us = widen_days * 86_400_000_000;
                }

                // Ekspirasi pending & quarantine yang melewati 90 hari sejak occurred_at_us.
                parked_pending_occurred.retain(|occ| !is_beyond_quarantine_ttl(*occ, now_us));
                active_quarantine_occurred.retain(|occ| !is_beyond_quarantine_ttl(*occ, now_us));

                let choice = rng.gen_range(100);
                if choice < 45 || open_sales.is_empty() {
                    let seq = i64::try_from(full_ledger.len() + 1)?;
                    let idx = usize::try_from(rng.gen_range(item_pool.len() as u64))?;
                    let item = *item_pool.get(idx).ok_or("item missing")?;
                    let qty = (rng.gen_range(5) + 1) * 10_000;
                    let ev_id = EventId::from_bytes(make_id(0xaa, id_counter));
                    let j_debit = make_id(0xd1, id_counter);
                    let j_credit = make_id(0xc1, id_counter);
                    id_counter += 1;

                    let line = SaleItemLine::from_qty_and_price(item, qty, 15_000)?;
                    let payload = encode_sale_payload(&SaleSpec {
                        actor_id: actor,
                        items: vec![line],
                        journal_ids: SaleJournalIds {
                            debit_cash_entry_id: j_debit,
                            credit_sales_entry_id: j_credit,
                        },
                    })?;
                    let entries = parse_sale_payload(&payload)?.entries;
                    open_sales.push((ev_id, item, qty, i64::try_from(line.subtotal_minor)?));
                    full_ledger.push(EpochFoldEvent {
                        seq,
                        event_id: ev_id,
                        payload,
                        ledger_entries: entries,
                    });
                } else if choice < 70 {
                    let pos = usize::try_from(rng.gen_range(open_sales.len() as u64))?;
                    let (parent_id, _item, _qty, _total) = open_sales.swap_remove(pos);
                    let seq = i64::try_from(full_ledger.len() + 1)?;
                    let ev_id = EventId::from_bytes(make_id(0xbb, id_counter));
                    let j_debit = make_id(0xd2, id_counter);
                    let j_credit = make_id(0xc2, id_counter);
                    id_counter += 1;

                    let parent_payload = full_ledger
                        .iter()
                        .find(|e| e.event_id == parent_id)
                        .ok_or("parent payload missing")?
                        .payload
                        .clone();
                    let payload = encode_sale_reversal_payload(&SaleReversalSpec {
                        actor_id: actor,
                        parent_event_id: parent_id,
                        parent_sale_payload: &parent_payload,
                        replacement_entry_ids: vec![j_debit, j_credit],
                    })?;
                    let entries = parse_sale_reversal_payload(&payload)?.entries;
                    // Late-arrival reversal diizinkan masuk tail dengan seq > cp.last_server_seq.
                    full_ledger.push(EpochFoldEvent {
                        seq,
                        event_id: ev_id,
                        payload,
                        ledger_entries: entries,
                    });
                } else if choice < 85 {
                    let seq = i64::try_from(full_ledger.len() + 1)?;
                    full_ledger.push(make_noop_event(actor, seq, id_counter)?);
                    id_counter += 1;
                } else if choice < 93 {
                    // Simulasikan pending atau karantina lama (>= 90d mundur agar menguji blocker).
                    let old_occ = now_us - QUARANTINE_TTL_MICROS + 3_000_000_000;
                    parked_pending_occurred.push(old_occ);
                } else {
                    let old_occ = now_us - QUARANTINE_TTL_MICROS + 2_000_000_000;
                    active_quarantine_occurred.push(old_occ);
                }

                // Segel epoch berkala mengikuti aturan DualCoordinateConsistency.
                if step % 5 == 0 {
                    let min_p = parked_pending_occurred.iter().copied().min();
                    let min_q = active_quarantine_occurred.iter().copied().min();
                    let raw_cand = compute_candidate_frontier_us(EpochFrontierInput {
                        now_us,
                        offline_window_us,
                        min_pending_occurred_at_us: min_p,
                        min_releasable_quarantine_occurred_at_us: min_q,
                    });
                    let target_seq = i64::try_from(full_ledger.len())?;
                    let prev_coords = latest_cp
                        .as_ref()
                        .map(|cp| (cp.frontier_us, cp.last_server_seq));
                    if let EpochSealDecision::Seal {
                        frontier_us,
                        last_server_seq,
                    } = decide_epoch_seal(prev_coords, raw_cand, target_seq)
                    {
                        let prev_seq_usize = latest_cp
                            .as_ref()
                            .map_or(0, |cp| usize::try_from(cp.last_server_seq).unwrap_or(0));
                        let target_usize = usize::try_from(last_server_seq)?;
                        let delta = full_ledger
                            .get(prev_seq_usize..target_usize)
                            .ok_or("invalid delta slice")?;
                        let next_epoch = latest_cp.as_ref().map_or(1, |cp| cp.epoch_seq + 1);
                        let new_cp = build_sealed_checkpoint_incremental(
                            &SealCheckpointParams {
                                tenant_id: tenant,
                                epoch_seq: next_epoch,
                                frontier_us,
                                offline_window_us,
                                target_last_server_seq: last_server_seq,
                                sealed_at_us: now_us,
                            },
                            latest_cp.as_ref(),
                            delta,
                        )?;
                        latest_cp = Some(new_cp);
                    }
                }

                let full_reducer = fold_from_epoch_and_tail(None, &full_ledger)?;
                let split_idx = latest_cp
                    .as_ref()
                    .map_or(0, |cp| usize::try_from(cp.last_server_seq).unwrap_or(0));
                let tail = full_ledger.get(split_idx..).ok_or("invalid tail slice")?;
                let epoch_reducer = fold_from_epoch_and_tail(latest_cp.as_ref(), tail)?;
                assert!(
                    reducers_match_bit_identical(&full_reducer, &epoch_reducer),
                    "mismatch on seed={seed}, step={step}"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn verify_checkpoint_rejects_tampered_counter_or_hash() -> PropResult {
        let tenant = make_id(0x11, 2);
        let actor = ActorId::from_bytes(make_id(0x22, 2));
        let item = ItemId::from_bytes(make_id(0x55, 9));
        let ev_id = EventId::from_bytes(make_id(0xaa, 1));
        let line = SaleItemLine::from_qty_and_price(item, 20_000, 5_000)?;
        let payload = encode_sale_payload(&SaleSpec {
            actor_id: actor,
            items: vec![line],
            journal_ids: SaleJournalIds {
                debit_cash_entry_id: make_id(0xd1, 1),
                credit_sales_entry_id: make_id(0xc1, 1),
            },
        })?;
        let entries = parse_sale_payload(&payload)?.entries;
        let cp = build_sealed_checkpoint_incremental(
            &SealCheckpointParams {
                tenant_id: tenant,
                epoch_seq: 1,
                frontier_us: 500,
                offline_window_us: QUARANTINE_TTL_MICROS,
                target_last_server_seq: 1,
                sealed_at_us: 10_000_000_000_000,
            },
            None,
            &[EpochFoldEvent {
                seq: 1,
                event_id: ev_id,
                payload,
                ledger_entries: entries,
            }],
        )?;
        assert!(verify_checkpoint_snapshot(&cp).is_ok());

        let mut tampered = cp;
        if let Some(first_item) = tampered.items.get_mut(0) {
            first_item.negative_scaled = 30_000;
        }
        assert!(matches!(
            verify_checkpoint_snapshot(&tampered),
            Err(ProjectorError::CheckpointIntegrityViolation { .. })
        ));
        Ok(())
    }
}
