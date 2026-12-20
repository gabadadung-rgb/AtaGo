//! Field-level LWW reducer for catalog metadata and owner item costs (ADR-0135, Fase 10A).
//!
//! Zero I/O, zero floats. Ties break strictly on lexicographical 16-byte `EventId` comparison.

use std::collections::{BTreeMap, BTreeSet};

use atago_core::catalog_lww::{
    compute_margin_minor, is_newer_lww, parse_catalog_item_upsert_payload,
    parse_catalog_price_update_payload, LwwWatermark, EVENT_TYPE_CATALOG_ITEM_UPSERT,
    EVENT_TYPE_CATALOG_PRICE_UPDATE,
};
use atago_core::epoch_checkpoint::{EpochCheckpointCatalogEntry, EpochCheckpointCostEntry};
use atago_core::ids::{EventId, ItemId};
use atago_core::payload_shape::decode_payload;
use atago_core::quick_sku_create::{parse_quick_sku_create_payload, EVENT_TYPE_QUICK_SKU_CREATE};

use crate::error::ProjectorError;

/// Outcome of applying a catalog/cost LWW event to [`CatalogCostReducer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LwwDisposition {
    CatalogUpdated,
    AlreadyApplied,
    IgnoredEventType,
}

/// Pure in-memory projection row mirroring `atago.cashier_catalog_projections` LWW attributes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogLwwRow {
    pub sku: Option<String>,
    pub sku_wm: LwwWatermark,
    pub item_name: Option<String>,
    pub item_name_wm: LwwWatermark,
    pub selling_price_minor: Option<i64>,
    pub price_wm: LwwWatermark,
    pub is_active: bool,
    pub is_active_wm: LwwWatermark,
}

impl Default for CatalogLwwRow {
    fn default() -> Self {
        Self {
            sku: None,
            sku_wm: LwwWatermark::default(),
            item_name: None,
            item_name_wm: LwwWatermark::default(),
            selling_price_minor: None,
            price_wm: LwwWatermark::default(),
            is_active: true,
            is_active_wm: LwwWatermark::default(),
        }
    }
}

impl CatalogLwwRow {
    /// Returns `true` iff this item satisfies `atago.v_active_cashier_catalog` completeness.
    pub fn is_active_complete(&self) -> bool {
        self.sku.is_some()
            && self.item_name.is_some()
            && self.selling_price_minor.is_some()
            && self.is_active
    }

    /// Applies optional LWW attribute mutations atomically against stored watermarks.
    pub fn apply_fields(
        &mut self,
        hlc_us: i64,
        event_id: EventId,
        sku: Option<&str>,
        item_name: Option<&str>,
        selling_price_minor: Option<i64>,
        is_active: Option<bool>,
    ) {
        if let Some(s) = sku {
            if is_newer_lww(hlc_us, &event_id, &self.sku_wm) {
                self.sku = Some(s.to_owned());
                self.sku_wm = LwwWatermark { hlc_us, event_id };
            }
        }
        if let Some(name) = item_name {
            if is_newer_lww(hlc_us, &event_id, &self.item_name_wm) {
                self.item_name = Some(name.to_owned());
                self.item_name_wm = LwwWatermark { hlc_us, event_id };
            }
        }
        if let Some(price) = selling_price_minor {
            if is_newer_lww(hlc_us, &event_id, &self.price_wm) {
                self.selling_price_minor = Some(price);
                self.price_wm = LwwWatermark { hlc_us, event_id };
            }
        }
        if let Some(active) = is_active {
            if is_newer_lww(hlc_us, &event_id, &self.is_active_wm) {
                self.is_active = active;
                self.is_active_wm = LwwWatermark { hlc_us, event_id };
            }
        }
    }
}

/// Pure in-memory projection row mirroring `atago.item_cost_projections` (owner-only).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CostLwwRow {
    pub cost_price_minor: Option<i64>,
    pub cost_wm: LwwWatermark,
    pub selling_price_minor: Option<i64>,
    pub price_wm: LwwWatermark,
    pub margin_minor: Option<i64>,
    pub payout_minor: i64,
    pub payout_wm: LwwWatermark,
}

impl CostLwwRow {
    /// Applies optional LWW cost/price/payout mutations and recomputes exact integer `margin_minor`.
    pub fn apply_fields(
        &mut self,
        hlc_us: i64,
        event_id: EventId,
        cost_price_minor: Option<i64>,
        selling_price_minor: Option<i64>,
        payout_minor: Option<i64>,
    ) -> Result<(), ProjectorError> {
        if let Some(cost) = cost_price_minor {
            if is_newer_lww(hlc_us, &event_id, &self.cost_wm) {
                self.cost_price_minor = Some(cost);
                self.cost_wm = LwwWatermark { hlc_us, event_id };
            }
        }
        if let Some(price) = selling_price_minor {
            if is_newer_lww(hlc_us, &event_id, &self.price_wm) {
                self.selling_price_minor = Some(price);
                self.price_wm = LwwWatermark { hlc_us, event_id };
            }
        }
        if let Some(payout) = payout_minor {
            if is_newer_lww(hlc_us, &event_id, &self.payout_wm) {
                self.payout_minor = payout;
                self.payout_wm = LwwWatermark { hlc_us, event_id };
            }
        }
        self.margin_minor = match (self.selling_price_minor, self.cost_price_minor) {
            (Some(sp), Some(cp)) => {
                Some(compute_margin_minor(sp, cp).map_err(|_| ProjectorError::NumericOverflow)?)
            }
            _ => None,
        };
        Ok(())
    }
}

/// Pure deterministic LWW reducer across catalog items and owner item costs for one tenant.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct CatalogCostReducer {
    catalog: BTreeMap<ItemId, CatalogLwwRow>,
    costs: BTreeMap<ItemId, CostLwwRow>,
    applied_events: BTreeSet<EventId>,
}

impl CatalogCostReducer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn catalog(&self) -> &BTreeMap<ItemId, CatalogLwwRow> {
        &self.catalog
    }

    pub fn costs(&self) -> &BTreeMap<ItemId, CostLwwRow> {
        &self.costs
    }

    /// Initializes reducer state directly from verified V2 epoch checkpoint catalog/cost tables.
    pub fn from_epoch_state(
        catalog_entries: &[EpochCheckpointCatalogEntry],
        cost_entries: &[EpochCheckpointCostEntry],
    ) -> Result<Self, ProjectorError> {
        let mut catalog = BTreeMap::new();
        for c in catalog_entries {
            if c.sku_hlc_us < 0
                || c.item_name_hlc_us < 0
                || c.price_hlc_us < 0
                || c.is_active_hlc_us < 0
            {
                return Err(ProjectorError::CheckpointIntegrityViolation {
                    detail: "watermark HLC katalog checkpoint negatif".to_owned(),
                });
            }
            if catalog
                .insert(
                    c.item_id,
                    CatalogLwwRow {
                        sku: c.sku.clone(),
                        sku_wm: LwwWatermark {
                            hlc_us: c.sku_hlc_us,
                            event_id: c.sku_event_id,
                        },
                        item_name: c.item_name.clone(),
                        item_name_wm: LwwWatermark {
                            hlc_us: c.item_name_hlc_us,
                            event_id: c.item_name_event_id,
                        },
                        selling_price_minor: c.selling_price_minor,
                        price_wm: LwwWatermark {
                            hlc_us: c.price_hlc_us,
                            event_id: c.price_event_id,
                        },
                        is_active: c.is_active,
                        is_active_wm: LwwWatermark {
                            hlc_us: c.is_active_hlc_us,
                            event_id: c.is_active_event_id,
                        },
                    },
                )
                .is_some()
            {
                return Err(ProjectorError::CheckpointIntegrityViolation {
                    detail: "item_id katalog duplikat pada epoch checkpoint V2".to_owned(),
                });
            }
        }

        let mut costs = BTreeMap::new();
        for row in cost_entries {
            if row.cost_hlc_us < 0 || row.price_hlc_us < 0 || row.payout_hlc_us < 0 {
                return Err(ProjectorError::CheckpointIntegrityViolation {
                    detail: "watermark HLC biaya checkpoint negatif".to_owned(),
                });
            }
            let expected_margin = match (row.selling_price_minor, row.cost_price_minor) {
                (Some(sp), Some(cp)) => Some(
                    compute_margin_minor(sp, cp).map_err(|_| ProjectorError::NumericOverflow)?,
                ),
                _ => None,
            };
            if row.margin_minor != expected_margin {
                return Err(ProjectorError::CheckpointIntegrityViolation {
                    detail: "margin_minor tidak konsisten dengan selisih harga jual dan pokok"
                        .to_owned(),
                });
            }
            if costs
                .insert(
                    row.item_id,
                    CostLwwRow {
                        cost_price_minor: row.cost_price_minor,
                        cost_wm: LwwWatermark {
                            hlc_us: row.cost_hlc_us,
                            event_id: row.cost_event_id,
                        },
                        selling_price_minor: row.selling_price_minor,
                        price_wm: LwwWatermark {
                            hlc_us: row.price_hlc_us,
                            event_id: row.price_event_id,
                        },
                        margin_minor: row.margin_minor,
                        payout_minor: row.payout_minor,
                        payout_wm: LwwWatermark {
                            hlc_us: row.payout_hlc_us,
                            event_id: row.payout_event_id,
                        },
                    },
                )
                .is_some()
            {
                return Err(ProjectorError::CheckpointIntegrityViolation {
                    detail: "item_id biaya duplikat pada epoch checkpoint V2".to_owned(),
                });
            }
        }

        Ok(Self {
            catalog,
            costs,
            applied_events: BTreeSet::new(),
        })
    }

    /// Exports sorted catalog LWW entries suitable for V2 epoch checkpoint hashing/storage.
    pub fn to_epoch_catalog_entries(&self) -> Vec<EpochCheckpointCatalogEntry> {
        self.catalog
            .iter()
            .map(|(item_id, r)| EpochCheckpointCatalogEntry {
                item_id: *item_id,
                sku: r.sku.clone(),
                sku_hlc_us: r.sku_wm.hlc_us,
                sku_event_id: r.sku_wm.event_id,
                item_name: r.item_name.clone(),
                item_name_hlc_us: r.item_name_wm.hlc_us,
                item_name_event_id: r.item_name_wm.event_id,
                selling_price_minor: r.selling_price_minor,
                price_hlc_us: r.price_wm.hlc_us,
                price_event_id: r.price_wm.event_id,
                is_active: r.is_active,
                is_active_hlc_us: r.is_active_wm.hlc_us,
                is_active_event_id: r.is_active_wm.event_id,
            })
            .collect()
    }

    /// Exports sorted cost LWW entries suitable for V2 epoch checkpoint hashing/storage.
    pub fn to_epoch_cost_entries(&self) -> Vec<EpochCheckpointCostEntry> {
        self.costs
            .iter()
            .map(|(item_id, r)| EpochCheckpointCostEntry {
                item_id: *item_id,
                cost_price_minor: r.cost_price_minor,
                selling_price_minor: r.selling_price_minor,
                margin_minor: r.margin_minor,
                payout_minor: r.payout_minor,
                cost_hlc_us: r.cost_wm.hlc_us,
                cost_event_id: r.cost_wm.event_id,
                price_hlc_us: r.price_wm.hlc_us,
                price_event_id: r.price_wm.event_id,
                payout_hlc_us: r.payout_wm.hlc_us,
                payout_event_id: r.payout_wm.event_id,
            })
            .collect()
    }

    /// Applies one catalog/cost mutation event deterministically with deduplication and atomic error rollback.
    pub fn apply_event(
        &mut self,
        hlc_us: i64,
        event_id: EventId,
        payload_bytes: &[u8],
    ) -> Result<LwwDisposition, ProjectorError> {
        if hlc_us < 0 {
            return Err(ProjectorError::MalformedEventPayload);
        }
        if self.applied_events.contains(&event_id) {
            return Ok(LwwDisposition::AlreadyApplied);
        }
        let (_, view) =
            decode_payload(payload_bytes).map_err(|_| ProjectorError::MalformedEventPayload)?;

        match view.event_type {
            EVENT_TYPE_CATALOG_ITEM_UPSERT => {
                let parsed = parse_catalog_item_upsert_payload(payload_bytes)
                    .map_err(|_| ProjectorError::MalformedEventPayload)?;
                let mut next_cat = self
                    .catalog
                    .get(&parsed.item_id)
                    .cloned()
                    .unwrap_or_default();
                next_cat.apply_fields(
                    hlc_us,
                    event_id,
                    parsed.sku.as_deref(),
                    parsed.item_name.as_deref(),
                    parsed.selling_price_minor,
                    parsed.is_active,
                );
                let touches_cost = parsed.cost_price_minor.is_some()
                    || parsed.selling_price_minor.is_some()
                    || parsed.payout_minor.is_some()
                    || self.costs.contains_key(&parsed.item_id);
                let next_cost = if touches_cost {
                    let mut row = self.costs.get(&parsed.item_id).copied().unwrap_or_default();
                    row.apply_fields(
                        hlc_us,
                        event_id,
                        parsed.cost_price_minor,
                        parsed.selling_price_minor,
                        parsed.payout_minor,
                    )?;
                    Some(row)
                } else {
                    None
                };

                self.catalog.insert(parsed.item_id, next_cat);
                if let Some(cost_row) = next_cost {
                    self.costs.insert(parsed.item_id, cost_row);
                }
                self.applied_events.insert(event_id);
                Ok(LwwDisposition::CatalogUpdated)
            }
            EVENT_TYPE_CATALOG_PRICE_UPDATE => {
                let parsed = parse_catalog_price_update_payload(payload_bytes)
                    .map_err(|_| ProjectorError::MalformedEventPayload)?;
                let mut next_cat = self
                    .catalog
                    .get(&parsed.item_id)
                    .cloned()
                    .unwrap_or_default();
                next_cat.apply_fields(
                    hlc_us,
                    event_id,
                    None,
                    None,
                    parsed.selling_price_minor,
                    parsed.is_active,
                );
                let touches_cost = parsed.cost_price_minor.is_some()
                    || parsed.selling_price_minor.is_some()
                    || parsed.payout_minor.is_some()
                    || self.costs.contains_key(&parsed.item_id);
                let next_cost = if touches_cost {
                    let mut row = self.costs.get(&parsed.item_id).copied().unwrap_or_default();
                    row.apply_fields(
                        hlc_us,
                        event_id,
                        parsed.cost_price_minor,
                        parsed.selling_price_minor,
                        parsed.payout_minor,
                    )?;
                    Some(row)
                } else {
                    None
                };

                self.catalog.insert(parsed.item_id, next_cat);
                if let Some(cost_row) = next_cost {
                    self.costs.insert(parsed.item_id, cost_row);
                }
                self.applied_events.insert(event_id);
                Ok(LwwDisposition::CatalogUpdated)
            }
            EVENT_TYPE_QUICK_SKU_CREATE => {
                self.apply_quick_sku_create(hlc_us, event_id, payload_bytes)
            }
            _ => {
                self.applied_events.insert(event_id);
                Ok(LwwDisposition::IgnoredEventType)
            }
        }
    }

    fn apply_quick_sku_create(
        &mut self,
        hlc_us: i64,
        event_id: EventId,
        payload_bytes: &[u8],
    ) -> Result<LwwDisposition, ProjectorError> {
        let parsed = parse_quick_sku_create_payload(payload_bytes)
            .map_err(|_| ProjectorError::MalformedEventPayload)?;
        if self.catalog.contains_key(&parsed.item_id) {
            self.applied_events.insert(event_id);
            return Ok(LwwDisposition::CatalogUpdated);
        }
        let mut next_cat = CatalogLwwRow::default();
        next_cat.apply_fields(
            hlc_us,
            event_id,
            Some(parsed.sku.as_str()),
            Some(parsed.item_name.as_str()),
            Some(parsed.selling_price_minor),
            Some(true),
        );
        let mut next_cost = CostLwwRow::default();
        next_cost.apply_fields(
            hlc_us,
            event_id,
            None,
            Some(parsed.selling_price_minor),
            None,
        )?;
        self.catalog.insert(parsed.item_id, next_cat);
        self.costs.insert(parsed.item_id, next_cost);
        self.applied_events.insert(event_id);
        Ok(LwwDisposition::CatalogUpdated)
    }
}
