//! Pure epoch compaction frontier math and deterministic checkpoint digest (ADR-0134, Fase 9D-2).
//!
//! Zero I/O, zero floats, deterministic canonical CBOR + BLAKE3 hashing.

use std::collections::BTreeMap;

use crate::cbor::{encode, CborValue};
use crate::chain_hash::compute_event_hash;
use crate::constants::{
    DIRECTION_CREDIT, DIRECTION_DEBIT, EPOCH_CHECKPOINT_HASH_PREFIX,
    EPOCH_CHECKPOINT_V2_HASH_PREFIX, KEY_REVERSAL_OF, QUARANTINE_TTL_MICROS, UUID_LEN,
};
use crate::error::DomainError;
use crate::ids::{EventId, Hash32, ItemId};

/// State of a historical `"sale"` event recorded inside an epoch checkpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EpochCheckpointSaleState {
    Active,
    Reversed,
}

impl EpochCheckpointSaleState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "ACTIVE",
            Self::Reversed => "REVERSED",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "ACTIVE" => Some(Self::Active),
            "REVERSED" => Some(Self::Reversed),
            _ => None,
        }
    }
}

/// Folded PN-Counter state for one catalog item at an epoch checkpoint boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EpochCheckpointItem {
    pub item_id: ItemId,
    pub positive_scaled: u128,
    pub negative_scaled: u128,
    pub net_stock_scaled: i64,
    pub oversell_flag: bool,
}

/// Active or reversed sale state carried across an epoch checkpoint so subsequent
/// `sale_reversal` arrivals can validate and invert without rescanning compacted prefix events.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpochCheckpointSale {
    pub sale_event_id: EventId,
    pub state: EpochCheckpointSaleState,
    pub sale_payload: Option<Vec<u8>>,
}

/// Pure inputs needed to derive `RawCandidateFrontier` per `CausalStabilityCompaction.tla`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EpochFrontierInput {
    pub now_us: i64,
    pub offline_window_us: i64,
    pub min_pending_occurred_at_us: Option<i64>,
    pub min_releasable_quarantine_occurred_at_us: Option<i64>,
}

/// Decision of checking `SealCheckpoint` monotonicity against a previous sealed checkpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EpochSealDecision {
    Seal {
        frontier_us: i64,
        last_server_seq: i64,
    },
    Hold {
        raw_candidate_frontier_us: i64,
        prev_frontier_us: i64,
        prev_last_server_seq: i64,
    },
}

/// Effective compaction window floored at `QUARANTINE_TTL_MICROS` (90 days).
pub const fn effective_compaction_window_us(offline_window_us: i64) -> i64 {
    if offline_window_us > QUARANTINE_TTL_MICROS {
        offline_window_us
    } else {
        QUARANTINE_TTL_MICROS
    }
}

/// Returns `true` iff a quarantined or pending event with `occurred_at_us` has reached the 90-day
/// absolute TTL at `now_us` (strictly measured from `occurred_at_us`).
pub const fn is_beyond_quarantine_ttl(occurred_at_us: i64, now_us: i64) -> bool {
    match now_us.checked_sub(occurred_at_us) {
        Some(age) => age >= QUARANTINE_TTL_MICROS,
        None => false,
    }
}

/// Computes `RawCandidateFrontier = min(base_bound, min_pending, min_quarantine)` clamped to `>= 0`.
pub const fn compute_candidate_frontier_us(input: EpochFrontierInput) -> i64 {
    let eff_win = effective_compaction_window_us(input.offline_window_us);
    let mut bound = if input.now_us >= eff_win {
        input.now_us - eff_win
    } else {
        0
    };
    if let Some(p_min) = input.min_pending_occurred_at_us {
        let clamped = if p_min < 0 { 0 } else { p_min };
        if clamped < bound {
            bound = clamped;
        }
    }
    if let Some(q_min) = input.min_releasable_quarantine_occurred_at_us {
        let clamped = if q_min < 0 { 0 } else { q_min };
        if clamped < bound {
            bound = clamped;
        }
    }
    bound
}

/// Enforces `cand >= prev.frontier_us /\ (cand > prev.frontier_us \/ target_seq > prev.last_server_seq)`.
/// If widening `offline_window_us` causes `raw_candidate_frontier_us < prev.frontier_us`, holds
/// sealing (`Hold`) instead of rolling back or corrupting the frontier.
pub const fn decide_epoch_seal(
    prev: Option<(i64, i64)>,
    raw_candidate_frontier_us: i64,
    target_last_server_seq: i64,
) -> EpochSealDecision {
    let cand = if raw_candidate_frontier_us < 0 {
        0
    } else {
        raw_candidate_frontier_us
    };
    let seq = if target_last_server_seq < 0 {
        0
    } else {
        target_last_server_seq
    };
    match prev {
        None => EpochSealDecision::Seal {
            frontier_us: cand,
            last_server_seq: seq,
        },
        Some((prev_f, prev_seq)) => {
            if cand >= prev_f && seq >= prev_seq && (cand > prev_f || seq > prev_seq) {
                EpochSealDecision::Seal {
                    frontier_us: cand,
                    last_server_seq: seq,
                }
            } else {
                EpochSealDecision::Hold {
                    raw_candidate_frontier_us: cand,
                    prev_frontier_us: prev_f,
                    prev_last_server_seq: prev_seq,
                }
            }
        }
    }
}

/// Header metadata hashed together with sorted items and sales into `snapshot_hash`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EpochSnapshotHeader<'a> {
    pub tenant_id: &'a [u8; UUID_LEN],
    pub projector_name: &'a str,
    pub epoch_seq: u64,
    pub frontier_us: i64,
    pub offline_window_us: i64,
    pub last_server_seq: u64,
}

/// Computes an injective, order-independent canonical BLAKE3 digest over the sealed epoch state
/// (`ATAGO_EPOCH_CHECKPOINT_V1:` || CBOR header || CBOR sorted items || CBOR sorted sales).
pub fn compute_checkpoint_snapshot_hash(
    hdr: &EpochSnapshotHeader<'_>,
    items: &[EpochCheckpointItem],
    sales: &[EpochCheckpointSale],
) -> Result<Hash32, DomainError> {
    let tenant_id = hdr.tenant_id;
    let projector_name = hdr.projector_name;
    let epoch_seq = hdr.epoch_seq;
    let frontier_us = hdr.frontier_us;
    let offline_window_us = hdr.offline_window_us;
    let last_server_seq = hdr.last_server_seq;
    if epoch_seq == 0
        || frontier_us < 0
        || offline_window_us < 0
        || projector_name.trim().is_empty()
    {
        return Err(DomainError::MalformedCbor);
    }

    let mut sorted_items: BTreeMap<[u8; UUID_LEN], &EpochCheckpointItem> = BTreeMap::new();
    for item in items {
        if sorted_items
            .insert(*item.item_id.as_bytes(), item)
            .is_some()
        {
            return Err(DomainError::DuplicateMapKey);
        }
    }

    let mut sorted_sales: BTreeMap<[u8; UUID_LEN], &EpochCheckpointSale> = BTreeMap::new();
    for sale in sales {
        match (sale.state, sale.sale_payload.as_deref()) {
            (EpochCheckpointSaleState::Active, Some(payload)) if !payload.is_empty() => {}
            (EpochCheckpointSaleState::Reversed, None) => {}
            _ => return Err(DomainError::MalformedCbor),
        }
        if sorted_sales
            .insert(*sale.sale_event_id.as_bytes(), sale)
            .is_some()
        {
            return Err(DomainError::DuplicateMapKey);
        }
    }

    let header = encode(&CborValue::Map(vec![
        ("epoch_seq", CborValue::Uint(epoch_seq)),
        (
            "frontier_us",
            CborValue::Uint(u64::try_from(frontier_us).map_err(|_| DomainError::MalformedCbor)?),
        ),
        (
            "item_count",
            CborValue::Uint(
                u64::try_from(sorted_items.len()).map_err(|_| DomainError::CborLengthOverflow)?,
            ),
        ),
        ("last_server_seq", CborValue::Uint(last_server_seq)),
        (
            "offline_window_us",
            CborValue::Uint(
                u64::try_from(offline_window_us).map_err(|_| DomainError::MalformedCbor)?,
            ),
        ),
        ("projector_name", CborValue::Text(projector_name)),
        (
            "sale_count",
            CborValue::Uint(
                u64::try_from(sorted_sales.len()).map_err(|_| DomainError::CborLengthOverflow)?,
            ),
        ),
        ("tenant_id", CborValue::Bytes(tenant_id)),
    ]))?;

    let mut preimage = Vec::with_capacity(
        EPOCH_CHECKPOINT_HASH_PREFIX
            .len()
            .saturating_add(header.len())
            .saturating_add(sorted_items.len().saturating_mul(96)),
    );
    preimage.extend_from_slice(EPOCH_CHECKPOINT_HASH_PREFIX);
    preimage.extend_from_slice(&header);

    for item in sorted_items.values() {
        let pos_bytes = item.positive_scaled.to_be_bytes();
        let neg_bytes = item.negative_scaled.to_be_bytes();
        let net_sign = u64::from(item.net_stock_scaled < 0);
        let net_abs = item.net_stock_scaled.unsigned_abs();
        let oversell_u64 = u64::from(item.oversell_flag);
        let row_cbor = encode(&CborValue::Map(vec![
            ("item_id", CborValue::Bytes(item.item_id.as_bytes())),
            ("neg_be", CborValue::Bytes(&neg_bytes)),
            ("net_abs", CborValue::Uint(net_abs)),
            ("net_neg", CborValue::Uint(net_sign)),
            ("oversell", CborValue::Uint(oversell_u64)),
            ("pos_be", CborValue::Bytes(&pos_bytes)),
        ]))?;
        preimage.extend_from_slice(&row_cbor);
    }

    for sale in sorted_sales.values() {
        let payload_slice: &[u8] = sale.sale_payload.as_deref().unwrap_or(&[]);
        let row_cbor = encode(&CborValue::Map(vec![
            ("payload", CborValue::Bytes(payload_slice)),
            (
                KEY_REVERSAL_OF,
                CborValue::Bytes(sale.sale_event_id.as_bytes()),
            ),
            ("state", CborValue::Text(sale.state.as_str())),
        ]))?;
        preimage.extend_from_slice(&row_cbor);
    }

    Ok(compute_event_hash(&preimage))
}

/// Folded LWW catalog entry stored in a V2 sealed epoch checkpoint (`ADR-0135`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpochCheckpointCatalogEntry {
    pub item_id: ItemId,
    pub sku: Option<String>,
    pub sku_hlc_us: i64,
    pub sku_event_id: EventId,
    pub item_name: Option<String>,
    pub item_name_hlc_us: i64,
    pub item_name_event_id: EventId,
    pub selling_price_minor: Option<i64>,
    pub price_hlc_us: i64,
    pub price_event_id: EventId,
    pub is_active: bool,
    pub is_active_hlc_us: i64,
    pub is_active_event_id: EventId,
}

/// Folded LWW cost/HPP/margin entry stored in a V2 sealed epoch checkpoint (`SAD §8.2`, `ADR-0135`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpochCheckpointCostEntry {
    pub item_id: ItemId,
    pub cost_price_minor: Option<i64>,
    pub selling_price_minor: Option<i64>,
    pub margin_minor: Option<i64>,
    pub payout_minor: i64,
    pub cost_hlc_us: i64,
    pub cost_event_id: EventId,
    pub price_hlc_us: i64,
    pub price_event_id: EventId,
    pub payout_hlc_us: i64,
    pub payout_event_id: EventId,
}

/// Minimal journal entry tuple recorded inside a V2 checkpoint for non-POS reversal checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpochCheckpointJournalRow {
    pub account_code: String,
    pub direction: String,
    pub amount_minor: i64,
}

/// Active/reversed general non-POS journal event carried across a V2 checkpoint boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpochCheckpointJournalEvent {
    pub event_id: EventId,
    pub state: EpochCheckpointSaleState,
    pub entries: Vec<EpochCheckpointJournalRow>,
}

fn opt_u64_pair(val: Option<i64>) -> Result<(u64, u64), DomainError> {
    match val {
        None => Ok((0, 0)),
        Some(v) => Ok((1, u64::try_from(v).map_err(|_| DomainError::MalformedCbor)?)),
    }
}

fn signed_i64_pair(val: Option<i64>) -> Result<(u64, u64, u64), DomainError> {
    match val {
        None => Ok((0, 0, 0)),
        Some(v) => Ok((1, u64::from(v < 0), v.unsigned_abs())),
    }
}

fn hlc_u64(val: i64) -> Result<u64, DomainError> {
    u64::try_from(val).map_err(|_| DomainError::MalformedCbor)
}

fn encode_v2_catalog_row(c: &EpochCheckpointCatalogEntry) -> Result<Vec<u8>, DomainError> {
    let (has_price, price_val) = opt_u64_pair(c.selling_price_minor)?;
    encode(&CborValue::Map(vec![
        (
            "has_item_name",
            CborValue::Uint(u64::from(c.item_name.is_some())),
        ),
        ("has_price", CborValue::Uint(has_price)),
        ("has_sku", CborValue::Uint(u64::from(c.sku.is_some()))),
        ("is_active", CborValue::Uint(u64::from(c.is_active))),
        (
            "is_active_ev",
            CborValue::Bytes(c.is_active_event_id.as_bytes()),
        ),
        (
            "is_active_hlc",
            CborValue::Uint(hlc_u64(c.is_active_hlc_us)?),
        ),
        ("item_id", CborValue::Bytes(c.item_id.as_bytes())),
        (
            "item_name",
            CborValue::Text(c.item_name.as_deref().unwrap_or("")),
        ),
        (
            "item_name_ev",
            CborValue::Bytes(c.item_name_event_id.as_bytes()),
        ),
        (
            "item_name_hlc",
            CborValue::Uint(hlc_u64(c.item_name_hlc_us)?),
        ),
        ("price", CborValue::Uint(price_val)),
        ("price_ev", CborValue::Bytes(c.price_event_id.as_bytes())),
        ("price_hlc", CborValue::Uint(hlc_u64(c.price_hlc_us)?)),
        ("sku", CborValue::Text(c.sku.as_deref().unwrap_or(""))),
        ("sku_ev", CborValue::Bytes(c.sku_event_id.as_bytes())),
        ("sku_hlc", CborValue::Uint(hlc_u64(c.sku_hlc_us)?)),
    ]))
}

fn encode_v2_cost_row(c: &EpochCheckpointCostEntry) -> Result<Vec<u8>, DomainError> {
    let (has_cost, cost_val) = opt_u64_pair(c.cost_price_minor)?;
    let (has_price, price_val) = opt_u64_pair(c.selling_price_minor)?;
    let (has_margin, margin_neg, margin_abs) = signed_i64_pair(c.margin_minor)?;
    let payout_val = hlc_u64(c.payout_minor)?;
    encode(&CborValue::Map(vec![
        ("cost", CborValue::Uint(cost_val)),
        ("cost_ev", CborValue::Bytes(c.cost_event_id.as_bytes())),
        ("cost_hlc", CborValue::Uint(hlc_u64(c.cost_hlc_us)?)),
        ("has_cost", CborValue::Uint(has_cost)),
        ("has_margin", CborValue::Uint(has_margin)),
        ("has_price", CborValue::Uint(has_price)),
        ("item_id", CborValue::Bytes(c.item_id.as_bytes())),
        ("margin_abs", CborValue::Uint(margin_abs)),
        ("margin_neg", CborValue::Uint(margin_neg)),
        ("payout", CborValue::Uint(payout_val)),
        ("payout_ev", CborValue::Bytes(c.payout_event_id.as_bytes())),
        ("payout_hlc", CborValue::Uint(hlc_u64(c.payout_hlc_us)?)),
        ("price", CborValue::Uint(price_val)),
        ("price_ev", CborValue::Bytes(c.price_event_id.as_bytes())),
        ("price_hlc", CborValue::Uint(hlc_u64(c.price_hlc_us)?)),
    ]))
}

fn encode_v2_journal_row(j: &EpochCheckpointJournalEvent) -> Result<Vec<u8>, DomainError> {
    if j.state == EpochCheckpointSaleState::Reversed && !j.entries.is_empty() {
        return Err(DomainError::MalformedCbor);
    }
    let mut entry_maps = Vec::with_capacity(j.entries.len());
    for row in &j.entries {
        if row.direction != DIRECTION_DEBIT && row.direction != DIRECTION_CREDIT {
            return Err(DomainError::MalformedCbor);
        }
        if row.amount_minor <= 0 {
            return Err(DomainError::MalformedCbor);
        }
        let amt = u64::try_from(row.amount_minor).map_err(|_| DomainError::MalformedCbor)?;
        entry_maps.push(vec![
            ("account_code", CborValue::Text(row.account_code.as_str())),
            ("amount_minor", CborValue::Uint(amt)),
            ("direction", CborValue::Text(row.direction.as_str())),
        ]);
    }
    encode(&CborValue::Map(vec![
        ("entries", CborValue::MapList(entry_maps)),
        ("event_id", CborValue::Bytes(j.event_id.as_bytes())),
        ("state", CborValue::Text(j.state.as_str())),
    ]))
}

/// Computes an injective, order-independent canonical BLAKE3 digest for V2 sealed epoch state,
/// chaining cleanly atop the V1 checkpoint digest (`ADR-0135`).
pub fn compute_checkpoint_snapshot_hash_v2(
    hdr: &EpochSnapshotHeader<'_>,
    items: &[EpochCheckpointItem],
    sales: &[EpochCheckpointSale],
    catalog_entries: &[EpochCheckpointCatalogEntry],
    cost_entries: &[EpochCheckpointCostEntry],
    journal_events: &[EpochCheckpointJournalEvent],
) -> Result<Hash32, DomainError> {
    let base_v1 = compute_checkpoint_snapshot_hash(hdr, items, sales)?;
    let mut sorted_cat: BTreeMap<[u8; UUID_LEN], &EpochCheckpointCatalogEntry> = BTreeMap::new();
    for entry in catalog_entries {
        if sorted_cat
            .insert(*entry.item_id.as_bytes(), entry)
            .is_some()
        {
            return Err(DomainError::DuplicateMapKey);
        }
    }
    let mut sorted_cost: BTreeMap<[u8; UUID_LEN], &EpochCheckpointCostEntry> = BTreeMap::new();
    for entry in cost_entries {
        if sorted_cost
            .insert(*entry.item_id.as_bytes(), entry)
            .is_some()
        {
            return Err(DomainError::DuplicateMapKey);
        }
    }
    let mut sorted_journals: BTreeMap<[u8; UUID_LEN], &EpochCheckpointJournalEvent> =
        BTreeMap::new();
    for entry in journal_events {
        if sorted_journals
            .insert(*entry.event_id.as_bytes(), entry)
            .is_some()
        {
            return Err(DomainError::DuplicateMapKey);
        }
    }

    let counts = encode(&CborValue::Map(vec![
        ("base_v1", CborValue::Bytes(base_v1.as_bytes())),
        (
            "catalog_count",
            CborValue::Uint(
                u64::try_from(sorted_cat.len()).map_err(|_| DomainError::CborLengthOverflow)?,
            ),
        ),
        (
            "cost_count",
            CborValue::Uint(
                u64::try_from(sorted_cost.len()).map_err(|_| DomainError::CborLengthOverflow)?,
            ),
        ),
        (
            "journal_count",
            CborValue::Uint(
                u64::try_from(sorted_journals.len())
                    .map_err(|_| DomainError::CborLengthOverflow)?,
            ),
        ),
    ]))?;

    let mut preimage = Vec::with_capacity(
        EPOCH_CHECKPOINT_V2_HASH_PREFIX
            .len()
            .saturating_add(counts.len()),
    );
    preimage.extend_from_slice(EPOCH_CHECKPOINT_V2_HASH_PREFIX);
    preimage.extend_from_slice(&counts);
    for entry in sorted_cat.values() {
        preimage.extend_from_slice(&encode_v2_catalog_row(entry)?);
    }
    for entry in sorted_cost.values() {
        preimage.extend_from_slice(&encode_v2_cost_row(entry)?);
    }
    for entry in sorted_journals.values() {
        preimage.extend_from_slice(&encode_v2_journal_row(entry)?);
    }
    Ok(compute_event_hash(&preimage))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quarantine_ttl_exact_90d_boundary_uses_occurred_at_only() {
        let occurred = 1_000_000_000_000_i64;
        let just_before = occurred + QUARANTINE_TTL_MICROS - 1;
        let exact = occurred + QUARANTINE_TTL_MICROS;
        assert!(!is_beyond_quarantine_ttl(occurred, just_before));
        assert!(is_beyond_quarantine_ttl(occurred, exact));
        assert!(is_beyond_quarantine_ttl(occurred, exact + 1_000_000));
        assert!(!is_beyond_quarantine_ttl(occurred, occurred - 1));
    }

    #[test]
    fn candidate_frontier_respects_90d_floor_and_unreleased_bounds() {
        let now = 20_000_000_000_000_i64;
        let base_only = compute_candidate_frontier_us(EpochFrontierInput {
            now_us: now,
            offline_window_us: 86_400_000_000,
            min_pending_occurred_at_us: None,
            min_releasable_quarantine_occurred_at_us: None,
        });
        assert_eq!(base_only, now - QUARANTINE_TTL_MICROS);

        let p_ts = base_only - 5_000_000;
        let q_ts = base_only - 10_000_000;
        let bounded = compute_candidate_frontier_us(EpochFrontierInput {
            now_us: now,
            offline_window_us: 86_400_000_000,
            min_pending_occurred_at_us: Some(p_ts),
            min_releasable_quarantine_occurred_at_us: Some(q_ts),
        });
        assert_eq!(bounded, q_ts);
    }

    #[test]
    fn seal_decision_holds_when_offline_window_increase_lowers_candidate() {
        let prev = Some((500, 10));
        let hold = decide_epoch_seal(prev, 400, 12);
        assert_eq!(
            hold,
            EpochSealDecision::Hold {
                raw_candidate_frontier_us: 400,
                prev_frontier_us: 500,
                prev_last_server_seq: 10,
            }
        );

        assert!(matches!(
            decide_epoch_seal(prev, 500, 10),
            EpochSealDecision::Hold { .. }
        ));

        assert_eq!(
            decide_epoch_seal(prev, 500, 11),
            EpochSealDecision::Seal {
                frontier_us: 500,
                last_server_seq: 11,
            }
        );
    }

    #[test]
    fn snapshot_hash_is_order_independent_and_rejects_duplicates() {
        let tenant = [0x11; 16];
        let item_a = EpochCheckpointItem {
            item_id: ItemId::from_bytes([0x01; 16]),
            positive_scaled: 10_000,
            negative_scaled: 20_000,
            net_stock_scaled: -10_000,
            oversell_flag: true,
        };
        let item_b = EpochCheckpointItem {
            item_id: ItemId::from_bytes([0x02; 16]),
            positive_scaled: 50_000,
            negative_scaled: 0,
            net_stock_scaled: 50_000,
            oversell_flag: false,
        };
        let sale_a = EpochCheckpointSale {
            sale_event_id: EventId::from_bytes([0x0a; 16]),
            state: EpochCheckpointSaleState::Active,
            sale_payload: Some(vec![0xa1, 0x61, 0x61, 0x01]),
        };
        let sale_b = EpochCheckpointSale {
            sale_event_id: EventId::from_bytes([0x0b; 16]),
            state: EpochCheckpointSaleState::Reversed,
            sale_payload: None,
        };

        let hdr = EpochSnapshotHeader {
            tenant_id: &tenant,
            projector_name: "pos_m1_catalog",
            epoch_seq: 1,
            frontier_us: 1_000_000,
            offline_window_us: 7_776_000_000_000,
            last_server_seq: 5,
        };
        let h1 = compute_checkpoint_snapshot_hash(
            &hdr,
            &[item_a, item_b],
            &[sale_a.clone(), sale_b.clone()],
        );
        let h2 =
            compute_checkpoint_snapshot_hash(&hdr, &[item_b, item_a], &[sale_b, sale_a.clone()]);
        assert_eq!(h1, h2);

        let dup = compute_checkpoint_snapshot_hash(&hdr, &[item_a, item_a], &[sale_a]);
        assert_eq!(dup, Err(DomainError::DuplicateMapKey));
    }
}
