//! Pure epoch compaction frontier math and deterministic checkpoint digest (ADR-0134, Fase 9D-2).
//!
//! Zero I/O, zero floats, deterministic canonical CBOR + BLAKE3 hashing.

use std::collections::BTreeMap;

use crate::cbor::{encode, CborValue};
use crate::chain_hash::compute_event_hash;
use crate::constants::{
    EPOCH_CHECKPOINT_HASH_PREFIX, KEY_REVERSAL_OF, QUARANTINE_TTL_MICROS, UUID_LEN,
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
