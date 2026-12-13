//! Canonical snapshot contract for Fase 12B-1A projection state.

use std::collections::BTreeMap;

use crate::cbor::{encode, CborValue};
use crate::constants::{EPOCH_CHECKPOINT_V3_HASH_PREFIX, UUID_LEN};
use crate::epoch_checkpoint::{compute_checkpoint_snapshot_hash_v2, EpochSnapshotHeader};
use crate::error::DomainError;
use crate::ids::{Hash32, ItemId};
use crate::{chain_hash::compute_event_hash, epoch_checkpoint::EpochCheckpointCatalogEntry};

const STOCK_DECIMAL_INTEGER_DIGITS: usize = 14;
const STOCK_DECIMAL_SCALE: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpochCheckpointMasterRow {
    pub table_name: String,
    pub key: Vec<u8>,
    pub canonical_row: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpochCheckpointStockBalance {
    pub location_id: [u8; UUID_LEN],
    pub item_id: ItemId,
    pub batch_code: String,
    pub expiry_date: String,
    pub qty: String,
    pub needs_review: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpochCheckpointStockCostBalance {
    pub location_id: [u8; UUID_LEN],
    pub item_id: ItemId,
    pub owned_qty: String,
    pub total_cost_minor: i64,
    pub avg_unit_cost_minor: i64,
    pub needs_review: bool,
}

pub(crate) fn ordered_unique<'a, T, K: Ord>(
    entries: &'a [T],
    key: impl Fn(&'a T) -> K,
) -> Result<BTreeMap<K, &'a T>, DomainError> {
    let mut sorted = BTreeMap::new();
    for entry in entries {
        if sorted.insert(key(entry), entry).is_some() {
            return Err(DomainError::DuplicateMapKey);
        }
    }
    Ok(sorted)
}

pub(crate) fn encode_master_row(row: &EpochCheckpointMasterRow) -> Result<Vec<u8>, DomainError> {
    if row.table_name.is_empty() || row.key.is_empty() || row.canonical_row.is_empty() {
        return Err(DomainError::MalformedCbor);
    }
    encode(&CborValue::Map(vec![
        ("key", CborValue::Bytes(&row.key)),
        ("row", CborValue::Bytes(&row.canonical_row)),
        ("table", CborValue::Text(&row.table_name)),
    ]))
}

fn encode_stock_balance(row: &EpochCheckpointStockBalance) -> Result<Vec<u8>, DomainError> {
    encode(&CborValue::Map(vec![
        ("batch_code", CborValue::Text(&row.batch_code)),
        ("expiry_date", CborValue::Text(&row.expiry_date)),
        ("item_id", CborValue::Bytes(row.item_id.as_bytes())),
        ("location_id", CborValue::Bytes(&row.location_id)),
        ("needs_review", CborValue::Uint(u64::from(row.needs_review))),
        ("qty", CborValue::Text(&row.qty)),
    ]))
}

fn encode_stock_cost_balance(
    row: &EpochCheckpointStockCostBalance,
) -> Result<Vec<u8>, DomainError> {
    if row.total_cost_minor < 0 || row.avg_unit_cost_minor < 0 {
        return Err(DomainError::MalformedCbor);
    }
    encode(&CborValue::Map(vec![
        (
            "avg_unit_cost_minor",
            CborValue::Uint(row.avg_unit_cost_minor as u64),
        ),
        ("item_id", CborValue::Bytes(row.item_id.as_bytes())),
        ("location_id", CborValue::Bytes(&row.location_id)),
        ("needs_review", CborValue::Uint(u64::from(row.needs_review))),
        ("owned_qty", CborValue::Text(&row.owned_qty)),
        (
            "total_cost_minor",
            CborValue::Uint(row.total_cost_minor as u64),
        ),
    ]))
}

pub(crate) fn validate_decimal(raw: &str) -> Result<(), DomainError> {
    let unsigned = raw.strip_prefix('-').unwrap_or(raw);
    let (whole_digits, fraction) = unsigned.split_once('.').ok_or(DomainError::MalformedCbor)?;
    let value = whole_digits
        .parse::<u128>()
        .map_err(|_| DomainError::MalformedCbor)?;
    if whole_digits.is_empty()
        || whole_digits.len() > STOCK_DECIMAL_INTEGER_DIGITS
        || (whole_digits.len() > 1 && whole_digits.starts_with('0'))
        || !whole_digits.bytes().all(|b| b.is_ascii_digit())
        || fraction.len() != STOCK_DECIMAL_SCALE
        || !fraction.bytes().all(|b| b.is_ascii_digit())
        || (raw.starts_with('-') && value == 0 && fraction.bytes().all(|b| b == b'0'))
    {
        return Err(DomainError::MalformedCbor);
    }
    Ok(())
}

/// Complete Fase 12B-1A projection state folded into the V3 snapshot digest.
#[derive(Debug, Clone, Copy)]
pub struct EpochCheckpointV3State<'a> {
    pub master_rows: &'a [EpochCheckpointMasterRow],
    pub stock_balances: &'a [EpochCheckpointStockBalance],
    pub stock_cost_balances: &'a [EpochCheckpointStockCostBalance],
}

/// Computes an order-independent V3 hash over the complete V2 and 12B-1A state.
pub fn compute_checkpoint_snapshot_hash_v3(
    hdr: &EpochSnapshotHeader<'_>,
    items: &[crate::epoch_checkpoint::EpochCheckpointItem],
    sales: &[crate::epoch_checkpoint::EpochCheckpointSale],
    catalog_entries: &[EpochCheckpointCatalogEntry],
    cost_entries: &[crate::epoch_checkpoint::EpochCheckpointCostEntry],
    journal_events: &[crate::epoch_checkpoint::EpochCheckpointJournalEvent],
    v3: &EpochCheckpointV3State<'_>,
) -> Result<Hash32, DomainError> {
    let base_v2 = compute_checkpoint_snapshot_hash_v2(
        hdr,
        items,
        sales,
        catalog_entries,
        cost_entries,
        journal_events,
    )?;
    let sorted_master = ordered_unique(v3.master_rows, |r| {
        (r.table_name.as_str(), r.key.as_slice())
    })?;
    let sorted_stock = ordered_unique(v3.stock_balances, |r| {
        (
            r.location_id,
            *r.item_id.as_bytes(),
            r.batch_code.as_str(),
            r.expiry_date.as_str(),
        )
    })?;
    let sorted_cost = ordered_unique(v3.stock_cost_balances, |r| {
        (r.location_id, *r.item_id.as_bytes())
    })?;
    for row in v3.stock_balances {
        validate_decimal(&row.qty)?;
    }
    for row in v3.stock_cost_balances {
        validate_decimal(&row.owned_qty)?;
    }
    let counts = encode(&CborValue::Map(vec![
        ("base_v2", CborValue::Bytes(base_v2.as_bytes())),
        ("master_count", CborValue::Uint(sorted_master.len() as u64)),
        ("stock_count", CborValue::Uint(sorted_stock.len() as u64)),
        (
            "stock_cost_count",
            CborValue::Uint(sorted_cost.len() as u64),
        ),
    ]))?;
    let mut preimage = Vec::new();
    preimage.extend_from_slice(EPOCH_CHECKPOINT_V3_HASH_PREFIX);
    preimage.extend_from_slice(&counts);
    for row in sorted_master.values() {
        preimage.extend_from_slice(&encode_master_row(row)?);
    }
    for row in sorted_stock.values() {
        preimage.extend_from_slice(&encode_stock_balance(row)?);
    }
    for row in sorted_cost.values() {
        preimage.extend_from_slice(&encode_stock_cost_balance(row)?);
    }
    Ok(compute_event_hash(&preimage))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checkpoint_digest_covers_and_sorts_complete_12b1a_state() -> Result<(), DomainError> {
        let tenant = [0x31; UUID_LEN];
        let hdr = EpochSnapshotHeader {
            tenant_id: &tenant,
            projector_name: "pos_m1_catalog",
            epoch_seq: 1,
            frontier_us: 10,
            offline_window_us: 20,
            last_server_seq: 30,
        };
        let master_a = EpochCheckpointMasterRow {
            table_name: "locations".to_owned(),
            key: vec![1],
            canonical_row: b"a".to_vec(),
        };
        let master_b = EpochCheckpointMasterRow {
            table_name: "catalog_uoms".to_owned(),
            key: vec![2],
            canonical_row: b"b".to_vec(),
        };
        let stock = EpochCheckpointStockBalance {
            location_id: [4; UUID_LEN],
            item_id: ItemId::from_bytes([5; UUID_LEN]),
            batch_code: "B1".to_owned(),
            expiry_date: "2026-12-01".to_owned(),
            qty: "-1.2500".to_owned(),
            needs_review: true,
        };
        let cost = EpochCheckpointStockCostBalance {
            location_id: [4; UUID_LEN],
            item_id: ItemId::from_bytes([5; UUID_LEN]),
            owned_qty: "-1.2500".to_owned(),
            total_cost_minor: 0,
            avg_unit_cost_minor: 120,
            needs_review: true,
        };
        let v3_a = EpochCheckpointV3State {
            master_rows: &[master_a.clone(), master_b.clone()],
            stock_balances: std::slice::from_ref(&stock),
            stock_cost_balances: std::slice::from_ref(&cost),
        };
        let hash_a = compute_checkpoint_snapshot_hash_v3(&hdr, &[], &[], &[], &[], &[], &v3_a)?;
        let v3_b = EpochCheckpointV3State {
            master_rows: &[master_b, master_a],
            stock_balances: std::slice::from_ref(&stock),
            stock_cost_balances: std::slice::from_ref(&cost),
        };
        let hash_b = compute_checkpoint_snapshot_hash_v3(&hdr, &[], &[], &[], &[], &[], &v3_b)?;
        assert_eq!(hash_a, hash_b);
        let mut changed_stock = stock.clone();
        changed_stock.qty = "-1.0000".to_owned();
        let v3_changed = EpochCheckpointV3State {
            master_rows: &[
                EpochCheckpointMasterRow {
                    table_name: "locations".to_owned(),
                    key: vec![1],
                    canonical_row: b"a".to_vec(),
                },
                EpochCheckpointMasterRow {
                    table_name: "catalog_uoms".to_owned(),
                    key: vec![2],
                    canonical_row: b"b".to_vec(),
                },
            ],
            stock_balances: std::slice::from_ref(&changed_stock),
            stock_cost_balances: std::slice::from_ref(&cost),
        };
        let hash_changed =
            compute_checkpoint_snapshot_hash_v3(&hdr, &[], &[], &[], &[], &[], &v3_changed)?;
        assert_ne!(hash_a, hash_changed);
        let changed_cost = EpochCheckpointStockCostBalance {
            total_cost_minor: 1,
            ..cost
        };
        let v3_changed_cost = EpochCheckpointV3State {
            master_rows: &[
                EpochCheckpointMasterRow {
                    table_name: "locations".to_owned(),
                    key: vec![1],
                    canonical_row: b"a".to_vec(),
                },
                EpochCheckpointMasterRow {
                    table_name: "catalog_uoms".to_owned(),
                    key: vec![2],
                    canonical_row: b"b".to_vec(),
                },
            ],
            stock_balances: std::slice::from_ref(&stock),
            stock_cost_balances: std::slice::from_ref(&changed_cost),
        };
        let hash_changed_cost =
            compute_checkpoint_snapshot_hash_v3(&hdr, &[], &[], &[], &[], &[], &v3_changed_cost)?;
        assert_ne!(hash_a, hash_changed_cost);
        Ok(())
    }

    #[test]
    fn checkpoint_digest_rejects_duplicate_keys_and_invalid_costs() {
        let tenant = [0x31; UUID_LEN];
        let hdr = EpochSnapshotHeader {
            tenant_id: &tenant,
            projector_name: "pos_m1_catalog",
            epoch_seq: 1,
            frontier_us: 10,
            offline_window_us: 20,
            last_server_seq: 30,
        };
        let row = EpochCheckpointMasterRow {
            table_name: "locations".to_owned(),
            key: vec![1],
            canonical_row: b"a".to_vec(),
        };
        let v3 = EpochCheckpointV3State {
            master_rows: &[row.clone(), row],
            stock_balances: &[],
            stock_cost_balances: &[],
        };
        assert_eq!(
            compute_checkpoint_snapshot_hash_v3(&hdr, &[], &[], &[], &[], &[], &v3),
            Err(DomainError::DuplicateMapKey)
        );
        assert_eq!(validate_decimal("-0.0000"), Err(DomainError::MalformedCbor));
        assert_eq!(validate_decimal("01.0000"), Err(DomainError::MalformedCbor));
        assert_eq!(validate_decimal("1.0"), Err(DomainError::MalformedCbor));
        assert_eq!(validate_decimal("1"), Err(DomainError::MalformedCbor));
        assert_eq!(validate_decimal("1.00000"), Err(DomainError::MalformedCbor));
        assert_eq!(validate_decimal("1e3"), Err(DomainError::MalformedCbor));
        assert_eq!(validate_decimal("1.2500"), Ok(()));
    }
}
