//! Canonical snapshot contract for Fase 12B-3 projection state (Checkpoint Epoch V6 + MMR Peaks,
//! SPEC-12B3-009, SPEC-12B3-035, SPEC-12B3-036; ADR-0168).
//!
//! V6 wraps `snapshot_hash_v5`, binds the 7 mutable 12B-3 tables as canonical snapshot rows,
//! binds the 7 immutable append-only 12B-3 tables via streaming digests (`D2 = B`), and anchors
//! the tenant event ledger via `mmr_leaf_count` and `mmr_root` (`D4/D5`).

use std::collections::BTreeMap;

use crate::cbor::{encode, CborValue};
use crate::checkpoint_12b1a::{encode_master_row, ordered_unique, EpochCheckpointMasterRow};
use crate::checkpoint_12b3_digest::{AppendOnlyTableDigest, AppendOnlyTableHasher};
use crate::constants::EPOCH_CHECKPOINT_V6_HASH_PREFIX;
use crate::error::DomainError;
use crate::ids::Hash32;
use crate::mmr::compute_mmr_root;

// --- 7 Mutable Snapshot Tables (persisted in `projection_epoch_checkpoint_v6_rows`) ---
pub const V6_TABLE_CUSTOMER_CREDIT_POLICIES: &str = "customer_credit_policies";
pub const V6_TABLE_CUSTOMER_ADVANCE_BALANCES: &str = "customer_advance_balances";
pub const V6_TABLE_AR_OPEN_INVOICES: &str = "ar_open_invoices";
pub const V6_TABLE_CONTAINER_LOCATION_BALANCES: &str = "container_location_balances";
pub const V6_TABLE_CUSTOMER_CONTAINER_BALANCES: &str = "customer_container_balances";
pub const V6_TABLE_SUPPLIER_CONTAINER_BALANCES: &str = "supplier_container_balances";
pub const V6_TABLE_DAILY_ACCOUNT_ROLLUPS: &str = "daily_account_rollups";

/// The only 7 mutable table names allowed inside V6 snapshot rows.
pub const CHECKPOINT_V6_SNAPSHOT_TABLES: [&str; 7] = [
    V6_TABLE_CUSTOMER_CREDIT_POLICIES,
    V6_TABLE_CUSTOMER_ADVANCE_BALANCES,
    V6_TABLE_AR_OPEN_INVOICES,
    V6_TABLE_CONTAINER_LOCATION_BALANCES,
    V6_TABLE_CUSTOMER_CONTAINER_BALANCES,
    V6_TABLE_SUPPLIER_CONTAINER_BALANCES,
    V6_TABLE_DAILY_ACCOUNT_ROLLUPS,
];

// --- 7 Immutable Append-Only Tables (sealed via streaming digests, ADR-0168 D2) ---
pub const V6_APPEND_SALE_STOCK_ALLOCATIONS: &str = "sale_stock_allocations";
pub const V6_APPEND_SALES_RETURN_LINES: &str = "sales_return_lines";
pub const V6_APPEND_CUSTOMER_ADVANCE_MOVEMENTS: &str = "customer_advance_movements";
pub const V6_APPEND_SUPPLIER_AP_SETTLEMENTS: &str = "supplier_ap_settlements";
pub const V6_APPEND_AR_SETTLEMENTS: &str = "ar_settlements";
pub const V6_APPEND_AR_SETTLEMENT_ALLOCATIONS: &str = "ar_settlement_allocations";
pub const V6_APPEND_CONTAINER_MOVEMENTS: &str = "container_movements";

/// The exact 7 immutable append-only table names sealed via streaming digests in V6.
pub const CHECKPOINT_V6_APPEND_TABLES: [&str; 7] = [
    V6_APPEND_SALE_STOCK_ALLOCATIONS,
    V6_APPEND_SALES_RETURN_LINES,
    V6_APPEND_CUSTOMER_ADVANCE_MOVEMENTS,
    V6_APPEND_SUPPLIER_AP_SETTLEMENTS,
    V6_APPEND_AR_SETTLEMENTS,
    V6_APPEND_AR_SETTLEMENT_ALLOCATIONS,
    V6_APPEND_CONTAINER_MOVEMENTS,
];

/// Complete set of streaming digests for the 7 immutable append-only 12B-3 tables.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EpochCheckpointV6AppendDigests {
    pub sale_stock_allocations: AppendOnlyTableDigest,
    pub sales_return_lines: AppendOnlyTableDigest,
    pub customer_advance_movements: AppendOnlyTableDigest,
    pub supplier_ap_settlements: AppendOnlyTableDigest,
    pub ar_settlements: AppendOnlyTableDigest,
    pub ar_settlement_allocations: AppendOnlyTableDigest,
    pub container_movements: AppendOnlyTableDigest,
}

impl EpochCheckpointV6AppendDigests {
    /// Builds canonical empty (0-row) domain-separated digests for all 7 append-only tables.
    pub fn empty() -> Result<Self, DomainError> {
        Ok(Self {
            sale_stock_allocations: AppendOnlyTableHasher::new(V6_APPEND_SALE_STOCK_ALLOCATIONS)?
                .finish(),
            sales_return_lines: AppendOnlyTableHasher::new(V6_APPEND_SALES_RETURN_LINES)?.finish(),
            customer_advance_movements: AppendOnlyTableHasher::new(
                V6_APPEND_CUSTOMER_ADVANCE_MOVEMENTS,
            )?
            .finish(),
            supplier_ap_settlements: AppendOnlyTableHasher::new(V6_APPEND_SUPPLIER_AP_SETTLEMENTS)?
                .finish(),
            ar_settlements: AppendOnlyTableHasher::new(V6_APPEND_AR_SETTLEMENTS)?.finish(),
            ar_settlement_allocations: AppendOnlyTableHasher::new(
                V6_APPEND_AR_SETTLEMENT_ALLOCATIONS,
            )?
            .finish(),
            container_movements: AppendOnlyTableHasher::new(V6_APPEND_CONTAINER_MOVEMENTS)?
                .finish(),
        })
    }
}

/// Complete Fase 12B-3 projection + MMR state folded into the V6 snapshot digest.
#[derive(Debug, Clone, Copy)]
pub struct EpochCheckpointV6State<'a> {
    pub rows: &'a [EpochCheckpointMasterRow],
    pub append_digests: &'a EpochCheckpointV6AppendDigests,
    pub mmr_leaf_count: u64,
    pub mmr_peaks: &'a [Hash32],
}

type SortedRows<'a> = BTreeMap<(&'a str, &'a [u8]), &'a EpochCheckpointMasterRow>;

fn validate_snapshot_tables(rows: &[EpochCheckpointMasterRow]) -> Result<(), DomainError> {
    let all_known = rows
        .iter()
        .all(|row| CHECKPOINT_V6_SNAPSHOT_TABLES.contains(&row.table_name.as_str()));
    if all_known {
        Ok(())
    } else {
        Err(DomainError::MalformedCbor)
    }
}

fn count_table(sorted: &SortedRows<'_>, table: &str) -> u64 {
    sorted.keys().filter(|(name, _)| *name == table).count() as u64
}

fn encode_v6_header(
    base_v5: &Hash32,
    mmr_leaf_count: u64,
    mmr_root: &Hash32,
    digests: &EpochCheckpointV6AppendDigests,
    sorted: &SortedRows<'_>,
) -> Result<Vec<u8>, DomainError> {
    encode(&CborValue::Map(vec![
        (
            "ar_open_invoice_count",
            CborValue::Uint(count_table(sorted, V6_TABLE_AR_OPEN_INVOICES)),
        ),
        (
            "ar_settlement_allocation_count",
            CborValue::Uint(digests.ar_settlement_allocations.row_count),
        ),
        (
            "ar_settlement_allocation_digest",
            CborValue::Bytes(digests.ar_settlement_allocations.digest.as_bytes()),
        ),
        (
            "ar_settlement_count",
            CborValue::Uint(digests.ar_settlements.row_count),
        ),
        (
            "ar_settlement_digest",
            CborValue::Bytes(digests.ar_settlements.digest.as_bytes()),
        ),
        ("base_v5", CborValue::Bytes(base_v5.as_bytes())),
        (
            "container_location_balance_count",
            CborValue::Uint(count_table(sorted, V6_TABLE_CONTAINER_LOCATION_BALANCES)),
        ),
        (
            "container_movement_count",
            CborValue::Uint(digests.container_movements.row_count),
        ),
        (
            "container_movement_digest",
            CborValue::Bytes(digests.container_movements.digest.as_bytes()),
        ),
        (
            "customer_advance_balance_count",
            CborValue::Uint(count_table(sorted, V6_TABLE_CUSTOMER_ADVANCE_BALANCES)),
        ),
        (
            "customer_advance_movement_count",
            CborValue::Uint(digests.customer_advance_movements.row_count),
        ),
        (
            "customer_advance_movement_digest",
            CborValue::Bytes(digests.customer_advance_movements.digest.as_bytes()),
        ),
        (
            "customer_container_balance_count",
            CborValue::Uint(count_table(sorted, V6_TABLE_CUSTOMER_CONTAINER_BALANCES)),
        ),
        (
            "customer_credit_policy_count",
            CborValue::Uint(count_table(sorted, V6_TABLE_CUSTOMER_CREDIT_POLICIES)),
        ),
        (
            "daily_account_rollup_count",
            CborValue::Uint(count_table(sorted, V6_TABLE_DAILY_ACCOUNT_ROLLUPS)),
        ),
        ("mmr_leaf_count", CborValue::Uint(mmr_leaf_count)),
        ("mmr_root", CborValue::Bytes(mmr_root.as_bytes())),
        (
            "sale_stock_allocation_count",
            CborValue::Uint(digests.sale_stock_allocations.row_count),
        ),
        (
            "sale_stock_allocation_digest",
            CborValue::Bytes(digests.sale_stock_allocations.digest.as_bytes()),
        ),
        (
            "sales_return_line_count",
            CborValue::Uint(digests.sales_return_lines.row_count),
        ),
        (
            "sales_return_line_digest",
            CborValue::Bytes(digests.sales_return_lines.digest.as_bytes()),
        ),
        (
            "supplier_ap_settlement_count",
            CborValue::Uint(digests.supplier_ap_settlements.row_count),
        ),
        (
            "supplier_ap_settlement_digest",
            CborValue::Bytes(digests.supplier_ap_settlements.digest.as_bytes()),
        ),
        (
            "supplier_container_balance_count",
            CborValue::Uint(count_table(sorted, V6_TABLE_SUPPLIER_CONTAINER_BALANCES)),
        ),
    ]))
}

/// Computes an order-independent V6 snapshot digest over the verified V5 hash, all 7 mutable
/// 12B-3 snapshot tables, all 7 immutable append-only table digests, and the verified MMR root.
pub fn compute_checkpoint_snapshot_hash_v6(
    base_v5: &Hash32,
    v6: &EpochCheckpointV6State<'_>,
) -> Result<Hash32, DomainError> {
    validate_snapshot_tables(v6.rows)?;
    let mmr_root = compute_mmr_root(v6.mmr_leaf_count, v6.mmr_peaks)?;
    let sorted = ordered_unique(v6.rows, |r| (r.table_name.as_str(), r.key.as_slice()))?;
    let header = encode_v6_header(
        base_v5,
        v6.mmr_leaf_count,
        &mmr_root,
        v6.append_digests,
        &sorted,
    )?;

    let mut hasher = blake3::Hasher::new();
    hasher.update(EPOCH_CHECKPOINT_V6_HASH_PREFIX);
    hasher.update(&header);
    for row in sorted.values() {
        hasher.update(&encode_master_row(row)?);
    }
    Ok(Hash32::from_bytes(*hasher.finalize().as_bytes()))
}
