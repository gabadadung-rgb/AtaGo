//! Known-answer vectors of the V6 epoch checkpoint digest and MMR root (Fase 12B-3, ADR-0168).
//! The expected hashes come from an independent computation (pure Python BLAKE3 + CBOR) over the
//! byte specification, self-verified against the frozen V5 golden vectors. They are immutable:
//! when a vector fails, fix the code.

use atago_core::checkpoint_12b1a::EpochCheckpointMasterRow;
use atago_core::checkpoint_12b3::{
    compute_checkpoint_snapshot_hash_v6, EpochCheckpointV6AppendDigests, EpochCheckpointV6State,
    V6_APPEND_AR_SETTLEMENTS, V6_APPEND_AR_SETTLEMENT_ALLOCATIONS, V6_APPEND_CONTAINER_MOVEMENTS,
    V6_APPEND_CUSTOMER_ADVANCE_MOVEMENTS, V6_APPEND_SALES_RETURN_LINES,
    V6_APPEND_SALE_STOCK_ALLOCATIONS, V6_APPEND_SUPPLIER_AP_SETTLEMENTS, V6_TABLE_AR_OPEN_INVOICES,
    V6_TABLE_CONTAINER_LOCATION_BALANCES, V6_TABLE_CUSTOMER_ADVANCE_BALANCES,
    V6_TABLE_CUSTOMER_CONTAINER_BALANCES, V6_TABLE_CUSTOMER_CREDIT_POLICIES,
    V6_TABLE_DAILY_ACCOUNT_ROLLUPS, V6_TABLE_SUPPLIER_CONTAINER_BALANCES,
};
use atago_core::checkpoint_12b3_digest::compute_append_table_digest;
use atago_core::error::DomainError;
use atago_core::ids::Hash32;
use atago_core::mmr::MmrAccumulator;

const MMR_EMPTY_ROOT_HASH: &str =
    "cf5aa142f9fdb450aeb3c234c504ad1513cbfbddb959b596aee1c7b89616b2a9";
const MMR_THREE_LEAF_ROOT_HASH: &str =
    "ac225171dddc7a0c36bab8e62ceae611afe4801773a3e9945eb903a83f9b2465";
const V6_EMPTY_STATE_HASH: &str =
    "1c688533f48b5845e2f381ba912d99bd07068882a644db3f4be93d6a5e5010f3";
const V6_FULL_STATE_HASH: &str = "a21e1f9171a4dcf1169342361951fd743d80d96dc69272c8b7bf45dc1e0d628e";

fn base_v5() -> Hash32 {
    Hash32::from_bytes(std::array::from_fn(|i| u8::try_from(i).unwrap_or(0)))
}

fn hex(hash: &Hash32) -> String {
    hash.as_bytes().iter().map(|b| format!("{b:02x}")).collect()
}

fn row(table: &str, key: &[u8], body: &[u8]) -> EpochCheckpointMasterRow {
    EpochCheckpointMasterRow {
        table_name: table.to_owned(),
        key: key.to_vec(),
        canonical_row: body.to_vec(),
    }
}

#[test]
fn mmr_empty_and_three_leaf_roots_match_independent_vectors() -> Result<(), DomainError> {
    let empty = MmrAccumulator::new();
    assert_eq!(hex(&empty.root()?), MMR_EMPTY_ROOT_HASH);

    let mut acc = MmrAccumulator::new();
    acc.push_leaf(&Hash32::from_bytes([0x11; 32]))?;
    acc.push_leaf(&Hash32::from_bytes([0x22; 32]))?;
    acc.push_leaf(&Hash32::from_bytes([0x33; 32]))?;
    assert_eq!(acc.leaf_count(), 3);
    assert_eq!(acc.peaks().len(), 2);
    assert_eq!(hex(&acc.root()?), MMR_THREE_LEAF_ROOT_HASH);
    Ok(())
}

#[test]
fn v6_empty_state_matches_independent_vector() -> Result<(), DomainError> {
    let empty_digests = EpochCheckpointV6AppendDigests::empty()?;
    let hash = compute_checkpoint_snapshot_hash_v6(
        &base_v5(),
        &EpochCheckpointV6State {
            rows: &[],
            append_digests: &empty_digests,
            mmr_leaf_count: 0,
            mmr_peaks: &[],
        },
    )?;
    assert_eq!(hex(&hash), V6_EMPTY_STATE_HASH);
    Ok(())
}

#[test]
fn v6_full_fourteen_table_and_mmr_state_matches_independent_vector() -> Result<(), DomainError> {
    let snap_rows = [
        row(V6_TABLE_CUSTOMER_CREDIT_POLICIES, &[1], b"policy"),
        row(V6_TABLE_CUSTOMER_ADVANCE_BALANCES, &[2], b"advance"),
        row(V6_TABLE_AR_OPEN_INVOICES, &[3], b"invoice"),
        row(V6_TABLE_CONTAINER_LOCATION_BALANCES, &[4], b"cloc"),
        row(V6_TABLE_CUSTOMER_CONTAINER_BALANCES, &[5], b"ccust"),
        row(V6_TABLE_SUPPLIER_CONTAINER_BALANCES, &[6], b"csupp"),
        row(V6_TABLE_DAILY_ACCOUNT_ROLLUPS, &[7], b"rollup"),
    ];
    let append_digests = EpochCheckpointV6AppendDigests {
        sale_stock_allocations: compute_append_table_digest(
            V6_APPEND_SALE_STOCK_ALLOCATIONS,
            &[row(V6_APPEND_SALE_STOCK_ALLOCATIONS, &[11], b"salloc")],
        )?,
        sales_return_lines: compute_append_table_digest(
            V6_APPEND_SALES_RETURN_LINES,
            &[row(V6_APPEND_SALES_RETURN_LINES, &[12], b"retline")],
        )?,
        customer_advance_movements: compute_append_table_digest(
            V6_APPEND_CUSTOMER_ADVANCE_MOVEMENTS,
            &[row(V6_APPEND_CUSTOMER_ADVANCE_MOVEMENTS, &[13], b"advmov")],
        )?,
        supplier_ap_settlements: compute_append_table_digest(
            V6_APPEND_SUPPLIER_AP_SETTLEMENTS,
            &[row(V6_APPEND_SUPPLIER_AP_SETTLEMENTS, &[14], b"apset")],
        )?,
        ar_settlements: compute_append_table_digest(
            V6_APPEND_AR_SETTLEMENTS,
            &[row(V6_APPEND_AR_SETTLEMENTS, &[15], b"arset")],
        )?,
        ar_settlement_allocations: compute_append_table_digest(
            V6_APPEND_AR_SETTLEMENT_ALLOCATIONS,
            &[row(V6_APPEND_AR_SETTLEMENT_ALLOCATIONS, &[16], b"aralloc")],
        )?,
        container_movements: compute_append_table_digest(
            V6_APPEND_CONTAINER_MOVEMENTS,
            &[row(V6_APPEND_CONTAINER_MOVEMENTS, &[17], b"cmov")],
        )?,
    };
    let mut acc = MmrAccumulator::new();
    acc.push_leaf(&Hash32::from_bytes([0x11; 32]))?;
    acc.push_leaf(&Hash32::from_bytes([0x22; 32]))?;
    acc.push_leaf(&Hash32::from_bytes([0x33; 32]))?;

    let hash = compute_checkpoint_snapshot_hash_v6(
        &base_v5(),
        &EpochCheckpointV6State {
            rows: &snap_rows,
            append_digests: &append_digests,
            mmr_leaf_count: acc.leaf_count(),
            mmr_peaks: acc.peaks(),
        },
    )?;
    assert_eq!(hex(&hash), V6_FULL_STATE_HASH);
    Ok(())
}
