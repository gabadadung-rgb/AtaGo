//! Known-answer vectors of the V5 epoch checkpoint digest (Fase 12B-2).
//! The expected hashes come from an independent computation (Python + BLAKE3) over the byte
//! specification, not from this crate. They are immutable: when a vector fails, fix the code.

use atago_core::checkpoint_12b1a::EpochCheckpointMasterRow;
use atago_core::checkpoint_12b2::{
    compute_checkpoint_snapshot_hash_v5, EpochCheckpointV5State, V5_TABLE_CASHIER_SHIFTS,
    V5_TABLE_DAILY_CLOSES, V5_TABLE_TREASURY_BALANCES, V5_TABLE_TREASURY_MOVEMENTS,
};
use atago_core::error::DomainError;
use atago_core::ids::Hash32;

const EMPTY_STATE_HASH: &str = "d267360804b36cbff374c1bf962eaa1d7e8173d1bb0241cb639e94166090cbbc";
const FOUR_TABLE_HASH: &str = "4886de221f364f968ff82850a0d519ad5062a07b2962594d93cb2ae55dad9226";

fn base_v4() -> Hash32 {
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
fn v5_empty_state_matches_the_independent_vector() -> Result<(), DomainError> {
    let hash =
        compute_checkpoint_snapshot_hash_v5(&base_v4(), &EpochCheckpointV5State { rows: &[] })?;
    assert_eq!(hex(&hash), EMPTY_STATE_HASH);
    Ok(())
}

#[test]
fn v5_four_table_state_matches_the_independent_vector() -> Result<(), DomainError> {
    let rows = [
        row(V5_TABLE_CASHIER_SHIFTS, &[1], b"shift"),
        row(V5_TABLE_TREASURY_BALANCES, &[2, 3], b"balance"),
        row(V5_TABLE_TREASURY_MOVEMENTS, &[4], b"movement"),
        row(V5_TABLE_DAILY_CLOSES, &[5, 6], b"close"),
    ];
    let hash =
        compute_checkpoint_snapshot_hash_v5(&base_v4(), &EpochCheckpointV5State { rows: &rows })?;
    assert_eq!(hex(&hash), FOUR_TABLE_HASH);
    Ok(())
}
