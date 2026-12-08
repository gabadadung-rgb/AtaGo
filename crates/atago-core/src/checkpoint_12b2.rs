//! Canonical snapshot contract for Fase 12B-2 projection state (V5 epoch checkpoint).

use std::collections::BTreeMap;

use crate::cbor::{encode, CborValue};
use crate::chain_hash::compute_event_hash;
use crate::checkpoint_12b1a::{encode_master_row, ordered_unique, EpochCheckpointMasterRow};
use crate::constants::EPOCH_CHECKPOINT_V5_HASH_PREFIX;
use crate::error::DomainError;
use crate::ids::Hash32;

/// Table name of the cashier shift rows.
pub const V5_TABLE_CASHIER_SHIFTS: &str = "cashier_shifts";
/// Table name of the treasury account balance rows.
pub const V5_TABLE_TREASURY_BALANCES: &str = "treasury_account_balances";
/// Table name of the treasury movement rows.
pub const V5_TABLE_TREASURY_MOVEMENTS: &str = "treasury_movements";
/// Table name of the branch daily close rows.
pub const V5_TABLE_DAILY_CLOSES: &str = "daily_closes";
/// The only table names a V5 row may carry.
pub const CHECKPOINT_V5_TABLES: [&str; 4] = [
    V5_TABLE_CASHIER_SHIFTS,
    V5_TABLE_TREASURY_BALANCES,
    V5_TABLE_TREASURY_MOVEMENTS,
    V5_TABLE_DAILY_CLOSES,
];

/// Complete Fase 12B-2 projection state folded into the V5 snapshot digest.
#[derive(Debug, Clone, Copy)]
pub struct EpochCheckpointV5State<'a> {
    pub rows: &'a [EpochCheckpointMasterRow],
}

type SortedRows<'a> = BTreeMap<(&'a str, &'a [u8]), &'a EpochCheckpointMasterRow>;

fn validate_tables(rows: &[EpochCheckpointMasterRow]) -> Result<(), DomainError> {
    let all_known = rows
        .iter()
        .all(|row| CHECKPOINT_V5_TABLES.contains(&row.table_name.as_str()));
    if all_known {
        Ok(())
    } else {
        Err(DomainError::MalformedCbor)
    }
}

fn count_table(sorted: &SortedRows<'_>, table: &str) -> u64 {
    sorted.keys().filter(|(name, _)| *name == table).count() as u64
}

fn encode_counts(base_v4: &Hash32, sorted: &SortedRows<'_>) -> Result<Vec<u8>, DomainError> {
    encode(&CborValue::Map(vec![
        ("base_v4", CborValue::Bytes(base_v4.as_bytes())),
        (
            "cashier_shift_count",
            CborValue::Uint(count_table(sorted, V5_TABLE_CASHIER_SHIFTS)),
        ),
        (
            "daily_close_count",
            CborValue::Uint(count_table(sorted, V5_TABLE_DAILY_CLOSES)),
        ),
        (
            "treasury_balance_count",
            CborValue::Uint(count_table(sorted, V5_TABLE_TREASURY_BALANCES)),
        ),
        (
            "treasury_movement_count",
            CborValue::Uint(count_table(sorted, V5_TABLE_TREASURY_MOVEMENTS)),
        ),
    ]))
}

/// Computes an order-independent V5 hash over the verified V4 hash and the 12B-2 rows.
pub fn compute_checkpoint_snapshot_hash_v5(
    base_v4: &Hash32,
    v5: &EpochCheckpointV5State<'_>,
) -> Result<Hash32, DomainError> {
    validate_tables(v5.rows)?;
    let sorted = ordered_unique(v5.rows, |r| (r.table_name.as_str(), r.key.as_slice()))?;
    let mut preimage = Vec::new();
    preimage.extend_from_slice(EPOCH_CHECKPOINT_V5_HASH_PREFIX);
    preimage.extend_from_slice(&encode_counts(base_v4, &sorted)?);
    for row in sorted.values() {
        preimage.extend_from_slice(&encode_master_row(row)?);
    }
    Ok(compute_event_hash(&preimage))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cbor::{encode, CborValue};
    use crate::chain_hash::compute_event_hash;
    use crate::checkpoint_12b1a::encode_master_row;
    use crate::checkpoint_12b1b::{
        compute_checkpoint_snapshot_hash_v4, EpochCheckpointV4State, V4_TABLE_ITEM_BOMS,
    };
    use crate::constants::EPOCH_CHECKPOINT_V5_HASH_PREFIX;

    fn base(tag: &[u8]) -> Hash32 {
        compute_event_hash(tag)
    }

    fn row(table: &str, key: &[u8], body: &[u8]) -> EpochCheckpointMasterRow {
        EpochCheckpointMasterRow {
            table_name: table.to_owned(),
            key: key.to_vec(),
            canonical_row: body.to_vec(),
        }
    }

    fn sample() -> [EpochCheckpointMasterRow; 4] {
        [
            row(V5_TABLE_CASHIER_SHIFTS, &[1], b"shift"),
            row(V5_TABLE_TREASURY_BALANCES, &[2, 3], b"balance"),
            row(V5_TABLE_TREASURY_MOVEMENTS, &[4], b"movement"),
            row(V5_TABLE_DAILY_CLOSES, &[5, 6], b"close"),
        ]
    }

    fn hash_of(base_v4: &Hash32, rows: &[EpochCheckpointMasterRow]) -> Result<Hash32, DomainError> {
        compute_checkpoint_snapshot_hash_v5(base_v4, &EpochCheckpointV5State { rows })
    }

    #[test]
    fn v5_digest_is_order_independent_and_sensitive_to_every_input() -> Result<(), DomainError> {
        let b = base(b"v4");
        let [shift, balance, movement, close] = sample();
        let all = [
            shift.clone(),
            balance.clone(),
            movement.clone(),
            close.clone(),
        ];
        let hash_a = hash_of(&b, &all)?;
        let shuffled = [
            close.clone(),
            shift.clone(),
            movement.clone(),
            balance.clone(),
        ];
        assert_eq!(hash_a, hash_of(&b, &shuffled)?);
        assert_ne!(hash_a, hash_of(&base(b"other"), &all)?);
        assert_ne!(
            hash_a,
            hash_of(&b, &[shift.clone(), balance.clone(), movement.clone()])?
        );
        let changed_body = row(V5_TABLE_DAILY_CLOSES, &[5, 6], b"close2");
        assert_ne!(
            hash_a,
            hash_of(
                &b,
                &[
                    shift.clone(),
                    balance.clone(),
                    movement.clone(),
                    changed_body
                ]
            )?
        );
        let changed_key = row(V5_TABLE_DAILY_CLOSES, &[5, 7], b"close");
        assert_ne!(
            hash_a,
            hash_of(&b, &[shift, balance, movement, changed_key])?
        );
        Ok(())
    }

    #[test]
    fn v5_digest_of_empty_state_is_deterministic_and_differs_from_base() -> Result<(), DomainError>
    {
        let b = base(b"v4");
        let empty = hash_of(&b, &[])?;
        assert_eq!(empty, hash_of(&b, &[])?);
        assert_ne!(empty.as_bytes(), b.as_bytes());
        Ok(())
    }

    #[test]
    fn v5_digest_rejects_duplicate_keys_but_allows_same_key_in_other_tables(
    ) -> Result<(), DomainError> {
        let b = base(b"v4");
        let shift = row(V5_TABLE_CASHIER_SHIFTS, &[1], b"shift");
        assert_eq!(
            hash_of(&b, &[shift.clone(), shift.clone()]),
            Err(DomainError::DuplicateMapKey)
        );
        let close_same_key = row(V5_TABLE_DAILY_CLOSES, &[1], b"close");
        hash_of(&b, &[shift, close_same_key])?;
        Ok(())
    }

    #[test]
    fn v5_digest_rejects_rows_from_foreign_tables() {
        let b = base(b"v4");
        for table in ["locations", V4_TABLE_ITEM_BOMS, ""] {
            let rows = [row(table, &[9], b"x")];
            assert_eq!(hash_of(&b, &rows), Err(DomainError::MalformedCbor));
        }
    }

    #[test]
    fn v5_digest_matches_the_documented_preimage_layout() -> Result<(), DomainError> {
        let b = base(b"v4");
        let rows = sample();
        let counts = encode(&CborValue::Map(vec![
            ("base_v4", CborValue::Bytes(b.as_bytes())),
            ("cashier_shift_count", CborValue::Uint(1)),
            ("daily_close_count", CborValue::Uint(1)),
            ("treasury_balance_count", CborValue::Uint(1)),
            ("treasury_movement_count", CborValue::Uint(1)),
        ]))?;
        let [shift, balance, movement, close] = &rows;
        let mut expected = Vec::new();
        expected.extend_from_slice(EPOCH_CHECKPOINT_V5_HASH_PREFIX);
        expected.extend_from_slice(&counts);
        for ordered in [shift, close, balance, movement] {
            expected.extend_from_slice(&encode_master_row(ordered)?);
        }
        assert_eq!(hash_of(&b, &rows)?, compute_event_hash(&expected));
        Ok(())
    }

    #[test]
    fn v5_digest_counts_each_table_separately() -> Result<(), DomainError> {
        let b = base(b"v4");
        let one = [row(V5_TABLE_CASHIER_SHIFTS, &[1], b"a")];
        let two = [
            row(V5_TABLE_CASHIER_SHIFTS, &[1], b"a"),
            row(V5_TABLE_CASHIER_SHIFTS, &[2], b"a"),
        ];
        assert_ne!(hash_of(&b, &one)?, hash_of(&b, &two)?);
        Ok(())
    }

    #[test]
    fn v5_digest_is_domain_separated_from_v4() -> Result<(), DomainError> {
        let b = base(b"v4");
        let v5 = hash_of(&b, &[])?;
        let v4 = compute_checkpoint_snapshot_hash_v4(&b, &EpochCheckpointV4State { rows: &[] })?;
        assert_ne!(v5, v4);
        Ok(())
    }

    #[test]
    fn v5_table_list_has_exactly_the_four_projection_tables() {
        assert_eq!(CHECKPOINT_V5_TABLES.len(), 4);
        assert!(CHECKPOINT_V5_TABLES.contains(&"treasury_account_balances"));
    }
}
