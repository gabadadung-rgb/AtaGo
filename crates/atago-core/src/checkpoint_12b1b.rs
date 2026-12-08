//! Canonical snapshot contract for Fase 12B-1B projection state (V4 epoch checkpoint).

use std::collections::BTreeMap;

use crate::cbor::{encode, CborValue};
use crate::chain_hash::compute_event_hash;
use crate::checkpoint_12b1a::{encode_master_row, ordered_unique, EpochCheckpointMasterRow};
use crate::constants::EPOCH_CHECKPOINT_V4_HASH_PREFIX;
use crate::error::DomainError;
use crate::ids::Hash32;

/// Table name of the item recipe (BOM) header rows.
pub const V4_TABLE_ITEM_BOMS: &str = "item_boms";
/// Table name of the item recipe (BOM) component rows.
pub const V4_TABLE_ITEM_BOM_COMPONENTS: &str = "item_bom_components";
/// Table name of the serial number rows.
pub const V4_TABLE_SERIAL_NUMBERS: &str = "serial_numbers";
/// The only table names a V4 row may carry.
pub const CHECKPOINT_V4_TABLES: [&str; 3] = [
    V4_TABLE_ITEM_BOMS,
    V4_TABLE_ITEM_BOM_COMPONENTS,
    V4_TABLE_SERIAL_NUMBERS,
];

/// Complete Fase 12B-1B projection state folded into the V4 snapshot digest.
#[derive(Debug, Clone, Copy)]
pub struct EpochCheckpointV4State<'a> {
    pub rows: &'a [EpochCheckpointMasterRow],
}

type SortedRows<'a> = BTreeMap<(&'a str, &'a [u8]), &'a EpochCheckpointMasterRow>;

fn validate_tables(rows: &[EpochCheckpointMasterRow]) -> Result<(), DomainError> {
    let all_known = rows
        .iter()
        .all(|row| CHECKPOINT_V4_TABLES.contains(&row.table_name.as_str()));
    if all_known {
        Ok(())
    } else {
        Err(DomainError::MalformedCbor)
    }
}

fn count_table(sorted: &SortedRows<'_>, table: &str) -> u64 {
    sorted.keys().filter(|(name, _)| *name == table).count() as u64
}

fn encode_counts(base_v3: &Hash32, sorted: &SortedRows<'_>) -> Result<Vec<u8>, DomainError> {
    encode(&CborValue::Map(vec![
        ("base_v3", CborValue::Bytes(base_v3.as_bytes())),
        (
            "bom_component_count",
            CborValue::Uint(count_table(sorted, V4_TABLE_ITEM_BOM_COMPONENTS)),
        ),
        (
            "bom_count",
            CborValue::Uint(count_table(sorted, V4_TABLE_ITEM_BOMS)),
        ),
        (
            "serial_count",
            CborValue::Uint(count_table(sorted, V4_TABLE_SERIAL_NUMBERS)),
        ),
    ]))
}

/// Computes an order-independent V4 hash over the verified V3 hash and the 12B-1B rows.
pub fn compute_checkpoint_snapshot_hash_v4(
    base_v3: &Hash32,
    v4: &EpochCheckpointV4State<'_>,
) -> Result<Hash32, DomainError> {
    validate_tables(v4.rows)?;
    let sorted = ordered_unique(v4.rows, |r| (r.table_name.as_str(), r.key.as_slice()))?;
    let mut preimage = Vec::new();
    preimage.extend_from_slice(EPOCH_CHECKPOINT_V4_HASH_PREFIX);
    preimage.extend_from_slice(&encode_counts(base_v3, &sorted)?);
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
    use crate::constants::EPOCH_CHECKPOINT_V4_HASH_PREFIX;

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

    fn sample() -> [EpochCheckpointMasterRow; 3] {
        [
            row(V4_TABLE_ITEM_BOMS, &[1], b"bom"),
            row(V4_TABLE_ITEM_BOM_COMPONENTS, &[1, 2], b"component"),
            row(V4_TABLE_SERIAL_NUMBERS, &[3], b"serial"),
        ]
    }

    fn hash_of(base_v3: &Hash32, rows: &[EpochCheckpointMasterRow]) -> Result<Hash32, DomainError> {
        compute_checkpoint_snapshot_hash_v4(base_v3, &EpochCheckpointV4State { rows })
    }

    #[test]
    fn v4_digest_is_order_independent_and_sensitive_to_every_input() -> Result<(), DomainError> {
        let b = base(b"v3");
        let [bom, comp, serial] = sample();
        let hash_a = hash_of(&b, &[bom.clone(), comp.clone(), serial.clone()])?;
        let hash_b = hash_of(&b, &[serial.clone(), bom.clone(), comp.clone()])?;
        assert_eq!(hash_a, hash_b);
        assert_ne!(
            hash_a,
            hash_of(
                &base(b"other"),
                &[bom.clone(), comp.clone(), serial.clone()]
            )?
        );
        assert_ne!(hash_a, hash_of(&b, &[bom.clone(), comp.clone()])?);
        let changed_body = row(V4_TABLE_SERIAL_NUMBERS, &[3], b"serial2");
        assert_ne!(
            hash_a,
            hash_of(&b, &[bom.clone(), comp.clone(), changed_body])?
        );
        let changed_key = row(V4_TABLE_SERIAL_NUMBERS, &[4], b"serial");
        assert_ne!(hash_a, hash_of(&b, &[bom, comp, changed_key])?);
        Ok(())
    }

    #[test]
    fn v4_digest_of_empty_state_is_deterministic_and_differs_from_base() -> Result<(), DomainError>
    {
        let b = base(b"v3");
        let empty = hash_of(&b, &[])?;
        assert_eq!(empty, hash_of(&b, &[])?);
        assert_ne!(empty.as_bytes(), b.as_bytes());
        Ok(())
    }

    #[test]
    fn v4_digest_rejects_duplicate_keys() -> Result<(), DomainError> {
        let b = base(b"v3");
        let [bom, _, _] = sample();
        hash_of(&b, std::slice::from_ref(&bom))?;
        assert_eq!(
            hash_of(&b, &[bom.clone(), bom]),
            Err(DomainError::DuplicateMapKey)
        );
        Ok(())
    }

    #[test]
    fn v4_digest_rejects_foreign_tables_and_empty_fields() -> Result<(), DomainError> {
        let b = base(b"v3");
        hash_of(&b, &[row(V4_TABLE_ITEM_BOMS, &[1], b"bom")])?;
        for bad in [
            row("locations", &[1], b"x"),
            row("", &[1], b"x"),
            row(V4_TABLE_ITEM_BOMS, &[], b"x"),
            row(V4_TABLE_ITEM_BOMS, &[1], b""),
        ] {
            assert_eq!(hash_of(&b, &[bad]), Err(DomainError::MalformedCbor));
        }
        Ok(())
    }

    #[test]
    fn v4_digest_separates_identical_rows_in_different_tables() -> Result<(), DomainError> {
        let b = base(b"v3");
        let in_bom = hash_of(&b, &[row(V4_TABLE_ITEM_BOMS, &[1], b"same")])?;
        let in_serial = hash_of(&b, &[row(V4_TABLE_SERIAL_NUMBERS, &[1], b"same")])?;
        assert_ne!(in_bom, in_serial);
        Ok(())
    }

    #[test]
    fn v4_preimage_layout_matches_documented_bytes() -> Result<(), DomainError> {
        let b = base(b"v3");
        let [bom, comp, serial] = sample();
        let counts = encode(&CborValue::Map(vec![
            ("base_v3", CborValue::Bytes(b.as_bytes())),
            ("bom_component_count", CborValue::Uint(1)),
            ("bom_count", CborValue::Uint(1)),
            ("serial_count", CborValue::Uint(1)),
        ]))?;
        let mut expected = Vec::new();
        expected.extend_from_slice(EPOCH_CHECKPOINT_V4_HASH_PREFIX);
        expected.extend_from_slice(&counts);
        // Bytewise table order: "item_bom_components" < "item_boms" < "serial_numbers".
        for r in [&comp, &bom, &serial] {
            expected.extend_from_slice(&encode(&CborValue::Map(vec![
                ("key", CborValue::Bytes(&r.key)),
                ("row", CborValue::Bytes(&r.canonical_row)),
                ("table", CborValue::Text(&r.table_name)),
            ]))?);
        }
        assert_eq!(
            hash_of(&b, &[serial, bom, comp])?,
            compute_event_hash(&expected)
        );
        Ok(())
    }
}
