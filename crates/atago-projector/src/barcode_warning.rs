//! Duplicate-barcode detection for master data (errata E-048, Fase 12B-1A slice D1).
//!
//! Zero I/O, zero floats. A barcode is a duplicate only when two or more distinct items
//! (`item_id`) share the same non-empty barcode. The same item sharing a barcode across
//! locations or units of measure is normal and never flagged. Central data uses a zero
//! `location_id` (errata E-049).

use std::collections::{BTreeMap, BTreeSet};

use atago_core::constants::UUID_LEN;

/// One sellable unit row considered for duplicate-barcode detection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BarcodeRow {
    pub item_id: [u8; UUID_LEN],
    pub location_id: [u8; UUID_LEN],
    pub uom_code: String,
    pub barcode: String,
}

/// Identity of a unit row that must carry `duplicate_barcode_warning = true`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct BarcodeKey {
    pub item_id: [u8; UUID_LEN],
    pub location_id: [u8; UUID_LEN],
    pub uom_code: String,
}

fn group_by_barcode(rows: &[BarcodeRow]) -> BTreeMap<&str, Vec<&BarcodeRow>> {
    let mut groups: BTreeMap<&str, Vec<&BarcodeRow>> = BTreeMap::new();
    for row in rows.iter().filter(|row| !row.barcode.is_empty()) {
        groups.entry(row.barcode.as_str()).or_default().push(row);
    }
    groups
}

fn has_distinct_items(group: &[&BarcodeRow]) -> bool {
    let items: BTreeSet<&[u8; UUID_LEN]> = group.iter().map(|row| &row.item_id).collect();
    items.len() > 1
}

fn key_of(row: &BarcodeRow) -> BarcodeKey {
    BarcodeKey {
        item_id: row.item_id,
        location_id: row.location_id,
        uom_code: row.uom_code.clone(),
    }
}

/// Returns every unit row that shares a non-empty barcode with a different item.
pub fn duplicate_barcode_keys(rows: &[BarcodeRow]) -> BTreeSet<BarcodeKey> {
    group_by_barcode(rows)
        .values()
        .filter(|group| has_distinct_items(group))
        .flatten()
        .copied()
        .map(key_of)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(item: u8, location: u8, uom: &str, barcode: &str) -> BarcodeRow {
        BarcodeRow {
            item_id: [item; UUID_LEN],
            location_id: [location; UUID_LEN],
            uom_code: uom.to_owned(),
            barcode: barcode.to_owned(),
        }
    }

    fn key(item: u8, location: u8, uom: &str) -> BarcodeKey {
        BarcodeKey {
            item_id: [item; UUID_LEN],
            location_id: [location; UUID_LEN],
            uom_code: uom.to_owned(),
        }
    }

    fn keys(list: &[BarcodeKey]) -> BTreeSet<BarcodeKey> {
        list.iter().cloned().collect()
    }

    #[test]
    fn empty_barcode_is_never_flagged() {
        let rows = [row(1, 0, "PCS", ""), row(2, 0, "PCS", "")];
        assert!(duplicate_barcode_keys(&rows).is_empty());
    }

    #[test]
    fn single_item_single_barcode_is_clean() {
        assert!(duplicate_barcode_keys(&[row(1, 0, "PCS", "111")]).is_empty());
    }

    #[test]
    fn different_barcodes_are_clean() {
        let rows = [row(1, 0, "PCS", "111"), row(2, 0, "PCS", "222")];
        assert!(duplicate_barcode_keys(&rows).is_empty());
    }

    #[test]
    fn same_item_in_other_location_is_clean() {
        let rows = [row(1, 0, "PCS", "111"), row(1, 7, "PCS", "111")];
        assert!(duplicate_barcode_keys(&rows).is_empty());
    }

    #[test]
    fn same_item_with_other_uom_is_clean() {
        let rows = [row(1, 0, "PCS", "111"), row(1, 0, "DUS", "111")];
        assert!(duplicate_barcode_keys(&rows).is_empty());
    }

    #[test]
    fn two_items_sharing_a_barcode_are_both_flagged() {
        let rows = [row(1, 0, "PCS", "111"), row(2, 0, "PCS", "111")];
        let expected = keys(&[key(1, 0, "PCS"), key(2, 0, "PCS")]);
        assert_eq!(duplicate_barcode_keys(&rows), expected);
    }

    #[test]
    fn three_items_sharing_a_barcode_are_all_flagged() {
        let rows = [
            row(1, 0, "PCS", "111"),
            row(2, 0, "PCS", "111"),
            row(3, 0, "PCS", "111"),
        ];
        let expected = keys(&[key(1, 0, "PCS"), key(2, 0, "PCS"), key(3, 0, "PCS")]);
        assert_eq!(duplicate_barcode_keys(&rows), expected);
    }

    #[test]
    fn item_in_two_locations_plus_other_item_flags_all_three_rows() {
        let rows = [
            row(1, 0, "PCS", "111"),
            row(1, 7, "PCS", "111"),
            row(2, 0, "PCS", "111"),
        ];
        let expected = keys(&[key(1, 0, "PCS"), key(1, 7, "PCS"), key(2, 0, "PCS")]);
        assert_eq!(duplicate_barcode_keys(&rows), expected);
    }

    #[test]
    fn warning_clears_after_one_item_changes_its_barcode() {
        let before = [row(1, 0, "PCS", "111"), row(2, 0, "PCS", "111")];
        let after = [row(1, 0, "PCS", "111"), row(2, 0, "PCS", "222")];
        assert_eq!(duplicate_barcode_keys(&before).len(), 2);
        assert!(duplicate_barcode_keys(&after).is_empty());
    }

    #[test]
    fn input_order_does_not_matter() {
        let rows = vec![
            row(1, 0, "PCS", "111"),
            row(2, 0, "PCS", "111"),
            row(3, 0, "PCS", "333"),
            row(1, 7, "PCS", "111"),
        ];
        let reversed: Vec<BarcodeRow> = rows.iter().rev().cloned().collect();
        let expected = keys(&[key(1, 0, "PCS"), key(2, 0, "PCS"), key(1, 7, "PCS")]);
        assert_eq!(duplicate_barcode_keys(&rows), expected);
        assert_eq!(duplicate_barcode_keys(&reversed), expected);
    }
}
