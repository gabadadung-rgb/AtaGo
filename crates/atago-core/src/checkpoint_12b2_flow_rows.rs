//! Canonical V5 checkpoint rows of the Fase 12B-2 treasury movement and daily close tables.
//! `closed_shift_ids` is stored as one byte string: the 16-byte ids concatenated in table order.

use crate::cbor::{encode, CborValue};
use crate::checkpoint_12b1a::EpochCheckpointMasterRow;
use crate::checkpoint_12b2::{V5_TABLE_DAILY_CLOSES, V5_TABLE_TREASURY_MOVEMENTS};
use crate::constants::UUID_LEN;
use crate::error::DomainError;

/// Byte length of an ISO business date (`YYYY-MM-DD`), which is part of the row key.
const ISO_DATE_LEN: usize = 10;

/// Live `treasury_movements` row (every column is NOT NULL; empty text stays an empty string).
#[derive(Debug, Clone, Copy)]
pub struct TreasuryMovementRow<'a> {
    pub event_id: [u8; UUID_LEN],
    pub event_type: &'a str,
    pub location_id: [u8; UUID_LEN],
    pub ref_id: [u8; UUID_LEN],
    pub debit_account: &'a str,
    pub credit_account: &'a str,
    pub amount_minor: u64,
    pub expense_category: &'a str,
    pub external_ref: &'a str,
    pub note: &'a str,
    pub occurred_at_us: u64,
}

/// Live `daily_closes` row; `business_date_utc` is the ISO text `YYYY-MM-DD`.
#[derive(Debug, Clone, Copy)]
pub struct DailyCloseRow<'a> {
    pub location_id: [u8; UUID_LEN],
    pub business_date_utc: &'a str,
    pub closed_shift_ids: &'a [[u8; UUID_LEN]],
    pub total_net_sales_minor: u64,
    pub needs_review: bool,
    pub win_occurred_at_us: u64,
    pub win_actor_id: [u8; UUID_LEN],
    pub win_event_id: [u8; UUID_LEN],
}

/// Builds the canonical V5 row of a treasury movement, keyed on its event id.
pub fn treasury_movement_master_row(
    row: &TreasuryMovementRow<'_>,
) -> Result<EpochCheckpointMasterRow, DomainError> {
    let canonical_row = encode(&CborValue::Map(vec![
        ("amount_minor", CborValue::Uint(row.amount_minor)),
        ("credit_account", CborValue::Text(row.credit_account)),
        ("debit_account", CborValue::Text(row.debit_account)),
        ("event_id", CborValue::Bytes(&row.event_id)),
        ("event_type", CborValue::Text(row.event_type)),
        ("expense_category", CborValue::Text(row.expense_category)),
        ("external_ref", CborValue::Text(row.external_ref)),
        ("location_id", CborValue::Bytes(&row.location_id)),
        ("note", CborValue::Text(row.note)),
        ("occurred_at_us", CborValue::Uint(row.occurred_at_us)),
        ("ref_id", CborValue::Bytes(&row.ref_id)),
    ]))?;
    Ok(EpochCheckpointMasterRow {
        table_name: V5_TABLE_TREASURY_MOVEMENTS.to_owned(),
        key: row.event_id.to_vec(),
        canonical_row,
    })
}

/// Builds the canonical V5 row of a branch daily close, keyed on location and ISO date.
pub fn daily_close_master_row(
    row: &DailyCloseRow<'_>,
) -> Result<EpochCheckpointMasterRow, DomainError> {
    if row.business_date_utc.len() != ISO_DATE_LEN {
        return Err(DomainError::MalformedCbor);
    }
    let shifts: Vec<u8> = row.closed_shift_ids.iter().flatten().copied().collect();
    let canonical_row = encode(&CborValue::Map(vec![
        ("business_date_utc", CborValue::Text(row.business_date_utc)),
        ("closed_shift_ids", CborValue::Bytes(&shifts)),
        ("location_id", CborValue::Bytes(&row.location_id)),
        ("needs_review", CborValue::Uint(u64::from(row.needs_review))),
        (
            "total_net_sales_minor",
            CborValue::Uint(row.total_net_sales_minor),
        ),
        ("win_actor_id", CborValue::Bytes(&row.win_actor_id)),
        ("win_event_id", CborValue::Bytes(&row.win_event_id)),
        (
            "win_occurred_at_us",
            CborValue::Uint(row.win_occurred_at_us),
        ),
    ]))?;
    let mut key = row.location_id.to_vec();
    key.extend_from_slice(row.business_date_utc.as_bytes());
    Ok(EpochCheckpointMasterRow {
        table_name: V5_TABLE_DAILY_CLOSES.to_owned(),
        key,
        canonical_row,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cbor::{encode, CborValue};
    use crate::checkpoint_12b2::{V5_TABLE_DAILY_CLOSES, V5_TABLE_TREASURY_MOVEMENTS};

    fn id(n: u8) -> [u8; UUID_LEN] {
        [n; UUID_LEN]
    }

    fn encoded<'a>(entries: Vec<(&'a str, CborValue<'a>)>) -> Result<Vec<u8>, DomainError> {
        encode(&CborValue::Map(entries))
    }

    fn movement() -> TreasuryMovementRow<'static> {
        TreasuryMovementRow {
            event_id: id(1),
            event_type: "cash_payout",
            location_id: id(2),
            ref_id: id(3),
            debit_account: "OPERATING_EXPENSE",
            credit_account: "CASH_DRAWER",
            amount_minor: 25_000,
            expense_category: "LISTRIK",
            external_ref: "INV-1",
            note: "bayar listrik",
            occurred_at_us: 1_000,
        }
    }

    #[test]
    fn movement_encodes_all_eleven_fields_and_keys_on_event_id() -> Result<(), DomainError> {
        let row = treasury_movement_master_row(&movement())?;
        let (event, location, reference) = (id(1), id(2), id(3));
        let expected = encoded(vec![
            ("amount_minor", CborValue::Uint(25_000)),
            ("credit_account", CborValue::Text("CASH_DRAWER")),
            ("debit_account", CborValue::Text("OPERATING_EXPENSE")),
            ("event_id", CborValue::Bytes(&event)),
            ("event_type", CborValue::Text("cash_payout")),
            ("expense_category", CborValue::Text("LISTRIK")),
            ("external_ref", CborValue::Text("INV-1")),
            ("location_id", CborValue::Bytes(&location)),
            ("note", CborValue::Text("bayar listrik")),
            ("occurred_at_us", CborValue::Uint(1_000)),
            ("ref_id", CborValue::Bytes(&reference)),
        ])?;
        assert_eq!(row.canonical_row, expected);
        assert_eq!(row.key, id(1).to_vec());
        assert_eq!(row.table_name, V5_TABLE_TREASURY_MOVEMENTS);
        Ok(())
    }

    #[test]
    fn movement_keeps_empty_text_columns_as_empty_strings() -> Result<(), DomainError> {
        let mut bare = movement();
        bare.expense_category = "";
        bare.external_ref = "";
        bare.note = "";
        let row = treasury_movement_master_row(&bare)?;
        let full = treasury_movement_master_row(&movement())?;
        assert_ne!(row.canonical_row, full.canonical_row);
        let (event, location, reference) = (id(1), id(2), id(3));
        let expected = encoded(vec![
            ("amount_minor", CborValue::Uint(25_000)),
            ("credit_account", CborValue::Text("CASH_DRAWER")),
            ("debit_account", CborValue::Text("OPERATING_EXPENSE")),
            ("event_id", CborValue::Bytes(&event)),
            ("event_type", CborValue::Text("cash_payout")),
            ("expense_category", CborValue::Text("")),
            ("external_ref", CborValue::Text("")),
            ("location_id", CborValue::Bytes(&location)),
            ("note", CborValue::Text("")),
            ("occurred_at_us", CborValue::Uint(1_000)),
            ("ref_id", CborValue::Bytes(&reference)),
        ])?;
        assert_eq!(row.canonical_row, expected);
        Ok(())
    }

    fn close(ids: &[[u8; UUID_LEN]]) -> DailyCloseRow<'_> {
        DailyCloseRow {
            location_id: id(2),
            business_date_utc: "2026-12-08",
            closed_shift_ids: ids,
            total_net_sales_minor: 900_000,
            needs_review: false,
            win_occurred_at_us: 50,
            win_actor_id: id(7),
            win_event_id: id(8),
        }
    }

    #[test]
    fn daily_close_concatenates_shift_ids_in_table_order() -> Result<(), DomainError> {
        let ids = [id(10), id(11)];
        let row = daily_close_master_row(&close(&ids))?;
        let flat: Vec<u8> = ids.iter().flatten().copied().collect();
        let (location, actor, event) = (id(2), id(7), id(8));
        let expected = encoded(vec![
            ("business_date_utc", CborValue::Text("2026-12-08")),
            ("closed_shift_ids", CborValue::Bytes(&flat)),
            ("location_id", CborValue::Bytes(&location)),
            ("needs_review", CborValue::Uint(0)),
            ("total_net_sales_minor", CborValue::Uint(900_000)),
            ("win_actor_id", CborValue::Bytes(&actor)),
            ("win_event_id", CborValue::Bytes(&event)),
            ("win_occurred_at_us", CborValue::Uint(50)),
        ])?;
        assert_eq!(row.canonical_row, expected);
        Ok(())
    }

    #[test]
    fn daily_close_shift_order_changes_the_row() -> Result<(), DomainError> {
        let forward = [id(10), id(11)];
        let reversed = [id(11), id(10)];
        let a = daily_close_master_row(&close(&forward))?;
        let b = daily_close_master_row(&close(&reversed))?;
        assert_ne!(a.canonical_row, b.canonical_row);
        Ok(())
    }

    #[test]
    fn daily_close_key_is_location_then_iso_date_bytes() -> Result<(), DomainError> {
        let ids = [id(10)];
        let row = daily_close_master_row(&close(&ids))?;
        let mut expected_key = id(2).to_vec();
        expected_key.extend_from_slice(b"2026-12-08");
        assert_eq!(row.key, expected_key);
        assert_eq!(row.table_name, V5_TABLE_DAILY_CLOSES);
        Ok(())
    }

    #[test]
    fn daily_close_rejects_a_date_that_is_not_ten_bytes() {
        let ids = [id(10)];
        for bad in ["", "2026-12-8", "2026-12-088", "08/12/2026 "] {
            let mut row = close(&ids);
            row.business_date_utc = bad;
            assert_eq!(
                daily_close_master_row(&row),
                Err(DomainError::MalformedCbor)
            );
        }
    }
}
