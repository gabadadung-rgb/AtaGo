//! Canonical V5 checkpoint rows of the Fase 12B-2 cashier shift and treasury balance tables.
//! A NULL column is omitted from the row map (the CBOR layer has no null); a signed balance is
//! stored as magnitude plus a negative flag (the CBOR layer has no negative integers).

use crate::cbor::{encode, CborValue};
use crate::checkpoint_12b1a::EpochCheckpointMasterRow;
use crate::checkpoint_12b2::{V5_TABLE_CASHIER_SHIFTS, V5_TABLE_TREASURY_BALANCES};
use crate::constants::UUID_LEN;
use crate::error::DomainError;

/// Live `cashier_shifts` row (all nullable columns are `Option`).
#[derive(Debug, Clone, Copy)]
pub struct CashierShiftRow<'a> {
    pub shift_id: [u8; UUID_LEN],
    pub location_id: [u8; UUID_LEN],
    pub opened_by_actor_id: Option<[u8; UUID_LEN]>,
    pub opening_cash_minor: Option<u64>,
    pub status: &'a str,
    pub expected_cash_minor: Option<u64>,
    pub counted_cash_minor: Option<u64>,
    pub variance_direction: Option<&'a str>,
    pub variance_minor: Option<u64>,
    pub total_payout_minor: u64,
    pub needs_review: bool,
    pub opened_event_id: Option<[u8; UUID_LEN]>,
    pub closed_event_id: Option<[u8; UUID_LEN]>,
    pub opened_at_us: Option<u64>,
    pub closed_at_us: Option<u64>,
}

/// Live `treasury_account_balances` row.
#[derive(Debug, Clone, Copy)]
pub struct TreasuryBalanceRow<'a> {
    pub location_id: [u8; UUID_LEN],
    pub account_code: &'a str,
    pub balance_minor: i64,
    pub needs_review: bool,
    pub last_event_id: [u8; UUID_LEN],
}

type Fields<'a> = Vec<(&'a str, CborValue<'a>)>;

fn push_u64<'a>(fields: &mut Fields<'a>, name: &'a str, value: Option<u64>) {
    if let Some(n) = value {
        fields.push((name, CborValue::Uint(n)));
    }
}

fn push_id<'a>(fields: &mut Fields<'a>, name: &'a str, value: &'a Option<[u8; UUID_LEN]>) {
    if let Some(id) = value {
        fields.push((name, CborValue::Bytes(id)));
    }
}

fn push_text<'a>(fields: &mut Fields<'a>, name: &'a str, value: Option<&'a str>) {
    if let Some(text) = value {
        fields.push((name, CborValue::Text(text)));
    }
}

fn shift_fields<'a>(row: &'a CashierShiftRow<'a>) -> Fields<'a> {
    let mut fields: Fields<'a> = vec![
        ("location_id", CborValue::Bytes(&row.location_id)),
        ("needs_review", CborValue::Uint(u64::from(row.needs_review))),
        ("shift_id", CborValue::Bytes(&row.shift_id)),
        ("status", CborValue::Text(row.status)),
        (
            "total_payout_minor",
            CborValue::Uint(row.total_payout_minor),
        ),
    ];
    push_u64(&mut fields, "closed_at_us", row.closed_at_us);
    push_id(&mut fields, "closed_event_id", &row.closed_event_id);
    push_u64(&mut fields, "counted_cash_minor", row.counted_cash_minor);
    push_u64(&mut fields, "expected_cash_minor", row.expected_cash_minor);
    push_u64(&mut fields, "opened_at_us", row.opened_at_us);
    push_id(&mut fields, "opened_by_actor_id", &row.opened_by_actor_id);
    push_id(&mut fields, "opened_event_id", &row.opened_event_id);
    push_u64(&mut fields, "opening_cash_minor", row.opening_cash_minor);
    push_text(&mut fields, "variance_direction", row.variance_direction);
    push_u64(&mut fields, "variance_minor", row.variance_minor);
    fields
}

/// Builds the canonical V5 row of a cashier shift; NULL columns are omitted from the map.
pub fn cashier_shift_master_row(
    row: &CashierShiftRow<'_>,
) -> Result<EpochCheckpointMasterRow, DomainError> {
    Ok(EpochCheckpointMasterRow {
        table_name: V5_TABLE_CASHIER_SHIFTS.to_owned(),
        key: row.shift_id.to_vec(),
        canonical_row: encode(&CborValue::Map(shift_fields(row)))?,
    })
}

/// Builds the canonical V5 row of a treasury balance; the sign is stored as magnitude + flag.
pub fn treasury_balance_master_row(
    row: &TreasuryBalanceRow<'_>,
) -> Result<EpochCheckpointMasterRow, DomainError> {
    let canonical_row = encode(&CborValue::Map(vec![
        ("account_code", CborValue::Text(row.account_code)),
        (
            "balance_abs_minor",
            CborValue::Uint(row.balance_minor.unsigned_abs()),
        ),
        (
            "balance_negative",
            CborValue::Uint(u64::from(row.balance_minor < 0)),
        ),
        ("last_event_id", CborValue::Bytes(&row.last_event_id)),
        ("location_id", CborValue::Bytes(&row.location_id)),
        ("needs_review", CborValue::Uint(u64::from(row.needs_review))),
    ]))?;
    let code_len = u32::try_from(row.account_code.len()).map_err(|_| DomainError::MalformedCbor)?;
    let mut key = row.location_id.to_vec();
    key.extend_from_slice(&code_len.to_be_bytes());
    key.extend_from_slice(row.account_code.as_bytes());
    Ok(EpochCheckpointMasterRow {
        table_name: V5_TABLE_TREASURY_BALANCES.to_owned(),
        key,
        canonical_row,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cbor::{encode, CborValue};
    use crate::checkpoint_12b2::{V5_TABLE_CASHIER_SHIFTS, V5_TABLE_TREASURY_BALANCES};

    fn id(n: u8) -> [u8; UUID_LEN] {
        [n; UUID_LEN]
    }

    fn encoded<'a>(entries: Vec<(&'a str, CborValue<'a>)>) -> Result<Vec<u8>, DomainError> {
        encode(&CborValue::Map(entries))
    }

    fn minimal_shift() -> CashierShiftRow<'static> {
        CashierShiftRow {
            shift_id: id(1),
            location_id: id(2),
            opened_by_actor_id: None,
            opening_cash_minor: None,
            status: "OPEN",
            expected_cash_minor: None,
            counted_cash_minor: None,
            variance_direction: None,
            variance_minor: None,
            total_payout_minor: 0,
            needs_review: false,
            opened_event_id: None,
            closed_event_id: None,
            opened_at_us: None,
            closed_at_us: None,
        }
    }

    #[test]
    fn shift_omits_every_null_column() -> Result<(), DomainError> {
        let row = cashier_shift_master_row(&minimal_shift())?;
        let (shift, location) = (id(1), id(2));
        let expected = encoded(vec![
            ("location_id", CborValue::Bytes(&location)),
            ("needs_review", CborValue::Uint(0)),
            ("shift_id", CborValue::Bytes(&shift)),
            ("status", CborValue::Text("OPEN")),
            ("total_payout_minor", CborValue::Uint(0)),
        ])?;
        assert_eq!(row.canonical_row, expected);
        Ok(())
    }

    #[test]
    fn shift_null_differs_from_zero() -> Result<(), DomainError> {
        let null_count = cashier_shift_master_row(&minimal_shift())?;
        let mut zero = minimal_shift();
        zero.counted_cash_minor = Some(0);
        let zero_count = cashier_shift_master_row(&zero)?;
        assert_ne!(null_count.canonical_row, zero_count.canonical_row);
        Ok(())
    }

    #[test]
    fn shift_with_every_column_encodes_fifteen_fields() -> Result<(), DomainError> {
        let mut full = minimal_shift();
        full.opened_by_actor_id = Some(id(3));
        full.opening_cash_minor = Some(100_000);
        full.status = "CLOSED";
        full.expected_cash_minor = Some(150_000);
        full.counted_cash_minor = Some(149_000);
        full.variance_direction = Some("SHORT");
        full.variance_minor = Some(1_000);
        full.total_payout_minor = 5_000;
        full.needs_review = true;
        full.opened_event_id = Some(id(4));
        full.closed_event_id = Some(id(5));
        full.opened_at_us = Some(10);
        full.closed_at_us = Some(20);
        let row = cashier_shift_master_row(&full)?;
        let (shift, location, actor, opened, closed) = (id(1), id(2), id(3), id(4), id(5));
        let expected = encoded(vec![
            ("closed_at_us", CborValue::Uint(20)),
            ("closed_event_id", CborValue::Bytes(&closed)),
            ("counted_cash_minor", CborValue::Uint(149_000)),
            ("expected_cash_minor", CborValue::Uint(150_000)),
            ("location_id", CborValue::Bytes(&location)),
            ("needs_review", CborValue::Uint(1)),
            ("opened_at_us", CborValue::Uint(10)),
            ("opened_by_actor_id", CborValue::Bytes(&actor)),
            ("opened_event_id", CborValue::Bytes(&opened)),
            ("opening_cash_minor", CborValue::Uint(100_000)),
            ("shift_id", CborValue::Bytes(&shift)),
            ("status", CborValue::Text("CLOSED")),
            ("total_payout_minor", CborValue::Uint(5_000)),
            ("variance_direction", CborValue::Text("SHORT")),
            ("variance_minor", CborValue::Uint(1_000)),
        ])?;
        assert_eq!(row.canonical_row, expected);
        Ok(())
    }

    #[test]
    fn shift_key_is_the_shift_id_and_table_is_cashier_shifts() -> Result<(), DomainError> {
        let row = cashier_shift_master_row(&minimal_shift())?;
        assert_eq!(row.key, id(1).to_vec());
        assert_eq!(row.table_name, V5_TABLE_CASHIER_SHIFTS);
        Ok(())
    }

    fn balance(value: i64) -> TreasuryBalanceRow<'static> {
        TreasuryBalanceRow {
            location_id: id(2),
            account_code: "CASH_VAULT",
            balance_minor: value,
            needs_review: false,
            last_event_id: id(9),
        }
    }

    #[test]
    fn balance_sign_is_split_into_magnitude_and_flag() -> Result<(), DomainError> {
        let (location, last) = (id(2), id(9));
        let cases = [
            (-5_i64, 5_u64, 1_u64),
            (0, 0, 0),
            (7, 7, 0),
            (i64::MIN, 9_223_372_036_854_775_808, 1),
            (i64::MAX, 9_223_372_036_854_775_807, 0),
        ];
        for (value, abs, negative) in cases {
            let row = treasury_balance_master_row(&balance(value))?;
            let expected = encoded(vec![
                ("account_code", CborValue::Text("CASH_VAULT")),
                ("balance_abs_minor", CborValue::Uint(abs)),
                ("balance_negative", CborValue::Uint(negative)),
                ("last_event_id", CborValue::Bytes(&last)),
                ("location_id", CborValue::Bytes(&location)),
                ("needs_review", CborValue::Uint(0)),
            ])?;
            assert_eq!(row.canonical_row, expected);
        }
        let minus = treasury_balance_master_row(&balance(-5))?;
        let plus = treasury_balance_master_row(&balance(5))?;
        assert_ne!(minus.canonical_row, plus.canonical_row);
        Ok(())
    }

    #[test]
    fn balance_key_is_location_then_length_prefixed_account_code() -> Result<(), DomainError> {
        let row = treasury_balance_master_row(&balance(1))?;
        let mut expected_key = id(2).to_vec();
        expected_key.extend_from_slice(&[0, 0, 0, 10]);
        expected_key.extend_from_slice(b"CASH_VAULT");
        assert_eq!(row.key, expected_key);
        assert_eq!(row.table_name, V5_TABLE_TREASURY_BALANCES);
        Ok(())
    }
}
