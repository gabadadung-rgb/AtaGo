//! Deterministic journal builder and 1:1 journal matcher for `digital_payment_settled`
//! (RFC 12B-4 section 4.2; ADR-0170 D5; errata E-229).

use std::collections::{BTreeMap, BTreeSet};

use crate::constants::UUID_LEN;
use crate::digital_payment::{
    parse_digital_payment_settled_with_raw_entries, to_digital_payment_ext_cbor,
    validate_digital_payment_settled, DigitalPaymentSettled,
};
use crate::digital_payment_common::{
    encode_digital_payment_payload, SettlementMode, ACCOUNT_BANK_QRIS,
    ACCOUNT_CUSTOMER_OVERPAYMENT_LIABILITY, ACCOUNT_PAYMENT_GATEWAY_FEE,
};
use crate::error::DomainError;
use crate::ids::ActorId;
use crate::journal_rows::{JournalRow, JournalSide};
use crate::shift_cash_common::validate_non_nil_id;

type ExpectedRow = (&'static str, JournalSide, i64);

fn invalid() -> DomainError {
    DomainError::InvalidPosPayload
}

fn to_positive_i64(value: u64) -> Result<i64, DomainError> {
    let signed = i64::try_from(value).map_err(|_| invalid())?;
    if signed <= 0 {
        return Err(invalid());
    }
    Ok(signed)
}

fn validate_distinct_entry_id_slice(entry_ids: &[[u8; UUID_LEN]]) -> Result<(), DomainError> {
    let mut seen = BTreeSet::new();
    for entry_id in entry_ids {
        validate_non_nil_id(entry_id)?;
        if !seen.insert(*entry_id) {
            return Err(invalid());
        }
    }
    Ok(())
}

fn expected_clearing_or_orphan_rows(
    spec: &DigitalPaymentSettled,
    credit_account: &'static str,
) -> Result<Vec<ExpectedRow>, DomainError> {
    let bank_account = spec.settlement_bank_account.account_code();
    let net = to_positive_i64(spec.net_settled_minor)?;
    let gross = to_positive_i64(spec.gross_minor)?;
    let mut rows = Vec::with_capacity(3);
    rows.push((bank_account, JournalSide::Debit, net));
    if spec.mdr_fee_minor > 0 {
        let mdr = to_positive_i64(spec.mdr_fee_minor)?;
        rows.push((ACCOUNT_PAYMENT_GATEWAY_FEE, JournalSide::Debit, mdr));
    }
    rows.push((credit_account, JournalSide::Credit, gross));
    Ok(rows)
}

fn expected_rows_spec(spec: &DigitalPaymentSettled) -> Result<Vec<ExpectedRow>, DomainError> {
    validate_digital_payment_settled(spec)?;
    match spec.settlement_mode {
        SettlementMode::StaticMdrDeduction => {
            // Errata E-229: journal posts MDR fee only (never gross or net_settled_minor).
            let mdr = to_positive_i64(spec.mdr_fee_minor)?;
            Ok(vec![
                (ACCOUNT_PAYMENT_GATEWAY_FEE, JournalSide::Debit, mdr),
                (ACCOUNT_BANK_QRIS, JournalSide::Credit, mdr),
            ])
        }
        SettlementMode::ClearingSettlement => {
            let clearing_account = spec
                .clearing_channel
                .clearing_account_code()
                .ok_or_else(invalid)?;
            expected_clearing_or_orphan_rows(spec, clearing_account)
        }
        SettlementMode::OrphanOverpayment => {
            expected_clearing_or_orphan_rows(spec, ACCOUNT_CUSTOMER_OVERPAYMENT_LIABILITY)
        }
    }
}

/// Returns the exact number of journal rows required for `spec` (2 or 3).
pub fn expected_digital_payment_journal_row_count(
    spec: &DigitalPaymentSettled,
) -> Result<usize, DomainError> {
    expected_rows_spec(spec).map(|rows| rows.len())
}

/// Generates the deterministic balanced journal rows for a validated `DigitalPaymentSettled`.
pub fn build_digital_payment_journal_rows(
    spec: &DigitalPaymentSettled,
    entry_ids: &[[u8; UUID_LEN]],
) -> Result<Vec<JournalRow>, DomainError> {
    let expected = expected_rows_spec(spec)?;
    if entry_ids.len() != expected.len() {
        return Err(invalid());
    }
    validate_distinct_entry_id_slice(entry_ids)?;
    let rows = expected
        .into_iter()
        .zip(entry_ids.iter().copied())
        .map(
            |((account_code, side, amount_minor), entry_id)| JournalRow {
                entry_id,
                account_code: String::from(account_code),
                side,
                amount_minor,
            },
        )
        .collect();
    Ok(rows)
}

fn accumulate_side_totals(rows: &[JournalRow]) -> Result<(i128, i128), DomainError> {
    let mut debit_total: i128 = 0;
    let mut credit_total: i128 = 0;
    for row in rows {
        if row.amount_minor <= 0 {
            return Err(invalid());
        }
        let amount = i128::from(row.amount_minor);
        match row.side {
            JournalSide::Debit => {
                debit_total = debit_total.checked_add(amount).ok_or_else(invalid)?;
            }
            JournalSide::Credit => {
                credit_total = credit_total.checked_add(amount).ok_or_else(invalid)?;
            }
        }
    }
    Ok((debit_total, credit_total))
}

/// Validates that `rows` match `spec` 1:1 with unique accounts, exact sides/amounts, and zero net.
pub fn validate_digital_payment_journal(
    spec: &DigitalPaymentSettled,
    rows: &[JournalRow],
) -> Result<(), DomainError> {
    let expected_list = expected_rows_spec(spec)?;
    if rows.len() != expected_list.len() {
        return Err(invalid());
    }
    let mut expected: BTreeMap<&'static str, (JournalSide, i64)> = BTreeMap::new();
    for (account_code, side, amount_minor) in expected_list {
        if expected
            .insert(account_code, (side, amount_minor))
            .is_some()
        {
            return Err(invalid());
        }
    }
    let mut seen_entry_ids = BTreeSet::new();
    for row in rows {
        if !seen_entry_ids.insert(row.entry_id) {
            return Err(invalid());
        }
        let Some((expected_side, expected_amount)) = expected.remove(row.account_code.as_str())
        else {
            return Err(invalid());
        };
        if row.side != expected_side || row.amount_minor != expected_amount {
            return Err(invalid());
        }
    }
    let (debit_total, credit_total) = accumulate_side_totals(rows)?;
    if !expected.is_empty() || debit_total <= 0 || debit_total != credit_total {
        return Err(invalid());
    }
    Ok(())
}

/// Encodes a deterministic CBOR `digital_payment_settled` payload with matching journal rows.
pub fn encode_digital_payment_settled(
    actor_id: [u8; UUID_LEN],
    spec: &DigitalPaymentSettled,
    entry_ids: &[[u8; UUID_LEN]],
) -> Result<Vec<u8>, DomainError> {
    let entries = build_digital_payment_journal_rows(spec, entry_ids)?;
    let ext_cbor = to_digital_payment_ext_cbor(spec);
    encode_digital_payment_payload(&ActorId::from_bytes(actor_id), ext_cbor, &entries)
}

/// Decodes `digital_payment_settled` and validates both its wire fields and 1:1 journal rows.
pub fn parse_and_validate_digital_payment_settled_with_journal(
    payload_bytes: &[u8],
) -> Result<(DigitalPaymentSettled, Vec<JournalRow>), DomainError> {
    let (spec, rows) = parse_digital_payment_settled_with_raw_entries(payload_bytes)?;
    validate_digital_payment_journal(&spec, &rows)?;
    Ok((spec, rows))
}
