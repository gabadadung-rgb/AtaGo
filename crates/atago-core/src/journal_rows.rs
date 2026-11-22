//! Journal rows of an event, in the shape `atago.apply_admitted()` takes as `p_entries`
//! (SAD 5.3 and 7.3; ADR-0019, ADR-0075).
//!
//! Pure: reads an already decoded payload. It adds no rule. `check_journal` (check #10) runs
//! first, so the journal rules stay in one place and the worker never copies them (CLAUDE.md
//! 5.3). What is left here is reading four known keys of rows that already passed.

use crate::cbor::CborValue;
use crate::constants::{
    DIRECTION_CREDIT, DIRECTION_DEBIT, KEY_ACCOUNT_CODE, KEY_AMOUNT_MINOR, KEY_BODY, KEY_DIRECTION,
    KEY_ENTRIES, KEY_ENTRY_ID, UUID_LEN,
};
use crate::decision::RejectCode;
use crate::journal_check::check_journal;
use crate::payload_shape::{as_map, lookup};

// TODO(spec): `apply_admitted()` refuses ADMIT_LEDGER with fewer than 2 journal rows (migration
// 0007), so an event without `body.entries` cannot enter the ledger. The SAD does not define
// events without a journal. Such an event gives an empty vector here; the caller must not guess.

/// Side of a journal row. The labels are the exact values of SAD 5.3 and of the SQL `CHECK` on
/// `ledger_entries.side`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JournalSide {
    Debit,
    Credit,
}

impl JournalSide {
    /// `"DEBIT"` or `"CREDIT"`.
    pub const fn label(self) -> &'static str {
        match self {
            JournalSide::Debit => DIRECTION_DEBIT,
            JournalSide::Credit => DIRECTION_CREDIT,
        }
    }
}

/// One journal row of an event. `amount_minor` is always greater than zero (check #10).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalRow {
    pub entry_id: [u8; UUID_LEN],
    pub account_code: String,
    pub side: JournalSide,
    pub amount_minor: i64,
}

fn read_entry_id(row: &[(&str, CborValue<'_>)]) -> Result<[u8; UUID_LEN], RejectCode> {
    match lookup(row, KEY_ENTRY_ID) {
        Some(CborValue::Bytes(raw)) => {
            <[u8; UUID_LEN]>::try_from(*raw).map_err(|_| RejectCode::Unbalanced)
        }
        _ => Err(RejectCode::Unbalanced),
    }
}

fn read_account_code(row: &[(&str, CborValue<'_>)]) -> Result<String, RejectCode> {
    match lookup(row, KEY_ACCOUNT_CODE) {
        Some(CborValue::Text(code)) => Ok(String::from(*code)),
        _ => Err(RejectCode::Unbalanced),
    }
}

fn read_side(row: &[(&str, CborValue<'_>)]) -> Result<JournalSide, RejectCode> {
    match lookup(row, KEY_DIRECTION) {
        Some(CborValue::Text(text)) if *text == DIRECTION_DEBIT => Ok(JournalSide::Debit),
        Some(CborValue::Text(text)) if *text == DIRECTION_CREDIT => Ok(JournalSide::Credit),
        _ => Err(RejectCode::Unbalanced),
    }
}

fn read_amount(row: &[(&str, CborValue<'_>)]) -> Result<i64, RejectCode> {
    match lookup(row, KEY_AMOUNT_MINOR) {
        Some(CborValue::Uint(amount)) => i64::try_from(*amount).map_err(|_| RejectCode::Unbalanced),
        _ => Err(RejectCode::Unbalanced),
    }
}

fn read_row(row: &[(&str, CborValue<'_>)]) -> Result<JournalRow, RejectCode> {
    Ok(JournalRow {
        entry_id: read_entry_id(row)?,
        account_code: read_account_code(row)?,
        side: read_side(row)?,
        amount_minor: read_amount(row)?,
    })
}

fn read_rows(rows: &[Vec<(&str, CborValue<'_>)>]) -> Result<Vec<JournalRow>, RejectCode> {
    rows.iter().map(|row| read_row(row.as_slice())).collect()
}

/// Reads `body.entries` in payload order. Call after check #2 has passed.
///
/// Runs `check_journal` first and returns its reject code on any journal defect, so a journal
/// that check #10 refuses is never read. An event without `body.entries` is not a journal and
/// gives an empty vector. Every value that check #10 accepted fits its type here; a failure
/// after check #10 is unreachable in practice and fails closed as `UNBALANCED`.
///
/// ```
/// use atago_core::cbor::CborValue;
/// use atago_core::journal_rows::{extract_journal_rows, JournalSide};
///
/// let actor = [0xa1u8; 16];
/// let id_dr = [0xf1u8; 16];
/// let id_cr = [0xf2u8; 16];
/// let root = CborValue::Map(vec![
///     ("schema", CborValue::Uint(1)),
///     ("type", CborValue::Text("sale")),
///     ("body", CborValue::Map(vec![
///         ("actor_id", CborValue::Bytes(&actor)),
///         ("entries", CborValue::MapList(vec![
///             vec![
///                 ("entry_id", CborValue::Bytes(&id_dr)),
///                 ("account_code", CborValue::Text("ACC_A")),
///                 ("direction", CborValue::Text("DEBIT")),
///                 ("amount_minor", CborValue::Uint(1000)),
///             ],
///             vec![
///                 ("entry_id", CborValue::Bytes(&id_cr)),
///                 ("account_code", CborValue::Text("ACC_B")),
///                 ("direction", CborValue::Text("CREDIT")),
///                 ("amount_minor", CborValue::Uint(1000)),
///             ],
///         ])),
///     ])),
/// ]);
/// let rows = extract_journal_rows(&root).unwrap_or_default();
/// assert_eq!(rows.len(), 2);
/// assert_eq!(rows.first().map(|row| row.side), Some(JournalSide::Debit));
/// ```
pub fn extract_journal_rows(root: &CborValue<'_>) -> Result<Vec<JournalRow>, RejectCode> {
    check_journal(root)?;
    let root_entries = as_map(root)?;
    let body_value = lookup(root_entries, KEY_BODY).ok_or(RejectCode::Malformed)?;
    let body = as_map(body_value)?;
    match lookup(body, KEY_ENTRIES) {
        None => Ok(Vec::new()),
        Some(CborValue::MapList(rows)) => read_rows(rows),
        Some(_) => Err(RejectCode::Unbalanced),
    }
}
