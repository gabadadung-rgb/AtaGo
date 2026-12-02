//! admit() check #10, journal balance (SAD section 5 row 10 and 5.3; ADR-0019, ADR-0020, ADR-0040).
//!
//! Pure check on an already decoded payload. Without `body.entries` there is no journal and
//! the check passes. Every defect of the journal itself is UNBALANCED (ADR-0019 item 6). A root
//! or body that is not a map is a shape defect owned by check #2, so it is MALFORMED here.

use std::collections::HashSet;

use crate::cbor::CborValue;
use crate::constants::{
    ACCOUNT_CODE_MAX_LEN, DIRECTION_CREDIT, DIRECTION_DEBIT, JOURNAL_MIN_ENTRIES,
    JOURNAL_ROW_KEY_COUNT, KEY_ACCOUNT_CODE, KEY_AMOUNT_MINOR, KEY_BODY, KEY_DIRECTION,
    KEY_ENTRIES, KEY_ENTRY_ID, MAX_AMOUNT_MINOR, MAX_JOURNAL_ENTRIES, UUID_LEN,
};
use crate::decision::RejectCode;
use crate::payload_shape::{as_map, lookup};

enum Side {
    Debit,
    Credit,
}

fn check_entry_id(row: &[(&str, CborValue<'_>)]) -> Result<(), RejectCode> {
    match lookup(row, KEY_ENTRY_ID) {
        Some(CborValue::Bytes(raw)) if raw.len() == UUID_LEN => Ok(()),
        _ => Err(RejectCode::Unbalanced),
    }
}

/// Only A-Z, 0-9 and `_`, 1 to 32 bytes. Any non-ASCII byte fails the byte test.
fn is_valid_account_code(code: &str) -> bool {
    (1..=ACCOUNT_CODE_MAX_LEN).contains(&code.len())
        && code
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
}

fn check_account_code(row: &[(&str, CborValue<'_>)]) -> Result<(), RejectCode> {
    match lookup(row, KEY_ACCOUNT_CODE) {
        Some(CborValue::Text(code)) if is_valid_account_code(code) => Ok(()),
        _ => Err(RejectCode::Unbalanced),
    }
}

fn read_side(row: &[(&str, CborValue<'_>)]) -> Result<Side, RejectCode> {
    match lookup(row, KEY_DIRECTION) {
        Some(CborValue::Text(text)) if *text == DIRECTION_DEBIT => Ok(Side::Debit),
        Some(CborValue::Text(text)) if *text == DIRECTION_CREDIT => Ok(Side::Credit),
        _ => Err(RejectCode::Unbalanced),
    }
}

fn read_amount(row: &[(&str, CborValue<'_>)]) -> Result<u64, RejectCode> {
    match lookup(row, KEY_AMOUNT_MINOR) {
        Some(CborValue::Uint(amount)) if *amount > 0 && *amount <= MAX_AMOUNT_MINOR => Ok(*amount),
        _ => Err(RejectCode::Unbalanced),
    }
}

/// A row has exactly four keys, all four present and well formed (ADR-0019 items 1, 3, 4, 7).
fn read_row(row: &[(&str, CborValue<'_>)]) -> Result<(Side, u64), RejectCode> {
    if row.len() != JOURNAL_ROW_KEY_COUNT {
        return Err(RejectCode::Unbalanced);
    }
    check_entry_id(row)?;
    check_account_code(row)?;
    Ok((read_side(row)?, read_amount(row)?))
}

/// ADR-0040 item 1: a duplicate `entry_id` inside one event is UNBALANCED, matching
/// ADR-0019 item 6 (every journal defect uses the same code). Only 16-byte byte strings
/// count as `entry_id`s; other shapes are rejected here as well, so this function is
/// self-contained even if `read_row` is ever relaxed.
fn check_unique_entry_ids(rows: &[Vec<(&str, CborValue<'_>)>]) -> Result<(), RejectCode> {
    let mut seen: HashSet<&[u8]> = HashSet::with_capacity(rows.len());
    for row in rows {
        let id = match lookup(row, KEY_ENTRY_ID) {
            Some(CborValue::Bytes(raw)) if raw.len() == UUID_LEN => *raw,
            _ => return Err(RejectCode::Unbalanced),
        };
        if !seen.insert(id) {
            return Err(RejectCode::Unbalanced);
        }
    }
    Ok(())
}

/// Debit minus credit in i128, so the sum of i64 amounts cannot overflow.
fn check_balance(rows: &[Vec<(&str, CborValue<'_>)>]) -> Result<(), RejectCode> {
    if !(JOURNAL_MIN_ENTRIES..=MAX_JOURNAL_ENTRIES).contains(&rows.len()) {
        return Err(RejectCode::Unbalanced);
    }
    check_unique_entry_ids(rows)?;
    let mut balance: i128 = 0;
    for row in rows {
        let (side, amount) = read_row(row)?;
        match side {
            Side::Debit => balance += i128::from(amount),
            Side::Credit => balance -= i128::from(amount),
        }
    }
    if balance == 0 {
        Ok(())
    } else {
        Err(RejectCode::Unbalanced)
    }
}

/// `entries` must be a list of rows. An empty list (read as an empty text list, ADR-0020
/// item 3) or a list of anything else is not a journal.
fn check_entries(entries: &CborValue<'_>) -> Result<(), RejectCode> {
    match entries {
        CborValue::MapList(rows) => check_balance(rows),
        _ => Err(RejectCode::Unbalanced),
    }
}

/// admit() check #10. Call after check #2 has passed.
///
/// A module that builds `body.entries` must produce bytes that pass this function.
/// See ADR-0052 for the contract between modules and the foundation. Example:
///
/// ```
/// use atago_core::cbor::CborValue;
/// use atago_core::journal_check::check_journal;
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
/// assert_eq!(check_journal(&root), Ok(()));
/// ```
pub fn check_journal(root: &CborValue<'_>) -> Result<(), RejectCode> {
    let root_entries = as_map(root)?;
    let body_value = lookup(root_entries, KEY_BODY).ok_or(RejectCode::Malformed)?;
    let body = as_map(body_value)?;
    match lookup(body, KEY_ENTRIES) {
        None => Ok(()),
        Some(entries) => check_entries(entries),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_balanced_root(pair_count: usize) -> CborValue<'static> {
        let actor: &'static [u8] = &[0xa1u8; 16];
        let mut ids = Vec::with_capacity(pair_count * 2);
        for idx in 0..(pair_count * 2) {
            ids.push((idx as u128).to_be_bytes());
        }
        let leaked: &'static [[u8; 16]] = Vec::leak(ids);
        let mut rows = Vec::with_capacity(pair_count * 2);
        let (pairs, _) = leaked.as_chunks::<2>();
        for [dr_id, cr_id] in pairs {
            rows.push(vec![
                (KEY_ENTRY_ID, CborValue::Bytes(dr_id)),
                (KEY_ACCOUNT_CODE, CborValue::Text("CASH")),
                (KEY_DIRECTION, CborValue::Text(DIRECTION_DEBIT)),
                (KEY_AMOUNT_MINOR, CborValue::Uint(100)),
            ]);
            rows.push(vec![
                (KEY_ENTRY_ID, CborValue::Bytes(cr_id)),
                (KEY_ACCOUNT_CODE, CborValue::Text("SALES")),
                (KEY_DIRECTION, CborValue::Text(DIRECTION_CREDIT)),
                (KEY_AMOUNT_MINOR, CborValue::Uint(100)),
            ]);
        }
        CborValue::Map(vec![
            ("schema", CborValue::Uint(1)),
            ("type", CborValue::Text("sale")),
            (
                KEY_BODY,
                CborValue::Map(vec![
                    ("actor_id", CborValue::Bytes(actor)),
                    (KEY_ENTRIES, CborValue::MapList(rows)),
                ]),
            ),
        ])
    }

    #[test]
    fn journal_entries_boundary_128_ok_and_over_rejected_unbalanced() {
        let ok_128 = make_balanced_root(MAX_JOURNAL_ENTRIES / 2);
        assert_eq!(check_journal(&ok_128), Ok(()));

        let mut extra_row_root = make_balanced_root(MAX_JOURNAL_ENTRIES / 2);
        if let CborValue::Map(ref mut root) = extra_row_root {
            if let Some((_, CborValue::Map(ref mut body))) =
                root.iter_mut().find(|(k, _)| *k == KEY_BODY)
            {
                if let Some((_, CborValue::MapList(ref mut rows))) =
                    body.iter_mut().find(|(k, _)| *k == KEY_ENTRIES)
                {
                    rows.push(vec![
                        (KEY_ENTRY_ID, CborValue::Bytes(&[0xffu8; 16])),
                        (KEY_ACCOUNT_CODE, CborValue::Text("CASH")),
                        (KEY_DIRECTION, CborValue::Text(DIRECTION_DEBIT)),
                        (KEY_AMOUNT_MINOR, CborValue::Uint(1)),
                    ]);
                    assert_eq!(rows.len(), MAX_JOURNAL_ENTRIES + 1);
                }
            }
        }
        assert_eq!(check_journal(&extra_row_root), Err(RejectCode::Unbalanced));
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_journal_account_code_and_balance_bounds() {
        let raw: [u8; 4] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= raw.len());
        if let Ok(text) = core::str::from_utf8(raw.get(..len).unwrap_or(&[])) {
            let valid = is_valid_account_code(text);
            if len == 0 {
                kani::assert(!valid, "empty account code rejected");
            }
        }

        let a1: u64 = kani::any();
        let a2: u64 = kani::any();
        kani::assume(a1 > 0 && a1 <= MAX_AMOUNT_MINOR);
        kani::assume(a2 > 0 && a2 <= MAX_AMOUNT_MINOR);
        let id1 = [0x01u8; UUID_LEN];
        let id2 = [0x02u8; UUID_LEN];
        let root = CborValue::Map(vec![
            ("schema", CborValue::Uint(1)),
            ("type", CborValue::Text("sale")),
            (
                KEY_BODY,
                CborValue::Map(vec![
                    ("actor_id", CborValue::Bytes(&[0xaau8; UUID_LEN])),
                    (
                        KEY_ENTRIES,
                        CborValue::MapList(vec![
                            vec![
                                (KEY_ENTRY_ID, CborValue::Bytes(&id1)),
                                (KEY_ACCOUNT_CODE, CborValue::Text("CASH")),
                                (KEY_DIRECTION, CborValue::Text(DIRECTION_DEBIT)),
                                (KEY_AMOUNT_MINOR, CborValue::Uint(a1)),
                            ],
                            vec![
                                (KEY_ENTRY_ID, CborValue::Bytes(&id2)),
                                (KEY_ACCOUNT_CODE, CborValue::Text("SALES")),
                                (KEY_DIRECTION, CborValue::Text(DIRECTION_CREDIT)),
                                (KEY_AMOUNT_MINOR, CborValue::Uint(a2)),
                            ],
                        ]),
                    ),
                ]),
            ),
        ]);
        let res = check_journal(&root);
        if a1 == a2 {
            kani::assert(res == Ok(()), "balanced journal accepted");
        } else {
            kani::assert(
                res == Err(RejectCode::Unbalanced),
                "unbalanced journal rejected",
            );
        }

        let single_row = vec![vec![
            (KEY_ENTRY_ID, CborValue::Bytes(&id1)),
            (KEY_ACCOUNT_CODE, CborValue::Text("CASH")),
            (KEY_DIRECTION, CborValue::Text(DIRECTION_DEBIT)),
            (KEY_AMOUNT_MINOR, CborValue::Uint(a1)),
        ]];
        kani::assert(
            check_balance(&single_row) == Err(RejectCode::Unbalanced),
            "fewer than 2 entries rejected",
        );

        let too_many_rows = vec![Vec::new(); MAX_JOURNAL_ENTRIES + 1];
        kani::assert(
            check_balance(&too_many_rows) == Err(RejectCode::Unbalanced),
            "more than 128 entries rejected before allocation",
        );
    }
}
