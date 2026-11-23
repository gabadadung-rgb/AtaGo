//! `entries_to_json` and `uuid_text` (Step 6C-1). The JSON keys are the ones `apply_admitted()`
//! reads in `db/migrations/0007_apply_admitted.sql`.

use atago_admit::entries_json::{entries_to_json, uuid_text};
use atago_core::journal_rows::{JournalRow, JournalSide};

const APPLY_SQL: &str = include_str!("../../../db/migrations/0007_apply_admitted.sql");

fn row(id: u8, code: &str, side: JournalSide, amount: i64) -> JournalRow {
    JournalRow {
        entry_id: [id; 16],
        account_code: code.to_owned(),
        side,
        amount_minor: amount,
    }
}

#[test]
fn uuid_text_is_lowercase_hyphenated() {
    let bytes: [u8; 16] = [
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32,
        0x10,
    ];
    assert_eq!(uuid_text(&bytes), "01234567-89ab-cdef-fedc-ba9876543210");
}

#[test]
fn two_rows_become_one_json_array_in_order() {
    let rows = vec![
        row(0xf1, "ACC_A", JournalSide::Debit, 1000),
        row(0xf2, "ACC_B", JournalSide::Credit, 1000),
    ];
    let expected = concat!(
        "[{\"entry_id\":\"f1f1f1f1-f1f1-f1f1-f1f1-f1f1f1f1f1f1\",\"account_code\":\"ACC_A\",",
        "\"side\":\"DEBIT\",\"amount_minor\":1000},",
        "{\"entry_id\":\"f2f2f2f2-f2f2-f2f2-f2f2-f2f2f2f2f2f2\",\"account_code\":\"ACC_B\",",
        "\"side\":\"CREDIT\",\"amount_minor\":1000}]"
    );
    assert_eq!(entries_to_json(&rows), expected);
}

#[test]
fn empty_rows_give_an_empty_array() {
    assert_eq!(entries_to_json(&[]), "[]");
}

#[test]
fn quote_backslash_and_control_characters_are_escaped() {
    let rows = vec![row(0x01, "A\"B\\C\nD\u{1}", JournalSide::Debit, 1)];
    let json = entries_to_json(&rows);
    assert!(json.contains("\"account_code\":\"A\\\"B\\\\C\\u000aD\\u0001\""));
}

#[test]
fn large_amount_is_written_as_an_integer() {
    let rows = vec![row(0x01, "A", JournalSide::Credit, i64::MAX)];
    assert!(entries_to_json(&rows).contains("\"amount_minor\":9223372036854775807}"));
}

#[test]
fn keys_match_what_apply_admitted_reads() {
    for key in ["'side'", "'amount_minor'", "'entry_id'", "'account_code'"] {
        assert!(
            APPLY_SQL.contains(key),
            "apply_admitted no longer reads {key}"
        );
    }
    let json = entries_to_json(&[row(0x01, "A", JournalSide::Debit, 1)]);
    for key in [
        "\"side\"",
        "\"amount_minor\"",
        "\"entry_id\"",
        "\"account_code\"",
    ] {
        assert!(json.contains(key));
    }
    assert!(
        !json.contains("direction"),
        "the CBOR key must not leak into the SQL JSON"
    );
}
