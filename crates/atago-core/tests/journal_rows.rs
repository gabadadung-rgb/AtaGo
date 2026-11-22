//! Journal rows for `apply_admitted()` (SAD 5.3, 7.3; ADR-0019, ADR-0075).

use atago_core::cbor::CborValue;
use atago_core::constants::MAX_AMOUNT_MINOR;
use atago_core::decision::RejectCode;
use atago_core::journal_check::check_journal;
use atago_core::journal_rows::{extract_journal_rows, JournalRow, JournalSide};

const ACTOR: [u8; 16] = [0xa1; 16];
const ID_1: [u8; 16] = [0xf1; 16];
const ID_2: [u8; 16] = [0xf2; 16];
const ID_3: [u8; 16] = [0xf3; 16];

type Row<'a> = Vec<(&'a str, CborValue<'a>)>;

fn row<'a>(id: &'a [u8; 16], code: &'a str, direction: &'a str, amount: u64) -> Row<'a> {
    vec![
        ("entry_id", CborValue::Bytes(id)),
        ("account_code", CborValue::Text(code)),
        ("direction", CborValue::Text(direction)),
        ("amount_minor", CborValue::Uint(amount)),
    ]
}

fn root_with<'a>(entries: Option<Vec<Row<'a>>>) -> CborValue<'a> {
    let mut body = vec![("actor_id", CborValue::Bytes(&ACTOR))];
    if let Some(rows) = entries {
        body.push(("entries", CborValue::MapList(rows)));
    }
    CborValue::Map(vec![
        ("schema", CborValue::Uint(1)),
        ("type", CborValue::Text("sale")),
        ("body", CborValue::Map(body)),
    ])
}

fn expected(id: [u8; 16], code: &str, side: JournalSide, amount: i64) -> JournalRow {
    JournalRow {
        entry_id: id,
        account_code: String::from(code),
        side,
        amount_minor: amount,
    }
}

#[test]
fn rows_come_out_in_payload_order_with_every_field() {
    let root = root_with(Some(vec![
        row(&ID_1, "CASH", "DEBIT", 600),
        row(&ID_2, "BANK_1", "DEBIT", 400),
        row(&ID_3, "SALES", "CREDIT", 1000),
    ]));
    let want = vec![
        expected(ID_1, "CASH", JournalSide::Debit, 600),
        expected(ID_2, "BANK_1", JournalSide::Debit, 400),
        expected(ID_3, "SALES", JournalSide::Credit, 1000),
    ];
    assert_eq!(extract_journal_rows(&root), Ok(want));
}

#[test]
fn an_event_without_entries_gives_an_empty_vector() {
    assert_eq!(extract_journal_rows(&root_with(None)), Ok(Vec::new()));
}

#[test]
fn unbalanced_journal_is_unbalanced() {
    let root = root_with(Some(vec![
        row(&ID_1, "CASH", "DEBIT", 1000),
        row(&ID_2, "SALES", "CREDIT", 999),
    ]));
    assert_eq!(extract_journal_rows(&root), Err(RejectCode::Unbalanced));
}

#[test]
fn a_single_row_is_unbalanced() {
    let root = root_with(Some(vec![row(&ID_1, "CASH", "DEBIT", 1000)]));
    assert_eq!(extract_journal_rows(&root), Err(RejectCode::Unbalanced));
}

#[test]
fn duplicate_entry_id_inside_one_event_is_unbalanced() {
    let root = root_with(Some(vec![
        row(&ID_1, "CASH", "DEBIT", 1000),
        row(&ID_1, "SALES", "CREDIT", 1000),
    ]));
    assert_eq!(extract_journal_rows(&root), Err(RejectCode::Unbalanced));
}

#[test]
fn a_zero_amount_is_unbalanced() {
    let root = root_with(Some(vec![
        row(&ID_1, "CASH", "DEBIT", 0),
        row(&ID_2, "SALES", "CREDIT", 0),
    ]));
    assert_eq!(extract_journal_rows(&root), Err(RejectCode::Unbalanced));
}

#[test]
fn a_lower_case_account_code_is_unbalanced() {
    let root = root_with(Some(vec![
        row(&ID_1, "cash", "DEBIT", 1000),
        row(&ID_2, "SALES", "CREDIT", 1000),
    ]));
    assert_eq!(extract_journal_rows(&root), Err(RejectCode::Unbalanced));
}

#[test]
fn a_root_that_is_not_a_map_is_malformed() {
    assert_eq!(
        extract_journal_rows(&CborValue::Uint(1)),
        Err(RejectCode::Malformed)
    );
}

#[test]
fn a_root_without_body_is_malformed() {
    let root = CborValue::Map(vec![
        ("schema", CborValue::Uint(1)),
        ("type", CborValue::Text("sale")),
    ]);
    assert_eq!(extract_journal_rows(&root), Err(RejectCode::Malformed));
}

#[test]
fn the_largest_accepted_amount_fits_an_i64() {
    let root = root_with(Some(vec![
        row(&ID_1, "CASH", "DEBIT", MAX_AMOUNT_MINOR),
        row(&ID_2, "SALES", "CREDIT", MAX_AMOUNT_MINOR),
    ]));
    let want = vec![
        expected(ID_1, "CASH", JournalSide::Debit, i64::MAX),
        expected(ID_2, "SALES", JournalSide::Credit, i64::MAX),
    ];
    assert_eq!(extract_journal_rows(&root), Ok(want));
}

#[test]
fn it_refuses_exactly_what_check_10_refuses() {
    let roots = vec![
        root_with(None),
        root_with(Some(vec![
            row(&ID_1, "CASH", "DEBIT", 5),
            row(&ID_2, "SALES", "CREDIT", 5),
        ])),
        root_with(Some(vec![
            row(&ID_1, "CASH", "DEBIT", 5),
            row(&ID_2, "SALES", "CREDIT", 6),
        ])),
        root_with(Some(vec![row(&ID_1, "CASH", "DEBIT", 5)])),
        root_with(Some(vec![
            row(&ID_1, "CASH", "DEBIT", 5),
            row(&ID_1, "SALES", "CREDIT", 5),
        ])),
        root_with(Some(vec![
            row(&ID_1, "CASH", "DEBIT", 5),
            row(&ID_2, "SALES", "TAKE", 5),
        ])),
        CborValue::Uint(7),
    ];
    for root in &roots {
        assert_eq!(extract_journal_rows(root).err(), check_journal(root).err());
    }
}

#[test]
fn side_labels_are_the_values_of_the_sql_check() {
    assert_eq!(JournalSide::Debit.label(), "DEBIT");
    assert_eq!(JournalSide::Credit.label(), "CREDIT");
}
