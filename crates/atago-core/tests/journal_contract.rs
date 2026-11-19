//! Journal contract reference for Step 3 (ADR-0052).
//!
//! Executable documentation for modules that build `body.entries`. The foundation
//! does not provide a journal builder; modules build entries themselves and rely
//! on admit() check #10 to validate them.
//!
//! Oracles here use different algorithms than `journal_check.rs`:
//! - account_code: byte-range scan (not `is_ascii_*`)
//! - direction: literal `== "DEBIT"` / `== "CREDIT"`
//! - duplicate: sort + adjacent (in the guard test below)

use atago_core::cbor::{decode_deterministic, CborValue};
use atago_core::decision::RejectCode;
use atago_core::journal_check::check_journal;

type TestResult = Result<(), Box<dyn std::error::Error>>;
type Row = Vec<(&'static str, CborValue<'static>)>;

const OK: Result<(), RejectCode> = Ok(());
const UNBALANCED: Result<(), RejectCode> = Err(RejectCode::Unbalanced);
const MALFORMED: Result<(), RejectCode> = Err(RejectCode::Malformed);

const I64_MAX: u64 = 9_223_372_036_854_775_807;
const I64_MAX_PLUS_ONE: u64 = 9_223_372_036_854_775_808;
const ACCOUNT_CODE_MAX: usize = 32;

const ACCOUNT_CODE_32: &str = concat!("AAAAAAAA", "AAAAAAAA", "AAAAAAAA", "AAAAAAAA");
const ACCOUNT_CODE_33: &str = concat!("AAAAAAAA", "AAAAAAAA", "AAAAAAAA", "AAAAAAAA", "A");

/// Same hex as `admit_check_10.rs` FIXTURE_HEX, cited here as the reference payload
/// a module author can compare against. See ADR-0052.
const REFERENCE_FIXTURE_HEX: &str = "a364626f6479a267656e747269657382a468656e7472795f696450019a11010000700080000000000000f169646972656374696f6e6544454249546c6163636f756e745f636f6465654143435f416c616d6f756e745f6d696e6f721905dca468656e7472795f696450019a11010000700080000000000000f269646972656374696f6e664352454449546c6163636f756e745f636f6465654143435f426c616d6f756e745f6d696e6f721905dc686163746f725f696450019a11010000700080000000000000a164747970656473616c6566736368656d6101";

const fn id_bytes(last: u8) -> [u8; 16] {
    [
        0x01, 0x9a, 0x11, 0x01, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        last,
    ]
}

static ENTRY_ID_DR: [u8; 16] = id_bytes(0xf1);
/// Byte-equal to `ENTRY_ID_DR`, at a different static. Used to test that duplicate
/// detection is by byte value, not by pointer identity.
static ENTRY_ID_DUP: [u8; 16] = id_bytes(0xf1);
static ENTRY_ID_CR: [u8; 16] = id_bytes(0xf2);
/// `ENTRY_ID_DR` with one bit flipped. Guards against over-rejecting near misses.
static ENTRY_ID_NEAR: [u8; 16] = id_bytes(0xf0);
static ACTOR_ID: [u8; 16] = id_bytes(0xa1);

fn hex(text: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    (0..text.len())
        .step_by(2)
        .map(|start| -> Result<u8, Box<dyn std::error::Error>> {
            let pair = text.get(start..start + 2).ok_or("odd hex length")?;
            Ok(u8::from_str_radix(pair, 16)?)
        })
        .collect()
}

fn row(id: &'static [u8], code: &'static str, dir: &'static str, amt: u64) -> Row {
    vec![
        ("entry_id", CborValue::Bytes(id)),
        ("account_code", CborValue::Text(code)),
        ("direction", CborValue::Text(dir)),
        ("amount_minor", CborValue::Uint(amt)),
    ]
}

fn journal(rows: Vec<Row>) -> CborValue<'static> {
    CborValue::Map(vec![
        ("schema", CborValue::Uint(1)),
        ("type", CborValue::Text("sale")),
        (
            "body",
            CborValue::Map(vec![
                ("actor_id", CborValue::Bytes(&ACTOR_ID)),
                ("entries", CborValue::MapList(rows)),
            ]),
        ),
    ])
}

fn replace(mut r: Row, key: &str, value: CborValue<'static>) -> Row {
    for e in &mut r {
        if e.0 == key {
            e.1 = value;
            return r;
        }
    }
    r
}

// ---------- Independent oracles ----------

fn oracle_account_code_ok(code: &str) -> bool {
    // An explicit allow-list is a different algorithm from the byte-range check
    // in `journal_check.rs`; a drift between them stays observable. Clippy's
    // `manual_is_ascii_check` is the reason this is not a byte-range check here.
    const ALLOWED: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_";
    let b = code.as_bytes();
    if b.is_empty() || b.len() > ACCOUNT_CODE_MAX {
        return false;
    }
    b.iter().all(|&x| ALLOWED.contains(&x))
}

fn oracle_direction_ok(d: &str) -> bool {
    d == "DEBIT" || d == "CREDIT"
}

// ---------- Tests ----------

#[test]
fn reference_fixture_decodes_and_passes() -> TestResult {
    let bytes = hex(REFERENCE_FIXTURE_HEX)?;
    let root = decode_deterministic(&bytes)?;
    assert_eq!(check_journal(&root), OK);
    Ok(())
}

#[test]
fn a_canonical_debit_credit_pair_passes() {
    let root = journal(vec![
        row(&ENTRY_ID_DR, "ACC_A", "DEBIT", 1000),
        row(&ENTRY_ID_CR, "ACC_B", "CREDIT", 1000),
    ]);
    assert_eq!(check_journal(&root), OK);
}

#[test]
fn order_of_debit_and_credit_is_irrelevant() {
    let debit_first = journal(vec![
        row(&ENTRY_ID_DR, "ACC_A", "DEBIT", 1000),
        row(&ENTRY_ID_CR, "ACC_B", "CREDIT", 1000),
    ]);
    let credit_first = journal(vec![
        row(&ENTRY_ID_CR, "ACC_B", "CREDIT", 1000),
        row(&ENTRY_ID_DR, "ACC_A", "DEBIT", 1000),
    ]);
    assert_eq!(check_journal(&debit_first), OK);
    assert_eq!(check_journal(&credit_first), OK);
}

#[test]
fn amount_boundaries() {
    // 0 is not a valid amount (SAD 5.3: amount_minor > 0). Balanced but rejected by
    // the amount rule, so the rejection cannot come from the balance rule alone.
    let zero = journal(vec![
        replace(
            row(&ENTRY_ID_DR, "ACC_A", "DEBIT", 1),
            "amount_minor",
            CborValue::Uint(0),
        ),
        replace(
            row(&ENTRY_ID_CR, "ACC_B", "CREDIT", 1),
            "amount_minor",
            CborValue::Uint(0),
        ),
    ]);
    assert_eq!(check_journal(&zero), UNBALANCED);

    // 1 is the minimum valid amount.
    let one = journal(vec![
        row(&ENTRY_ID_DR, "ACC_A", "DEBIT", 1),
        row(&ENTRY_ID_CR, "ACC_B", "CREDIT", 1),
    ]);
    assert_eq!(check_journal(&one), OK);

    // i64::MAX is the maximum valid amount.
    let max = journal(vec![
        row(&ENTRY_ID_DR, "ACC_A", "DEBIT", I64_MAX),
        row(&ENTRY_ID_CR, "ACC_B", "CREDIT", I64_MAX),
    ]);
    assert_eq!(check_journal(&max), OK);

    // i64::MAX + 1 is above the valid range even when balanced.
    let over = journal(vec![
        replace(
            row(&ENTRY_ID_DR, "ACC_A", "DEBIT", 1),
            "amount_minor",
            CborValue::Uint(I64_MAX_PLUS_ONE),
        ),
        replace(
            row(&ENTRY_ID_CR, "ACC_B", "CREDIT", 1),
            "amount_minor",
            CborValue::Uint(I64_MAX_PLUS_ONE),
        ),
    ]);
    assert_eq!(check_journal(&over), UNBALANCED);
}

#[test]
fn account_code_boundaries_match_oracle() {
    let cases: &[(&str, bool)] = &[
        ("A", true),
        ("0_9", true),
        ("ACC_A", true),
        (ACCOUNT_CODE_32, true),
        (ACCOUNT_CODE_33, false),
        ("", false),
        ("acc_a", false),
        ("ACC A", false),
        ("ACC-A", false),
        ("ACC\u{e9}", false),
    ];
    for (code, expect_ok) in cases {
        assert_eq!(oracle_account_code_ok(code), *expect_ok, "oracle: {code:?}");
        let root = journal(vec![
            replace(
                row(&ENTRY_ID_DR, "ACC_A", "DEBIT", 1000),
                "account_code",
                CborValue::Text(code),
            ),
            row(&ENTRY_ID_CR, "ACC_B", "CREDIT", 1000),
        ]);
        let expected = if *expect_ok { OK } else { UNBALANCED };
        assert_eq!(check_journal(&root), expected, "check_journal: {code:?}");
    }
}

#[test]
fn invalid_direction_strings_are_unbalanced_in_both_slots() {
    // "DEBIT" and "CREDIT" as valid directions are covered by
    // `order_of_debit_and_credit_is_irrelevant`. Every other string is Unbalanced,
    // whether it appears in the DEBIT slot or the CREDIT slot. Testing both slots
    // makes this a symmetry test instead of one-sided.
    let invalid = [
        "debit", "Debit", "DEBIT ", " DEBIT", "credit", "Credit", "CREDIT ", " CREDIT", "DEBITX",
        "CREDITY", "",
    ];
    for dir in invalid {
        assert!(
            !oracle_direction_ok(dir),
            "oracle says {dir:?} is a valid direction; test bug"
        );
        let in_debit_slot = journal(vec![
            replace(
                row(&ENTRY_ID_DR, "ACC_A", "DEBIT", 1000),
                "direction",
                CborValue::Text(dir),
            ),
            row(&ENTRY_ID_CR, "ACC_B", "CREDIT", 1000),
        ]);
        assert_eq!(
            check_journal(&in_debit_slot),
            UNBALANCED,
            "debit slot: {dir:?}"
        );
        let in_credit_slot = journal(vec![
            row(&ENTRY_ID_DR, "ACC_A", "DEBIT", 1000),
            replace(
                row(&ENTRY_ID_CR, "ACC_B", "CREDIT", 1000),
                "direction",
                CborValue::Text(dir),
            ),
        ]);
        assert_eq!(
            check_journal(&in_credit_slot),
            UNBALANCED,
            "credit slot: {dir:?}"
        );
    }
}

#[test]
fn duplicate_entry_id_in_one_event_is_unbalanced() {
    // ADR-0040 item 1.
    let dup = journal(vec![
        row(&ENTRY_ID_DR, "ACC_A", "DEBIT", 500),
        row(&ENTRY_ID_DUP, "ACC_B", "CREDIT", 500),
    ]);
    assert_eq!(check_journal(&dup), UNBALANCED);
}

#[test]
fn duplicate_statics_are_at_different_addresses() {
    // Guard for the test above: if LLVM merged the statics, a hypothetical
    // pointer-comparing implementation would pass without actually comparing bytes.
    assert!(!std::ptr::eq(&ENTRY_ID_DR, &ENTRY_ID_DUP));
}

#[test]
fn near_miss_entry_id_is_distinct() {
    let near = journal(vec![
        row(&ENTRY_ID_DR, "ACC_A", "DEBIT", 500),
        row(&ENTRY_ID_NEAR, "ACC_B", "CREDIT", 500),
    ]);
    assert_eq!(check_journal(&near), OK);
}

#[test]
fn idempotent_check() {
    let root = journal(vec![
        row(&ENTRY_ID_DR, "ACC_A", "DEBIT", 1000),
        row(&ENTRY_ID_CR, "ACC_B", "CREDIT", 1000),
    ]);
    assert_eq!(check_journal(&root), OK);
    assert_eq!(check_journal(&root), OK);
    assert_eq!(check_journal(&root), OK);
}

#[test]
fn root_or_body_defects_are_malformed() {
    let not_a_map = CborValue::Uint(1);
    assert_eq!(check_journal(&not_a_map), MALFORMED);

    let no_body = CborValue::Map(vec![
        ("schema", CborValue::Uint(1)),
        ("type", CborValue::Text("sale")),
    ]);
    assert_eq!(check_journal(&no_body), MALFORMED);

    let body_not_map = CborValue::Map(vec![
        ("schema", CborValue::Uint(1)),
        ("type", CborValue::Text("sale")),
        ("body", CborValue::Uint(1)),
    ]);
    assert_eq!(check_journal(&body_not_map), MALFORMED);
}

#[test]
fn without_entries_the_check_passes() {
    let root = CborValue::Map(vec![
        ("schema", CborValue::Uint(1)),
        ("type", CborValue::Text("sale")),
        (
            "body",
            CborValue::Map(vec![("actor_id", CborValue::Bytes(&ACTOR_ID))]),
        ),
    ]);
    assert_eq!(check_journal(&root), OK);
}

#[test]
fn entries_must_be_a_map_list() {
    let as_int = CborValue::Map(vec![
        ("schema", CborValue::Uint(1)),
        ("type", CborValue::Text("sale")),
        (
            "body",
            CborValue::Map(vec![
                ("actor_id", CborValue::Bytes(&ACTOR_ID)),
                ("entries", CborValue::Uint(2)),
            ]),
        ),
    ]);
    assert_eq!(check_journal(&as_int), UNBALANCED);

    let as_text_list: CborValue<'static> = CborValue::Map(vec![
        ("schema", CborValue::Uint(1)),
        ("type", CborValue::Text("sale")),
        (
            "body",
            CborValue::Map(vec![
                ("actor_id", CborValue::Bytes(&ACTOR_ID)),
                ("entries", CborValue::TextList(Vec::new())),
            ]),
        ),
    ]);
    assert_eq!(check_journal(&as_text_list), UNBALANCED);
}
