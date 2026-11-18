//! admit() check #10, journal balance (SAD section 5 row 10, 5.3, section 9; ADR-0019, ADR-0040).
//! One valid journal is the base. Each rejected case changes exactly one thing from it, so a
//! test fails for the reason it names. Every rejection class has an accepted control, so an
//! always-reject or always-accept stub fails. Amount-rule cases change both rows so the
//! balance stays zero and only the amount rule can reject them.

use atago_core::cbor::{decode_deterministic, CborValue};
use atago_core::decision::RejectCode;
use atago_core::journal_check::check_journal;

type TestResult = Result<(), Box<dyn std::error::Error>>;
type Row = Vec<(&'static str, CborValue<'static>)>;
type Root = CborValue<'static>;

const OK: Result<(), RejectCode> = Ok(());
const UNBALANCED: Result<(), RejectCode> = Err(RejectCode::Unbalanced);
const MALFORMED: Result<(), RejectCode> = Err(RejectCode::Malformed);

const I64_MAX: u64 = 9_223_372_036_854_775_807;
const I64_MAX_PLUS_ONE: u64 = 9_223_372_036_854_775_808;
const CODE_32: &str = concat!("AAAAAAAA", "AAAAAAAA", "AAAAAAAA", "AAAAAAAA");
const CODE_33: &str = concat!("AAAAAAAA", "AAAAAAAA", "AAAAAAAA", "AAAAAAAA", "A");

/// Journal payload of `hitung_vektor_jurnal_001.py`, 217 bytes.
const FIXTURE_HEX: &str = "a364626f6479a267656e747269657382a468656e7472795f696450019a11010000700080000000000000f169646972656374696f6e6544454249546c6163636f756e745f636f6465654143435f416c616d6f756e745f6d696e6f721905dca468656e7472795f696450019a11010000700080000000000000f269646972656374696f6e664352454449546c6163636f756e745f636f6465654143435f426c616d6f756e745f6d696e6f721905dc686163746f725f696450019a11010000700080000000000000a164747970656473616c6566736368656d6101";

const fn id_bytes(last: u8) -> [u8; 16] {
    [
        0x01, 0x9a, 0x11, 0x01, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        last,
    ]
}

static ACTOR_ID: [u8; 16] = id_bytes(0xa1);
static ID_1: [u8; 16] = id_bytes(0xf1);
static ID_2: [u8; 16] = id_bytes(0xf2);
static ID_3: [u8; 16] = id_bytes(0xf3);
static ID_4: [u8; 16] = id_bytes(0xf4);
/// Byte-equal to `ID_1` but stored in a different array. A curated case that uses `&ID_1`
/// twice would pass even if the implementation compared pointers; this one would not.
static ID_1_ALIAS: [u8; 16] = id_bytes(0xf1);
/// `ID_1` with one bit flipped (0xf1 ^ 0xf0 == 0x01). Guards against over-rejecting
/// near-miss `entry_id`s.
static ID_1_BITFLIP: [u8; 16] = id_bytes(0xf0);
static SHORT_ID: [u8; 15] = [0xf1; 15];
static LONG_ID: [u8; 17] = [0xf1; 17];

fn hex(text: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    (0..text.len())
        .step_by(2)
        .map(|start| -> Result<u8, Box<dyn std::error::Error>> {
            let pair = text.get(start..start + 2).ok_or("odd hex length")?;
            Ok(u8::from_str_radix(pair, 16)?)
        })
        .collect()
}

fn row(id: &'static [u8], code: &'static str, direction: &'static str, amount: u64) -> Row {
    vec![
        ("entry_id", CborValue::Bytes(id)),
        ("account_code", CborValue::Text(code)),
        ("direction", CborValue::Text(direction)),
        ("amount_minor", CborValue::Uint(amount)),
    ]
}

fn replace(mut source: Row, key: &str, value: CborValue<'static>) -> Row {
    for entry in &mut source {
        if entry.0 == key {
            entry.1 = value;
            return source;
        }
    }
    source
}

fn without(source: Row, key: &str) -> Row {
    source.into_iter().filter(|entry| entry.0 != key).collect()
}

fn with_extra(mut source: Row, key: &'static str, value: CborValue<'static>) -> Row {
    source.push((key, value));
    source
}

fn base_debit() -> Row {
    row(&ID_1, "ACC_A", "DEBIT", 1500)
}

fn base_credit() -> Row {
    row(&ID_2, "ACC_B", "CREDIT", 1500)
}

fn root_with(entries: Option<Root>) -> Root {
    let mut body = vec![("actor_id", CborValue::Bytes(&ACTOR_ID))];
    if let Some(value) = entries {
        body.push(("entries", value));
    }
    CborValue::Map(vec![
        ("schema", CborValue::Uint(1)),
        ("type", CborValue::Text("sale")),
        ("body", CborValue::Map(body)),
    ])
}

fn journal(rows: Vec<Row>) -> Root {
    root_with(Some(CborValue::MapList(rows)))
}

fn accepted_cases() -> Vec<(&'static str, Root)> {
    vec![
        ("no entries at all", root_with(None)),
        (
            "base: one debit, one credit",
            journal(vec![base_debit(), base_credit()]),
        ),
        (
            "credit listed before debit",
            journal(vec![base_credit(), base_debit()]),
        ),
        (
            "two debits, one credit",
            journal(vec![
                row(&ID_1, "ACC_A", "DEBIT", 1000),
                row(&ID_2, "ACC_A", "DEBIT", 500),
                row(&ID_3, "ACC_B", "CREDIT", 1500),
            ]),
        ),
        (
            "sums that would overflow i64 still balance",
            journal(vec![
                row(&ID_1, "ACC_A", "DEBIT", I64_MAX),
                row(&ID_2, "ACC_A", "DEBIT", I64_MAX),
                row(&ID_3, "ACC_B", "CREDIT", I64_MAX),
                row(&ID_4, "ACC_B", "CREDIT", I64_MAX),
            ]),
        ),
        (
            "amount exactly i64::MAX",
            journal(vec![
                row(&ID_1, "ACC_A", "DEBIT", I64_MAX),
                row(&ID_2, "ACC_B", "CREDIT", I64_MAX),
            ]),
        ),
        (
            "account code of exactly 32 characters",
            journal(vec![
                replace(base_debit(), "account_code", CborValue::Text(CODE_32)),
                base_credit(),
            ]),
        ),
        (
            "account code of digits and underscore",
            journal(vec![
                replace(base_debit(), "account_code", CborValue::Text("0_9")),
                base_credit(),
            ]),
        ),
    ]
}

fn row_1_variants() -> Vec<(&'static str, Row)> {
    vec![
        ("row without entry_id", without(base_debit(), "entry_id")),
        (
            "row without account_code",
            without(base_debit(), "account_code"),
        ),
        ("row without direction", without(base_debit(), "direction")),
        (
            "row without amount_minor",
            without(base_debit(), "amount_minor"),
        ),
        (
            "row with a fifth key",
            with_extra(base_debit(), "memo", CborValue::Text("x")),
        ),
        (
            "entry_id of 15 bytes",
            replace(base_debit(), "entry_id", CborValue::Bytes(&SHORT_ID)),
        ),
        (
            "entry_id of 17 bytes",
            replace(base_debit(), "entry_id", CborValue::Bytes(&LONG_ID)),
        ),
        (
            "entry_id as text",
            replace(base_debit(), "entry_id", CborValue::Text("abc")),
        ),
        (
            "empty account code",
            replace(base_debit(), "account_code", CborValue::Text("")),
        ),
        (
            "lowercase account code",
            replace(base_debit(), "account_code", CborValue::Text("acc_a")),
        ),
        (
            "account code with space",
            replace(base_debit(), "account_code", CborValue::Text("ACC A")),
        ),
        (
            "account code with hyphen",
            replace(base_debit(), "account_code", CborValue::Text("ACC-A")),
        ),
        (
            "account code with non-ASCII",
            replace(base_debit(), "account_code", CborValue::Text("ACC\u{c9}")),
        ),
        (
            "account code of 33 characters",
            replace(base_debit(), "account_code", CborValue::Text(CODE_33)),
        ),
        (
            "account code as bytes",
            replace(base_debit(), "account_code", CborValue::Bytes(&SHORT_ID)),
        ),
        (
            "direction in lowercase",
            replace(base_debit(), "direction", CborValue::Text("debit")),
        ),
        (
            "direction with trailing space",
            replace(base_debit(), "direction", CborValue::Text("DEBIT ")),
        ),
        (
            "direction as integer",
            replace(base_debit(), "direction", CborValue::Uint(0)),
        ),
        (
            "amount as text",
            replace(base_debit(), "amount_minor", CborValue::Text("1500")),
        ),
    ]
}

fn rejected_cases() -> Vec<(&'static str, Root)> {
    let mut cases: Vec<(&'static str, Root)> = row_1_variants()
        .into_iter()
        .map(|(name, bad_row)| (name, journal(vec![bad_row, base_credit()])))
        .collect();
    cases.extend(vec![
        ("a single row", journal(vec![base_debit()])),
        (
            "entries is an empty map list",
            root_with(Some(CborValue::MapList(Vec::new()))),
        ),
        (
            "entries is an empty text list",
            root_with(Some(CborValue::TextList(Vec::new()))),
        ),
        (
            "entries is a non-empty text list",
            root_with(Some(CborValue::TextList(vec!["a", "b"]))),
        ),
        ("entries is an integer", root_with(Some(CborValue::Uint(2)))),
        (
            "entries is a map",
            root_with(Some(CborValue::Map(base_debit()))),
        ),
        (
            "credit one smaller than debit",
            journal(vec![
                base_debit(),
                replace(base_credit(), "amount_minor", CborValue::Uint(1499)),
            ]),
        ),
        (
            "debits only",
            journal(vec![
                base_debit(),
                replace(base_credit(), "direction", CborValue::Text("DEBIT")),
            ]),
        ),
        (
            "credits only",
            journal(vec![
                replace(base_debit(), "direction", CborValue::Text("CREDIT")),
                base_credit(),
            ]),
        ),
        (
            "both amounts zero (balanced, amount rule only)",
            journal(vec![
                replace(base_debit(), "amount_minor", CborValue::Uint(0)),
                replace(base_credit(), "amount_minor", CborValue::Uint(0)),
            ]),
        ),
        (
            "both amounts above i64::MAX (balanced, amount rule only)",
            journal(vec![
                replace(
                    base_debit(),
                    "amount_minor",
                    CborValue::Uint(I64_MAX_PLUS_ONE),
                ),
                replace(
                    base_credit(),
                    "amount_minor",
                    CborValue::Uint(I64_MAX_PLUS_ONE),
                ),
            ]),
        ),
        (
            "large debits outweigh one large credit",
            journal(vec![
                row(&ID_1, "ACC_A", "DEBIT", I64_MAX),
                row(&ID_2, "ACC_A", "DEBIT", I64_MAX),
                row(&ID_3, "ACC_B", "CREDIT", I64_MAX),
            ]),
        ),
        // ADR-0040 item 1: a duplicate `entry_id` inside one event is UNBALANCED.
        (
            "two rows share entry_id (ADR-0040 item 1)",
            journal(vec![
                base_debit(),
                replace(base_credit(), "entry_id", CborValue::Bytes(&ID_1)),
            ]),
        ),
        (
            "three rows, rows 1 and 3 share entry_id",
            journal(vec![
                row(&ID_1, "ACC_A", "DEBIT", 500),
                row(&ID_2, "ACC_B", "CREDIT", 1000),
                row(&ID_1, "ACC_B", "CREDIT", 500),
            ]),
        ),
        (
            "three rows, rows 2 and 3 share entry_id",
            journal(vec![
                row(&ID_1, "ACC_A", "DEBIT", 1500),
                row(&ID_2, "ACC_B", "CREDIT", 1000),
                row(&ID_2, "ACC_B", "CREDIT", 500),
            ]),
        ),
        (
            "four rows, rows 1 and 4 share entry_id",
            journal(vec![
                row(&ID_1, "ACC_A", "DEBIT", 500),
                row(&ID_2, "ACC_A", "DEBIT", 500),
                row(&ID_3, "ACC_B", "CREDIT", 500),
                row(&ID_1, "ACC_B", "CREDIT", 500),
            ]),
        ),
        (
            "four rows, two different duplicate pairs",
            journal(vec![
                row(&ID_1, "ACC_A", "DEBIT", 500),
                row(&ID_1, "ACC_A", "DEBIT", 500),
                row(&ID_2, "ACC_B", "CREDIT", 500),
                row(&ID_2, "ACC_B", "CREDIT", 500),
            ]),
        ),
        (
            "two DEBIT rows share entry_id (same direction, balanced)",
            journal(vec![
                row(&ID_1, "ACC_A", "DEBIT", 1000),
                row(&ID_1, "ACC_A", "DEBIT", 500),
                row(&ID_2, "ACC_B", "CREDIT", 1500),
            ]),
        ),
        (
            "two rows with byte-equal entry_id stored in different arrays",
            journal(vec![
                row(&ID_1, "ACC_A", "DEBIT", 500),
                row(&ID_1_ALIAS, "ACC_B", "CREDIT", 500),
            ]),
        ),
        (
            "two rows share entry_id but differ in code, direction, and amount",
            journal(vec![
                row(&ID_1, "ACC_A", "DEBIT", 300),
                row(&ID_1, "ACC_B", "CREDIT", 700),
            ]),
        ),
    ]);
    cases
}

fn malformed_cases() -> Vec<(&'static str, Root)> {
    vec![
        ("root is an integer", CborValue::Uint(1)),
        ("root is a text list", CborValue::TextList(vec!["a"])),
        (
            "root has no body",
            CborValue::Map(vec![
                ("schema", CborValue::Uint(1)),
                ("type", CborValue::Text("sale")),
            ]),
        ),
        (
            "body is an integer",
            CborValue::Map(vec![
                ("schema", CborValue::Uint(1)),
                ("type", CborValue::Text("sale")),
                ("body", CborValue::Uint(1)),
            ]),
        ),
    ]
}

/// Independent oracle for the duplicate rule. Uses a different algorithm (sort then
/// adjacent compare) than the implementation (HashSet). If both agree across the
/// exhaustive domain below, the implementation is correct on that domain.
fn oracle_has_duplicate_by_value(ids: &[&[u8]]) -> bool {
    let mut sorted: Vec<&[u8]> = ids.to_vec();
    sorted.sort();
    sorted.windows(2).any(|window| window[0] == window[1])
}

/// A balanced journal of `ids.len()` rows: row 0 is a single DEBIT equal to the sum of
/// the CREDIT rows, so the balance rule cannot reject it. The only variable is the
/// multiset of `entry_id`s, so any UNBALANCED result comes from the duplicate rule.
fn journal_with_ids(ids: &[&'static [u8]]) -> Root {
    let n = ids.len();
    assert!(n >= 2, "journal_with_ids needs at least two rows");
    let debit_amount = (n - 1) as u64 * 500;
    let rows: Vec<Row> = std::iter::once(row(ids[0], "ACC_A", "DEBIT", debit_amount))
        .chain(ids[1..].iter().map(|id| row(id, "ACC_B", "CREDIT", 500)))
        .collect();
    journal(rows)
}

#[test]
fn every_accepted_case_passes() {
    for (name, root) in accepted_cases() {
        assert_eq!(check_journal(&root), OK, "case: {name}");
    }
}

#[test]
fn every_rejected_case_is_unbalanced() {
    for (name, root) in rejected_cases() {
        assert_eq!(check_journal(&root), UNBALANCED, "case: {name}");
    }
}

#[test]
fn a_root_or_body_that_is_not_a_map_is_malformed_not_unbalanced() {
    for (name, root) in malformed_cases() {
        assert_eq!(check_journal(&root), MALFORMED, "case: {name}");
    }
}

#[test]
fn the_python_fixture_decodes_and_passes() -> TestResult {
    let bytes = hex(FIXTURE_HEX)?;
    let root = decode_deterministic(&bytes)?;
    assert_eq!(check_journal(&root), OK);
    Ok(())
}

#[test]
fn the_case_lists_are_not_empty() {
    assert!(accepted_cases().len() >= 5);
    assert!(rejected_cases().len() >= 30);
    assert!(!malformed_cases().is_empty());
}

#[test]
fn account_code_fixtures_have_the_lengths_they_claim() {
    assert_eq!(CODE_32.len(), 32);
    assert_eq!(CODE_33.len(), 33);
}

// ADR-0040 item 1: exhaustive equivalence with an independent oracle. For n = 2..=5 rows
// over the alphabet {ID_1, ID_2, ID_1_ALIAS}, every assignment of entry_ids is checked
// against sort+adjacent. 3^2 + 3^3 + 3^4 + 3^5 = 360 cases. ID_1_ALIAS is byte-equal to
// ID_1 but lives at a different address, so a pointer-identity comparison bug fails here
// and nowhere else.
#[test]
fn duplicate_detection_matches_an_independent_oracle() {
    let alphabet: [&'static [u8]; 3] = [&ID_1, &ID_2, &ID_1_ALIAS];
    for n in 2usize..=5 {
        let total = alphabet.len().pow(n as u32);
        for mut code in 0..total {
            let mut ids: Vec<&'static [u8]> = Vec::with_capacity(n);
            for _ in 0..n {
                ids.push(alphabet[code % alphabet.len()]);
                code /= alphabet.len();
            }
            let expected = if oracle_has_duplicate_by_value(&ids) {
                UNBALANCED
            } else {
                OK
            };
            let last_bytes: Vec<u8> = ids.iter().map(|id| (*id)[15]).collect();
            assert_eq!(
                check_journal(&journal_with_ids(&ids)),
                expected,
                "n={n}, entry_id last bytes={last_bytes:?}"
            );
        }
    }
}

#[test]
fn duplicate_detection_is_order_invariant() {
    let forward = journal(vec![
        row(&ID_1, "ACC_A", "DEBIT", 500),
        row(&ID_1, "ACC_B", "CREDIT", 500),
        row(&ID_2, "ACC_A", "DEBIT", 500),
        row(&ID_2, "ACC_B", "CREDIT", 500),
    ]);
    let backward = journal(vec![
        row(&ID_2, "ACC_B", "CREDIT", 500),
        row(&ID_2, "ACC_A", "DEBIT", 500),
        row(&ID_1, "ACC_B", "CREDIT", 500),
        row(&ID_1, "ACC_A", "DEBIT", 500),
    ]);
    assert_eq!(check_journal(&forward), UNBALANCED, "forward order");
    assert_eq!(check_journal(&backward), UNBALANCED, "backward order");
}

#[test]
fn ids_differing_in_one_bit_are_distinct() {
    let root = journal(vec![
        row(&ID_1, "ACC_A", "DEBIT", 500),
        row(&ID_1_BITFLIP, "ACC_B", "CREDIT", 500),
    ]);
    assert_eq!(check_journal(&root), OK);
}

#[test]
fn duplicate_text_entry_ids_are_unbalanced_not_a_panic() {
    let row_a = replace(base_debit(), "entry_id", CborValue::Text("same_text"));
    let row_b = replace(base_credit(), "entry_id", CborValue::Text("same_text"));
    assert_eq!(check_journal(&journal(vec![row_a, row_b])), UNBALANCED);
}

#[test]
fn check_is_idempotent() {
    let root = journal(vec![
        row(&ID_1, "ACC_A", "DEBIT", 500),
        row(&ID_1, "ACC_B", "CREDIT", 500),
    ]);
    assert_eq!(check_journal(&root), UNBALANCED);
    assert_eq!(check_journal(&root), UNBALANCED);
}
