//! admit() check #10, hardening of the balance rule (SAD 5.3; ADR-0019 items 1 and 5; ADR-0047).
//! Characterisation tests of existing behaviour: they pass against the current code, so their
//! proof of strength comes from mutation of `src/journal_check.rs`, not from a red start.
//! Expected results are computed here by an independent oracle (two u128 accumulators), not
//! taken from the code under test.

use atago_core::cbor::CborValue;
use atago_core::decision::RejectCode;
use atago_core::journal_check::check_journal;

type Row = Vec<(&'static str, CborValue<'static>)>;
type Root = CborValue<'static>;

const OK: Result<(), RejectCode> = Ok(());
const UNBALANCED: Result<(), RejectCode> = Err(RejectCode::Unbalanced);

const I64_MAX: u64 = 9_223_372_036_854_775_807;
const DEBIT: &str = "DEBIT";
const CREDIT: &str = "CREDIT";

/// n = 2..=5 rows, six (direction, amount) choices per row: 6^2 + 6^3 + 6^4 + 6^5.
const EXHAUSTIVE_CASES: usize = 9_324;
const RANDOM_ROUNDS: usize = 3_000;
const RANDOM_SEED: u64 = 0x5EED_0047;
const RANDOM_AMOUNTS: [u64; 5] = [1, 2, 3, I64_MAX - 1, I64_MAX];

static ACTOR_ID: [u8; 16] = [0xa1; 16];

const fn make_ids() -> [[u8; 16]; 8] {
    let mut ids = [[0x01u8; 16]; 8];
    let mut i = 0;
    while i < 8 {
        ids[i][15] = 0xc0 + i as u8;
        i += 1;
    }
    ids
}

/// Eight distinct entry ids, so no case here can be rejected by the duplicate rule.
static IDS: [[u8; 16]; 8] = make_ids();

fn id(index: usize) -> &'static [u8] {
    &IDS[index]
}

fn row(entry_id: &'static [u8], direction: &'static str, amount: u64) -> Row {
    vec![
        ("entry_id", CborValue::Bytes(entry_id)),
        ("account_code", CborValue::Text("ACC_A")),
        ("direction", CborValue::Text(direction)),
        ("amount_minor", CborValue::Uint(amount)),
    ]
}

fn root(rows: Vec<Row>) -> Root {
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

/// `(is_debit, amount)` per row.
type Spec = Vec<(bool, u64)>;

fn root_from_spec(spec: &[(bool, u64)]) -> Root {
    root(
        spec.iter()
            .enumerate()
            .map(|(index, (is_debit, amount))| {
                row(id(index), if *is_debit { DEBIT } else { CREDIT }, *amount)
            })
            .collect(),
    )
}

/// Independent oracle: two unsigned u128 accumulators compared at the end. The code under
/// test uses one signed i128 balance, so the two share no arithmetic.
fn oracle_balanced(spec: &[(bool, u64)]) -> bool {
    let debit: u128 = spec
        .iter()
        .filter(|entry| entry.0)
        .map(|entry| u128::from(entry.1))
        .sum();
    let credit: u128 = spec
        .iter()
        .filter(|entry| !entry.0)
        .map(|entry| u128::from(entry.1))
        .sum();
    debit == credit
}

fn expected_for(spec: &[(bool, u64)]) -> Result<(), RejectCode> {
    if oracle_balanced(spec) {
        OK
    } else {
        UNBALANCED
    }
}

#[test]
fn balance_matches_an_independent_oracle_on_the_exhaustive_domain() {
    let mut cases = 0usize;
    let mut accepted = 0usize;
    let mut rejected = 0usize;
    for n in 2usize..=5 {
        let total = 6usize.pow(n as u32);
        for mut code in 0..total {
            let mut spec: Spec = Vec::with_capacity(n);
            for _ in 0..n {
                let choice = code % 6;
                code /= 6;
                spec.push((choice < 3, (choice % 3) as u64 + 1));
            }
            let expected = expected_for(&spec);
            assert_eq!(
                check_journal(&root_from_spec(&spec)),
                expected,
                "spec: {spec:?}"
            );
            cases += 1;
            if expected == OK {
                accepted += 1;
            } else {
                rejected += 1;
            }
        }
    }
    assert_eq!(
        cases, EXHAUSTIVE_CASES,
        "the domain must not shrink silently"
    );
    assert!(accepted > 0, "no accepted control in the domain");
    assert!(rejected > 0, "no rejected control in the domain");
}

#[test]
fn off_by_one_at_large_scale_is_decided_correctly() {
    let cases: Vec<(&str, Spec, Result<(), RejectCode>)> = vec![
        ("MAX vs MAX", vec![(true, I64_MAX), (false, I64_MAX)], OK),
        (
            "debit MAX vs credit MAX-1",
            vec![(true, I64_MAX), (false, I64_MAX - 1)],
            UNBALANCED,
        ),
        (
            "debit MAX-1 vs credit MAX",
            vec![(true, I64_MAX - 1), (false, I64_MAX)],
            UNBALANCED,
        ),
        ("1 vs 1", vec![(true, 1), (false, 1)], OK),
        (
            "debit 1 vs credit 2",
            vec![(true, 1), (false, 2)],
            UNBALANCED,
        ),
        (
            "debit 2 vs credit 1",
            vec![(true, 2), (false, 1)],
            UNBALANCED,
        ),
        (
            "MAX+1 vs MAX+1 split over two rows",
            vec![(true, I64_MAX), (true, 1), (false, I64_MAX), (false, 1)],
            OK,
        ),
        (
            "same split, credit one larger",
            vec![(true, I64_MAX), (true, 1), (false, I64_MAX), (false, 2)],
            UNBALANCED,
        ),
        (
            "same split, debit one larger",
            vec![(true, I64_MAX), (true, 2), (false, I64_MAX), (false, 1)],
            UNBALANCED,
        ),
        (
            "three MAX debits vs two MAX and MAX-1 credits",
            vec![
                (true, I64_MAX),
                (true, I64_MAX),
                (true, I64_MAX),
                (false, I64_MAX),
                (false, I64_MAX),
                (false, I64_MAX - 1),
            ],
            UNBALANCED,
        ),
        (
            "three MAX debits vs three MAX credits",
            vec![
                (true, I64_MAX),
                (true, I64_MAX),
                (true, I64_MAX),
                (false, I64_MAX),
                (false, I64_MAX),
                (false, I64_MAX),
            ],
            OK,
        ),
    ];
    for (name, spec, expected) in cases {
        assert_eq!(
            expected,
            expected_for(&spec),
            "oracle disagrees with the table: {name}"
        );
        assert_eq!(
            check_journal(&root_from_spec(&spec)),
            expected,
            "case: {name}"
        );
    }
}

fn rename(source: Row, from: &str, to: &'static str) -> Row {
    source
        .into_iter()
        .map(|(key, value)| {
            if key == from {
                (to, value)
            } else {
                (key, value)
            }
        })
        .collect()
}

fn keys(source: &Row) -> Vec<&'static str> {
    source.iter().map(|entry| entry.0).collect()
}

#[test]
fn a_row_with_four_keys_but_a_wrong_key_name_is_unbalanced() {
    let renames: [(&str, &'static str); 6] = [
        ("entry_id", "entry_idx"),
        ("account_code", "acct_code"),
        ("direction", "dir"),
        ("amount_minor", "amt_minor"),
        ("amount_minor", "Amount_minor"),
        ("direction", "Direction"),
    ];
    let control = vec![row(id(0), DEBIT, 500), row(id(1), CREDIT, 500)];
    assert_eq!(
        check_journal(&root(control)),
        OK,
        "control must be accepted"
    );
    for (from, to) in renames {
        let original = row(id(0), DEBIT, 500);
        let bad = rename(original.clone(), from, to);
        assert_eq!(bad.len(), 4, "{from}->{to}: still four keys");
        assert_ne!(
            keys(&bad),
            keys(&original),
            "{from}->{to}: rename must change keys"
        );
        assert_eq!(
            check_journal(&root(vec![bad.clone(), row(id(1), CREDIT, 500)])),
            UNBALANCED,
            "{from}->{to}, bad row first"
        );
        assert_eq!(
            check_journal(&root(vec![row(id(1), CREDIT, 500), bad])),
            UNBALANCED,
            "{from}->{to}, bad row second"
        );
    }
}

struct SplitMix64(u64);

impl SplitMix64 {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }
}

/// Random journals of 2..=6 rows, half of them given one balancing row when the difference
/// fits in `i64::MAX`. All amounts stay in 1..=i64::MAX, so only the balance rule can reject.
#[test]
fn random_journals_match_the_oracle() {
    let mut rng = SplitMix64(RANDOM_SEED);
    let mut accepted = 0usize;
    let mut rejected = 0usize;
    for _ in 0..RANDOM_ROUNDS {
        let rows = 2 + rng.below(5) as usize;
        let mut spec: Spec = (0..rows)
            .map(|_| {
                let amount = RANDOM_AMOUNTS[rng.below(RANDOM_AMOUNTS.len() as u64) as usize];
                (rng.below(2) == 0, amount)
            })
            .collect();
        let debit: u128 = spec.iter().filter(|e| e.0).map(|e| u128::from(e.1)).sum();
        let credit: u128 = spec.iter().filter(|e| !e.0).map(|e| u128::from(e.1)).sum();
        let diff = debit.abs_diff(credit);
        if rng.below(2) == 0 && diff > 0 && diff <= u128::from(I64_MAX) {
            spec.push((debit < credit, diff as u64));
        }
        let expected = expected_for(&spec);
        assert_eq!(
            check_journal(&root_from_spec(&spec)),
            expected,
            "spec: {spec:?}"
        );
        if expected == OK {
            accepted += 1;
        } else {
            rejected += 1;
        }
    }
    assert!(accepted > 0, "no balanced journal was generated");
    assert!(rejected > 0, "no unbalanced journal was generated");
}

/// Direction text must match exactly. Each bad string is paired with a DEBIT partner and a
/// CREDIT partner, in both orders, so a mutant that reads the bad text as either side
/// produces a zero balance and is accepted, while the real code must reject every case.
const BAD_DIRECTIONS: [&str; 15] = [
    "debit", "credit", "Debit", "Credit", "DEBIT ", "CREDIT ", " DEBIT", " CREDIT", "DEBITS",
    "CREDITS", "DEBIT\0", "CREDIT\0", "DEBI", "CREDI", "",
];

#[test]
fn direction_must_match_exactly_on_both_sides() {
    let control = vec![row(id(0), DEBIT, 500), row(id(1), CREDIT, 500)];
    assert_eq!(
        check_journal(&root(control)),
        OK,
        "control must be accepted"
    );
    for bad in BAD_DIRECTIONS {
        for partner in [DEBIT, CREDIT] {
            assert_eq!(
                check_journal(&root(vec![row(id(0), bad, 500), row(id(1), partner, 500)])),
                UNBALANCED,
                "bad direction {bad:?} first, partner {partner}"
            );
            assert_eq!(
                check_journal(&root(vec![row(id(0), partner, 500), row(id(1), bad, 500)])),
                UNBALANCED,
                "bad direction {bad:?} second, partner {partner}"
            );
        }
    }
}
