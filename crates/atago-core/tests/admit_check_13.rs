//! admit() check #13, reversal parent (SAD section 5 row 13, 5.1; ADR-0024).
//! One valid payload is the base. Each case changes exactly one thing from it, so a test
//! fails for the reason it names. Every rejection class has an accepted control, so an
//! always-reject or always-accept stub fails.

use atago_core::cbor::{decode_deterministic, CborValue};
use atago_core::decision::RejectCode;
use atago_core::ids::EventId;
use atago_core::reversal_check::{
    check_reversal_parent, extract_reversal_parent, CausalCheck, ParentLookup,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;
type Root = CborValue<'static>;
type Extracted = Result<Option<EventId>, RejectCode>;

const MALFORMED: Extracted = Err(RejectCode::Malformed);

/// Payload of `hitung_vektor_reversal_001.py`, body has `reversal_of` only, 80 bytes.
const FIXTURE_ONLY_HEX: &str = "a364626f6479a2686163746f725f696450019a11010000700080000000000000a16b726576657273616c5f6f6650019a11010000700080000000000000d164747970656473616c6566736368656d6101";
/// Same script, body has swapped-side journal rows and `reversal_of`, 246 bytes.
const FIXTURE_JOURNAL_HEX: &str = "a364626f6479a367656e747269657382a468656e7472795f696450019a11010000700080000000000000f169646972656374696f6e664352454449546c6163636f756e745f636f6465654143435f416c616d6f756e745f6d696e6f721905dca468656e7472795f696450019a11010000700080000000000000f269646972656374696f6e6544454249546c6163636f756e745f636f6465654143435f426c616d6f756e745f6d696e6f721905dc686163746f725f696450019a11010000700080000000000000a16b726576657273616c5f6f6650019a11010000700080000000000000d164747970656473616c6566736368656d6101";
/// Vektor Emas 001 payload: no `reversal_of`, no `entries`, 51 bytes.
const GOLDEN_001_HEX: &str = "a364626f6479a1686163746f725f696450019a11010000700080000000000000a164747970656473616c6566736368656d6101";
/// Journal payload of `hitung_vektor_jurnal_001.py`: `entries`, no `reversal_of`, 217 bytes.
const JOURNAL_ONLY_HEX: &str = "a364626f6479a267656e747269657382a468656e7472795f696450019a11010000700080000000000000f169646972656374696f6e6544454249546c6163636f756e745f636f6465654143435f416c616d6f756e745f6d696e6f721905dca468656e7472795f696450019a11010000700080000000000000f269646972656374696f6e664352454449546c6163636f756e745f636f6465654143435f426c616d6f756e745f6d696e6f721905dc686163746f725f696450019a11010000700080000000000000a164747970656473616c6566736368656d6101";

const fn id_bytes(last: u8) -> [u8; 16] {
    [
        0x01, 0x9a, 0x11, 0x01, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        last,
    ]
}

static ACTOR_ID: [u8; 16] = id_bytes(0xa1);
static PARENT_ID: [u8; 16] = id_bytes(0xd1);
static ZERO_ID: [u8; 16] = [0x00; 16];
static SHORT_ID: [u8; 15] = [0xd1; 15];
static LONG_ID: [u8; 17] = [0xd1; 17];
static EMPTY: [u8; 0] = [];

fn hex(text: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    (0..text.len())
        .step_by(2)
        .map(|start| -> Result<u8, Box<dyn std::error::Error>> {
            let pair = text.get(start..start + 2).ok_or("odd hex length")?;
            Ok(u8::from_str_radix(pair, 16)?)
        })
        .collect()
}

fn parent_id() -> EventId {
    EventId::from_bytes(PARENT_ID)
}

fn body_with(extra: Vec<(&'static str, CborValue<'static>)>) -> Root {
    let mut body = vec![("actor_id", CborValue::Bytes(&ACTOR_ID))];
    body.extend(extra);
    CborValue::Map(vec![
        ("schema", CborValue::Uint(1)),
        ("type", CborValue::Text("sale")),
        ("body", CborValue::Map(body)),
    ])
}

fn with_reversal_of(value: CborValue<'static>) -> Root {
    body_with(vec![("reversal_of", value)])
}

fn debit_row() -> Vec<(&'static str, CborValue<'static>)> {
    vec![
        ("entry_id", CborValue::Bytes(&PARENT_ID)),
        ("account_code", CborValue::Text("ACC_A")),
        ("direction", CborValue::Text("DEBIT")),
        ("amount_minor", CborValue::Uint(1500)),
    ]
}

#[test]
fn a_payload_without_reversal_of_has_no_parent() -> TestResult {
    for (name, text) in [
        ("Vektor Emas 001", GOLDEN_001_HEX),
        ("journal payload", JOURNAL_ONLY_HEX),
    ] {
        let bytes = hex(text)?;
        let root = decode_deterministic(&bytes)?;
        assert_eq!(extract_reversal_parent(&root), Ok(None), "case: {name}");
    }
    assert_eq!(extract_reversal_parent(&body_with(vec![])), Ok(None));
    Ok(())
}

#[test]
fn the_python_fixtures_yield_the_parent_id() -> TestResult {
    for (name, text) in [
        ("reversal_of only", FIXTURE_ONLY_HEX),
        ("reversal_of with journal", FIXTURE_JOURNAL_HEX),
    ] {
        let bytes = hex(text)?;
        let root = decode_deterministic(&bytes)?;
        assert_eq!(
            extract_reversal_parent(&root),
            Ok(Some(parent_id())),
            "case: {name}"
        );
    }
    Ok(())
}

#[test]
fn a_16_byte_string_yields_exactly_that_id() {
    let root = with_reversal_of(CborValue::Bytes(&PARENT_ID));
    assert_eq!(extract_reversal_parent(&root), Ok(Some(parent_id())));
    let other = with_reversal_of(CborValue::Bytes(&ZERO_ID));
    assert_eq!(
        extract_reversal_parent(&other),
        Ok(Some(EventId::from_bytes(ZERO_ID)))
    );
    assert_ne!(
        extract_reversal_parent(&root),
        extract_reversal_parent(&other)
    );
}

#[test]
fn the_parent_lookup_table() {
    let parent = Some(parent_id());
    assert_eq!(
        check_reversal_parent(parent, ParentLookup::Found),
        CausalCheck::ParentPresent
    );
    assert_eq!(
        check_reversal_parent(parent, ParentLookup::NotFound),
        CausalCheck::ParentMissing
    );
    assert_eq!(
        check_reversal_parent(None, ParentLookup::Found),
        CausalCheck::NotReversal
    );
    assert_eq!(
        check_reversal_parent(None, ParentLookup::NotFound),
        CausalCheck::NotReversal
    );
}

fn malformed_cases() -> Vec<(&'static str, Root)> {
    vec![
        (
            "reversal_of as text",
            with_reversal_of(CborValue::Text("abc")),
        ),
        (
            "reversal_of as text of 16 characters",
            with_reversal_of(CborValue::Text("0123456789abcdef")),
        ),
        ("reversal_of as uint", with_reversal_of(CborValue::Uint(1))),
        (
            "reversal_of as map",
            with_reversal_of(CborValue::Map(vec![("a", CborValue::Uint(1))])),
        ),
        (
            "reversal_of as text list",
            with_reversal_of(CborValue::TextList(vec!["a", "b"])),
        ),
        (
            "reversal_of as map list",
            with_reversal_of(CborValue::MapList(vec![debit_row()])),
        ),
        (
            "reversal_of of 0 bytes",
            with_reversal_of(CborValue::Bytes(&EMPTY)),
        ),
        (
            "reversal_of of 15 bytes",
            with_reversal_of(CborValue::Bytes(&SHORT_ID)),
        ),
        (
            "reversal_of of 17 bytes",
            with_reversal_of(CborValue::Bytes(&LONG_ID)),
        ),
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

#[test]
fn every_malformed_case_is_malformed() {
    for (name, root) in malformed_cases() {
        assert_eq!(extract_reversal_parent(&root), MALFORMED, "case: {name}");
    }
}

#[test]
fn a_bad_reversal_of_is_rejected_while_the_good_control_is_not() {
    let good = with_reversal_of(CborValue::Bytes(&PARENT_ID));
    assert!(extract_reversal_parent(&good).is_ok());
    assert!(malformed_cases().len() >= 10);
}

#[test]
fn reversal_of_outside_body_is_not_recognised() {
    let at_root = CborValue::Map(vec![
        ("schema", CborValue::Uint(1)),
        ("type", CborValue::Text("sale")),
        (
            "body",
            CborValue::Map(vec![("actor_id", CborValue::Bytes(&ACTOR_ID))]),
        ),
        ("reversal_of", CborValue::Bytes(&PARENT_ID)),
    ]);
    assert_eq!(extract_reversal_parent(&at_root), Ok(None), "at root");

    let mut row = debit_row();
    row.push(("reversal_of", CborValue::Bytes(&PARENT_ID)));
    let in_row = body_with(vec![("entries", CborValue::MapList(vec![row]))]);
    assert_eq!(
        extract_reversal_parent(&in_row),
        Ok(None),
        "in an entries row"
    );

    let nested = body_with(vec![(
        "meta",
        CborValue::Map(vec![("reversal_of", CborValue::Bytes(&PARENT_ID))]),
    )]);
    assert_eq!(
        extract_reversal_parent(&nested),
        Ok(None),
        "nested under body"
    );
}

#[test]
fn a_bad_reversal_of_outside_body_is_ignored_not_malformed() {
    let nested = body_with(vec![(
        "meta",
        CborValue::Map(vec![("reversal_of", CborValue::Text("abc"))]),
    )]);
    assert_eq!(extract_reversal_parent(&nested), Ok(None));
}

// TODO(spec): characterisation, not a decision (ADR-0024). The extractor does not know the
// event's own id, so a reversal_of equal to it is returned like any other id. Such an event
// would be pending forever; SAD 5.1 is silent.
#[test]
fn a_reversal_of_equal_to_a_known_event_id_is_not_rejected_here() {
    let root = with_reversal_of(CborValue::Bytes(&PARENT_ID));
    assert_eq!(extract_reversal_parent(&root), Ok(Some(parent_id())));
}

#[test]
fn the_fixture_lengths_are_what_they_claim() -> TestResult {
    assert_eq!(hex(GOLDEN_001_HEX)?.len(), 51);
    assert_eq!(hex(JOURNAL_ONLY_HEX)?.len(), 217);
    assert_eq!(hex(FIXTURE_ONLY_HEX)?.len(), 80);
    assert_eq!(hex(FIXTURE_JOURNAL_HEX)?.len(), 246);
    assert_eq!(SHORT_ID.len(), 15);
    assert_eq!(LONG_ID.len(), 17);
    Ok(())
}
