//! Contract tests for `body.ext.container` (Fase 12B-3, irisan 3B-5).
//!
//! Covers RFC 12B-0 v5 sections 6 and 10.7, errata E-133..E-137
//! (`SPEC-12B3-021..025`). Does not touch `admit()`, `pos_m1.rs`, or
//! `sale_step_up.rs`.

use atago_core::cbor::{encode, CborValue};
use atago_core::constants::{
    EXT_NS_CONTAINER, EXT_NS_SEMBAKO_PACK, EXT_NS_STEP_UP, INVENTORY_QTY_SCALE,
    SALE_V2_SCHEMA_VERSION, UUID_LEN,
};
use atago_core::error::DomainError;
use atago_core::ext_step_up::{to_step_up_cbor, StepUpEvidence, StepUpReasonCode};
use atago_core::sale_container::MAX_CONTAINER_ROWS;
use atago_core::sale_journal_match::{ACCOUNT_CASH_DRAWER, ACCOUNT_SALES};
use atago_core::sale_v2::{parse_sale_v2, EVENT_TYPE_SALE_AUTHORIZED, EVENT_TYPE_SALE_V2};

const ACTOR_ID: [u8; UUID_LEN] = [0x11; UUID_LEN];
const INTENT_ID: [u8; UUID_LEN] = [0x22; UUID_LEN];
const LOCATION_ID: [u8; UUID_LEN] = [0x33; UUID_LEN];
const ITEM_ID: [u8; UUID_LEN] = [0x44; UUID_LEN];
const CUSTOMER_ID: [u8; UUID_LEN] = [0x55; UUID_LEN];
const CONTAINER_A: [u8; UUID_LEN] = [0xc1; UUID_LEN];
const CONTAINER_B: [u8; UUID_LEN] = [0xc2; UUID_LEN];
const FOREIGN_LOCATION: [u8; UUID_LEN] = [0xee; UUID_LEN];
const ENTRY_DEBIT: [u8; UUID_LEN] = [0xa1; UUID_LEN];
const ENTRY_SALES: [u8; UUID_LEN] = [0xb1; UUID_LEN];

struct SaleFixture {
    event_type: &'static str,
    customer_id: Option<[u8; UUID_LEN]>,
    step_up: Option<StepUpEvidence>,
}

impl Default for SaleFixture {
    fn default() -> Self {
        Self {
            event_type: EVENT_TYPE_SALE_V2,
            customer_id: None,
            step_up: None,
        }
    }
}

fn build_entries() -> Vec<Vec<(&'static str, CborValue<'static>)>> {
    vec![
        vec![
            ("account_code", CborValue::Text(ACCOUNT_CASH_DRAWER)),
            ("amount_minor", CborValue::Uint(10_000)),
            ("direction", CborValue::Text("DEBIT")),
            ("entry_id", CborValue::Bytes(&ENTRY_DEBIT)),
        ],
        vec![
            ("account_code", CborValue::Text(ACCOUNT_SALES)),
            ("amount_minor", CborValue::Uint(10_000)),
            ("direction", CborValue::Text("CREDIT")),
            ("entry_id", CborValue::Bytes(&ENTRY_SALES)),
        ],
    ]
}

fn build_pack<'a>(fix: &'a SaleFixture) -> Vec<(&'static str, CborValue<'a>)> {
    let line = vec![
        ("base_qty_scaled", CborValue::Uint(INVENTORY_QTY_SCALE)),
        ("item_id", CborValue::Bytes(&ITEM_ID)),
        ("line_discount_minor", CborValue::Uint(0)),
        ("line_net_minor", CborValue::Uint(10_000)),
        ("line_subtotal_minor", CborValue::Uint(10_000)),
        ("qty_scaled", CborValue::Uint(INVENTORY_QTY_SCALE)),
        ("serial_numbers", CborValue::TextList(Vec::new())),
        ("unit_price_minor", CborValue::Uint(10_000)),
        ("uom_code", CborValue::Text("PCS")),
    ];
    let leg = vec![
        ("amount_minor", CborValue::Uint(10_000)),
        ("method_code", CborValue::Text("CASH")),
    ];
    let mut pack = vec![
        ("client_intent_id", CborValue::Bytes(&INTENT_ID)),
        ("lines", CborValue::MapList(vec![line])),
        ("location_id", CborValue::Bytes(&LOCATION_ID)),
        ("manual_discount_minor", CborValue::Uint(0)),
        ("order_label", CborValue::Text("")),
        ("payment_legs", CborValue::MapList(vec![leg])),
        ("policy_epoch", CborValue::Uint(1)),
        ("price_book_code", CborValue::Text("WALK_IN")),
        ("receipt_seq", CborValue::Uint(1)),
        ("rounding_direction", CborValue::Text("NONE")),
        ("rounding_minor", CborValue::Uint(0)),
        ("service_charge_bps", CborValue::Uint(0)),
        ("service_charge_minor", CborValue::Uint(0)),
        ("tax_bps", CborValue::Uint(0)),
        ("tax_minor", CborValue::Uint(0)),
        ("tax_mode", CborValue::Text("NONE")),
    ];
    if let Some(ref cid) = fix.customer_id {
        pack.push(("customer_id", CborValue::Bytes(cid)));
    }
    pack
}

fn build_container_row<'a>(
    item_id: &'a [u8; UUID_LEN],
    sold_full: u64,
    empty_returned: u64,
    bought: u64,
    loan: u64,
) -> Vec<(&'static str, CborValue<'a>)> {
    vec![
        ("container_item_id", CborValue::Bytes(item_id)),
        ("sold_full_qty_scaled", CborValue::Uint(sold_full)),
        ("empty_returned_qty_scaled", CborValue::Uint(empty_returned)),
        ("bought_or_deposit_qty_scaled", CborValue::Uint(bought)),
        ("loan_qty_scaled", CborValue::Uint(loan)),
    ]
}

fn container_ext_with_rows<'a>(
    location_id: &'a [u8; UUID_LEN],
    rows: Vec<Vec<(&'static str, CborValue<'a>)>>,
) -> CborValue<'a> {
    CborValue::Map(vec![
        ("location_id", CborValue::Bytes(location_id)),
        ("containers", CborValue::MapList(rows)),
    ])
}

fn encode_fixture<'a>(
    fix: &'a SaleFixture,
    container: Option<CborValue<'a>>,
) -> Result<Vec<u8>, DomainError> {
    let mut ext: Vec<(&'static str, CborValue<'a>)> =
        vec![(EXT_NS_SEMBAKO_PACK, CborValue::Map(build_pack(fix)))];
    if let Some(ev) = &fix.step_up {
        ext.push((EXT_NS_STEP_UP, to_step_up_cbor(ev)?));
    }
    if let Some(c) = container {
        ext.push((EXT_NS_CONTAINER, c));
    }
    let body = vec![
        ("actor_id", CborValue::Bytes(&ACTOR_ID)),
        ("entries", CborValue::MapList(build_entries())),
        ("ext", CborValue::Map(ext)),
    ];
    let root = CborValue::Map(vec![
        ("body", CborValue::Map(body)),
        ("schema", CborValue::Uint(SALE_V2_SCHEMA_VERSION)),
        ("type", CborValue::Text(fix.event_type)),
    ]);
    encode(&root)
}

fn assert_accepted(fix: &SaleFixture, container: Option<CborValue<'_>>) -> Result<(), DomainError> {
    let payload = encode_fixture(fix, container)?;
    parse_sale_v2(fix.event_type, &payload)?;
    Ok(())
}

fn assert_rejected(fix: &SaleFixture, container: Option<CborValue<'_>>) -> Result<(), DomainError> {
    let payload = encode_fixture(fix, container)?;
    if parse_sale_v2(fix.event_type, &payload).is_ok() {
        return Err(DomainError::InvalidPosPayload);
    }
    Ok(())
}

#[test]
fn sale_without_container_is_accepted() -> Result<(), DomainError> {
    assert_accepted(&SaleFixture::default(), None)
}

#[test]
fn sale_with_one_valid_container_row_is_accepted() -> Result<(), DomainError> {
    let row = build_container_row(&CONTAINER_A, 100, 50, 50, 0);
    let container = container_ext_with_rows(&LOCATION_ID, vec![row]);
    assert_accepted(&SaleFixture::default(), Some(container))
}

#[test]
fn rejects_empty_containers_list() -> Result<(), DomainError> {
    let container = container_ext_with_rows(&LOCATION_ID, Vec::new());
    assert_rejected(&SaleFixture::default(), Some(container))
}

#[test]
fn rejects_container_missing_location_id() -> Result<(), DomainError> {
    let row = build_container_row(&CONTAINER_A, 100, 50, 50, 0);
    let container = CborValue::Map(vec![("containers", CborValue::MapList(vec![row]))]);
    assert_rejected(&SaleFixture::default(), Some(container))
}

#[test]
fn rejects_location_mismatch_between_container_and_pack() -> Result<(), DomainError> {
    let row = build_container_row(&CONTAINER_A, 100, 50, 50, 0);
    let container = container_ext_with_rows(&FOREIGN_LOCATION, vec![row]);
    assert_rejected(&SaleFixture::default(), Some(container))
}

#[test]
fn rejects_unknown_key_in_container_ext() -> Result<(), DomainError> {
    let row = build_container_row(&CONTAINER_A, 100, 50, 50, 0);
    let container = CborValue::Map(vec![
        ("location_id", CborValue::Bytes(&LOCATION_ID)),
        ("containers", CborValue::MapList(vec![row])),
        ("unexpected", CborValue::Text("x")),
    ]);
    assert_rejected(&SaleFixture::default(), Some(container))
}

#[test]
fn rejects_container_row_missing_required_field() -> Result<(), DomainError> {
    let bad_row: Vec<(&'static str, CborValue<'static>)> = vec![
        ("container_item_id", CborValue::Bytes(&CONTAINER_A)),
        ("empty_returned_qty_scaled", CborValue::Uint(50)),
        ("bought_or_deposit_qty_scaled", CborValue::Uint(50)),
        ("loan_qty_scaled", CborValue::Uint(0)),
    ];
    let container = CborValue::Map(vec![
        ("location_id", CborValue::Bytes(&LOCATION_ID)),
        ("containers", CborValue::MapList(vec![bad_row])),
    ]);
    assert_rejected(&SaleFixture::default(), Some(container))
}

#[test]
fn rejects_duplicate_container_item_id() -> Result<(), DomainError> {
    let row_a = build_container_row(&CONTAINER_A, 100, 50, 50, 0);
    let row_a_dup = build_container_row(&CONTAINER_A, 100, 50, 50, 0);
    let container = container_ext_with_rows(&LOCATION_ID, vec![row_a, row_a_dup]);
    assert_rejected(&SaleFixture::default(), Some(container))
}

#[test]
fn rejects_invariant_violation() -> Result<(), DomainError> {
    // 30 + 30 + 30 = 90 != 100
    let row = build_container_row(&CONTAINER_A, 100, 30, 30, 30);
    let container = container_ext_with_rows(&LOCATION_ID, vec![row]);
    assert_rejected(&SaleFixture::default(), Some(container))
}

#[test]
fn accepts_multi_row_valid_container() -> Result<(), DomainError> {
    let row_a = build_container_row(&CONTAINER_A, 100, 50, 50, 0);
    let row_b = build_container_row(&CONTAINER_B, 200, 100, 100, 0);
    let container = container_ext_with_rows(&LOCATION_ID, vec![row_a, row_b]);
    assert_accepted(&SaleFixture::default(), Some(container))
}

#[test]
fn rejects_loan_without_customer_id() -> Result<(), DomainError> {
    let row = build_container_row(&CONTAINER_A, 100, 40, 30, 30);
    let container = container_ext_with_rows(&LOCATION_ID, vec![row]);
    assert_rejected(&SaleFixture::default(), Some(container))
}

#[test]
fn accepts_loan_with_customer_id() -> Result<(), DomainError> {
    let row = build_container_row(&CONTAINER_A, 100, 40, 30, 30);
    let container = container_ext_with_rows(&LOCATION_ID, vec![row]);
    let fix = SaleFixture {
        customer_id: Some(CUSTOMER_ID),
        ..SaleFixture::default()
    };
    assert_accepted(&fix, Some(container))
}

#[test]
fn rejects_agent_only_field_in_sale_container_row() -> Result<(), DomainError> {
    let bad_row: Vec<(&'static str, CborValue<'static>)> = vec![
        ("container_item_id", CborValue::Bytes(&CONTAINER_A)),
        ("sold_full_qty_scaled", CborValue::Uint(100)),
        ("empty_returned_qty_scaled", CborValue::Uint(50)),
        ("bought_or_deposit_qty_scaled", CborValue::Uint(50)),
        ("loan_qty_scaled", CborValue::Uint(0)),
        ("sent_empty_qty_scaled", CborValue::Uint(0)),
    ];
    let container = CborValue::Map(vec![
        ("location_id", CborValue::Bytes(&LOCATION_ID)),
        ("containers", CborValue::MapList(vec![bad_row])),
    ]);
    assert_rejected(&SaleFixture::default(), Some(container))
}

#[test]
fn accepts_container_and_step_up_together_on_authorized() -> Result<(), DomainError> {
    let row = build_container_row(&CONTAINER_A, 100, 40, 30, 30);
    let container = container_ext_with_rows(&LOCATION_ID, vec![row]);
    let fix = SaleFixture {
        event_type: EVENT_TYPE_SALE_AUTHORIZED,
        customer_id: Some(CUSTOMER_ID),
        step_up: Some(StepUpEvidence {
            reason_code: StepUpReasonCode::ContainerLoanOverThreshold,
            threshold_value: 10,
            observed_value: 100,
        }),
    };
    assert_accepted(&fix, Some(container))
}

#[test]
fn rejects_more_than_max_container_rows() -> Result<(), DomainError> {
    let n = MAX_CONTAINER_ROWS + 1;
    let items: Vec<[u8; UUID_LEN]> = (0..n).map(|i| (i as u128).to_be_bytes()).collect();
    let rows: Vec<_> = items
        .iter()
        .map(|it| build_container_row(it, 100, 50, 50, 0))
        .collect();
    let container = container_ext_with_rows(&LOCATION_ID, rows);
    assert_rejected(&SaleFixture::default(), Some(container))
}

#[test]
fn accepts_exactly_max_container_rows() -> Result<(), DomainError> {
    let n = MAX_CONTAINER_ROWS;
    let items: Vec<[u8; UUID_LEN]> = (0..n).map(|i| (i as u128).to_be_bytes()).collect();
    let rows: Vec<_> = items
        .iter()
        .map(|it| build_container_row(it, 100, 50, 50, 0))
        .collect();
    let container = container_ext_with_rows(&LOCATION_ID, rows);
    assert_accepted(&SaleFixture::default(), Some(container))
}

#[test]
fn rejects_invariant_violation_overshoot() -> Result<(), DomainError> {
    // 50 + 60 + 0 = 110 > 100 (overshoot: sum > sold_full).
    // Kills the `== -> >=` mutant that undershoot alone cannot catch.
    let row = build_container_row(&CONTAINER_A, 100, 50, 60, 0);
    let container = container_ext_with_rows(&LOCATION_ID, vec![row]);
    assert_rejected(&SaleFixture::default(), Some(container))
}
