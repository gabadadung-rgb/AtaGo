//! Contract tests for `CONTAINER_SALES` and `CONTAINER_DEPOSIT` journal splitting on
//! `sale` / `sale_authorized` schema 2 (Fase 12B-3, irisan 3H-alpha; ADR-0167 D2).

#![forbid(unsafe_code)]

use atago_core::cbor::{encode, CborValue};
use atago_core::constants::{
    EXT_NS_CONTAINER, EXT_NS_SEMBAKO_PACK, INVENTORY_QTY_SCALE, SALE_V2_SCHEMA_VERSION, UUID_LEN,
};
use atago_core::error::DomainError;
use atago_core::sale_journal_match::{
    parse_and_validate_sale_v2_with_journal, ACCOUNT_CASH_DRAWER, ACCOUNT_CONTAINER_DEPOSIT,
    ACCOUNT_CONTAINER_SALES, ACCOUNT_SALES, ACCOUNT_SALES_DISCOUNT, ACCOUNT_TAX_PAYABLE,
};
use atago_core::sale_v2::EVENT_TYPE_SALE_V2;

const ACTOR_ID: [u8; UUID_LEN] = [0x11; UUID_LEN];
const INTENT_ID: [u8; UUID_LEN] = [0x22; UUID_LEN];
const LOCATION_ID: [u8; UUID_LEN] = [0x33; UUID_LEN];
const ITEM_ID: [u8; UUID_LEN] = [0x44; UUID_LEN];
const CUSTOMER_ID: [u8; UUID_LEN] = [0x55; UUID_LEN];
const CONTAINER_A: [u8; UUID_LEN] = [0xc1; UUID_LEN];

fn sort_map<'a>(entries: &mut Vec<(&'a str, CborValue<'a>)>) {
    entries.sort_by(|(a, _), (b, _)| {
        a.len()
            .cmp(&b.len())
            .then_with(|| a.as_bytes().cmp(b.as_bytes()))
    });
}

fn cbor_map<'a>(mut entries: Vec<(&'a str, CborValue<'a>)>) -> CborValue<'a> {
    sort_map(&mut entries);
    CborValue::Map(entries)
}

fn cbor_map_list<'a>(rows: Vec<Vec<(&'a str, CborValue<'a>)>>) -> CborValue<'a> {
    let sorted = rows
        .into_iter()
        .map(|mut row| {
            sort_map(&mut row);
            row
        })
        .collect();
    CborValue::MapList(sorted)
}

struct EntrySpec<'a> {
    tag: u8,
    account: &'a str,
    direction: &'a str,
    amount: u64,
}

struct SaleContainerDraft<'a> {
    customer_id: Option<[u8; UUID_LEN]>,
    unit_price_minor: u64,
    manual_discount_minor: u64,
    tax_mode: &'a str,
    tax_bps: u64,
    tax_minor: u64,
    cash_minor: u64,
    bought_or_deposit_qty: u64,
    empty_returned_qty: u64,
    entries: Vec<EntrySpec<'a>>,
}

impl<'a> SaleContainerDraft<'a> {
    fn encode(&self) -> Result<Vec<u8>, DomainError> {
        let sold_full = self.bought_or_deposit_qty + self.empty_returned_qty;
        let line = vec![
            ("base_qty_scaled", CborValue::Uint(INVENTORY_QTY_SCALE)),
            ("item_id", CborValue::Bytes(&ITEM_ID)),
            ("line_discount_minor", CborValue::Uint(0)),
            ("line_net_minor", CborValue::Uint(self.unit_price_minor)),
            (
                "line_subtotal_minor",
                CborValue::Uint(self.unit_price_minor),
            ),
            ("qty_scaled", CborValue::Uint(INVENTORY_QTY_SCALE)),
            ("serial_numbers", CborValue::TextList(Vec::new())),
            ("unit_price_minor", CborValue::Uint(self.unit_price_minor)),
            ("uom_code", CborValue::Text("PCS")),
        ];
        let leg = vec![
            ("amount_minor", CborValue::Uint(self.cash_minor)),
            ("external_ref", CborValue::Text("")),
            ("method_code", CborValue::Text("CASH")),
        ];
        let mut pack = vec![
            ("client_intent_id", CborValue::Bytes(&INTENT_ID)),
            ("lines", cbor_map_list(vec![line])),
            ("location_id", CborValue::Bytes(&LOCATION_ID)),
            (
                "manual_discount_minor",
                CborValue::Uint(self.manual_discount_minor),
            ),
            ("order_label", CborValue::Text("")),
            ("payment_legs", cbor_map_list(vec![leg])),
            ("policy_epoch", CborValue::Uint(1)),
            ("price_book_code", CborValue::Text("WALK_IN")),
            ("receipt_seq", CborValue::Uint(1)),
            ("rounding_direction", CborValue::Text("NONE")),
            ("rounding_minor", CborValue::Uint(0)),
            ("service_charge_bps", CborValue::Uint(0)),
            ("service_charge_minor", CborValue::Uint(0)),
            ("tax_bps", CborValue::Uint(self.tax_bps)),
            ("tax_minor", CborValue::Uint(self.tax_minor)),
            ("tax_mode", CborValue::Text(self.tax_mode)),
        ];
        if let Some(cid) = &self.customer_id {
            pack.push(("customer_id", CborValue::Bytes(cid)));
        }
        let container_row = vec![
            ("container_item_id", CborValue::Bytes(&CONTAINER_A)),
            ("sold_full_qty_scaled", CborValue::Uint(sold_full)),
            (
                "empty_returned_qty_scaled",
                CborValue::Uint(self.empty_returned_qty),
            ),
            (
                "bought_or_deposit_qty_scaled",
                CborValue::Uint(self.bought_or_deposit_qty),
            ),
            ("loan_qty_scaled", CborValue::Uint(0)),
        ];
        let container = cbor_map(vec![
            ("location_id", CborValue::Bytes(&LOCATION_ID)),
            ("containers", cbor_map_list(vec![container_row])),
        ]);
        let entry_ids: Vec<[u8; UUID_LEN]> =
            self.entries.iter().map(|e| [e.tag; UUID_LEN]).collect();
        let mut entry_rows = Vec::with_capacity(self.entries.len());
        for (spec, eid) in self.entries.iter().zip(entry_ids.iter()) {
            entry_rows.push(vec![
                ("account_code", CborValue::Text(spec.account)),
                ("amount_minor", CborValue::Uint(spec.amount)),
                ("direction", CborValue::Text(spec.direction)),
                ("entry_id", CborValue::Bytes(eid)),
            ]);
        }
        let ext = cbor_map(vec![
            (EXT_NS_CONTAINER, container),
            (EXT_NS_SEMBAKO_PACK, cbor_map(pack)),
        ]);
        let body = cbor_map(vec![
            ("actor_id", CborValue::Bytes(&ACTOR_ID)),
            ("entries", cbor_map_list(entry_rows)),
            ("ext", ext),
        ]);
        let root = cbor_map(vec![
            ("body", body),
            ("schema", CborValue::Uint(SALE_V2_SCHEMA_VERSION)),
            ("type", CborValue::Text(EVENT_TYPE_SALE_V2)),
        ]);
        encode(&root)
    }
}

fn entry<'a>(tag: u8, account: &'a str, direction: &'a str, amount: u64) -> EntrySpec<'a> {
    EntrySpec {
        tag,
        account,
        direction,
        amount,
    }
}

#[test]
fn accepts_sale_with_container_sales_and_deposit_splits() -> Result<(), DomainError> {
    let split_sales = SaleContainerDraft {
        customer_id: None,
        unit_price_minor: 25_000,
        manual_discount_minor: 0,
        tax_mode: "NONE",
        tax_bps: 0,
        tax_minor: 0,
        cash_minor: 25_000,
        bought_or_deposit_qty: INVENTORY_QTY_SCALE,
        empty_returned_qty: 0,
        entries: vec![
            entry(1, ACCOUNT_CASH_DRAWER, "DEBIT", 25_000),
            entry(2, ACCOUNT_SALES, "CREDIT", 10_000),
            entry(3, ACCOUNT_CONTAINER_SALES, "CREDIT", 15_000),
        ],
    };
    parse_and_validate_sale_v2_with_journal(EVENT_TYPE_SALE_V2, &split_sales.encode()?)?;

    let split_deposit_customer = SaleContainerDraft {
        customer_id: Some(CUSTOMER_ID),
        unit_price_minor: 30_000,
        manual_discount_minor: 0,
        tax_mode: "NONE",
        tax_bps: 0,
        tax_minor: 0,
        cash_minor: 30_000,
        bought_or_deposit_qty: INVENTORY_QTY_SCALE,
        empty_returned_qty: 0,
        entries: vec![
            entry(1, ACCOUNT_CASH_DRAWER, "DEBIT", 30_000),
            entry(2, ACCOUNT_SALES, "CREDIT", 10_000),
            entry(3, ACCOUNT_CONTAINER_DEPOSIT, "CREDIT", 20_000),
        ],
    };
    parse_and_validate_sale_v2_with_journal(EVENT_TYPE_SALE_V2, &split_deposit_customer.encode()?)?;

    let walk_in_three_way = SaleContainerDraft {
        customer_id: None,
        unit_price_minor: 35_000,
        manual_discount_minor: 0,
        tax_mode: "NONE",
        tax_bps: 0,
        tax_minor: 0,
        cash_minor: 35_000,
        bought_or_deposit_qty: INVENTORY_QTY_SCALE,
        empty_returned_qty: 0,
        entries: vec![
            entry(1, ACCOUNT_CASH_DRAWER, "DEBIT", 35_000),
            entry(2, ACCOUNT_SALES, "CREDIT", 10_000),
            entry(3, ACCOUNT_CONTAINER_SALES, "CREDIT", 10_000),
            entry(4, ACCOUNT_CONTAINER_DEPOSIT, "CREDIT", 15_000),
        ],
    };
    parse_and_validate_sale_v2_with_journal(EVENT_TYPE_SALE_V2, &walk_in_three_way.encode()?)?;
    Ok(())
}

#[test]
fn accepts_pure_container_only_sale_without_sales_row() -> Result<(), DomainError> {
    let pure_sales = SaleContainerDraft {
        customer_id: None,
        unit_price_minor: 150_000,
        manual_discount_minor: 0,
        tax_mode: "NONE",
        tax_bps: 0,
        tax_minor: 0,
        cash_minor: 150_000,
        bought_or_deposit_qty: INVENTORY_QTY_SCALE,
        empty_returned_qty: 0,
        entries: vec![
            entry(1, ACCOUNT_CASH_DRAWER, "DEBIT", 150_000),
            entry(2, ACCOUNT_CONTAINER_SALES, "CREDIT", 150_000),
        ],
    };
    parse_and_validate_sale_v2_with_journal(EVENT_TYPE_SALE_V2, &pure_sales.encode()?)?;

    let pure_deposit = SaleContainerDraft {
        customer_id: Some(CUSTOMER_ID),
        unit_price_minor: 50_000,
        manual_discount_minor: 0,
        tax_mode: "NONE",
        tax_bps: 0,
        tax_minor: 0,
        cash_minor: 50_000,
        bought_or_deposit_qty: INVENTORY_QTY_SCALE,
        empty_returned_qty: 0,
        entries: vec![
            entry(1, ACCOUNT_CASH_DRAWER, "DEBIT", 50_000),
            entry(2, ACCOUNT_CONTAINER_DEPOSIT, "CREDIT", 50_000),
        ],
    };
    parse_and_validate_sale_v2_with_journal(EVENT_TYPE_SALE_V2, &pure_deposit.encode()?)?;
    Ok(())
}

#[test]
fn accepts_container_split_with_tax_and_discount() -> Result<(), DomainError> {
    let exclusive_tax = SaleContainerDraft {
        customer_id: Some(CUSTOMER_ID),
        unit_price_minor: 20_000,
        manual_discount_minor: 2_000,
        tax_mode: "EXCLUSIVE",
        tax_bps: 1_000,
        tax_minor: 1_800,
        cash_minor: 19_800,
        bought_or_deposit_qty: INVENTORY_QTY_SCALE,
        empty_returned_qty: 0,
        entries: vec![
            entry(1, ACCOUNT_CASH_DRAWER, "DEBIT", 19_800),
            entry(2, ACCOUNT_SALES_DISCOUNT, "DEBIT", 2_000),
            entry(3, ACCOUNT_SALES, "CREDIT", 12_000),
            entry(4, ACCOUNT_CONTAINER_DEPOSIT, "CREDIT", 8_000),
            entry(5, ACCOUNT_TAX_PAYABLE, "CREDIT", 1_800),
        ],
    };
    parse_and_validate_sale_v2_with_journal(EVENT_TYPE_SALE_V2, &exclusive_tax.encode()?)?;

    let inclusive_tax = SaleContainerDraft {
        customer_id: None,
        unit_price_minor: 11_000,
        manual_discount_minor: 0,
        tax_mode: "INCLUSIVE",
        tax_bps: 1_000,
        tax_minor: 1_000,
        cash_minor: 11_000,
        bought_or_deposit_qty: INVENTORY_QTY_SCALE,
        empty_returned_qty: 0,
        entries: vec![
            entry(1, ACCOUNT_CASH_DRAWER, "DEBIT", 11_000),
            entry(2, ACCOUNT_SALES, "CREDIT", 6_000),
            entry(3, ACCOUNT_CONTAINER_SALES, "CREDIT", 4_000),
            entry(4, ACCOUNT_TAX_PAYABLE, "CREDIT", 1_000),
        ],
    };
    parse_and_validate_sale_v2_with_journal(EVENT_TYPE_SALE_V2, &inclusive_tax.encode()?)?;
    Ok(())
}

#[test]
fn rejects_container_credit_accounts_when_bought_or_deposit_is_zero() -> Result<(), DomainError> {
    let exchange_only = SaleContainerDraft {
        customer_id: None,
        unit_price_minor: 20_000,
        manual_discount_minor: 0,
        tax_mode: "NONE",
        tax_bps: 0,
        tax_minor: 0,
        cash_minor: 20_000,
        bought_or_deposit_qty: 0,
        empty_returned_qty: INVENTORY_QTY_SCALE,
        entries: vec![
            entry(1, ACCOUNT_CASH_DRAWER, "DEBIT", 20_000),
            entry(2, ACCOUNT_SALES, "CREDIT", 15_000),
            entry(3, ACCOUNT_CONTAINER_SALES, "CREDIT", 5_000),
        ],
    };
    assert_eq!(
        parse_and_validate_sale_v2_with_journal(EVENT_TYPE_SALE_V2, &exchange_only.encode()?),
        Err(DomainError::InvalidPosPayload)
    );

    let deposit_on_exchange_only = SaleContainerDraft {
        customer_id: Some(CUSTOMER_ID),
        unit_price_minor: 20_000,
        manual_discount_minor: 0,
        tax_mode: "NONE",
        tax_bps: 0,
        tax_minor: 0,
        cash_minor: 20_000,
        bought_or_deposit_qty: 0,
        empty_returned_qty: INVENTORY_QTY_SCALE,
        entries: vec![
            entry(1, ACCOUNT_CASH_DRAWER, "DEBIT", 20_000),
            entry(2, ACCOUNT_CONTAINER_DEPOSIT, "CREDIT", 20_000),
        ],
    };
    assert_eq!(
        parse_and_validate_sale_v2_with_journal(
            EVENT_TYPE_SALE_V2,
            &deposit_on_exchange_only.encode()?
        ),
        Err(DomainError::InvalidPosPayload)
    );
    Ok(())
}

#[test]
fn rejects_mismatched_sum_duplicate_or_wrong_side_container_split() -> Result<(), DomainError> {
    let bad_sum = SaleContainerDraft {
        customer_id: None,
        unit_price_minor: 25_000,
        manual_discount_minor: 0,
        tax_mode: "NONE",
        tax_bps: 0,
        tax_minor: 0,
        cash_minor: 25_000,
        bought_or_deposit_qty: INVENTORY_QTY_SCALE,
        empty_returned_qty: 0,
        entries: vec![
            entry(1, ACCOUNT_CASH_DRAWER, "DEBIT", 25_000),
            entry(2, ACCOUNT_SALES, "CREDIT", 10_000),
            entry(3, ACCOUNT_CONTAINER_SALES, "CREDIT", 14_000),
        ],
    };
    assert_eq!(
        parse_and_validate_sale_v2_with_journal(EVENT_TYPE_SALE_V2, &bad_sum.encode()?),
        Err(DomainError::InvalidPosPayload)
    );

    let dup_deposit = SaleContainerDraft {
        customer_id: Some(CUSTOMER_ID),
        unit_price_minor: 20_000,
        manual_discount_minor: 0,
        tax_mode: "NONE",
        tax_bps: 0,
        tax_minor: 0,
        cash_minor: 20_000,
        bought_or_deposit_qty: INVENTORY_QTY_SCALE,
        empty_returned_qty: 0,
        entries: vec![
            entry(1, ACCOUNT_CASH_DRAWER, "DEBIT", 20_000),
            entry(2, ACCOUNT_CONTAINER_DEPOSIT, "CREDIT", 10_000),
            entry(3, ACCOUNT_CONTAINER_DEPOSIT, "CREDIT", 10_000),
        ],
    };
    assert_eq!(
        parse_and_validate_sale_v2_with_journal(EVENT_TYPE_SALE_V2, &dup_deposit.encode()?),
        Err(DomainError::InvalidPosPayload)
    );

    let debit_container = SaleContainerDraft {
        customer_id: None,
        unit_price_minor: 20_000,
        manual_discount_minor: 0,
        tax_mode: "NONE",
        tax_bps: 0,
        tax_minor: 0,
        cash_minor: 20_000,
        bought_or_deposit_qty: INVENTORY_QTY_SCALE,
        empty_returned_qty: 0,
        entries: vec![
            entry(1, ACCOUNT_CASH_DRAWER, "DEBIT", 20_000),
            entry(2, ACCOUNT_CONTAINER_SALES, "DEBIT", 5_000),
            entry(3, ACCOUNT_SALES, "CREDIT", 25_000),
        ],
    };
    assert_eq!(
        parse_and_validate_sale_v2_with_journal(EVENT_TYPE_SALE_V2, &debit_container.encode()?),
        Err(DomainError::InvalidPosPayload)
    );
    Ok(())
}
