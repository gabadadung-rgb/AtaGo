//! Contract tests for `sale` and `sale_authorized` schema 2 parser (Fase 12B-3, irisan 3B-2).
//!
//! Covers RFC 12B-0 v5 section 10.1 and errata E-111, E-112, E-115, E-117, E-118, E-122..E-127.

use atago_core::cbor::{encode, CborValue};
use atago_core::constants::{INVENTORY_QTY_SCALE, MAX_AMOUNT_MINOR, MAX_RATE_BPS, UUID_LEN};
use atago_core::error::DomainError;
use atago_core::ids::{ActorId, CustomerId, ItemId, LocationId};
use atago_core::sale_common::{MAX_ORDER_LABEL_BYTES, MAX_SALE_LINES, MAX_UOM_CODE_BYTES};
use atago_core::sale_pricing::{PaymentLegKind, RoundingDirection, TaxMode, MAX_PAYMENT_LEGS};
use atago_core::sale_v2::{
    parse_sale_v2, PriceBookCode, SaleV2, SaleV2Leg, SaleV2Line, EVENT_TYPE_SALE_AUTHORIZED,
    EVENT_TYPE_SALE_V2,
};
use atago_core::shift_cash_common::MAX_EXTERNAL_REF_BYTES;
use atago_core::stock_movement_common::MAX_SERIAL_BYTES;

fn id(tag: u8) -> [u8; UUID_LEN] {
    [tag; UUID_LEN]
}

#[derive(Clone)]
struct LineDraft<'a> {
    item_id: [u8; UUID_LEN],
    uom_code: &'a str,
    qty_scaled: u64,
    base_qty_scaled: u64,
    unit_price_minor: u64,
    line_subtotal_minor: u64,
    line_discount_minor: u64,
    line_net_minor: u64,
    serial_numbers: Option<Vec<&'a str>>,
    extra_key: Option<(&'a str, CborValue<'a>)>,
}

impl<'a> LineDraft<'a> {
    fn simple(item_tag: u8) -> Self {
        Self {
            item_id: id(item_tag),
            uom_code: "PCS",
            qty_scaled: 20_000,
            base_qty_scaled: 20_000,
            unit_price_minor: 5_000,
            line_subtotal_minor: 10_000,
            line_discount_minor: 0,
            line_net_minor: 10_000,
            serial_numbers: None,
            extra_key: None,
        }
    }

    fn to_cbor_map(&self) -> Vec<(&str, CborValue<'_>)> {
        let mut map = vec![
            ("base_qty_scaled", CborValue::Uint(self.base_qty_scaled)),
            ("item_id", CborValue::Bytes(&self.item_id)),
            (
                "line_discount_minor",
                CborValue::Uint(self.line_discount_minor),
            ),
            ("line_net_minor", CborValue::Uint(self.line_net_minor)),
            (
                "line_subtotal_minor",
                CborValue::Uint(self.line_subtotal_minor),
            ),
            ("qty_scaled", CborValue::Uint(self.qty_scaled)),
            ("unit_price_minor", CborValue::Uint(self.unit_price_minor)),
            ("uom_code", CborValue::Text(self.uom_code)),
        ];
        if let Some(serials) = &self.serial_numbers {
            map.push(("serial_numbers", CborValue::TextList(serials.clone())));
        }
        if let Some((k, v)) = &self.extra_key {
            map.push((*k, v.clone()));
        }
        map
    }
}

#[derive(Clone)]
struct LegDraft<'a> {
    method_code: &'a str,
    amount_minor: u64,
    external_ref: Option<&'a str>,
    extra_key: Option<(&'a str, CborValue<'a>)>,
}

impl<'a> LegDraft<'a> {
    fn cash(amount_minor: u64) -> Self {
        Self {
            method_code: "CASH",
            amount_minor,
            external_ref: None,
            extra_key: None,
        }
    }

    fn to_cbor_map(&self) -> Vec<(&str, CborValue<'_>)> {
        let mut map = vec![
            ("amount_minor", CborValue::Uint(self.amount_minor)),
            ("method_code", CborValue::Text(self.method_code)),
        ];
        if let Some(ext_ref) = self.external_ref {
            map.push(("external_ref", CborValue::Text(ext_ref)));
        }
        if let Some((k, v)) = &self.extra_key {
            map.push((*k, v.clone()));
        }
        map
    }
}

struct SaleDraft<'a> {
    schema: u64,
    event_type: &'a str,
    actor_id: [u8; UUID_LEN],
    include_entries: bool,
    include_items_m1: bool,
    extra_body_key: Option<(&'a str, CborValue<'a>)>,
    include_step_up: bool,
    extra_ext_key: Option<(&'a str, CborValue<'a>)>,
    client_intent_id: [u8; UUID_LEN],
    location_id: [u8; UUID_LEN],
    receipt_seq: u64,
    order_label: Option<&'a str>,
    policy_epoch: u64,
    price_book_code: &'a str,
    customer_id: Option<[u8; UUID_LEN]>,
    tax_mode: &'a str,
    service_charge_bps: u64,
    service_charge_minor: u64,
    tax_bps: u64,
    tax_minor: u64,
    lines: Vec<LineDraft<'a>>,
    manual_discount_minor: u64,
    rounding_direction: &'a str,
    rounding_minor: u64,
    payment_legs: Vec<LegDraft<'a>>,
    extra_pack_key: Option<(&'a str, CborValue<'a>)>,
    extra_root_key: Option<(&'a str, CborValue<'a>)>,
}

impl<'a> SaleDraft<'a> {
    fn valid_sale() -> Self {
        Self {
            schema: 2,
            event_type: EVENT_TYPE_SALE_V2,
            actor_id: id(0x11),
            include_entries: true,
            include_items_m1: false,
            extra_body_key: None,
            include_step_up: false,
            extra_ext_key: None,
            client_intent_id: id(0x22),
            location_id: id(0x33),
            receipt_seq: 1,
            order_label: Some("Meja 4"),
            policy_epoch: 7,
            price_book_code: "WALK_IN",
            customer_id: Some(id(0x44)),
            tax_mode: "EXCLUSIVE",
            service_charge_bps: 500,
            service_charge_minor: 500,
            tax_bps: 1_100,
            tax_minor: 1_155,
            lines: vec![LineDraft::simple(0x55)],
            manual_discount_minor: 0,
            rounding_direction: "NONE",
            rounding_minor: 0,
            payment_legs: vec![LegDraft::cash(11_655)],
            extra_pack_key: None,
            extra_root_key: None,
        }
    }

    fn encode_bytes(&self) -> Result<Vec<u8>, DomainError> {
        let lines_map: Vec<Vec<(&str, CborValue<'_>)>> =
            self.lines.iter().map(LineDraft::to_cbor_map).collect();
        let legs_map: Vec<Vec<(&str, CborValue<'_>)>> = self
            .payment_legs
            .iter()
            .map(LegDraft::to_cbor_map)
            .collect();

        let mut pack = vec![
            ("client_intent_id", CborValue::Bytes(&self.client_intent_id)),
            ("lines", CborValue::MapList(lines_map)),
            ("location_id", CborValue::Bytes(&self.location_id)),
            (
                "manual_discount_minor",
                CborValue::Uint(self.manual_discount_minor),
            ),
            ("payment_legs", CborValue::MapList(legs_map)),
            ("policy_epoch", CborValue::Uint(self.policy_epoch)),
            ("price_book_code", CborValue::Text(self.price_book_code)),
            ("receipt_seq", CborValue::Uint(self.receipt_seq)),
            (
                "rounding_direction",
                CborValue::Text(self.rounding_direction),
            ),
            ("rounding_minor", CborValue::Uint(self.rounding_minor)),
            (
                "service_charge_bps",
                CborValue::Uint(self.service_charge_bps),
            ),
            (
                "service_charge_minor",
                CborValue::Uint(self.service_charge_minor),
            ),
            ("tax_bps", CborValue::Uint(self.tax_bps)),
            ("tax_minor", CborValue::Uint(self.tax_minor)),
            ("tax_mode", CborValue::Text(self.tax_mode)),
        ];
        if let Some(label) = self.order_label {
            pack.push(("order_label", CborValue::Text(label)));
        }
        if let Some(cust) = &self.customer_id {
            pack.push(("customer_id", CborValue::Bytes(cust)));
        }
        if let Some((k, v)) = &self.extra_pack_key {
            pack.push((*k, v.clone()));
        }

        let mut ext = vec![("sembako_pack", CborValue::Map(pack))];
        if self.include_step_up {
            ext.push((
                "step_up",
                CborValue::Map(vec![
                    ("observed_value", CborValue::Uint(2_000)),
                    ("reason_code", CborValue::Text("DISCOUNT_OVER_THRESHOLD")),
                    ("threshold_value", CborValue::Uint(1_000)),
                ]),
            ));
        }
        if let Some((k, v)) = &self.extra_ext_key {
            ext.push((*k, v.clone()));
        }

        let mut body = vec![
            ("actor_id", CborValue::Bytes(&self.actor_id)),
            ("ext", CborValue::Map(ext)),
        ];
        if self.include_entries {
            const DEBIT_ENTRY_ID: [u8; UUID_LEN] = [0xe1; UUID_LEN];
            const CREDIT_ENTRY_ID: [u8; UUID_LEN] = [0xe2; UUID_LEN];
            body.push((
                "entries",
                CborValue::MapList(vec![
                    vec![
                        ("account_code", CborValue::Text("CASH_DRAWER")),
                        ("amount_minor", CborValue::Uint(11_655)),
                        ("direction", CborValue::Text("DEBIT")),
                        ("entry_id", CborValue::Bytes(&DEBIT_ENTRY_ID)),
                    ],
                    vec![
                        ("account_code", CborValue::Text("SALES")),
                        ("amount_minor", CborValue::Uint(11_655)),
                        ("direction", CborValue::Text("CREDIT")),
                        ("entry_id", CborValue::Bytes(&CREDIT_ENTRY_ID)),
                    ],
                ]),
            ));
        }
        if self.include_items_m1 {
            body.push(("items", CborValue::MapList(vec![])));
        }
        if let Some((k, v)) = &self.extra_body_key {
            body.push((*k, v.clone()));
        }

        let mut root = vec![
            ("body", CborValue::Map(body)),
            ("schema", CborValue::Uint(self.schema)),
            ("type", CborValue::Text(self.event_type)),
        ];
        if let Some((k, v)) = &self.extra_root_key {
            root.push((*k, v.clone()));
        }
        encode(&CborValue::Map(root))
    }
}

#[test]
fn parses_valid_sale_schema_2() -> Result<(), DomainError> {
    let mut draft = SaleDraft::valid_sale();
    draft.lines = vec![LineDraft {
        serial_numbers: Some(vec!["SN-001", "SN-002"]),
        ..LineDraft::simple(0x55)
    }];
    draft.payment_legs = vec![
        LegDraft {
            method_code: "BANK_QRIS",
            amount_minor: 5_000,
            external_ref: Some("QRIS-8821"),
            extra_key: None,
        },
        LegDraft {
            method_code: "AR_CREDIT",
            amount_minor: 6_655,
            external_ref: None,
            extra_key: None,
        },
    ];
    let bytes = draft.encode_bytes()?;
    let parsed: SaleV2 = parse_sale_v2(EVENT_TYPE_SALE_V2, &bytes)?;

    assert_eq!(parsed.event_type, EVENT_TYPE_SALE_V2);
    assert_eq!(parsed.actor_id, ActorId::from_bytes(id(0x11)));
    assert_eq!(parsed.client_intent_id, id(0x22));
    assert_eq!(parsed.location_id, LocationId::from_bytes(id(0x33)));
    assert_eq!(parsed.receipt_seq, 1);
    assert_eq!(parsed.order_label, "Meja 4");
    assert_eq!(parsed.policy_epoch, 7);
    assert_eq!(parsed.price_book_code, PriceBookCode::WalkIn);
    assert_eq!(parsed.customer_id, Some(CustomerId::from_bytes(id(0x44))));
    assert_eq!(parsed.tax_mode, TaxMode::Exclusive);
    assert_eq!(parsed.service_charge_bps, 500);
    assert_eq!(parsed.service_charge_minor, 500);
    assert_eq!(parsed.tax_bps, 1_100);
    assert_eq!(parsed.tax_minor, 1_155);
    assert_eq!(parsed.manual_discount_minor, 0);
    assert_eq!(parsed.rounding_direction, RoundingDirection::None);
    assert_eq!(parsed.rounding_minor, 0);
    assert!(!parsed.has_step_up);

    assert_eq!(
        parsed.lines,
        vec![SaleV2Line {
            item_id: ItemId::from_bytes(id(0x55)),
            uom_code: "PCS".to_owned(),
            qty_scaled: 20_000,
            base_qty_scaled: 20_000,
            unit_price_minor: 5_000,
            line_subtotal_minor: 10_000,
            line_discount_minor: 0,
            line_net_minor: 10_000,
            serial_numbers: vec!["SN-001".to_owned(), "SN-002".to_owned()],
        }]
    );
    assert_eq!(
        parsed.payment_legs,
        vec![
            SaleV2Leg {
                kind: PaymentLegKind::BankQris,
                amount_minor: 5_000,
                external_ref: "QRIS-8821".to_owned(),
            },
            SaleV2Leg {
                kind: PaymentLegKind::ArCredit,
                amount_minor: 6_655,
                external_ref: String::new(),
            },
        ]
    );
    Ok(())
}

#[test]
fn parses_valid_sale_authorized_and_omitted_optionals() -> Result<(), DomainError> {
    let mut draft = SaleDraft::valid_sale();
    draft.event_type = EVENT_TYPE_SALE_AUTHORIZED;
    draft.include_step_up = true;
    draft.order_label = None;
    draft.customer_id = None;
    let bytes = draft.encode_bytes()?;
    let parsed = parse_sale_v2(EVENT_TYPE_SALE_AUTHORIZED, &bytes)?;
    assert!(parsed.has_step_up);
    assert_eq!(parsed.order_label, "");
    assert_eq!(parsed.customer_id, None);
    Ok(())
}

#[test]
fn rejects_schema_1_wrong_type_and_m1_items_collision() -> Result<(), DomainError> {
    let mut wrong_schema = SaleDraft::valid_sale();
    wrong_schema.schema = 1;
    assert_eq!(
        parse_sale_v2(EVENT_TYPE_SALE_V2, &wrong_schema.encode_bytes()?),
        Err(DomainError::InvalidPosPayload)
    );

    let normal = SaleDraft::valid_sale().encode_bytes()?;
    assert_eq!(
        parse_sale_v2(EVENT_TYPE_SALE_AUTHORIZED, &normal),
        Err(DomainError::InvalidPosPayload)
    );
    assert_eq!(
        parse_sale_v2("sale_reversal", &normal),
        Err(DomainError::InvalidPosPayload)
    );

    let mut with_m1_items = SaleDraft::valid_sale();
    with_m1_items.include_items_m1 = true;
    assert_eq!(
        parse_sale_v2(EVENT_TYPE_SALE_V2, &with_m1_items.encode_bytes()?),
        Err(DomainError::InvalidPosPayload)
    );
    Ok(())
}

#[test]
fn enforces_step_up_presence_per_event_type_and_closed_keys() -> Result<(), DomainError> {
    let mut sale_with_step_up = SaleDraft::valid_sale();
    sale_with_step_up.include_step_up = true;
    assert_eq!(
        parse_sale_v2(EVENT_TYPE_SALE_V2, &sale_with_step_up.encode_bytes()?),
        Err(DomainError::InvalidPosPayload)
    );

    let mut auth_without_step_up = SaleDraft::valid_sale();
    auth_without_step_up.event_type = EVENT_TYPE_SALE_AUTHORIZED;
    auth_without_step_up.include_step_up = false;
    assert_eq!(
        parse_sale_v2(
            EVENT_TYPE_SALE_AUTHORIZED,
            &auth_without_step_up.encode_bytes()?
        ),
        Err(DomainError::InvalidPosPayload)
    );

    let mut extra_root = SaleDraft::valid_sale();
    extra_root.extra_root_key = Some(("zzz", CborValue::Uint(1)));
    assert!(parse_sale_v2(EVENT_TYPE_SALE_V2, &extra_root.encode_bytes()?).is_err());

    let mut extra_body = SaleDraft::valid_sale();
    extra_body.extra_body_key = Some(("zzz", CborValue::Uint(1)));
    assert_eq!(
        parse_sale_v2(EVENT_TYPE_SALE_V2, &extra_body.encode_bytes()?),
        Err(DomainError::InvalidPosPayload)
    );

    let mut extra_ext = SaleDraft::valid_sale();
    extra_ext.extra_ext_key = Some(("container", CborValue::Map(vec![])));
    assert_eq!(
        parse_sale_v2(EVENT_TYPE_SALE_V2, &extra_ext.encode_bytes()?),
        Err(DomainError::InvalidPosPayload)
    );

    let mut extra_pack = SaleDraft::valid_sale();
    extra_pack.extra_pack_key = Some(("zzz", CborValue::Uint(1)));
    assert_eq!(
        parse_sale_v2(EVENT_TYPE_SALE_V2, &extra_pack.encode_bytes()?),
        Err(DomainError::InvalidPosPayload)
    );

    let mut extra_line = SaleDraft::valid_sale();
    extra_line.lines = vec![LineDraft {
        extra_key: Some(("zzz", CborValue::Uint(1))),
        ..LineDraft::simple(0x55)
    }];
    assert_eq!(
        parse_sale_v2(EVENT_TYPE_SALE_V2, &extra_line.encode_bytes()?),
        Err(DomainError::InvalidPosPayload)
    );

    let mut extra_leg = SaleDraft::valid_sale();
    extra_leg.payment_legs = vec![LegDraft {
        extra_key: Some(("zzz", CborValue::Uint(1))),
        ..LegDraft::cash(11_655)
    }];
    assert_eq!(
        parse_sale_v2(EVENT_TYPE_SALE_V2, &extra_leg.encode_bytes()?),
        Err(DomainError::InvalidPosPayload)
    );
    Ok(())
}

#[test]
fn validates_header_bounds_and_enums() -> Result<(), DomainError> {
    let mut seq_zero = SaleDraft::valid_sale();
    seq_zero.receipt_seq = 0;
    assert_eq!(
        parse_sale_v2(EVENT_TYPE_SALE_V2, &seq_zero.encode_bytes()?),
        Err(DomainError::InvalidPosPayload)
    );

    let mut seq_overflow = SaleDraft::valid_sale();
    seq_overflow.receipt_seq = MAX_AMOUNT_MINOR + 1;
    assert_eq!(
        parse_sale_v2(EVENT_TYPE_SALE_V2, &seq_overflow.encode_bytes()?),
        Err(DomainError::InvalidPosPayload)
    );

    let mut epoch_overflow = SaleDraft::valid_sale();
    epoch_overflow.policy_epoch = MAX_AMOUNT_MINOR + 1;
    assert_eq!(
        parse_sale_v2(EVENT_TYPE_SALE_V2, &epoch_overflow.encode_bytes()?),
        Err(DomainError::InvalidPosPayload)
    );

    let long_label = "A".repeat(MAX_ORDER_LABEL_BYTES + 1);
    let mut bad_label = SaleDraft::valid_sale();
    bad_label.order_label = Some(&long_label);
    assert_eq!(
        parse_sale_v2(EVENT_TYPE_SALE_V2, &bad_label.encode_bytes()?),
        Err(DomainError::InvalidPosPayload)
    );

    let mut bad_book = SaleDraft::valid_sale();
    bad_book.price_book_code = "CONTRACT";
    assert_eq!(
        parse_sale_v2(EVENT_TYPE_SALE_V2, &bad_book.encode_bytes()?),
        Err(DomainError::InvalidPosPayload)
    );

    let mut none_tax_nonzero_bps = SaleDraft::valid_sale();
    none_tax_nonzero_bps.tax_mode = "NONE";
    none_tax_nonzero_bps.tax_bps = 100;
    assert_eq!(
        parse_sale_v2(EVENT_TYPE_SALE_V2, &none_tax_nonzero_bps.encode_bytes()?),
        Err(DomainError::InvalidPosPayload)
    );

    let mut over_bps = SaleDraft::valid_sale();
    over_bps.service_charge_bps = MAX_RATE_BPS + 1;
    assert_eq!(
        parse_sale_v2(EVENT_TYPE_SALE_V2, &over_bps.encode_bytes()?),
        Err(DomainError::InvalidPosPayload)
    );

    let mut round_none_nonzero = SaleDraft::valid_sale();
    round_none_nonzero.rounding_direction = "NONE";
    round_none_nonzero.rounding_minor = 5;
    assert_eq!(
        parse_sale_v2(EVENT_TYPE_SALE_V2, &round_none_nonzero.encode_bytes()?),
        Err(DomainError::InvalidPosPayload)
    );

    let mut round_gain_zero = SaleDraft::valid_sale();
    round_gain_zero.rounding_direction = "GAIN";
    round_gain_zero.rounding_minor = 0;
    assert_eq!(
        parse_sale_v2(EVENT_TYPE_SALE_V2, &round_gain_zero.encode_bytes()?),
        Err(DomainError::InvalidPosPayload)
    );
    Ok(())
}

#[test]
fn validates_lines_duplicate_items_allowed_and_discount_math() -> Result<(), DomainError> {
    let mut no_lines = SaleDraft::valid_sale();
    no_lines.lines = vec![];
    assert_eq!(
        parse_sale_v2(EVENT_TYPE_SALE_V2, &no_lines.encode_bytes()?),
        Err(DomainError::InvalidPosPayload)
    );

    let mut too_many_lines = SaleDraft::valid_sale();
    too_many_lines.lines = vec![LineDraft::simple(0x55); MAX_SALE_LINES + 1];
    assert_eq!(
        parse_sale_v2(EVENT_TYPE_SALE_V2, &too_many_lines.encode_bytes()?),
        Err(DomainError::MalformedCbor)
    );

    let long_uom = "U".repeat(MAX_UOM_CODE_BYTES + 1);
    let mut bad_uom = SaleDraft::valid_sale();
    bad_uom.lines = vec![LineDraft {
        uom_code: &long_uom,
        ..LineDraft::simple(0x55)
    }];
    assert_eq!(
        parse_sale_v2(EVENT_TYPE_SALE_V2, &bad_uom.encode_bytes()?),
        Err(DomainError::InvalidPosPayload)
    );

    let mut bad_net = SaleDraft::valid_sale();
    bad_net.lines = vec![LineDraft {
        line_discount_minor: 1_000,
        line_net_minor: 9_999,
        ..LineDraft::simple(0x55)
    }];
    assert_eq!(
        parse_sale_v2(EVENT_TYPE_SALE_V2, &bad_net.encode_bytes()?),
        Err(DomainError::InvalidPosPayload)
    );

    // E-126: duplicate (item_id, uom_code) across lines is allowed.
    let mut dup_item = SaleDraft::valid_sale();
    dup_item.lines = vec![
        LineDraft::simple(0x55),
        LineDraft {
            unit_price_minor: 4_500,
            line_subtotal_minor: 9_000,
            line_net_minor: 9_000,
            ..LineDraft::simple(0x55)
        },
    ];
    let parsed = parse_sale_v2(EVENT_TYPE_SALE_V2, &dup_item.encode_bytes()?)?;
    assert_eq!(parsed.lines.len(), 2);
    Ok(())
}

#[test]
fn validates_serial_numbers_per_e125() -> Result<(), DomainError> {
    let mut fractional_with_serial = SaleDraft::valid_sale();
    fractional_with_serial.lines = vec![LineDraft {
        base_qty_scaled: INVENTORY_QTY_SCALE + 5_000,
        serial_numbers: Some(vec!["SN-1"]),
        ..LineDraft::simple(0x55)
    }];
    assert_eq!(
        parse_sale_v2(EVENT_TYPE_SALE_V2, &fractional_with_serial.encode_bytes()?),
        Err(DomainError::InvalidPosPayload)
    );

    let mut count_mismatch = SaleDraft::valid_sale();
    count_mismatch.lines = vec![LineDraft {
        base_qty_scaled: 20_000,
        serial_numbers: Some(vec!["SN-1"]),
        ..LineDraft::simple(0x55)
    }];
    assert_eq!(
        parse_sale_v2(EVENT_TYPE_SALE_V2, &count_mismatch.encode_bytes()?),
        Err(DomainError::InvalidPosPayload)
    );

    let mut dup_across_lines = SaleDraft::valid_sale();
    dup_across_lines.lines = vec![
        LineDraft {
            base_qty_scaled: 10_000,
            serial_numbers: Some(vec!["SN-SHARED"]),
            ..LineDraft::simple(0x55)
        },
        LineDraft {
            base_qty_scaled: 10_000,
            serial_numbers: Some(vec!["SN-SHARED"]),
            ..LineDraft::simple(0x56)
        },
    ];
    assert_eq!(
        parse_sale_v2(EVENT_TYPE_SALE_V2, &dup_across_lines.encode_bytes()?),
        Err(DomainError::InvalidPosPayload)
    );

    let long_serial = "S".repeat(MAX_SERIAL_BYTES + 1);
    let mut bad_serial = SaleDraft::valid_sale();
    bad_serial.lines = vec![LineDraft {
        base_qty_scaled: 10_000,
        serial_numbers: Some(vec![&long_serial]),
        ..LineDraft::simple(0x55)
    }];
    assert_eq!(
        parse_sale_v2(EVENT_TYPE_SALE_V2, &bad_serial.encode_bytes()?),
        Err(DomainError::InvalidPosPayload)
    );
    Ok(())
}

#[test]
fn validates_payment_legs_and_external_ref() -> Result<(), DomainError> {
    let mut too_many_legs = SaleDraft::valid_sale();
    too_many_legs.payment_legs = vec![LegDraft::cash(1_000); MAX_PAYMENT_LEGS + 1];
    assert_eq!(
        parse_sale_v2(EVENT_TYPE_SALE_V2, &too_many_legs.encode_bytes()?),
        Err(DomainError::InvalidPosPayload)
    );

    let mut two_credit_legs = SaleDraft::valid_sale();
    two_credit_legs.payment_legs = vec![
        LegDraft {
            method_code: "AR_CREDIT",
            amount_minor: 5_000,
            external_ref: None,
            extra_key: None,
        },
        LegDraft {
            method_code: "AR_CREDIT",
            amount_minor: 6_655,
            external_ref: None,
            extra_key: None,
        },
    ];
    assert_eq!(
        parse_sale_v2(EVENT_TYPE_SALE_V2, &two_credit_legs.encode_bytes()?),
        Err(DomainError::InvalidPosPayload)
    );

    let mut advance_without_customer = SaleDraft::valid_sale();
    advance_without_customer.customer_id = None;
    advance_without_customer.payment_legs = vec![LegDraft {
        method_code: "CUSTOMER_ADVANCE",
        amount_minor: 11_655,
        external_ref: None,
        extra_key: None,
    }];
    assert_eq!(
        parse_sale_v2(
            EVENT_TYPE_SALE_V2,
            &advance_without_customer.encode_bytes()?
        ),
        Err(DomainError::InvalidPosPayload)
    );

    let long_ref = "R".repeat(MAX_EXTERNAL_REF_BYTES + 1);
    let mut bad_ref = SaleDraft::valid_sale();
    bad_ref.payment_legs = vec![LegDraft {
        method_code: "BANK_TRANSFER",
        amount_minor: 11_655,
        external_ref: Some(&long_ref),
        extra_key: None,
    }];
    assert_eq!(
        parse_sale_v2(EVENT_TYPE_SALE_V2, &bad_ref.encode_bytes()?),
        Err(DomainError::InvalidPosPayload)
    );
    Ok(())
}
