//! Deterministic CBOR serialization for encrypted SQLCipher `tender_sagas` records
//! (RFC 12B-4 §2.4; ADR-0170 D2). Strictly Zero-HPP and PCI-DSS Zero-Scope.

use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::constants::{MAX_AMOUNT_MINOR, UUID_LEN};
use atago_core::error::DomainError;
use atago_core::ids::{EventId, ItemId};

use crate::tender_sagas::{
    StoredBillContainer, StoredBillLine, StoredBillSnapshot, StoredTenderSagaLeg,
    TenderCompensationKind, TenderCompensationRecord, TenderLegStatus,
};

const SAGA_PAYLOAD_SCHEMA_V1: u64 = 1;
const MAX_STORED_LEGS: usize = 32;

fn corrupt() -> DomainError {
    DomainError::DatabaseCorrupt
}

pub(crate) struct DecodedSagaPayload {
    pub(crate) bill: StoredBillSnapshot,
    pub(crate) legs: Vec<StoredTenderSagaLeg>,
    pub(crate) sealed_sale_event_id: Option<EventId>,
    pub(crate) takeover_event_id: Option<EventId>,
}

fn lookup<'v, 'a>(entries: &'v [(&'a str, CborValue<'a>)], key: &str) -> Option<&'v CborValue<'a>> {
    entries.iter().find(|(k, _)| *k == key).map(|(_, v)| v)
}

fn req_bytes16(
    entries: &[(&str, CborValue<'_>)],
    key: &str,
) -> Result<[u8; UUID_LEN], DomainError> {
    match lookup(entries, key) {
        Some(CborValue::Bytes(b)) => <[u8; UUID_LEN]>::try_from(*b).map_err(|_| corrupt()),
        _ => Err(corrupt()),
    }
}

fn opt_bytes16(
    entries: &[(&str, CborValue<'_>)],
    key: &str,
) -> Result<Option<[u8; UUID_LEN]>, DomainError> {
    match lookup(entries, key) {
        None => Ok(None),
        Some(CborValue::Bytes(b)) => <[u8; UUID_LEN]>::try_from(*b)
            .map(Some)
            .map_err(|_| corrupt()),
        Some(_) => Err(corrupt()),
    }
}

fn req_text<'a>(entries: &[(&'a str, CborValue<'a>)], key: &str) -> Result<&'a str, DomainError> {
    match lookup(entries, key) {
        Some(CborValue::Text(s)) => Ok(*s),
        _ => Err(corrupt()),
    }
}

fn opt_text<'a>(
    entries: &[(&'a str, CborValue<'a>)],
    key: &str,
) -> Result<Option<&'a str>, DomainError> {
    match lookup(entries, key) {
        None => Ok(None),
        Some(CborValue::Text(s)) => Ok(Some(*s)),
        Some(_) => Err(corrupt()),
    }
}

fn req_u64(entries: &[(&str, CborValue<'_>)], key: &str) -> Result<u64, DomainError> {
    match lookup(entries, key) {
        Some(CborValue::Uint(v)) if *v <= MAX_AMOUNT_MINOR => Ok(*v),
        _ => Err(corrupt()),
    }
}

fn opt_i64(entries: &[(&str, CborValue<'_>)], key: &str) -> Result<Option<i64>, DomainError> {
    match lookup(entries, key) {
        None => Ok(None),
        Some(CborValue::Uint(v)) => i64::try_from(*v).map(Some).map_err(|_| corrupt()),
        Some(_) => Err(corrupt()),
    }
}

fn req_flag(entries: &[(&str, CborValue<'_>)], key: &str) -> Result<bool, DomainError> {
    match lookup(entries, key) {
        Some(CborValue::Uint(0)) => Ok(false),
        Some(CborValue::Uint(1)) => Ok(true),
        _ => Err(corrupt()),
    }
}

fn encode_bill(bill: &StoredBillSnapshot) -> CborValue<'_> {
    let lines = bill
        .lines
        .iter()
        .map(|l| {
            let serials: Vec<&str> = l.serial_numbers.iter().map(String::as_str).collect();
            vec![
                ("base_qty_scaled", CborValue::Uint(l.base_qty_scaled)),
                ("item_id", CborValue::Bytes(l.item_id.as_bytes())),
                (
                    "line_discount_minor",
                    CborValue::Uint(l.line_discount_minor),
                ),
                ("line_net_minor", CborValue::Uint(l.line_net_minor)),
                (
                    "line_subtotal_minor",
                    CborValue::Uint(l.line_subtotal_minor),
                ),
                ("qty_scaled", CborValue::Uint(l.qty_scaled)),
                ("serial_numbers", CborValue::TextList(serials)),
                ("unit_price_minor", CborValue::Uint(l.unit_price_minor)),
                ("uom_code", CborValue::Text(&l.uom_code)),
            ]
        })
        .collect();
    let containers = bill
        .containers
        .iter()
        .map(|c| {
            vec![
                (
                    "bought_or_deposit_qty_scaled",
                    CborValue::Uint(c.bought_or_deposit_qty_scaled),
                ),
                (
                    "container_item_id",
                    CborValue::Bytes(c.container_item_id.as_bytes()),
                ),
                (
                    "empty_returned_qty_scaled",
                    CborValue::Uint(c.empty_returned_qty_scaled),
                ),
                ("loan_qty_scaled", CborValue::Uint(c.loan_qty_scaled)),
                (
                    "sold_full_qty_scaled",
                    CborValue::Uint(c.sold_full_qty_scaled),
                ),
            ]
        })
        .collect();
    let mut pairs = vec![
        (
            "container_deposit_minor",
            CborValue::Uint(bill.container_deposit_minor),
        ),
        (
            "container_sales_minor",
            CborValue::Uint(bill.container_sales_minor),
        ),
        ("containers", CborValue::MapList(containers)),
        ("lines", CborValue::MapList(lines)),
        ("location_id", CborValue::Bytes(&bill.location_id)),
        (
            "manual_discount_minor",
            CborValue::Uint(bill.manual_discount_minor),
        ),
        ("net_payable_minor", CborValue::Uint(bill.net_payable_minor)),
        ("order_label", CborValue::Text(&bill.order_label)),
        ("price_book_code", CborValue::Text(&bill.price_book_code)),
        (
            "rounding_direction",
            CborValue::Text(&bill.rounding_direction),
        ),
        ("rounding_minor", CborValue::Uint(bill.rounding_minor)),
        (
            "service_charge_bps",
            CborValue::Uint(bill.service_charge_bps),
        ),
        (
            "service_charge_minor",
            CborValue::Uint(bill.service_charge_minor),
        ),
        ("tax_bps", CborValue::Uint(bill.tax_bps)),
        ("tax_minor", CborValue::Uint(bill.tax_minor)),
        ("tax_mode", CborValue::Text(&bill.tax_mode)),
    ];
    if let Some(ref cid) = bill.customer_id {
        pairs.push(("customer_id", CborValue::Bytes(cid)));
    }
    CborValue::Map(pairs)
}

fn encode_leg(
    leg: &StoredTenderSagaLeg,
) -> Result<Vec<(&'static str, CborValue<'_>)>, DomainError> {
    let mut pairs = vec![
        ("amount_minor", CborValue::Uint(leg.amount_minor)),
        ("external_ref", CborValue::Text(&leg.external_ref)),
        ("leg_id", CborValue::Bytes(&leg.leg_id)),
        ("method_code", CborValue::Text(&leg.method_code)),
        ("status", CborValue::Text(leg.status.as_code())),
        (
            "va_invoice_authorized",
            CborValue::Uint(u64::from(leg.va_invoice_authorized)),
        ),
    ];
    if let Some(ref pid) = leg.gateway_profile_id {
        pairs.push(("gateway_profile_id", CborValue::Bytes(pid)));
    }
    if let Some(ref ch) = leg.gateway_channel {
        pairs.push(("gateway_channel", CborValue::Text(ch)));
    }
    if let Some(ref instr) = leg.payment_instruction {
        pairs.push(("payment_instruction", CborValue::Text(instr)));
    }
    if let Some(exp) = leg.expires_at_us {
        let exp_u64 = u64::try_from(exp).map_err(|_| DomainError::InvalidPosPayload)?;
        pairs.push(("expires_at_us", CborValue::Uint(exp_u64)));
    }
    if let Some(ref key) = leg.ecr_idempotency_key {
        pairs.push(("ecr_idempotency_key", CborValue::Text(key)));
    }
    if let Some(ref comp) = leg.compensation {
        let ts =
            u64::try_from(comp.recorded_at_micros).map_err(|_| DomainError::InvalidPosPayload)?;
        pairs.push(("comp_kind", CborValue::Text(comp.kind.as_code())));
        pairs.push(("comp_ref", CborValue::Text(&comp.reference)));
        pairs.push(("comp_at_us", CborValue::Uint(ts)));
    }
    Ok(pairs)
}

pub(crate) fn encode_saga_payload(
    bill: &StoredBillSnapshot,
    legs: &[StoredTenderSagaLeg],
    sealed_sale_event_id: Option<&EventId>,
    takeover_event_id: Option<&EventId>,
) -> Result<Vec<u8>, DomainError> {
    if legs.len() > MAX_STORED_LEGS {
        return Err(DomainError::InvalidPosPayload);
    }
    let leg_maps = legs.iter().map(encode_leg).collect::<Result<Vec<_>, _>>()?;
    let mut root = vec![
        ("bill", encode_bill(bill)),
        ("legs", CborValue::MapList(leg_maps)),
        ("schema", CborValue::Uint(SAGA_PAYLOAD_SCHEMA_V1)),
    ];
    if let Some(id) = sealed_sale_event_id {
        root.push(("sealed_sale_event_id", CborValue::Bytes(id.as_bytes())));
    }
    if let Some(id) = takeover_event_id {
        root.push(("takeover_event_id", CborValue::Bytes(id.as_bytes())));
    }
    encode(&CborValue::Map(root))
}

fn decode_bill(entries: &[(&str, CborValue<'_>)]) -> Result<StoredBillSnapshot, DomainError> {
    let raw_lines = match lookup(entries, "lines") {
        Some(CborValue::MapList(l)) if !l.is_empty() => l.as_slice(),
        _ => return Err(corrupt()),
    };
    let mut lines = Vec::with_capacity(raw_lines.len());
    for row in raw_lines {
        let serials = match lookup(row, "serial_numbers") {
            None => Vec::new(),
            Some(CborValue::TextList(items)) => items.iter().map(|s| (*s).to_owned()).collect(),
            Some(_) => return Err(corrupt()),
        };
        lines.push(StoredBillLine {
            item_id: ItemId::from_bytes(req_bytes16(row, "item_id")?),
            uom_code: req_text(row, "uom_code")?.to_owned(),
            qty_scaled: req_u64(row, "qty_scaled")?,
            base_qty_scaled: req_u64(row, "base_qty_scaled")?,
            unit_price_minor: req_u64(row, "unit_price_minor")?,
            line_subtotal_minor: req_u64(row, "line_subtotal_minor")?,
            line_discount_minor: req_u64(row, "line_discount_minor")?,
            line_net_minor: req_u64(row, "line_net_minor")?,
            serial_numbers: serials,
        });
    }
    let raw_containers: &[Vec<(&str, CborValue<'_>)>] = match lookup(entries, "containers") {
        Some(CborValue::MapList(c)) => c.as_slice(),
        Some(CborValue::TextList(empty)) if empty.is_empty() => &[],
        None => &[],
        _ => return Err(corrupt()),
    };
    let mut containers = Vec::with_capacity(raw_containers.len());
    for row in raw_containers {
        containers.push(StoredBillContainer {
            container_item_id: ItemId::from_bytes(req_bytes16(row, "container_item_id")?),
            sold_full_qty_scaled: req_u64(row, "sold_full_qty_scaled")?,
            empty_returned_qty_scaled: req_u64(row, "empty_returned_qty_scaled")?,
            bought_or_deposit_qty_scaled: req_u64(row, "bought_or_deposit_qty_scaled")?,
            loan_qty_scaled: req_u64(row, "loan_qty_scaled")?,
        });
    }
    Ok(StoredBillSnapshot {
        location_id: req_bytes16(entries, "location_id")?,
        price_book_code: req_text(entries, "price_book_code")?.to_owned(),
        customer_id: opt_bytes16(entries, "customer_id")?,
        order_label: req_text(entries, "order_label")?.to_owned(),
        tax_mode: req_text(entries, "tax_mode")?.to_owned(),
        service_charge_bps: req_u64(entries, "service_charge_bps")?,
        service_charge_minor: req_u64(entries, "service_charge_minor")?,
        tax_bps: req_u64(entries, "tax_bps")?,
        tax_minor: req_u64(entries, "tax_minor")?,
        manual_discount_minor: req_u64(entries, "manual_discount_minor")?,
        rounding_direction: req_text(entries, "rounding_direction")?.to_owned(),
        rounding_minor: req_u64(entries, "rounding_minor")?,
        container_sales_minor: req_u64(entries, "container_sales_minor")?,
        container_deposit_minor: req_u64(entries, "container_deposit_minor")?,
        net_payable_minor: req_u64(entries, "net_payable_minor")?,
        lines,
        containers,
    })
}

fn decode_leg(entries: &[(&str, CborValue<'_>)]) -> Result<StoredTenderSagaLeg, DomainError> {
    let comp = match (
        opt_text(entries, "comp_kind")?,
        opt_text(entries, "comp_ref")?,
        opt_i64(entries, "comp_at_us")?,
    ) {
        (None, None, None) => None,
        (Some(kind_raw), Some(reference), Some(recorded_at_micros)) => {
            Some(TenderCompensationRecord {
                kind: TenderCompensationKind::parse_code(kind_raw)?,
                reference: reference.to_owned(),
                recorded_at_micros,
            })
        }
        _ => return Err(corrupt()),
    };
    Ok(StoredTenderSagaLeg {
        leg_id: req_bytes16(entries, "leg_id")?,
        method_code: req_text(entries, "method_code")?.to_owned(),
        amount_minor: req_u64(entries, "amount_minor")?,
        external_ref: req_text(entries, "external_ref")?.to_owned(),
        status: TenderLegStatus::parse_code(req_text(entries, "status")?)?,
        gateway_profile_id: opt_bytes16(entries, "gateway_profile_id")?,
        gateway_channel: opt_text(entries, "gateway_channel")?.map(str::to_owned),
        payment_instruction: opt_text(entries, "payment_instruction")?.map(str::to_owned),
        expires_at_us: opt_i64(entries, "expires_at_us")?,
        ecr_idempotency_key: opt_text(entries, "ecr_idempotency_key")?.map(str::to_owned),
        va_invoice_authorized: req_flag(entries, "va_invoice_authorized")?,
        compensation: comp,
    })
}

pub(crate) fn decode_saga_payload(raw: &[u8]) -> Result<DecodedSagaPayload, DomainError> {
    let root = decode_deterministic(raw).map_err(|_| corrupt())?;
    let CborValue::Map(entries) = root else {
        return Err(corrupt());
    };
    if lookup(&entries, "schema") != Some(&CborValue::Uint(SAGA_PAYLOAD_SCHEMA_V1)) {
        return Err(corrupt());
    }
    let bill_map = match lookup(&entries, "bill") {
        Some(CborValue::Map(m)) => m.as_slice(),
        _ => return Err(corrupt()),
    };
    let bill = decode_bill(bill_map)?;
    let raw_legs: &[Vec<(&str, CborValue<'_>)>] = match lookup(&entries, "legs") {
        Some(CborValue::MapList(l)) => l.as_slice(),
        Some(CborValue::TextList(empty)) if empty.is_empty() => &[],
        _ => return Err(corrupt()),
    };
    if raw_legs.len() > MAX_STORED_LEGS {
        return Err(corrupt());
    }
    let mut legs = Vec::with_capacity(raw_legs.len());
    for row in raw_legs {
        legs.push(decode_leg(row)?);
    }
    Ok(DecodedSagaPayload {
        bill,
        legs,
        sealed_sale_event_id: opt_bytes16(&entries, "sealed_sale_event_id")?
            .map(EventId::from_bytes),
        takeover_event_id: opt_bytes16(&entries, "takeover_event_id")?.map(EventId::from_bytes),
    })
}
