//! Parser for `sale` and `sale_authorized` schema 2 payloads (Fase 12B-3, irisan 3B-2).
//!
//! Covers RFC 12B-0 v5 section 10.1 and errata E-111, E-112, E-115, E-117, E-118, E-122..E-127.
//! Bill-total recomputation and journal matching live in irisan 3B-3; step-up threshold checks
//! live in irisan 3B-4. Does not touch `admit()` or `pos_m1.rs` (`schema = 1`).

use std::collections::BTreeSet;

use crate::cbor::{decode_deterministic, CborValue};
use crate::constants::{
    EXT_NS_CONTAINER, EXT_NS_SEMBAKO_PACK, EXT_NS_STEP_UP, INVENTORY_QTY_SCALE, KEY_ACTOR_ID,
    KEY_BODY, KEY_ENTRIES, KEY_EXT, KEY_SCHEMA, KEY_TYPE, MAX_RATE_BPS, REQUIRED_ROOT_KEYS,
    SALE_V2_SCHEMA_VERSION, UUID_LEN,
};
use crate::error::DomainError;
use crate::ext_common::{
    read_bytes16, read_choice, read_opt_bytes16, read_rows, read_text, read_text_list,
    read_text_or_empty, read_u63, require_closed_keys, MapView,
};
use crate::ext_step_up::{parse_required_step_up, StepUpEvidence};
use crate::ids::{ActorId, CustomerId, ItemId, LocationId};
use crate::payload_shape::{as_map, lookup};
use crate::sale_common::{
    validate_order_label, validate_qty_scaled, validate_receipt_seq, MAX_SALE_LINES,
    MAX_UOM_CODE_BYTES,
};
use crate::sale_container::{parse_container_ext, validate_sale_container, ContainerExt};
use crate::sale_pricing::{PaymentLegKind, RoundingDirection, TaxMode, MAX_PAYMENT_LEGS};
use crate::shift_cash_common::{validate_required_text, MAX_EXTERNAL_REF_BYTES};
use crate::stock_movement_common::{MAX_SERIALS_PER_LINE, MAX_SERIAL_BYTES};

/// Canonical event type name for rich schema-2 sales.
pub const EVENT_TYPE_SALE_V2: &str = "sale";
/// Canonical event type name for step-up authorized sales.
pub const EVENT_TYPE_SALE_AUTHORIZED: &str = "sale_authorized";

const KEY_CLIENT_INTENT_ID: &str = "client_intent_id";
const KEY_LOCATION_ID: &str = "location_id";
const KEY_RECEIPT_SEQ: &str = "receipt_seq";
const KEY_ORDER_LABEL: &str = "order_label";
const KEY_POLICY_EPOCH: &str = "policy_epoch";
const KEY_PRICE_BOOK_CODE: &str = "price_book_code";
const KEY_CUSTOMER_ID: &str = "customer_id";
const KEY_TAX_MODE: &str = "tax_mode";
const KEY_SERVICE_CHARGE_BPS: &str = "service_charge_bps";
const KEY_SERVICE_CHARGE_MINOR: &str = "service_charge_minor";
const KEY_TAX_BPS: &str = "tax_bps";
const KEY_TAX_MINOR: &str = "tax_minor";
const KEY_LINES: &str = "lines";
const KEY_MANUAL_DISCOUNT_MINOR: &str = "manual_discount_minor";
const KEY_ROUNDING_DIRECTION: &str = "rounding_direction";
const KEY_ROUNDING_MINOR: &str = "rounding_minor";
const KEY_PAYMENT_LEGS: &str = "payment_legs";

const KEY_ITEM_ID: &str = "item_id";
const KEY_UOM_CODE: &str = "uom_code";
const KEY_QTY_SCALED: &str = "qty_scaled";
const KEY_BASE_QTY_SCALED: &str = "base_qty_scaled";
const KEY_UNIT_PRICE_MINOR: &str = "unit_price_minor";
const KEY_LINE_SUBTOTAL_MINOR: &str = "line_subtotal_minor";
const KEY_LINE_DISCOUNT_MINOR: &str = "line_discount_minor";
const KEY_LINE_NET_MINOR: &str = "line_net_minor";
const KEY_SERIAL_NUMBERS: &str = "serial_numbers";

const KEY_METHOD_CODE: &str = "method_code";
const KEY_AMOUNT_MINOR: &str = "amount_minor";
const KEY_EXTERNAL_REF: &str = "external_ref";

const MIN_ITEMS_NON_EMPTY: usize = 1;
const MAX_CREDIT_LEGS: usize = 1;

const ALLOWED_BODY_KEYS: [&str; 3] = [KEY_ACTOR_ID, KEY_ENTRIES, KEY_EXT];
const ALLOWED_PACK_KEYS: [&str; 17] = [
    KEY_CLIENT_INTENT_ID,
    KEY_LOCATION_ID,
    KEY_RECEIPT_SEQ,
    KEY_ORDER_LABEL,
    KEY_POLICY_EPOCH,
    KEY_PRICE_BOOK_CODE,
    KEY_CUSTOMER_ID,
    KEY_TAX_MODE,
    KEY_SERVICE_CHARGE_BPS,
    KEY_SERVICE_CHARGE_MINOR,
    KEY_TAX_BPS,
    KEY_TAX_MINOR,
    KEY_LINES,
    KEY_MANUAL_DISCOUNT_MINOR,
    KEY_ROUNDING_DIRECTION,
    KEY_ROUNDING_MINOR,
    KEY_PAYMENT_LEGS,
];
const ALLOWED_LINE_KEYS: [&str; 9] = [
    KEY_ITEM_ID,
    KEY_UOM_CODE,
    KEY_QTY_SCALED,
    KEY_BASE_QTY_SCALED,
    KEY_UNIT_PRICE_MINOR,
    KEY_LINE_SUBTOTAL_MINOR,
    KEY_LINE_DISCOUNT_MINOR,
    KEY_LINE_NET_MINOR,
    KEY_SERIAL_NUMBERS,
];
const ALLOWED_LEG_KEYS: [&str; 3] = [KEY_METHOD_CODE, KEY_AMOUNT_MINOR, KEY_EXTERNAL_REF];

const ALLOWED_PRICE_BOOKS: [&str; 4] = ["WALK_IN", "GOFOOD", "GRABFOOD", "RESELLER"];
const ALLOWED_TAX_MODES: [&str; 3] = ["NONE", "EXCLUSIVE", "INCLUSIVE"];
const ALLOWED_ROUNDING_DIRECTIONS: [&str; 3] = ["NONE", "GAIN", "LOSS"];
const ALLOWED_METHOD_CODES: [&str; 8] = [
    "CASH",
    "BANK_QRIS",
    "BANK_TRANSFER",
    "AR_CREDIT",
    "CUSTOMER_ADVANCE",
    "DIGITAL_CLEARING",
    "EDC_DEBIT",
    "EDC_CREDIT",
];

/// Supported sales channel price book codes (`12B-0 v5` chapter 10.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PriceBookCode {
    WalkIn,
    Gofood,
    Grabfood,
    Reseller,
}

/// One parsed line item inside `body.ext.sembako_pack.lines`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SaleV2Line {
    pub item_id: ItemId,
    pub uom_code: String,
    pub qty_scaled: u64,
    pub base_qty_scaled: u64,
    pub unit_price_minor: u64,
    pub line_subtotal_minor: u64,
    pub line_discount_minor: u64,
    pub line_net_minor: u64,
    pub serial_numbers: Vec<String>,
}

/// One parsed payment leg inside `body.ext.sembako_pack.payment_legs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SaleV2Leg {
    pub kind: PaymentLegKind,
    pub amount_minor: u64,
    pub external_ref: String,
}

/// Parsed and shape-validated `sale` / `sale_authorized` schema 2 payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SaleV2 {
    pub event_type: String,
    pub actor_id: ActorId,
    pub client_intent_id: [u8; UUID_LEN],
    pub location_id: LocationId,
    pub receipt_seq: u64,
    pub order_label: String,
    pub policy_epoch: u64,
    pub price_book_code: PriceBookCode,
    pub customer_id: Option<CustomerId>,
    pub tax_mode: TaxMode,
    pub service_charge_bps: u64,
    pub service_charge_minor: u64,
    pub tax_bps: u64,
    pub tax_minor: u64,
    pub lines: Vec<SaleV2Line>,
    pub manual_discount_minor: u64,
    pub rounding_direction: RoundingDirection,
    pub rounding_minor: u64,
    pub payment_legs: Vec<SaleV2Leg>,
    pub has_step_up: bool,
    pub step_up: Option<StepUpEvidence>,
    pub container: Option<ContainerExt>,
}

/// Parses and validates a deterministic CBOR `sale` or `sale_authorized` schema-2 payload.
pub fn parse_sale_v2(event_type: &str, payload: &[u8]) -> Result<SaleV2, DomainError> {
    let is_authorized = check_supported_event_type(event_type)?;
    let root = decode_deterministic(payload)?;
    let root_map = as_map(&root).map_err(|_| DomainError::MalformedCbor)?;
    check_root_header(root_map, event_type)?;
    let body = read_map(root_map, KEY_BODY)?;
    require_closed_keys(body, &ALLOWED_BODY_KEYS)?;
    let actor_id = ActorId::from_bytes(read_bytes16(body, KEY_ACTOR_ID)?);
    let ext = read_map(body, KEY_EXT)?;
    let step_up = check_ext_envelope(ext, is_authorized)?;
    let pack = read_map(ext, EXT_NS_SEMBAKO_PACK)?;
    let container = parse_container_ext(ext)?;
    let sale = build_sale_v2(event_type, actor_id, step_up, pack, container)?;
    validate_sale_container(&sale)?;
    Ok(sale)
}

fn check_supported_event_type(event_type: &str) -> Result<bool, DomainError> {
    match event_type {
        EVENT_TYPE_SALE_V2 => Ok(false),
        EVENT_TYPE_SALE_AUTHORIZED => Ok(true),
        _ => Err(DomainError::InvalidPosPayload),
    }
}

fn check_root_header(root: MapView<'_, '_>, event_type: &str) -> Result<(), DomainError> {
    if root.len() != REQUIRED_ROOT_KEYS.len() {
        return Err(DomainError::MalformedCbor);
    }
    match lookup(root, KEY_SCHEMA) {
        Some(CborValue::Uint(v)) if *v == SALE_V2_SCHEMA_VERSION => {}
        _ => return Err(DomainError::InvalidPosPayload),
    }
    match lookup(root, KEY_TYPE) {
        Some(CborValue::Text(t)) if *t == event_type => Ok(()),
        _ => Err(DomainError::InvalidPosPayload),
    }
}

fn check_ext_envelope(
    ext: MapView<'_, '_>,
    is_authorized: bool,
) -> Result<Option<StepUpEvidence>, DomainError> {
    if is_authorized {
        require_closed_keys(
            ext,
            &[EXT_NS_SEMBAKO_PACK, EXT_NS_STEP_UP, EXT_NS_CONTAINER],
        )?;
        return Ok(Some(parse_required_step_up(ext)?));
    }
    require_closed_keys(ext, &[EXT_NS_SEMBAKO_PACK, EXT_NS_CONTAINER])?;
    Ok(None)
}

fn build_sale_v2(
    event_type: &str,
    actor_id: ActorId,
    step_up: Option<StepUpEvidence>,
    pack: MapView<'_, '_>,
    container: Option<ContainerExt>,
) -> Result<SaleV2, DomainError> {
    require_closed_keys(pack, &ALLOWED_PACK_KEYS)?;
    let client_intent_id = read_bytes16(pack, KEY_CLIENT_INTENT_ID)?;
    let location_id = LocationId::from_bytes(read_bytes16(pack, KEY_LOCATION_ID)?);
    let receipt_seq = validate_receipt_seq(read_u63(pack, KEY_RECEIPT_SEQ)?)?;
    let order_label = read_order_label(pack)?;
    let policy_epoch = read_u63(pack, KEY_POLICY_EPOCH)?;
    let price_book_code = parse_price_book(read_choice(
        pack,
        KEY_PRICE_BOOK_CODE,
        &ALLOWED_PRICE_BOOKS,
    )?)?;
    let customer_id = read_opt_bytes16(pack, KEY_CUSTOMER_ID)?.map(CustomerId::from_bytes);
    let (tax_mode, service_charge_bps, service_charge_minor, tax_bps, tax_minor) =
        parse_tax_and_service(pack)?;
    let manual_discount_minor = read_u63(pack, KEY_MANUAL_DISCOUNT_MINOR)?;
    let (rounding_direction, rounding_minor) = parse_rounding(pack)?;
    let lines = parse_lines(pack)?;
    let payment_legs = parse_payment_legs(pack, customer_id.is_some())?;
    Ok(SaleV2 {
        event_type: event_type.to_owned(),
        actor_id,
        client_intent_id,
        location_id,
        receipt_seq,
        order_label,
        policy_epoch,
        price_book_code,
        customer_id,
        tax_mode,
        service_charge_bps,
        service_charge_minor,
        tax_bps,
        tax_minor,
        lines,
        manual_discount_minor,
        rounding_direction,
        rounding_minor,
        payment_legs,
        has_step_up: step_up.is_some(),
        step_up,
        container,
    })
}

fn parse_tax_and_service(
    pack: MapView<'_, '_>,
) -> Result<(TaxMode, u64, u64, u64, u64), DomainError> {
    let tax_mode = parse_tax_mode(read_choice(pack, KEY_TAX_MODE, &ALLOWED_TAX_MODES)?)?;
    let service_charge_bps = read_bps(pack, KEY_SERVICE_CHARGE_BPS)?;
    let service_charge_minor = read_u63(pack, KEY_SERVICE_CHARGE_MINOR)?;
    let tax_bps = read_bps(pack, KEY_TAX_BPS)?;
    if tax_mode == TaxMode::None && tax_bps != 0 {
        return Err(DomainError::InvalidPosPayload);
    }
    let tax_minor = read_u63(pack, KEY_TAX_MINOR)?;
    Ok((
        tax_mode,
        service_charge_bps,
        service_charge_minor,
        tax_bps,
        tax_minor,
    ))
}

fn parse_rounding(pack: MapView<'_, '_>) -> Result<(RoundingDirection, u64), DomainError> {
    let direction = parse_rounding_direction(read_choice(
        pack,
        KEY_ROUNDING_DIRECTION,
        &ALLOWED_ROUNDING_DIRECTIONS,
    )?)?;
    let minor = read_u63(pack, KEY_ROUNDING_MINOR)?;
    match direction {
        RoundingDirection::None if minor != 0 => Err(DomainError::InvalidPosPayload),
        RoundingDirection::Gain | RoundingDirection::Loss if minor == 0 => {
            Err(DomainError::InvalidPosPayload)
        }
        _ => Ok((direction, minor)),
    }
}

fn parse_lines(pack: MapView<'_, '_>) -> Result<Vec<SaleV2Line>, DomainError> {
    let rows = read_rows(pack, KEY_LINES, MIN_ITEMS_NON_EMPTY, MAX_SALE_LINES)?;
    let mut lines = Vec::with_capacity(rows.len());
    let mut seen_serials = BTreeSet::new();
    for row in rows {
        lines.push(parse_single_line(row, &mut seen_serials)?);
    }
    Ok(lines)
}

fn parse_single_line(
    row: MapView<'_, '_>,
    seen_serials: &mut BTreeSet<String>,
) -> Result<SaleV2Line, DomainError> {
    require_closed_keys(row, &ALLOWED_LINE_KEYS)?;
    let item_id = ItemId::from_bytes(read_bytes16(row, KEY_ITEM_ID)?);
    let uom_code = read_text(row, KEY_UOM_CODE, MAX_UOM_CODE_BYTES)?.to_owned();
    let qty_scaled = read_u63(row, KEY_QTY_SCALED)?;
    validate_qty_scaled(qty_scaled)?;
    let base_qty_scaled = read_u63(row, KEY_BASE_QTY_SCALED)?;
    validate_qty_scaled(base_qty_scaled)?;
    let unit_price_minor = read_u63(row, KEY_UNIT_PRICE_MINOR)?;
    let line_subtotal_minor = read_u63(row, KEY_LINE_SUBTOTAL_MINOR)?;
    let line_discount_minor = read_u63(row, KEY_LINE_DISCOUNT_MINOR)?;
    let line_net_minor = read_u63(row, KEY_LINE_NET_MINOR)?;
    if line_discount_minor > line_subtotal_minor
        || line_subtotal_minor - line_discount_minor != line_net_minor
    {
        return Err(DomainError::InvalidPosPayload);
    }
    let serial_numbers = parse_line_serials(row, base_qty_scaled, seen_serials)?;
    Ok(SaleV2Line {
        item_id,
        uom_code,
        qty_scaled,
        base_qty_scaled,
        unit_price_minor,
        line_subtotal_minor,
        line_discount_minor,
        line_net_minor,
        serial_numbers,
    })
}

fn parse_line_serials(
    row: MapView<'_, '_>,
    base_qty_scaled: u64,
    seen_serials: &mut BTreeSet<String>,
) -> Result<Vec<String>, DomainError> {
    let raw = read_text_list(
        row,
        KEY_SERIAL_NUMBERS,
        MAX_SERIALS_PER_LINE,
        MAX_SERIAL_BYTES,
    )?;
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    if base_qty_scaled.checked_rem(INVENTORY_QTY_SCALE) != Some(0) {
        return Err(DomainError::InvalidPosPayload);
    }
    let expected_count = usize::try_from(base_qty_scaled / INVENTORY_QTY_SCALE)
        .map_err(|_| DomainError::InvalidPosPayload)?;
    if raw.len() != expected_count {
        return Err(DomainError::InvalidPosPayload);
    }
    let mut out = Vec::with_capacity(raw.len());
    for serial in raw {
        let owned = serial.to_owned();
        if !seen_serials.insert(owned.clone()) {
            return Err(DomainError::InvalidPosPayload);
        }
        out.push(owned);
    }
    Ok(out)
}

fn parse_payment_legs(
    pack: MapView<'_, '_>,
    has_customer: bool,
) -> Result<Vec<SaleV2Leg>, DomainError> {
    let rows = read_rows(
        pack,
        KEY_PAYMENT_LEGS,
        MIN_ITEMS_NON_EMPTY,
        MAX_PAYMENT_LEGS,
    )?;
    let mut legs = Vec::with_capacity(rows.len());
    let mut credit_legs: usize = 0;
    for row in rows {
        let leg = parse_single_leg(row, has_customer)?;
        if leg.kind == PaymentLegKind::ArCredit {
            credit_legs += 1;
            if credit_legs > MAX_CREDIT_LEGS {
                return Err(DomainError::InvalidPosPayload);
            }
        }
        legs.push(leg);
    }
    Ok(legs)
}

fn parse_single_leg(row: MapView<'_, '_>, has_customer: bool) -> Result<SaleV2Leg, DomainError> {
    require_closed_keys(row, &ALLOWED_LEG_KEYS)?;
    let kind = parse_method_code(read_choice(row, KEY_METHOD_CODE, &ALLOWED_METHOD_CODES)?)?;
    if matches!(
        kind,
        PaymentLegKind::ArCredit | PaymentLegKind::CustomerAdvance
    ) && !has_customer
    {
        return Err(DomainError::InvalidPosPayload);
    }
    let amount_minor = read_u63(row, KEY_AMOUNT_MINOR)?;
    if amount_minor == 0 {
        return Err(DomainError::InvalidPosPayload);
    }
    let external_ref = parse_leg_external_ref(row, kind)?;
    Ok(SaleV2Leg {
        kind,
        amount_minor,
        external_ref,
    })
}

/// Digital and EDC legs must carry a gateway or terminal reference (ADR-0170 D2).
const fn requires_external_ref(kind: PaymentLegKind) -> bool {
    matches!(
        kind,
        PaymentLegKind::DigitalClearing | PaymentLegKind::EdcDebit | PaymentLegKind::EdcCredit
    )
}

fn parse_leg_external_ref(
    row: MapView<'_, '_>,
    kind: PaymentLegKind,
) -> Result<String, DomainError> {
    let raw = match lookup(row, KEY_EXTERNAL_REF) {
        None => "",
        Some(_) => read_text_or_empty(row, KEY_EXTERNAL_REF, MAX_EXTERNAL_REF_BYTES)?,
    };
    if requires_external_ref(kind) {
        validate_required_text(raw, MAX_EXTERNAL_REF_BYTES)?;
    }
    Ok(raw.to_owned())
}

fn read_map<'v, 'a>(map: MapView<'v, 'a>, key: &str) -> Result<MapView<'v, 'a>, DomainError> {
    match lookup(map, key) {
        Some(CborValue::Map(entries)) => Ok(entries.as_slice()),
        _ => Err(DomainError::InvalidPosPayload),
    }
}

fn read_order_label(pack: MapView<'_, '_>) -> Result<String, DomainError> {
    match lookup(pack, KEY_ORDER_LABEL) {
        None => Ok(String::new()),
        Some(CborValue::Text(text)) => {
            validate_order_label(text)?;
            Ok((*text).to_owned())
        }
        Some(_) => Err(DomainError::InvalidPosPayload),
    }
}

fn read_bps(map: MapView<'_, '_>, key: &str) -> Result<u64, DomainError> {
    match lookup(map, key) {
        Some(CborValue::Uint(v)) if *v <= MAX_RATE_BPS => Ok(*v),
        _ => Err(DomainError::InvalidPosPayload),
    }
}

fn parse_price_book(raw: &str) -> Result<PriceBookCode, DomainError> {
    match raw {
        "WALK_IN" => Ok(PriceBookCode::WalkIn),
        "GOFOOD" => Ok(PriceBookCode::Gofood),
        "GRABFOOD" => Ok(PriceBookCode::Grabfood),
        "RESELLER" => Ok(PriceBookCode::Reseller),
        _ => Err(DomainError::InvalidPosPayload),
    }
}

fn parse_tax_mode(raw: &str) -> Result<TaxMode, DomainError> {
    match raw {
        "NONE" => Ok(TaxMode::None),
        "EXCLUSIVE" => Ok(TaxMode::Exclusive),
        "INCLUSIVE" => Ok(TaxMode::Inclusive),
        _ => Err(DomainError::InvalidPosPayload),
    }
}

fn parse_rounding_direction(raw: &str) -> Result<RoundingDirection, DomainError> {
    match raw {
        "NONE" => Ok(RoundingDirection::None),
        "GAIN" => Ok(RoundingDirection::Gain),
        "LOSS" => Ok(RoundingDirection::Loss),
        _ => Err(DomainError::InvalidPosPayload),
    }
}

fn parse_method_code(raw: &str) -> Result<PaymentLegKind, DomainError> {
    match raw {
        "CASH" => Ok(PaymentLegKind::Cash),
        "BANK_QRIS" => Ok(PaymentLegKind::BankQris),
        "BANK_TRANSFER" => Ok(PaymentLegKind::BankTransfer),
        "AR_CREDIT" => Ok(PaymentLegKind::ArCredit),
        "CUSTOMER_ADVANCE" => Ok(PaymentLegKind::CustomerAdvance),
        "DIGITAL_CLEARING" => Ok(PaymentLegKind::DigitalClearing),
        "EDC_DEBIT" => Ok(PaymentLegKind::EdcDebit),
        "EDC_CREDIT" => Ok(PaymentLegKind::EdcCredit),
        _ => Err(DomainError::InvalidPosPayload),
    }
}
