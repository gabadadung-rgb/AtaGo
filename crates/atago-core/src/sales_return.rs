//! Parser and validator for `sales_return` (`body.ext.returns`, RFC 12B-0 v5 §10.4).
//!
//! Covers `sales_return` schema 1, `StepUpPolicy::Required` (`SALES_RETURN`, erratum E-155),
//! line/serial rules (E-125, E-126), and type registration (`OfflinePos`, `JournalPolicy::Required`).

use std::collections::BTreeSet;

use crate::cbor::{decode_deterministic, CborValue};
use crate::constants::{
    EXT_NS_RETURNS, EXT_NS_STEP_UP, INVENTORY_QTY_SCALE, INVENTORY_SCHEMA_VERSION, KEY_ACTOR_ID,
    KEY_BODY, KEY_ENTRIES, KEY_EXT, KEY_SCHEMA, KEY_TYPE, MAX_AMOUNT_MINOR,
    MAX_CBOR_COLLECTION_ELEMENTS, REQUIRED_ROOT_KEYS, UUID_LEN,
};
use crate::error::DomainError;
use crate::ext_common::{
    read_bytes16, read_choice, read_flag, read_opt_bytes16, read_rows, read_text, read_text_list,
    read_u63, require_closed_keys, MapView,
};
use crate::ext_step_up::{parse_required_step_up_with_reason, StepUpEvidence, StepUpReasonCode};
use crate::ids::{ActorId, CustomerId, EventId, ItemId, LocationId};
use crate::payload_shape::{as_map, lookup};
use crate::sale_common::{validate_qty_scaled, MAX_UOM_CODE_BYTES};
use crate::shift_cash_common::{validate_non_nil_id, validate_positive_minor};
use crate::stock_movement_common::{MAX_SERIALS_PER_LINE, MAX_SERIAL_BYTES};
use crate::type_registry::{JournalPolicy, StepUpPolicy, TimePolicy, TypeRegistry};

/// Canonical event type name for partial sales returns.
pub const EVENT_TYPE_SALES_RETURN: &str = "sales_return";
/// Maximum number of lines in one `sales_return` document (`ADR-0123`).
pub const MAX_RETURN_LINES: usize = MAX_CBOR_COLLECTION_ELEMENTS;
const MIN_RETURN_LINES: usize = 1;

const KEY_RETURN_ID: &str = "return_id";
const KEY_LOCATION_ID: &str = "location_id";
const KEY_ORIGINAL_SALE_EVENT_ID: &str = "original_sale_event_id";
const KEY_REFUND_METHOD_CODE: &str = "refund_method_code";
const KEY_CUSTOMER_ID: &str = "customer_id";
const KEY_LINES: &str = "lines";

const KEY_ITEM_ID: &str = "item_id";
const KEY_UOM_CODE: &str = "uom_code";
const KEY_QTY_SCALED: &str = "qty_scaled";
const KEY_BASE_QTY_SCALED: &str = "base_qty_scaled";
const KEY_REFUND_MINOR: &str = "refund_minor";
const KEY_RESTOCK: &str = "restock";
const KEY_SERIAL_NUMBERS: &str = "serial_numbers";

const ALLOWED_BODY_KEYS: [&str; 3] = [KEY_ACTOR_ID, KEY_ENTRIES, KEY_EXT];
const ALLOWED_EXT_KEYS: [&str; 2] = [EXT_NS_RETURNS, EXT_NS_STEP_UP];
const ALLOWED_RETURN_KEYS: [&str; 6] = [
    KEY_RETURN_ID,
    KEY_LOCATION_ID,
    KEY_ORIGINAL_SALE_EVENT_ID,
    KEY_REFUND_METHOD_CODE,
    KEY_CUSTOMER_ID,
    KEY_LINES,
];
const ALLOWED_LINE_KEYS: [&str; 7] = [
    KEY_ITEM_ID,
    KEY_UOM_CODE,
    KEY_QTY_SCALED,
    KEY_BASE_QTY_SCALED,
    KEY_REFUND_MINOR,
    KEY_RESTOCK,
    KEY_SERIAL_NUMBERS,
];
const ALLOWED_REFUND_METHODS: [&str; 4] =
    ["CASH", "BANK_TRANSFER", "AR_CREDIT", "CUSTOMER_ADVANCE"];

/// Refund settlement method allowed by RFC 12B-0 v5 §10.4.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefundMethod {
    Cash,
    BankTransfer,
    ArCredit,
    CustomerAdvance,
}

/// One returned line item inside `body.ext.returns.lines`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SalesReturnLine {
    pub item_id: ItemId,
    pub uom_code: String,
    pub qty_scaled: u64,
    pub base_qty_scaled: u64,
    pub refund_minor: u64,
    pub restock: bool,
    pub serial_numbers: Vec<String>,
}

/// Parsed and validated `sales_return` payload (`schema = 1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SalesReturn {
    pub actor_id: ActorId,
    pub return_id: [u8; UUID_LEN],
    pub location_id: LocationId,
    pub original_sale_event_id: EventId,
    pub refund_method: RefundMethod,
    pub customer_id: Option<CustomerId>,
    pub lines: Vec<SalesReturnLine>,
    pub total_refund_minor: u64,
    pub step_up: StepUpEvidence,
}

fn invalid() -> DomainError {
    DomainError::InvalidPosPayload
}

/// Registers `sales_return` (`OfflinePos`, `JournalPolicy::Required`, `StepUpPolicy::Required`).
pub fn register_sales_return_type(registry: &mut TypeRegistry) -> Result<(), DomainError> {
    registry.register_with_all_policies(
        EVENT_TYPE_SALES_RETURN,
        &[INVENTORY_SCHEMA_VERSION],
        StepUpPolicy::Required,
        TimePolicy::OfflinePos,
        JournalPolicy::Required,
    )
}

/// Parses and validates a deterministic CBOR `sales_return` payload.
pub fn parse_sales_return(payload: &[u8]) -> Result<SalesReturn, DomainError> {
    let root = decode_deterministic(payload)?;
    let root_map = as_map(&root).map_err(|_| DomainError::MalformedCbor)?;
    check_root_header(root_map)?;
    let body = read_map(root_map, KEY_BODY)?;
    require_closed_keys(body, &ALLOWED_BODY_KEYS)?;
    let actor_id = ActorId::from_bytes(read_bytes16(body, KEY_ACTOR_ID)?);
    let ext = read_map(body, KEY_EXT)?;
    require_closed_keys(ext, &ALLOWED_EXT_KEYS)?;
    let step_up = parse_required_step_up_with_reason(ext, StepUpReasonCode::SalesReturn)?;
    let returns = read_map(ext, EXT_NS_RETURNS)?;
    build_sales_return(actor_id, step_up, returns)
}

fn check_root_header(root: MapView<'_, '_>) -> Result<(), DomainError> {
    if root.len() != REQUIRED_ROOT_KEYS.len() {
        return Err(DomainError::MalformedCbor);
    }
    match lookup(root, KEY_SCHEMA) {
        Some(CborValue::Uint(v)) if *v == INVENTORY_SCHEMA_VERSION => {}
        _ => return Err(invalid()),
    }
    match lookup(root, KEY_TYPE) {
        Some(CborValue::Text(t)) if *t == EVENT_TYPE_SALES_RETURN => Ok(()),
        _ => Err(invalid()),
    }
}

fn build_sales_return(
    actor_id: ActorId,
    step_up: StepUpEvidence,
    returns: MapView<'_, '_>,
) -> Result<SalesReturn, DomainError> {
    require_closed_keys(returns, &ALLOWED_RETURN_KEYS)?;
    let return_id = read_bytes16(returns, KEY_RETURN_ID)?;
    validate_non_nil_id(&return_id)?;
    let location_raw = read_bytes16(returns, KEY_LOCATION_ID)?;
    validate_non_nil_id(&location_raw)?;
    let original_raw = read_bytes16(returns, KEY_ORIGINAL_SALE_EVENT_ID)?;
    validate_non_nil_id(&original_raw)?;
    let refund_method = parse_refund_method(read_choice(
        returns,
        KEY_REFUND_METHOD_CODE,
        &ALLOWED_REFUND_METHODS,
    )?)?;
    let customer_id = parse_customer_id(returns, refund_method)?;
    let (lines, total_refund_minor) = parse_lines(returns)?;
    validate_step_up_evidence(&step_up, total_refund_minor)?;
    Ok(SalesReturn {
        actor_id,
        return_id,
        location_id: LocationId::from_bytes(location_raw),
        original_sale_event_id: EventId::from_bytes(original_raw),
        refund_method,
        customer_id,
        lines,
        total_refund_minor,
        step_up,
    })
}

fn parse_customer_id(
    returns: MapView<'_, '_>,
    refund_method: RefundMethod,
) -> Result<Option<CustomerId>, DomainError> {
    let customer = read_opt_bytes16(returns, KEY_CUSTOMER_ID)?;
    if let Some(bytes) = &customer {
        validate_non_nil_id(bytes)?;
    }
    if matches!(
        refund_method,
        RefundMethod::ArCredit | RefundMethod::CustomerAdvance
    ) && customer.is_none()
    {
        return Err(invalid());
    }
    Ok(customer.map(CustomerId::from_bytes))
}

fn validate_step_up_evidence(
    step_up: &StepUpEvidence,
    total_refund_minor: u64,
) -> Result<(), DomainError> {
    if step_up.reason_code != StepUpReasonCode::SalesReturn
        || step_up.threshold_value != 0
        || step_up.observed_value != total_refund_minor
    {
        return Err(invalid());
    }
    Ok(())
}

fn parse_lines(returns: MapView<'_, '_>) -> Result<(Vec<SalesReturnLine>, u64), DomainError> {
    let rows = read_rows(returns, KEY_LINES, MIN_RETURN_LINES, MAX_RETURN_LINES)?;
    let mut lines = Vec::with_capacity(rows.len());
    let mut seen_serials = BTreeSet::new();
    let mut total_refund: u128 = 0;
    for row in rows {
        let line = parse_single_line(row, &mut seen_serials)?;
        total_refund = total_refund
            .checked_add(u128::from(line.refund_minor))
            .ok_or_else(invalid)?;
        lines.push(line);
    }
    if total_refund == 0 || total_refund > u128::from(MAX_AMOUNT_MINOR) {
        return Err(invalid());
    }
    let total_u64 = u64::try_from(total_refund).map_err(|_| invalid())?;
    Ok((lines, total_u64))
}

fn parse_single_line(
    row: MapView<'_, '_>,
    seen_serials: &mut BTreeSet<String>,
) -> Result<SalesReturnLine, DomainError> {
    require_closed_keys(row, &ALLOWED_LINE_KEYS)?;
    let item_raw = read_bytes16(row, KEY_ITEM_ID)?;
    validate_non_nil_id(&item_raw)?;
    let uom_code = read_text(row, KEY_UOM_CODE, MAX_UOM_CODE_BYTES)?.to_owned();
    let qty_scaled = read_u63(row, KEY_QTY_SCALED)?;
    validate_qty_scaled(qty_scaled)?;
    let base_qty_scaled = read_u63(row, KEY_BASE_QTY_SCALED)?;
    validate_qty_scaled(base_qty_scaled)?;
    let refund_minor = read_u63(row, KEY_REFUND_MINOR)?;
    validate_positive_minor(refund_minor)?;
    let restock = read_flag(row, KEY_RESTOCK)?;
    let serial_numbers = parse_line_serials(row, base_qty_scaled, seen_serials)?;
    Ok(SalesReturnLine {
        item_id: ItemId::from_bytes(item_raw),
        uom_code,
        qty_scaled,
        base_qty_scaled,
        refund_minor,
        restock,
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
        return Err(invalid());
    }
    let expected_count =
        usize::try_from(base_qty_scaled / INVENTORY_QTY_SCALE).map_err(|_| invalid())?;
    if raw.len() != expected_count {
        return Err(invalid());
    }
    let mut out = Vec::with_capacity(raw.len());
    for serial in raw {
        let owned = serial.to_owned();
        if !seen_serials.insert(owned.clone()) {
            return Err(invalid());
        }
        out.push(owned);
    }
    Ok(out)
}

fn read_map<'v, 'a>(map: MapView<'v, 'a>, key: &str) -> Result<MapView<'v, 'a>, DomainError> {
    match lookup(map, key) {
        Some(CborValue::Map(entries)) => Ok(entries.as_slice()),
        _ => Err(invalid()),
    }
}

fn parse_refund_method(raw: &str) -> Result<RefundMethod, DomainError> {
    match raw {
        "CASH" => Ok(RefundMethod::Cash),
        "BANK_TRANSFER" => Ok(RefundMethod::BankTransfer),
        "AR_CREDIT" => Ok(RefundMethod::ArCredit),
        "CUSTOMER_ADVANCE" => Ok(RefundMethod::CustomerAdvance),
        _ => Err(invalid()),
    }
}
