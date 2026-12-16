//! Closed-key wire contract for `tender_saga_takeover` and canonical `bill_snapshot_digest`
//! preimage (RFC 12B-4 sections 2.4 and 6.1; errata E-232 and E-258; ADR-0170 D1).

use crate::ar_credit_common::{read_opt_text_or_empty, validate_optional_note, validate_u63};
use crate::cbor::{decode_deterministic, encode, CborValue};
use crate::constants::{
    EXT_NS_STEP_UP, HASH_LEN, INVENTORY_SCHEMA_VERSION, KEY_ACTOR_ID, KEY_BODY, KEY_EXT,
    KEY_SCHEMA, KEY_TYPE, MAX_RATE_BPS, REQUIRED_ROOT_KEYS, UUID_LEN,
};
use crate::error::DomainError;
use crate::ext_common::{read_bytes16, read_choice, read_u63, require_closed_keys, MapView};
use crate::ext_step_up::{
    parse_required_step_up_with_reason, to_step_up_cbor, StepUpEvidence, StepUpReasonCode,
};
use crate::ids::{ActorId, ItemId, LocationId};
use crate::payload::encode_validated_payload;
use crate::payload_shape::{as_map, lookup};
use crate::sale_common::{
    validate_line_count, validate_order_label, validate_qty_scaled, validate_text, MAX_SALE_LINES,
    MAX_UOM_CODE_BYTES,
};
use crate::sale_container::ContainerRow;
use crate::sale_pricing::{RoundingDirection, TaxMode, MAX_PAYMENT_LEGS};
use crate::sale_v2::PriceBookCode;
use crate::shift_cash_common::{validate_non_nil_id, validate_positive_minor, MAX_NOTE_BYTES};
use crate::stock_movement_common::{MAX_SERIALS_PER_LINE, MAX_SERIAL_BYTES};
use crate::type_registry::{JournalPolicy, StepUpPolicy, TimePolicy, TypeRegistry};

/// Canonical event type name for supervisor takeover of a `TenderSaga` across shift change.
pub const EVENT_TYPE_TENDER_SAGA_TAKEOVER: &str = "tender_saga_takeover";
/// Extension namespace under `body.ext` for `tender_saga_takeover`.
pub const EXT_NS_TENDER_SAGA: &str = "tender_saga";
/// Schema version of `tender_saga_takeover`.
pub const TENDER_SAGA_TAKEOVER_SCHEMA_VERSION: u64 = INVENTORY_SCHEMA_VERSION;
/// Domain-separated prefix for computing `bill_snapshot_digest` (E-258).
pub const BILL_SNAPSHOT_DIGEST_PREFIX: &[u8] = b"ATAGO_BILL_SNAPSHOT_V1:";

const BILL_SNAPSHOT_SCHEMA_V1: u64 = 1;
const KEY_SAGA_ID: &str = "saga_id";
const KEY_LOCATION_ID: &str = "location_id";
const KEY_FROM_ACTOR_ID: &str = "from_actor_id";
const KEY_BILL_SNAPSHOT_DIGEST: &str = "bill_snapshot_digest";
const KEY_NET_PAYABLE_MINOR: &str = "net_payable_minor";
const KEY_CAPTURED_TOTAL_MINOR: &str = "captured_total_minor";
const KEY_CAPTURED_EXTERNAL_LEGS_COUNT: &str = "captured_external_legs_count";
const KEY_OUTCOME: &str = "outcome";
const KEY_NOTE: &str = "note";

pub const OUTCOME_CLAIMED_FOR_COMPLETION: &str = "CLAIMED_FOR_COMPLETION";
pub const OUTCOME_CLAIMED_FOR_COMPENSATION: &str = "CLAIMED_FOR_COMPENSATION";

const ALLOWED_BODY_KEYS: [&str; 2] = [KEY_ACTOR_ID, KEY_EXT];
const ALLOWED_EXT_KEYS: [&str; 2] = [EXT_NS_TENDER_SAGA, EXT_NS_STEP_UP];
const ALLOWED_TAKEOVER_KEYS: [&str; 9] = [
    KEY_SAGA_ID,
    KEY_LOCATION_ID,
    KEY_FROM_ACTOR_ID,
    KEY_BILL_SNAPSHOT_DIGEST,
    KEY_NET_PAYABLE_MINOR,
    KEY_CAPTURED_TOTAL_MINOR,
    KEY_CAPTURED_EXTERNAL_LEGS_COUNT,
    KEY_OUTCOME,
    KEY_NOTE,
];

/// Supervisor takeover disposition recorded in `tender_saga_takeover`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TenderSagaTakeoverOutcome {
    ClaimedForCompletion,
    ClaimedForCompensation,
}

impl TenderSagaTakeoverOutcome {
    pub const ALLOWED: [&'static str; 2] = [
        OUTCOME_CLAIMED_FOR_COMPLETION,
        OUTCOME_CLAIMED_FOR_COMPENSATION,
    ];

    pub const fn as_code(self) -> &'static str {
        match self {
            Self::ClaimedForCompletion => OUTCOME_CLAIMED_FOR_COMPLETION,
            Self::ClaimedForCompensation => OUTCOME_CLAIMED_FOR_COMPENSATION,
        }
    }

    pub fn parse_code(raw: &str) -> Result<Self, DomainError> {
        match raw {
            OUTCOME_CLAIMED_FOR_COMPLETION => Ok(Self::ClaimedForCompletion),
            OUTCOME_CLAIMED_FOR_COMPENSATION => Ok(Self::ClaimedForCompensation),
            _ => Err(DomainError::InvalidPosPayload),
        }
    }
}

/// One frozen bill line hashed inside `bill_snapshot_digest` (E-258).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BillSnapshotLineInput {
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

/// Canonical frozen bill snapshot hashed into `bill_snapshot_digest` (RFC 12B-4 §2.4, E-258).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BillSnapshotInput {
    pub location_id: [u8; UUID_LEN],
    pub price_book_code: PriceBookCode,
    pub customer_id: Option<[u8; UUID_LEN]>,
    pub order_label: String,
    pub tax_mode: TaxMode,
    pub service_charge_bps: u64,
    pub service_charge_minor: u64,
    pub tax_bps: u64,
    pub tax_minor: u64,
    pub manual_discount_minor: u64,
    pub rounding_direction: RoundingDirection,
    pub rounding_minor: u64,
    pub container_sales_minor: u64,
    pub container_deposit_minor: u64,
    pub net_payable_minor: u64,
    pub lines: Vec<BillSnapshotLineInput>,
    pub containers: Vec<ContainerRow>,
}

/// Domain payload of `tender_saga_takeover` (`JournalPolicy::Forbidden`, `StepUpPolicy::Required`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenderSagaTakeoverSpec {
    pub actor_id: ActorId,
    pub saga_id: [u8; UUID_LEN],
    pub location_id: LocationId,
    pub from_actor_id: ActorId,
    pub bill_snapshot_digest: [u8; HASH_LEN],
    pub net_payable_minor: u64,
    pub captured_total_minor: u64,
    pub captured_external_legs_count: u64,
    pub outcome: TenderSagaTakeoverOutcome,
    pub note: String,
    pub step_up: StepUpEvidence,
}

fn invalid() -> DomainError {
    DomainError::InvalidPosPayload
}

const fn price_book_code_str(code: PriceBookCode) -> &'static str {
    match code {
        PriceBookCode::WalkIn => "WALK_IN",
        PriceBookCode::Gofood => "GOFOOD",
        PriceBookCode::Grabfood => "GRABFOOD",
        PriceBookCode::Reseller => "RESELLER",
    }
}

const fn tax_mode_str(mode: TaxMode) -> &'static str {
    match mode {
        TaxMode::None => "NONE",
        TaxMode::Exclusive => "EXCLUSIVE",
        TaxMode::Inclusive => "INCLUSIVE",
    }
}

const fn rounding_direction_str(dir: RoundingDirection) -> &'static str {
    match dir {
        RoundingDirection::None => "NONE",
        RoundingDirection::Gain => "GAIN",
        RoundingDirection::Loss => "LOSS",
    }
}

fn validate_bill_snapshot_line(line: &BillSnapshotLineInput) -> Result<(), DomainError> {
    validate_non_nil_id(line.item_id.as_bytes())?;
    validate_text(&line.uom_code, MAX_UOM_CODE_BYTES)?;
    validate_qty_scaled(line.qty_scaled)?;
    validate_qty_scaled(line.base_qty_scaled)?;
    validate_u63(line.unit_price_minor)?;
    validate_u63(line.line_subtotal_minor)?;
    validate_u63(line.line_discount_minor)?;
    validate_u63(line.line_net_minor)?;
    if line.line_discount_minor > line.line_subtotal_minor
        || line.line_subtotal_minor - line.line_discount_minor != line.line_net_minor
    {
        return Err(invalid());
    }
    if line.serial_numbers.len() > MAX_SERIALS_PER_LINE {
        return Err(invalid());
    }
    for serial in &line.serial_numbers {
        validate_text(serial, MAX_SERIAL_BYTES)?;
    }
    Ok(())
}

/// Computes `BLAKE3("ATAGO_BILL_SNAPSHOT_V1:" || canonical_cbor(snapshot))` (E-258).
pub fn compute_bill_snapshot_digest(
    input: &BillSnapshotInput,
) -> Result<[u8; HASH_LEN], DomainError> {
    validate_non_nil_id(&input.location_id)?;
    if let Some(ref cid) = input.customer_id {
        validate_non_nil_id(cid)?;
    }
    validate_order_label(&input.order_label)?;
    validate_line_count(input.lines.len())?;
    if input.containers.len() > MAX_SALE_LINES {
        return Err(invalid());
    }
    if input.service_charge_bps > MAX_RATE_BPS || input.tax_bps > MAX_RATE_BPS {
        return Err(invalid());
    }
    validate_u63(input.service_charge_minor)?;
    validate_u63(input.tax_minor)?;
    validate_u63(input.manual_discount_minor)?;
    validate_u63(input.rounding_minor)?;
    validate_u63(input.container_sales_minor)?;
    validate_u63(input.container_deposit_minor)?;
    validate_positive_minor(input.net_payable_minor)?;

    let mut line_maps = Vec::with_capacity(input.lines.len());
    for line in &input.lines {
        validate_bill_snapshot_line(line)?;
        let serials: Vec<&str> = line.serial_numbers.iter().map(String::as_str).collect();
        line_maps.push(vec![
            ("base_qty_scaled", CborValue::Uint(line.base_qty_scaled)),
            ("item_id", CborValue::Bytes(line.item_id.as_bytes())),
            (
                "line_discount_minor",
                CborValue::Uint(line.line_discount_minor),
            ),
            ("line_net_minor", CborValue::Uint(line.line_net_minor)),
            (
                "line_subtotal_minor",
                CborValue::Uint(line.line_subtotal_minor),
            ),
            ("qty_scaled", CborValue::Uint(line.qty_scaled)),
            ("serial_numbers", CborValue::TextList(serials)),
            ("unit_price_minor", CborValue::Uint(line.unit_price_minor)),
            ("uom_code", CborValue::Text(&line.uom_code)),
        ]);
    }

    let mut container_maps = Vec::with_capacity(input.containers.len());
    for row in &input.containers {
        validate_non_nil_id(row.container_item_id.as_bytes())?;
        container_maps.push(vec![
            (
                "bought_or_deposit_qty_scaled",
                CborValue::Uint(row.bought_or_deposit_qty_scaled),
            ),
            (
                "container_item_id",
                CborValue::Bytes(row.container_item_id.as_bytes()),
            ),
            (
                "empty_returned_qty_scaled",
                CborValue::Uint(row.empty_returned_qty_scaled),
            ),
            ("loan_qty_scaled", CborValue::Uint(row.loan_qty_scaled)),
            (
                "sold_full_qty_scaled",
                CborValue::Uint(row.sold_full_qty_scaled),
            ),
        ]);
    }

    let mut fields = vec![
        (
            "container_deposit_minor",
            CborValue::Uint(input.container_deposit_minor),
        ),
        (
            "container_sales_minor",
            CborValue::Uint(input.container_sales_minor),
        ),
        ("containers", CborValue::MapList(container_maps)),
        ("lines", CborValue::MapList(line_maps)),
        (KEY_LOCATION_ID, CborValue::Bytes(&input.location_id)),
        (
            "manual_discount_minor",
            CborValue::Uint(input.manual_discount_minor),
        ),
        (
            KEY_NET_PAYABLE_MINOR,
            CborValue::Uint(input.net_payable_minor),
        ),
        ("order_label", CborValue::Text(&input.order_label)),
        (
            "price_book_code",
            CborValue::Text(price_book_code_str(input.price_book_code)),
        ),
        (
            "rounding_direction",
            CborValue::Text(rounding_direction_str(input.rounding_direction)),
        ),
        ("rounding_minor", CborValue::Uint(input.rounding_minor)),
        (KEY_SCHEMA, CborValue::Uint(BILL_SNAPSHOT_SCHEMA_V1)),
        (
            "service_charge_bps",
            CborValue::Uint(input.service_charge_bps),
        ),
        (
            "service_charge_minor",
            CborValue::Uint(input.service_charge_minor),
        ),
        ("tax_bps", CborValue::Uint(input.tax_bps)),
        ("tax_minor", CborValue::Uint(input.tax_minor)),
        ("tax_mode", CborValue::Text(tax_mode_str(input.tax_mode))),
    ];
    if let Some(ref cid) = input.customer_id {
        fields.push(("customer_id", CborValue::Bytes(cid)));
    }
    let canonical = encode(&CborValue::Map(fields))?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(BILL_SNAPSHOT_DIGEST_PREFIX);
    hasher.update(&canonical);
    Ok(*hasher.finalize().as_bytes())
}

/// Validates domain and step-up invariants of `tender_saga_takeover` (E-232, E-258, RFC §6.1).
pub fn validate_tender_saga_takeover(spec: &TenderSagaTakeoverSpec) -> Result<(), DomainError> {
    validate_non_nil_id(spec.actor_id.as_bytes())?;
    validate_non_nil_id(&spec.saga_id)?;
    validate_non_nil_id(spec.location_id.as_bytes())?;
    validate_non_nil_id(spec.from_actor_id.as_bytes())?;
    if spec.from_actor_id == spec.actor_id {
        return Err(invalid());
    }
    if spec.bill_snapshot_digest == [0u8; HASH_LEN] {
        return Err(invalid());
    }
    validate_positive_minor(spec.net_payable_minor)?;
    validate_positive_minor(spec.captured_total_minor)?;
    if spec.captured_total_minor > spec.net_payable_minor {
        return Err(invalid());
    }
    let max_legs = u64::try_from(MAX_PAYMENT_LEGS).map_err(|_| invalid())?;
    if spec.captured_external_legs_count == 0 || spec.captured_external_legs_count > max_legs {
        return Err(invalid());
    }
    validate_optional_note(&spec.note)?;
    if spec.step_up.reason_code != StepUpReasonCode::TenderSagaTakeover
        || spec.step_up.threshold_value != 0
        || spec.step_up.observed_value != spec.captured_total_minor
    {
        return Err(invalid());
    }
    Ok(())
}

/// Registers `tender_saga_takeover` (`schema = 1`, `StepUpPolicy::Required`, `OfflinePos`,
/// `JournalPolicy::Forbidden`) in `registry`.
pub fn register_tender_saga_takeover_type(registry: &mut TypeRegistry) -> Result<(), DomainError> {
    registry.register_with_all_policies(
        EVENT_TYPE_TENDER_SAGA_TAKEOVER,
        &[TENDER_SAGA_TAKEOVER_SCHEMA_VERSION],
        StepUpPolicy::Required,
        TimePolicy::OfflinePos,
        JournalPolicy::Forbidden,
    )
}

/// Encodes the inner CBOR `body` of `tender_saga_takeover` after validating `spec`.
pub fn encode_tender_saga_takeover_body(
    spec: &TenderSagaTakeoverSpec,
) -> Result<Vec<u8>, DomainError> {
    validate_tender_saga_takeover(spec)?;
    let mut saga_fields = vec![
        (KEY_SAGA_ID, CborValue::Bytes(&spec.saga_id)),
        (
            KEY_LOCATION_ID,
            CborValue::Bytes(spec.location_id.as_bytes()),
        ),
        (
            KEY_FROM_ACTOR_ID,
            CborValue::Bytes(spec.from_actor_id.as_bytes()),
        ),
        (
            KEY_BILL_SNAPSHOT_DIGEST,
            CborValue::Bytes(&spec.bill_snapshot_digest),
        ),
        (
            KEY_NET_PAYABLE_MINOR,
            CborValue::Uint(spec.net_payable_minor),
        ),
        (
            KEY_CAPTURED_TOTAL_MINOR,
            CborValue::Uint(spec.captured_total_minor),
        ),
        (
            KEY_CAPTURED_EXTERNAL_LEGS_COUNT,
            CborValue::Uint(spec.captured_external_legs_count),
        ),
        (KEY_OUTCOME, CborValue::Text(spec.outcome.as_code())),
    ];
    if !spec.note.is_empty() {
        saga_fields.push((KEY_NOTE, CborValue::Text(&spec.note)));
    }
    let ext = CborValue::Map(vec![
        (EXT_NS_TENDER_SAGA, CborValue::Map(saga_fields)),
        (EXT_NS_STEP_UP, to_step_up_cbor(&spec.step_up)?),
    ]);
    let body = CborValue::Map(vec![
        (KEY_ACTOR_ID, CborValue::Bytes(spec.actor_id.as_bytes())),
        (KEY_EXT, ext),
    ]);
    encode(&body)
}

/// Encodes a complete deterministic CBOR payload for `tender_saga_takeover`.
pub fn encode_tender_saga_takeover(spec: &TenderSagaTakeoverSpec) -> Result<Vec<u8>, DomainError> {
    let body_cbor = encode_tender_saga_takeover_body(spec)?;
    encode_validated_payload(
        TENDER_SAGA_TAKEOVER_SCHEMA_VERSION,
        EVENT_TYPE_TENDER_SAGA_TAKEOVER,
        &body_cbor,
        &spec.actor_id,
    )
}

fn read_bytes32(map: MapView<'_, '_>, key: &str) -> Result<[u8; HASH_LEN], DomainError> {
    match lookup(map, key) {
        Some(CborValue::Bytes(raw)) => <[u8; HASH_LEN]>::try_from(*raw).map_err(|_| invalid()),
        _ => Err(invalid()),
    }
}

fn nested_map<'v, 'a>(map: MapView<'v, 'a>, key: &str) -> Result<MapView<'v, 'a>, DomainError> {
    match lookup(map, key) {
        Some(CborValue::Map(entries)) => Ok(entries.as_slice()),
        _ => Err(invalid()),
    }
}

/// Decodes and validates a deterministic CBOR `tender_saga_takeover` payload.
pub fn parse_tender_saga_takeover(
    payload_bytes: &[u8],
) -> Result<TenderSagaTakeoverSpec, DomainError> {
    let root = decode_deterministic(payload_bytes)?;
    let root_map = as_map(&root).map_err(|_| DomainError::MalformedCbor)?;
    if root_map.len() != REQUIRED_ROOT_KEYS.len() {
        return Err(DomainError::MalformedCbor);
    }
    match lookup(root_map, KEY_SCHEMA) {
        Some(CborValue::Uint(v)) if *v == TENDER_SAGA_TAKEOVER_SCHEMA_VERSION => {}
        _ => return Err(invalid()),
    }
    match lookup(root_map, KEY_TYPE) {
        Some(CborValue::Text(t)) if *t == EVENT_TYPE_TENDER_SAGA_TAKEOVER => {}
        _ => return Err(invalid()),
    }
    let body = nested_map(root_map, KEY_BODY)?;
    require_closed_keys(body, &ALLOWED_BODY_KEYS)?;
    let actor_id = ActorId::from_bytes(read_bytes16(body, KEY_ACTOR_ID)?);
    let ext = nested_map(body, KEY_EXT)?;
    require_closed_keys(ext, &ALLOWED_EXT_KEYS)?;
    let saga_map = nested_map(ext, EXT_NS_TENDER_SAGA)?;
    require_closed_keys(saga_map, &ALLOWED_TAKEOVER_KEYS)?;

    let outcome_raw = read_choice(saga_map, KEY_OUTCOME, &TenderSagaTakeoverOutcome::ALLOWED)?;
    let spec = TenderSagaTakeoverSpec {
        actor_id,
        saga_id: read_bytes16(saga_map, KEY_SAGA_ID)?,
        location_id: LocationId::from_bytes(read_bytes16(saga_map, KEY_LOCATION_ID)?),
        from_actor_id: ActorId::from_bytes(read_bytes16(saga_map, KEY_FROM_ACTOR_ID)?),
        bill_snapshot_digest: read_bytes32(saga_map, KEY_BILL_SNAPSHOT_DIGEST)?,
        net_payable_minor: read_u63(saga_map, KEY_NET_PAYABLE_MINOR)?,
        captured_total_minor: read_u63(saga_map, KEY_CAPTURED_TOTAL_MINOR)?,
        captured_external_legs_count: read_u63(saga_map, KEY_CAPTURED_EXTERNAL_LEGS_COUNT)?,
        outcome: TenderSagaTakeoverOutcome::parse_code(outcome_raw)?,
        note: read_opt_text_or_empty(saga_map, KEY_NOTE, MAX_NOTE_BYTES)?.to_owned(),
        step_up: parse_required_step_up_with_reason(ext, StepUpReasonCode::TenderSagaTakeover)?,
    };
    validate_tender_saga_takeover(&spec)?;
    Ok(spec)
}
