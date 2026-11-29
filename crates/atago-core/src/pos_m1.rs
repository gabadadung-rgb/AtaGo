//! POS M-1 event contract: `"sale"` and `"sale_reversal"` (ADR-0121).
//!
//! Pure deterministic CBOR payload builders, parsers, and journal-reversal validators.
//! Uses exact integer arithmetic (`QTY_SCALE = 10_000` for `NUMERIC(18,4)`) with zero floats
//! and does not alter `admit()` or checks `#1`..`#15`.

use std::collections::BTreeSet;

use crate::cbor::{decode_deterministic, encode, CborValue};
use crate::constants::{
    DIRECTION_CREDIT, DIRECTION_DEBIT, KEY_ACCOUNT_CODE, KEY_ACTOR_ID, KEY_AMOUNT_MINOR, KEY_BODY,
    KEY_DIRECTION, KEY_ENTRIES, KEY_ENTRY_ID, KEY_REVERSAL_OF, KEY_SCHEMA, KEY_TYPE,
    MAX_AMOUNT_MINOR, UUID_LEN,
};
use crate::error::DomainError;
use crate::ids::{ActorId, EventId, ItemId};
use crate::journal_rows::{extract_journal_rows, JournalRow, JournalSide};
use crate::payload::encode_validated_payload;
use crate::payload_shape::{as_map, lookup};
use crate::type_registry::{JournalPolicy, StepUpPolicy, TimePolicy, TypeRegistry};

/// Canonical event type name for POS M-1 sales (ADR-0121).
pub const EVENT_TYPE_SALE: &str = "sale";
/// Canonical event type name for POS M-1 sale reversals (ADR-0121).
pub const EVENT_TYPE_SALE_REVERSAL: &str = "sale_reversal";
/// Supported payload schema version for POS M-1 events.
pub const POS_M1_SCHEMA_VERSION: u64 = 1;

/// Fixed quantity scale factor ($10^4$) mapping `qty_scaled` to SQL `NUMERIC(18,4)`.
pub const QTY_SCALE: u64 = 10_000;

/// Minimal M-1 cash asset account code.
pub const ACCOUNT_CASH: &str = "CASH";
/// Minimal M-1 sales revenue account code.
pub const ACCOUNT_SALES: &str = "SALES";

/// CBOR body key holding the sold line items in `"sale"`.
pub const KEY_ITEMS: &str = "items";
/// CBOR body key holding total minor currency amount in `"sale"`.
pub const KEY_TOTAL_MINOR: &str = "total_minor";
/// CBOR item map key holding the 16-byte `ItemId`.
pub const KEY_ITEM_ID: &str = "item_id";
/// CBOR item map key holding the scaled positive quantity (`10_000` = `1.0000`).
pub const KEY_QTY_SCALED: &str = "qty_scaled";
/// CBOR item map key holding unit price in minor currency units.
pub const KEY_UNIT_PRICE_MINOR: &str = "unit_price_minor";
/// CBOR item map key holding line subtotal in minor currency units.
pub const KEY_SUBTOTAL_MINOR: &str = "subtotal_minor";

const SALE_BODY_KEY_COUNT: usize = 4;
const SALE_ITEM_KEY_COUNT: usize = 4;
const SALE_REVERSAL_BODY_KEY_COUNT: usize = 3;
const SALE_JOURNAL_ROW_COUNT: usize = 2;

/// Registers `"sale"` and `"sale_reversal"` into a [`TypeRegistry`] with ADR-0121 policies.
pub fn register_pos_m1_types(registry: &mut TypeRegistry) -> Result<(), DomainError> {
    registry.register_with_all_policies(
        EVENT_TYPE_SALE,
        &[POS_M1_SCHEMA_VERSION],
        StepUpPolicy::NotRequired,
        TimePolicy::OfflinePos,
        JournalPolicy::Required,
    )?;
    registry.register_with_all_policies(
        EVENT_TYPE_SALE_REVERSAL,
        &[POS_M1_SCHEMA_VERSION],
        StepUpPolicy::Required,
        TimePolicy::OfflinePos,
        JournalPolicy::Required,
    )
}

/// One sold item line inside `"sale"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SaleItemLine {
    pub item_id: ItemId,
    pub qty_scaled: u64,
    pub unit_price_minor: u64,
    pub subtotal_minor: u64,
}

impl SaleItemLine {
    /// Builds a validated item line by computing `(qty_scaled * unit_price_minor) / 10_000`
    /// using exact integer division with zero remainder.
    pub fn from_qty_and_price(
        item_id: ItemId,
        qty_scaled: u64,
        unit_price_minor: u64,
    ) -> Result<Self, DomainError> {
        let subtotal_minor = compute_exact_subtotal(qty_scaled, unit_price_minor)?;
        Ok(Self {
            item_id,
            qty_scaled,
            unit_price_minor,
            subtotal_minor,
        })
    }
}

/// Unique journal entry IDs for a minimal M-1 `"sale"` event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SaleJournalIds {
    pub debit_cash_entry_id: [u8; UUID_LEN],
    pub credit_sales_entry_id: [u8; UUID_LEN],
}

/// Input specification for building a deterministic `"sale"` payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SaleSpec {
    pub actor_id: ActorId,
    pub items: Vec<SaleItemLine>,
    pub journal_ids: SaleJournalIds,
}

/// Decoded and validated `"sale"` event payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedSale {
    pub actor_id: ActorId,
    pub items: Vec<SaleItemLine>,
    pub total_minor: u64,
    pub entries: Vec<JournalRow>,
}

/// Input specification for building a `"sale_reversal"` payload from a parent `"sale"`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SaleReversalSpec<'a> {
    pub actor_id: ActorId,
    pub parent_event_id: EventId,
    pub parent_sale_payload: &'a [u8],
    pub replacement_entry_ids: Vec<[u8; UUID_LEN]>,
}

/// Decoded and validated `"sale_reversal"` event payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedSaleReversal {
    pub actor_id: ActorId,
    pub reversal_of: EventId,
    pub entries: Vec<JournalRow>,
}

fn compute_exact_subtotal(qty_scaled: u64, unit_price_minor: u64) -> Result<u64, DomainError> {
    if qty_scaled == 0 || unit_price_minor > MAX_AMOUNT_MINOR {
        return Err(DomainError::InvalidPosPayload);
    }
    let scale = u128::from(QTY_SCALE);
    let product = u128::from(qty_scaled)
        .checked_mul(u128::from(unit_price_minor))
        .ok_or(DomainError::InvalidPosPayload)?;
    if product % scale != 0 {
        return Err(DomainError::InvalidPosPayload);
    }
    let subtotal = u64::try_from(product / scale).map_err(|_| DomainError::InvalidPosPayload)?;
    if subtotal > MAX_AMOUNT_MINOR {
        return Err(DomainError::InvalidPosPayload);
    }
    Ok(subtotal)
}

fn validate_sale_items_and_total(items: &[SaleItemLine]) -> Result<u64, DomainError> {
    if items.is_empty() {
        return Err(DomainError::InvalidPosPayload);
    }
    let mut total: u64 = 0;
    for line in items {
        let expected = compute_exact_subtotal(line.qty_scaled, line.unit_price_minor)?;
        if line.subtotal_minor != expected {
            return Err(DomainError::InvalidPosPayload);
        }
        total = total
            .checked_add(line.subtotal_minor)
            .ok_or(DomainError::InvalidPosPayload)?;
    }
    if total == 0 || total > MAX_AMOUNT_MINOR {
        return Err(DomainError::InvalidPosPayload);
    }
    Ok(total)
}

fn build_journal_entry_map<'a>(
    entry_id: &'a [u8; UUID_LEN],
    account_code: &'a str,
    direction: &'a str,
    amount_minor: u64,
) -> Vec<(&'a str, CborValue<'a>)> {
    vec![
        (KEY_ENTRY_ID, CborValue::Bytes(entry_id)),
        (KEY_ACCOUNT_CODE, CborValue::Text(account_code)),
        (KEY_DIRECTION, CborValue::Text(direction)),
        (KEY_AMOUNT_MINOR, CborValue::Uint(amount_minor)),
    ]
}

fn build_sale_item_map<'a>(line: &'a SaleItemLine) -> Vec<(&'a str, CborValue<'a>)> {
    vec![
        (KEY_ITEM_ID, CborValue::Bytes(line.item_id.as_bytes())),
        (KEY_QTY_SCALED, CborValue::Uint(line.qty_scaled)),
        (KEY_UNIT_PRICE_MINOR, CborValue::Uint(line.unit_price_minor)),
        (KEY_SUBTOTAL_MINOR, CborValue::Uint(line.subtotal_minor)),
    ]
}

/// Encodes a validated deterministic CBOR `body` map for `"sale"`.
pub fn encode_sale_body(spec: &SaleSpec) -> Result<Vec<u8>, DomainError> {
    let total_minor = validate_sale_items_and_total(&spec.items)?;
    if spec.journal_ids.debit_cash_entry_id == spec.journal_ids.credit_sales_entry_id {
        return Err(DomainError::InvalidPosPayload);
    }
    let item_maps: Vec<Vec<(&str, CborValue<'_>)>> =
        spec.items.iter().map(build_sale_item_map).collect();
    let entry_maps = vec![
        build_journal_entry_map(
            &spec.journal_ids.debit_cash_entry_id,
            ACCOUNT_CASH,
            DIRECTION_DEBIT,
            total_minor,
        ),
        build_journal_entry_map(
            &spec.journal_ids.credit_sales_entry_id,
            ACCOUNT_SALES,
            DIRECTION_CREDIT,
            total_minor,
        ),
    ];
    let body = CborValue::Map(vec![
        (KEY_ACTOR_ID, CborValue::Bytes(spec.actor_id.as_bytes())),
        (KEY_ITEMS, CborValue::MapList(item_maps)),
        (KEY_TOTAL_MINOR, CborValue::Uint(total_minor)),
        (KEY_ENTRIES, CborValue::MapList(entry_maps)),
    ]);
    let bytes = encode(&body)?;
    let _ = decode_deterministic(&bytes)?;
    Ok(bytes)
}

/// Encodes a complete deterministic CBOR root payload `{schema: 1, type: "sale", body}` (SAD 4.1).
pub fn encode_sale_payload(spec: &SaleSpec) -> Result<Vec<u8>, DomainError> {
    let body_cbor = encode_sale_body(spec)?;
    encode_validated_payload(
        POS_M1_SCHEMA_VERSION,
        EVENT_TYPE_SALE,
        &body_cbor,
        &spec.actor_id,
    )
}

fn require_u64(entries: &[(&str, CborValue<'_>)], key: &str) -> Result<u64, DomainError> {
    match lookup(entries, key) {
        Some(CborValue::Uint(v)) => Ok(*v),
        _ => Err(DomainError::InvalidPosPayload),
    }
}

fn require_uuid_bytes<'a>(
    entries: &'a [(&'a str, CborValue<'a>)],
    key: &str,
) -> Result<&'a [u8], DomainError> {
    match lookup(entries, key) {
        Some(CborValue::Bytes(raw)) if raw.len() == UUID_LEN => Ok(raw),
        _ => Err(DomainError::InvalidPosPayload),
    }
}

fn decode_sale_item_row(row: &[(&str, CborValue<'_>)]) -> Result<SaleItemLine, DomainError> {
    if row.len() != SALE_ITEM_KEY_COUNT {
        return Err(DomainError::InvalidPosPayload);
    }
    let item_raw = require_uuid_bytes(row, KEY_ITEM_ID)?;
    let item_id = ItemId::try_from_slice(item_raw).map_err(|_| DomainError::InvalidPosPayload)?;
    let qty_scaled = require_u64(row, KEY_QTY_SCALED)?;
    let unit_price_minor = require_u64(row, KEY_UNIT_PRICE_MINOR)?;
    let subtotal_minor = require_u64(row, KEY_SUBTOTAL_MINOR)?;
    let expected_subtotal = compute_exact_subtotal(qty_scaled, unit_price_minor)?;
    if subtotal_minor != expected_subtotal {
        return Err(DomainError::InvalidPosPayload);
    }
    Ok(SaleItemLine {
        item_id,
        qty_scaled,
        unit_price_minor,
        subtotal_minor,
    })
}

fn validate_minimal_sale_journal(
    entries: &[JournalRow],
    total_minor: u64,
) -> Result<(), DomainError> {
    if entries.len() != SALE_JOURNAL_ROW_COUNT {
        return Err(DomainError::InvalidPosPayload);
    }
    let expected_amount = i64::try_from(total_minor).map_err(|_| DomainError::InvalidPosPayload)?;
    let mut has_debit_cash = false;
    let mut has_credit_sales = false;
    for row in entries {
        if row.amount_minor != expected_amount {
            return Err(DomainError::InvalidPosPayload);
        }
        match (row.account_code.as_str(), row.side) {
            (ACCOUNT_CASH, JournalSide::Debit) => has_debit_cash = true,
            (ACCOUNT_SALES, JournalSide::Credit) => has_credit_sales = true,
            _ => return Err(DomainError::InvalidPosPayload),
        }
    }
    if has_debit_cash && has_credit_sales {
        Ok(())
    } else {
        Err(DomainError::InvalidPosPayload)
    }
}

/// Decodes and validates deterministic CBOR payload bytes as a POS M-1 `"sale"` event.
pub fn parse_sale_payload(payload_bytes: &[u8]) -> Result<DecodedSale, DomainError> {
    let root = decode_deterministic(payload_bytes)?;
    let root_map = as_map(&root).map_err(|_| DomainError::MalformedCbor)?;
    if root_map.len() != 3 {
        return Err(DomainError::MalformedCbor);
    }
    match lookup(root_map, KEY_SCHEMA) {
        Some(CborValue::Uint(v)) if *v == POS_M1_SCHEMA_VERSION => {}
        _ => return Err(DomainError::InvalidPosPayload),
    }
    match lookup(root_map, KEY_TYPE) {
        Some(CborValue::Text(t)) if *t == EVENT_TYPE_SALE => {}
        _ => return Err(DomainError::InvalidPosPayload),
    }
    let body_val = lookup(root_map, KEY_BODY).ok_or(DomainError::MalformedCbor)?;
    let body = as_map(body_val).map_err(|_| DomainError::MalformedCbor)?;
    if body.len() != SALE_BODY_KEY_COUNT {
        return Err(DomainError::InvalidPosPayload);
    }
    let actor_raw = require_uuid_bytes(body, KEY_ACTOR_ID)?;
    let actor_id =
        ActorId::try_from_slice(actor_raw).map_err(|_| DomainError::InvalidPosPayload)?;
    let total_minor = require_u64(body, KEY_TOTAL_MINOR)?;
    let raw_items = match lookup(body, KEY_ITEMS) {
        Some(CborValue::MapList(rows)) if !rows.is_empty() => rows,
        _ => return Err(DomainError::InvalidPosPayload),
    };
    let mut items = Vec::with_capacity(raw_items.len());
    for row in raw_items {
        items.push(decode_sale_item_row(row.as_slice())?);
    }
    let computed_total = validate_sale_items_and_total(&items)?;
    if computed_total != total_minor {
        return Err(DomainError::InvalidPosPayload);
    }
    let entries = extract_journal_rows(&root).map_err(|_| DomainError::InvalidPosPayload)?;
    validate_minimal_sale_journal(&entries, total_minor)?;
    Ok(DecodedSale {
        actor_id,
        items,
        total_minor,
        entries,
    })
}

fn flip_side(side: JournalSide) -> (&'static str, JournalSide) {
    match side {
        JournalSide::Debit => (DIRECTION_CREDIT, JournalSide::Credit),
        JournalSide::Credit => (DIRECTION_DEBIT, JournalSide::Debit),
    }
}

fn ensure_unique_replacement_ids(ids: &[[u8; UUID_LEN]]) -> Result<(), DomainError> {
    let mut seen = BTreeSet::new();
    for id in ids {
        if !seen.insert(*id) {
            return Err(DomainError::InvalidPosPayload);
        }
    }
    Ok(())
}

/// Encodes a validated deterministic CBOR `body` map for `"sale_reversal"` by inverting
/// the parent `"sale"` journal entries and forbidding any independent item/quantity keys.
pub fn encode_sale_reversal_body(spec: &SaleReversalSpec<'_>) -> Result<Vec<u8>, DomainError> {
    let parent = parse_sale_payload(spec.parent_sale_payload)?;
    if spec.replacement_entry_ids.len() != parent.entries.len() {
        return Err(DomainError::InvalidPosPayload);
    }
    ensure_unique_replacement_ids(&spec.replacement_entry_ids)?;

    let mut entry_maps = Vec::with_capacity(parent.entries.len());
    for (parent_row, new_id) in parent.entries.iter().zip(spec.replacement_entry_ids.iter()) {
        let (flipped_label, _) = flip_side(parent_row.side);
        let amount =
            u64::try_from(parent_row.amount_minor).map_err(|_| DomainError::InvalidPosPayload)?;
        entry_maps.push(build_journal_entry_map(
            new_id,
            parent_row.account_code.as_str(),
            flipped_label,
            amount,
        ));
    }

    let body = CborValue::Map(vec![
        (KEY_ACTOR_ID, CborValue::Bytes(spec.actor_id.as_bytes())),
        (
            KEY_REVERSAL_OF,
            CborValue::Bytes(spec.parent_event_id.as_bytes()),
        ),
        (KEY_ENTRIES, CborValue::MapList(entry_maps)),
    ]);
    let bytes = encode(&body)?;
    let _ = decode_deterministic(&bytes)?;
    Ok(bytes)
}

/// Encodes a complete deterministic CBOR root payload `{schema: 1, type: "sale_reversal", body}`.
pub fn encode_sale_reversal_payload(spec: &SaleReversalSpec<'_>) -> Result<Vec<u8>, DomainError> {
    let body_cbor = encode_sale_reversal_body(spec)?;
    encode_validated_payload(
        POS_M1_SCHEMA_VERSION,
        EVENT_TYPE_SALE_REVERSAL,
        &body_cbor,
        &spec.actor_id,
    )
}

/// Decodes and validates deterministic CBOR payload bytes as a POS M-1 `"sale_reversal"` event.
/// Any independent quantity or item field is rejected because `body` must hold only
/// `{actor_id, reversal_of, entries}`.
pub fn parse_sale_reversal_payload(
    payload_bytes: &[u8],
) -> Result<DecodedSaleReversal, DomainError> {
    let root = decode_deterministic(payload_bytes)?;
    let root_map = as_map(&root).map_err(|_| DomainError::MalformedCbor)?;
    if root_map.len() != 3 {
        return Err(DomainError::MalformedCbor);
    }
    match lookup(root_map, KEY_SCHEMA) {
        Some(CborValue::Uint(v)) if *v == POS_M1_SCHEMA_VERSION => {}
        _ => return Err(DomainError::InvalidPosPayload),
    }
    match lookup(root_map, KEY_TYPE) {
        Some(CborValue::Text(t)) if *t == EVENT_TYPE_SALE_REVERSAL => {}
        _ => return Err(DomainError::InvalidPosPayload),
    }
    let body_val = lookup(root_map, KEY_BODY).ok_or(DomainError::MalformedCbor)?;
    let body = as_map(body_val).map_err(|_| DomainError::MalformedCbor)?;
    if body.len() != SALE_REVERSAL_BODY_KEY_COUNT {
        return Err(DomainError::InvalidPosPayload);
    }
    let actor_raw = require_uuid_bytes(body, KEY_ACTOR_ID)?;
    let actor_id =
        ActorId::try_from_slice(actor_raw).map_err(|_| DomainError::InvalidPosPayload)?;
    let rev_raw = require_uuid_bytes(body, KEY_REVERSAL_OF)?;
    let reversal_of =
        EventId::try_from_slice(rev_raw).map_err(|_| DomainError::InvalidPosPayload)?;
    let entries = extract_journal_rows(&root).map_err(|_| DomainError::InvalidPosPayload)?;
    if entries.is_empty() {
        return Err(DomainError::InvalidPosPayload);
    }
    Ok(DecodedSaleReversal {
        actor_id,
        reversal_of,
        entries,
    })
}

/// Verifies that a reversal event's journal entries match the exact flipped multiset
/// `(account_code, flipped_side, amount_minor)` of the parent sale's journal entries.
pub fn verify_reversal_journal_entries(
    parent_entries: &[JournalRow],
    reversal_entries: &[JournalRow],
) -> Result<(), DomainError> {
    if parent_entries.is_empty() || parent_entries.len() != reversal_entries.len() {
        return Err(DomainError::InvalidPosPayload);
    }
    let mut expected: Vec<(&str, JournalSide, i64)> = parent_entries
        .iter()
        .map(|row| {
            let (_, flipped) = flip_side(row.side);
            (row.account_code.as_str(), flipped, row.amount_minor)
        })
        .collect();
    let mut actual: Vec<(&str, JournalSide, i64)> = reversal_entries
        .iter()
        .map(|row| (row.account_code.as_str(), row.side, row.amount_minor))
        .collect();

    let side_rank = |s: JournalSide| match s {
        JournalSide::Debit => 0u8,
        JournalSide::Credit => 1u8,
    };
    expected.sort_by(|a, b| {
        a.0.cmp(b.0)
            .then_with(|| side_rank(a.1).cmp(&side_rank(b.1)))
            .then_with(|| a.2.cmp(&b.2))
    });
    actual.sort_by(|a, b| {
        a.0.cmp(b.0)
            .then_with(|| side_rank(a.1).cmp(&side_rank(b.1)))
            .then_with(|| a.2.cmp(&b.2))
    });
    if expected == actual {
        Ok(())
    } else {
        Err(DomainError::InvalidPosPayload)
    }
}

/// Verifies that `reversal` is a valid reversal of `parent` (matching journal inversion).
pub fn verify_reversal_matches_parent_sale(
    parent: &DecodedSale,
    reversal: &DecodedSaleReversal,
) -> Result<(), DomainError> {
    verify_reversal_journal_entries(&parent.entries, &reversal.entries)
}
