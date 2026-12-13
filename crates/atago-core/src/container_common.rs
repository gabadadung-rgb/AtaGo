//! Shared readers, writers, and helpers for `body.ext.container` events
//! (RFC 12B-0 v5, chapters 6, 9, and 10.7; Fase 12B-3, irisan 3H-alpha).

use std::collections::BTreeSet;

use crate::cbor::{encode, CborValue};
use crate::constants::{
    EXT_NS_CONTAINER, EXT_NS_STEP_UP, INVENTORY_SCHEMA_VERSION, KEY_ACCOUNT_CODE, KEY_ACTOR_ID,
    KEY_AMOUNT_MINOR, KEY_BODY, KEY_DIRECTION, KEY_ENTRIES, KEY_ENTRY_ID, KEY_EXT, KEY_SCHEMA,
    KEY_TYPE, MAX_AMOUNT_MINOR, REQUIRED_ROOT_KEYS, UUID_LEN,
};
use crate::error::DomainError;
use crate::ext_common::{read_bytes16, require_closed_keys, MapView};
use crate::ids::{ActorId, ItemId};
use crate::journal_rows::{extract_journal_rows, JournalRow};
use crate::payload::encode_validated_payload;
use crate::payload_shape::{as_map, lookup};
use crate::sale_container::{MAX_CONTAINER_ROWS, MIN_CONTAINER_ROWS};
use crate::sale_journal_match::{ACCOUNT_BANK_TRANSFER, ACCOUNT_CASH_DRAWER};
pub use crate::sale_journal_match::{ACCOUNT_CONTAINER_DEPOSIT, ACCOUNT_CONTAINER_SALES};
use crate::shift_cash_common::{validate_non_nil_id, MAX_NOTE_BYTES};

pub const MAX_CONTAINER_NOTE_BYTES: usize = MAX_NOTE_BYTES;
pub const MAX_SUPPLIER_REF_BYTES: usize = 64;

pub const KEY_LOCATION_ID: &str = "location_id";
pub const KEY_CUSTOMER_ID: &str = "customer_id";
pub const KEY_SUPPLIER_ID: &str = "supplier_id";
pub const KEY_SUPPLIER_REF: &str = "supplier_ref";
pub const KEY_METHOD_CODE: &str = "method_code";
pub const KEY_NOTE: &str = "note";
pub const KEY_CONTAINERS: &str = "containers";
pub const KEY_CONTAINER_ITEM_ID: &str = "container_item_id";
pub const KEY_EMPTY_RETURNED_QTY_SCALED: &str = "empty_returned_qty_scaled";

pub const METHOD_CASH: &str = "CASH";
pub const METHOD_BANK_TRANSFER: &str = "BANK_TRANSFER";

/// Payout method for `container_deposit_refund` (RFC 12B-0 v5 §10.7, ADR-0167 D4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DepositRefundMethod {
    Cash,
    BankTransfer,
}

impl DepositRefundMethod {
    pub const ALLOWED: [&'static str; 2] = [METHOD_CASH, METHOD_BANK_TRANSFER];

    pub const fn as_code(self) -> &'static str {
        match self {
            Self::Cash => METHOD_CASH,
            Self::BankTransfer => METHOD_BANK_TRANSFER,
        }
    }

    pub const fn credit_account_code(self) -> &'static str {
        match self {
            Self::Cash => ACCOUNT_CASH_DRAWER,
            Self::BankTransfer => ACCOUNT_BANK_TRANSFER,
        }
    }

    pub fn parse_code(raw: &str) -> Result<Self, DomainError> {
        match raw {
            METHOD_CASH => Ok(Self::Cash),
            METHOD_BANK_TRANSFER => Ok(Self::BankTransfer),
            _ => Err(DomainError::InvalidPosPayload),
        }
    }
}

/// Decoded envelope of a `body.ext.container` schema-1 event payload.
#[derive(Debug)]
pub struct ContainerExtView<'v, 'a> {
    pub actor_id: ActorId,
    pub ext: MapView<'v, 'a>,
    pub container: MapView<'v, 'a>,
    pub entries: Vec<JournalRow>,
}

fn invalid() -> DomainError {
    DomainError::InvalidPosPayload
}

/// Validates a strictly positive integer bounded by `i64::MAX`.
pub fn checked_positive_u63(value: u64) -> Result<(), DomainError> {
    if (1..=MAX_AMOUNT_MINOR).contains(&value) {
        Ok(())
    } else {
        Err(invalid())
    }
}

/// Sums an iterator of `u64` values with overflow protection and `i64::MAX` upper bound.
pub fn checked_sum_u63<I>(values: I) -> Result<u64, DomainError>
where
    I: IntoIterator<Item = u64>,
{
    let mut total: u64 = 0;
    for value in values {
        total = total.checked_add(value).ok_or_else(invalid)?;
        if total > MAX_AMOUNT_MINOR {
            return Err(invalid());
        }
    }
    Ok(total)
}

/// Validates `1..=MAX_CONTAINER_ROWS` non-nil, pairwise distinct `container_item_id` values.
pub fn validate_unique_non_nil_items(items: &[ItemId]) -> Result<(), DomainError> {
    if !(MIN_CONTAINER_ROWS..=MAX_CONTAINER_ROWS).contains(&items.len()) {
        return Err(invalid());
    }
    let mut seen: BTreeSet<[u8; UUID_LEN]> = BTreeSet::new();
    for item in items {
        let raw = *item.as_bytes();
        validate_non_nil_id(&raw)?;
        if !seen.insert(raw) {
            return Err(invalid());
        }
    }
    Ok(())
}

/// Validates that all journal rows carry non-nil, pairwise distinct `entry_id` values.
pub fn validate_distinct_entry_id_list(entries: &[JournalRow]) -> Result<(), DomainError> {
    let mut seen: BTreeSet<[u8; UUID_LEN]> = BTreeSet::new();
    for row in entries {
        validate_non_nil_id(&row.entry_id)?;
        if !seen.insert(row.entry_id) {
            return Err(invalid());
        }
    }
    Ok(())
}

fn check_root_header(root_map: MapView<'_, '_>, expected_type: &str) -> Result<(), DomainError> {
    if root_map.len() != REQUIRED_ROOT_KEYS.len() {
        return Err(DomainError::MalformedCbor);
    }
    match lookup(root_map, KEY_SCHEMA) {
        Some(CborValue::Uint(v)) if *v == INVENTORY_SCHEMA_VERSION => {}
        _ => return Err(invalid()),
    }
    match lookup(root_map, KEY_TYPE) {
        Some(CborValue::Text(t)) if *t == expected_type => Ok(()),
        _ => Err(invalid()),
    }
}

fn nested_map<'v, 'a>(map: MapView<'v, 'a>, key: &str) -> Result<MapView<'v, 'a>, DomainError> {
    match lookup(map, key) {
        Some(CborValue::Map(entries)) => Ok(entries.as_slice()),
        _ => Err(invalid()),
    }
}

/// Opens `{schema: 1, type, body{actor_id, [entries,] ext{container[, step_up]}}}`.
pub fn open_container_ext<'v, 'a>(
    root: &'v CborValue<'a>,
    expected_type: &str,
    allow_step_up: bool,
    has_entries: bool,
) -> Result<ContainerExtView<'v, 'a>, DomainError> {
    let root_map = as_map(root).map_err(|_| DomainError::MalformedCbor)?;
    check_root_header(root_map, expected_type)?;
    let body = nested_map(root_map, KEY_BODY)?;
    let allowed_body: &[&str] = if has_entries {
        &[KEY_ACTOR_ID, KEY_ENTRIES, KEY_EXT]
    } else {
        &[KEY_ACTOR_ID, KEY_EXT]
    };
    require_closed_keys(body, allowed_body)?;
    let actor_raw = read_bytes16(body, KEY_ACTOR_ID)?;
    validate_non_nil_id(&actor_raw)?;
    let ext = nested_map(body, KEY_EXT)?;
    let allowed_ext: &[&str] = if allow_step_up {
        &[EXT_NS_CONTAINER, EXT_NS_STEP_UP]
    } else {
        &[EXT_NS_CONTAINER]
    };
    require_closed_keys(ext, allowed_ext)?;
    let container = nested_map(ext, EXT_NS_CONTAINER)?;
    let entries = if has_entries {
        let rows = extract_journal_rows(root).map_err(|_| invalid())?;
        if rows.is_empty() {
            return Err(invalid());
        }
        rows
    } else {
        Vec::new()
    };
    Ok(ContainerExtView {
        actor_id: ActorId::from_bytes(actor_raw),
        ext,
        container,
        entries,
    })
}

fn encode_journal_row(row: &JournalRow) -> Result<Vec<(&'static str, CborValue<'_>)>, DomainError> {
    let amount = u64::try_from(row.amount_minor).map_err(|_| invalid())?;
    Ok(vec![
        (KEY_ACCOUNT_CODE, CborValue::Text(&row.account_code)),
        (KEY_AMOUNT_MINOR, CborValue::Uint(amount)),
        (KEY_DIRECTION, CborValue::Text(row.side.label())),
        (KEY_ENTRY_ID, CborValue::Bytes(&row.entry_id)),
    ])
}

/// Encodes a deterministic CBOR payload for a `body.ext.container` schema-1 event.
pub fn encode_container_payload(
    event_type: &str,
    actor_id: &ActorId,
    container: CborValue<'_>,
    step_up: Option<CborValue<'_>>,
    entries: Option<&[JournalRow]>,
) -> Result<Vec<u8>, DomainError> {
    validate_non_nil_id(actor_id.as_bytes())?;
    let mut ext = vec![(EXT_NS_CONTAINER, container)];
    if let Some(value) = step_up {
        ext.push((EXT_NS_STEP_UP, value));
    }
    let mut body = vec![
        (KEY_ACTOR_ID, CborValue::Bytes(actor_id.as_bytes())),
        (KEY_EXT, CborValue::Map(ext)),
    ];
    if let Some(rows) = entries {
        let encoded_rows = rows
            .iter()
            .map(encode_journal_row)
            .collect::<Result<Vec<_>, _>>()?;
        body.push((KEY_ENTRIES, CborValue::MapList(encoded_rows)));
    }
    let body_bytes = encode(&CborValue::Map(body))?;
    encode_validated_payload(INVENTORY_SCHEMA_VERSION, event_type, &body_bytes, actor_id)
}
