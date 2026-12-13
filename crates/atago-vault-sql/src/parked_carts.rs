//! Encrypted local `parked_carts` persistence bound to `(tenant_id, actor_id)` (`SAD §6.2 #5`, `D3`).
//!
//! Stores at most one automatic idle-lock recovery slot (`AUTO_IDLE`) and up to
//! [`MAX_MANUAL_PARKED_CARTS`] manual open-bill slots per `(tenant_id, actor_id)` using
//! canonical deterministic CBOR inside SQLCipher.

use std::collections::BTreeSet;

use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::constants::{MAX_AMOUNT_MINOR, UUID_LEN};
use atago_core::error::DomainError;
use atago_core::ids::{ActorId, ItemId};
use rusqlite::{params, OptionalExtension, TransactionBehavior};

use crate::{map_statement_error, LocalDb};

/// Fixed cart identifier reserved for the per-actor automatic idle-lock slot.
pub const AUTO_IDLE_CART_ID: [u8; UUID_LEN] = [0u8; UUID_LEN];

/// Maximum number of manual parked carts (`open bill`) per `(tenant_id, actor_id)`.
pub const MAX_MANUAL_PARKED_CARTS: usize = 16;

/// Maximum number of line items stored inside one parked cart.
pub const MAX_PARKED_CART_LINES: usize = 200;

/// Maximum UTF-8 byte length of a parked cart label (aligned with `E-219` `order_label`).
pub const MAX_PARKED_CART_LABEL_BYTES: usize = 64;

const PARKED_CART_SCHEMA_V1: u64 = 1;
const SLOT_KIND_AUTO_IDLE: &str = "AUTO_IDLE";
const SLOT_KIND_MANUAL: &str = "MANUAL";
const KEY_LINES: &str = "lines";
const KEY_SCHEMA: &str = "schema";
const KEY_ITEM_ID: &str = "item_id";
const KEY_QTY_SCALED: &str = "qty_scaled";

/// Distinguishes automatic idle-lock preservation from explicit cashier open-bill parking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParkedCartSlotKind {
    AutoIdle,
    Manual,
}

impl ParkedCartSlotKind {
    fn from_db_str(raw: &str) -> Result<Self, DomainError> {
        match raw {
            SLOT_KIND_AUTO_IDLE => Ok(Self::AutoIdle),
            SLOT_KIND_MANUAL => Ok(Self::Manual),
            _ => Err(DomainError::DatabaseCorrupt),
        }
    }
}

/// One persisted line item inside `parked_carts` (`QTY_SCALE = 10_000`, zero HPP).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParkedCartLine {
    pub item_id: ItemId,
    pub qty_scaled: u64,
}

/// Decoded parked cart row belonging strictly to one `(tenant_id, actor_id)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredParkedCart {
    pub cart_id: [u8; UUID_LEN],
    pub slot_kind: ParkedCartSlotKind,
    pub label: String,
    pub lines: Vec<ParkedCartLine>,
    pub updated_at_micros: i64,
}

/// Input parameters for persisting the per-actor `AUTO_IDLE` slot.
pub struct AutoIdleCartInput<'a> {
    pub tenant_id: &'a [u8; UUID_LEN],
    pub actor_id: &'a ActorId,
    pub lines: &'a [ParkedCartLine],
    pub updated_at_micros: i64,
}

/// Input parameters for persisting a manual parked cart slot.
pub struct ManualParkedCartInput<'a> {
    pub tenant_id: &'a [u8; UUID_LEN],
    pub actor_id: &'a ActorId,
    pub cart_id: [u8; UUID_LEN],
    pub label: &'a str,
    pub lines: &'a [ParkedCartLine],
    pub updated_at_micros: i64,
}

/// Saves or clears the automatic idle-lock cart slot for `(tenant_id, actor_id)`.
pub(crate) fn save_auto_idle_cart(
    db: &mut LocalDb,
    input: &AutoIdleCartInput<'_>,
) -> Result<(), DomainError> {
    if input.updated_at_micros < 0 {
        return Err(DomainError::InvalidPosPayload);
    }
    if input.lines.is_empty() {
        return clear_auto_idle_cart(db, input.tenant_id, input.actor_id);
    }
    let payload_cbor = encode_cart_lines(input.lines)?;
    db.conn
        .execute(
            "INSERT INTO parked_carts
                (tenant_id, actor_id, cart_id, slot_kind, label, payload_cbor, updated_at)
             VALUES (?1, ?2, ?3, ?4, '', ?5, ?6)
             ON CONFLICT(tenant_id, actor_id, cart_id) DO UPDATE SET
                slot_kind = excluded.slot_kind,
                label = excluded.label,
                payload_cbor = excluded.payload_cbor,
                updated_at = excluded.updated_at",
            params![
                input.tenant_id.as_slice(),
                input.actor_id.as_bytes().as_slice(),
                AUTO_IDLE_CART_ID.as_slice(),
                SLOT_KIND_AUTO_IDLE,
                payload_cbor.as_slice(),
                input.updated_at_micros,
            ],
        )
        .map_err(map_statement_error)?;
    Ok(())
}

/// Deletes the automatic idle-lock cart slot for `(tenant_id, actor_id)`.
pub(crate) fn clear_auto_idle_cart(
    db: &mut LocalDb,
    tenant_id: &[u8; UUID_LEN],
    actor_id: &ActorId,
) -> Result<(), DomainError> {
    db.conn
        .execute(
            "DELETE FROM parked_carts
             WHERE tenant_id = ?1 AND actor_id = ?2 AND cart_id = ?3 AND slot_kind = ?4",
            params![
                tenant_id.as_slice(),
                actor_id.as_bytes().as_slice(),
                AUTO_IDLE_CART_ID.as_slice(),
                SLOT_KIND_AUTO_IDLE,
            ],
        )
        .map_err(map_statement_error)?;
    Ok(())
}

/// Loads the automatic idle-lock cart slot for `(tenant_id, actor_id)`, if present.
pub(crate) fn load_auto_idle_cart(
    db: &LocalDb,
    tenant_id: &[u8; UUID_LEN],
    actor_id: &ActorId,
) -> Result<Option<StoredParkedCart>, DomainError> {
    let row = db
        .conn
        .query_row(
            "SELECT cart_id, slot_kind, label, payload_cbor, updated_at
             FROM parked_carts
             WHERE tenant_id = ?1 AND actor_id = ?2 AND cart_id = ?3 AND slot_kind = ?4",
            params![
                tenant_id.as_slice(),
                actor_id.as_bytes().as_slice(),
                AUTO_IDLE_CART_ID.as_slice(),
                SLOT_KIND_AUTO_IDLE,
            ],
            extract_raw_row,
        )
        .optional()
        .map_err(map_statement_error)?;
    row.map(decode_stored_row).transpose()
}

/// Saves a manual parked cart under `(tenant_id, actor_id)`, enforcing [`MAX_MANUAL_PARKED_CARTS`].
pub(crate) fn save_manual_parked_cart(
    db: &mut LocalDb,
    input: &ManualParkedCartInput<'_>,
) -> Result<(), DomainError> {
    if input.cart_id == AUTO_IDLE_CART_ID || input.updated_at_micros < 0 || input.lines.is_empty() {
        return Err(DomainError::InvalidPosPayload);
    }
    validate_label(input.label)?;
    let payload_cbor = encode_cart_lines(input.lines)?;
    let tx = db
        .conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(map_statement_error)?;
    let exists: Option<i64> = tx
        .query_row(
            "SELECT 1 FROM parked_carts
             WHERE tenant_id = ?1 AND actor_id = ?2 AND cart_id = ?3",
            params![
                input.tenant_id.as_slice(),
                input.actor_id.as_bytes().as_slice(),
                input.cart_id.as_slice(),
            ],
            |r| r.get(0),
        )
        .optional()
        .map_err(map_statement_error)?;
    if exists.is_none() {
        let count: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM parked_carts
                 WHERE tenant_id = ?1 AND actor_id = ?2 AND slot_kind = ?3",
                params![
                    input.tenant_id.as_slice(),
                    input.actor_id.as_bytes().as_slice(),
                    SLOT_KIND_MANUAL,
                ],
                |r| r.get(0),
            )
            .map_err(map_statement_error)?;
        let cap =
            i64::try_from(MAX_MANUAL_PARKED_CARTS).map_err(|_| DomainError::DatabaseCorrupt)?;
        if count >= cap {
            return Err(DomainError::InvalidPosPayload);
        }
    }
    tx.execute(
        "INSERT INTO parked_carts
            (tenant_id, actor_id, cart_id, slot_kind, label, payload_cbor, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(tenant_id, actor_id, cart_id) DO UPDATE SET
            label = excluded.label,
            payload_cbor = excluded.payload_cbor,
            updated_at = excluded.updated_at",
        params![
            input.tenant_id.as_slice(),
            input.actor_id.as_bytes().as_slice(),
            input.cart_id.as_slice(),
            SLOT_KIND_MANUAL,
            input.label,
            payload_cbor.as_slice(),
            input.updated_at_micros,
        ],
    )
    .map_err(map_statement_error)?;
    tx.commit().map_err(map_statement_error)?;
    Ok(())
}

/// Lists all manual parked carts belonging strictly to `(tenant_id, actor_id)`.
pub(crate) fn list_manual_parked_carts(
    db: &LocalDb,
    tenant_id: &[u8; UUID_LEN],
    actor_id: &ActorId,
) -> Result<Vec<StoredParkedCart>, DomainError> {
    let mut stmt = db
        .conn
        .prepare(
            "SELECT cart_id, slot_kind, label, payload_cbor, updated_at
             FROM parked_carts
             WHERE tenant_id = ?1 AND actor_id = ?2 AND slot_kind = ?3
             ORDER BY updated_at ASC, cart_id ASC",
        )
        .map_err(map_statement_error)?;
    let rows = stmt
        .query_map(
            params![
                tenant_id.as_slice(),
                actor_id.as_bytes().as_slice(),
                SLOT_KIND_MANUAL,
            ],
            extract_raw_row,
        )
        .map_err(map_statement_error)?;
    let mut out = Vec::new();
    for raw in rows {
        out.push(decode_stored_row(raw.map_err(map_statement_error)?)?);
    }
    Ok(out)
}

/// Atomically loads and removes one manual parked cart belonging to `(tenant_id, actor_id)`.
pub(crate) fn take_manual_parked_cart(
    db: &mut LocalDb,
    tenant_id: &[u8; UUID_LEN],
    actor_id: &ActorId,
    cart_id: &[u8; UUID_LEN],
) -> Result<Option<StoredParkedCart>, DomainError> {
    if *cart_id == AUTO_IDLE_CART_ID {
        return Ok(None);
    }
    let tx = db
        .conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(map_statement_error)?;
    let raw = tx
        .query_row(
            "SELECT cart_id, slot_kind, label, payload_cbor, updated_at
             FROM parked_carts
             WHERE tenant_id = ?1 AND actor_id = ?2 AND cart_id = ?3 AND slot_kind = ?4",
            params![
                tenant_id.as_slice(),
                actor_id.as_bytes().as_slice(),
                cart_id.as_slice(),
                SLOT_KIND_MANUAL,
            ],
            extract_raw_row,
        )
        .optional()
        .map_err(map_statement_error)?;
    let Some(raw_row) = raw else {
        tx.commit().map_err(map_statement_error)?;
        return Ok(None);
    };
    let cart = decode_stored_row(raw_row)?;
    tx.execute(
        "DELETE FROM parked_carts
         WHERE tenant_id = ?1 AND actor_id = ?2 AND cart_id = ?3 AND slot_kind = ?4",
        params![
            tenant_id.as_slice(),
            actor_id.as_bytes().as_slice(),
            cart_id.as_slice(),
            SLOT_KIND_MANUAL,
        ],
    )
    .map_err(map_statement_error)?;
    tx.commit().map_err(map_statement_error)?;
    Ok(Some(cart))
}

/// Deletes one manual parked cart belonging to `(tenant_id, actor_id)`.
pub(crate) fn delete_manual_parked_cart(
    db: &mut LocalDb,
    tenant_id: &[u8; UUID_LEN],
    actor_id: &ActorId,
    cart_id: &[u8; UUID_LEN],
) -> Result<bool, DomainError> {
    if *cart_id == AUTO_IDLE_CART_ID {
        return Ok(false);
    }
    let changed = db
        .conn
        .execute(
            "DELETE FROM parked_carts
             WHERE tenant_id = ?1 AND actor_id = ?2 AND cart_id = ?3 AND slot_kind = ?4",
            params![
                tenant_id.as_slice(),
                actor_id.as_bytes().as_slice(),
                cart_id.as_slice(),
                SLOT_KIND_MANUAL,
            ],
        )
        .map_err(map_statement_error)?;
    Ok(changed > 0)
}

type RawParkedRow = (Vec<u8>, String, String, Vec<u8>, i64);

fn extract_raw_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawParkedRow> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
    ))
}

fn decode_stored_row(raw: RawParkedRow) -> Result<StoredParkedCart, DomainError> {
    let (cart_id_vec, slot_kind_str, label, payload_cbor, updated_at_micros) = raw;
    let cart_id = <[u8; UUID_LEN]>::try_from(cart_id_vec.as_slice())
        .map_err(|_| DomainError::DatabaseCorrupt)?;
    let slot_kind = ParkedCartSlotKind::from_db_str(&slot_kind_str)?;
    let lines = decode_cart_lines(&payload_cbor)?;
    Ok(StoredParkedCart {
        cart_id,
        slot_kind,
        label,
        lines,
        updated_at_micros,
    })
}

fn validate_label(label: &str) -> Result<(), DomainError> {
    if label.len() > MAX_PARKED_CART_LABEL_BYTES || label.chars().any(char::is_control) {
        return Err(DomainError::InvalidPosPayload);
    }
    Ok(())
}

fn encode_cart_lines(lines: &[ParkedCartLine]) -> Result<Vec<u8>, DomainError> {
    if lines.is_empty() || lines.len() > MAX_PARKED_CART_LINES {
        return Err(DomainError::InvalidPosPayload);
    }
    let mut seen = BTreeSet::new();
    let mut encoded_lines = Vec::with_capacity(lines.len());
    for line in lines {
        if line.qty_scaled == 0 || line.qty_scaled > MAX_AMOUNT_MINOR || !seen.insert(line.item_id)
        {
            return Err(DomainError::InvalidPosPayload);
        }
        encoded_lines.push(vec![
            (KEY_ITEM_ID, CborValue::Bytes(line.item_id.as_bytes())),
            (KEY_QTY_SCALED, CborValue::Uint(line.qty_scaled)),
        ]);
    }
    let root = CborValue::Map(vec![
        (KEY_LINES, CborValue::MapList(encoded_lines)),
        (KEY_SCHEMA, CborValue::Uint(PARKED_CART_SCHEMA_V1)),
    ]);
    encode(&root)
}

fn decode_cart_lines(raw: &[u8]) -> Result<Vec<ParkedCartLine>, DomainError> {
    let root = decode_deterministic(raw).map_err(|_| DomainError::DatabaseCorrupt)?;
    let CborValue::Map(entries) = root else {
        return Err(DomainError::DatabaseCorrupt);
    };
    let mut schema: Option<u64> = None;
    let mut raw_lines: Option<&Vec<Vec<(&str, CborValue<'_>)>>> = None;
    for (k, v) in &entries {
        match (*k, v) {
            (KEY_SCHEMA, CborValue::Uint(ver)) => schema = Some(*ver),
            (KEY_LINES, CborValue::MapList(list)) => raw_lines = Some(list),
            _ => return Err(DomainError::DatabaseCorrupt),
        }
    }
    if schema != Some(PARKED_CART_SCHEMA_V1) {
        return Err(DomainError::DatabaseCorrupt);
    }
    let list = raw_lines.ok_or(DomainError::DatabaseCorrupt)?;
    if list.is_empty() || list.len() > MAX_PARKED_CART_LINES {
        return Err(DomainError::DatabaseCorrupt);
    }
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(list.len());
    for item_map in list {
        let line = decode_single_line(item_map)?;
        if !seen.insert(line.item_id) {
            return Err(DomainError::DatabaseCorrupt);
        }
        out.push(line);
    }
    Ok(out)
}

fn decode_single_line(entries: &[(&str, CborValue<'_>)]) -> Result<ParkedCartLine, DomainError> {
    let mut item_id: Option<ItemId> = None;
    let mut qty_scaled: Option<u64> = None;
    for (k, v) in entries {
        match (*k, v) {
            (KEY_ITEM_ID, CborValue::Bytes(bytes)) => {
                let arr =
                    <[u8; UUID_LEN]>::try_from(*bytes).map_err(|_| DomainError::DatabaseCorrupt)?;
                item_id = Some(ItemId::from_bytes(arr));
            }
            (KEY_QTY_SCALED, CborValue::Uint(qty)) => qty_scaled = Some(*qty),
            _ => return Err(DomainError::DatabaseCorrupt),
        }
    }
    let item_id = item_id.ok_or(DomainError::DatabaseCorrupt)?;
    let qty_scaled = qty_scaled.ok_or(DomainError::DatabaseCorrupt)?;
    if qty_scaled == 0 || qty_scaled > MAX_AMOUNT_MINOR {
        return Err(DomainError::DatabaseCorrupt);
    }
    Ok(ParkedCartLine {
        item_id,
        qty_scaled,
    })
}
