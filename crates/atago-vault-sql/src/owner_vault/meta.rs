//! Anti-swap metadata binding for `owner_vault.db` (`owner_meta`).

use atago_core::constants::UUID_LEN;
use atago_core::error::DomainError;
use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};

use crate::map_statement_error;
use crate::record::encode_hex_lower;

pub(crate) const OWNER_SCHEMA_VERSION: &str = "1";
pub(crate) const KEY_SCHEMA_VERSION: &str = "schema_version";
pub(crate) const KEY_TENANT_ID: &str = "tenant_id";
pub(crate) const KEY_DEVICE_ID: &str = "device_id";
const UUID_HEX_LEN: usize = UUID_LEN * 2;

const SQL_SELECT_META: &str = "SELECT value FROM owner_meta WHERE key = ?1";
const SQL_INSERT_META: &str = "INSERT INTO owner_meta(key, value) VALUES (?1, ?2)";
const SQL_COUNT_META: &str = "SELECT count(*) FROM owner_meta";

fn read_meta_opt(tx: &Transaction<'_>, key: &str) -> Result<Option<String>, DomainError> {
    tx.query_row(SQL_SELECT_META, params![key], |row| row.get(0))
        .optional()
        .map_err(map_statement_error)
}

fn validate_lower_hex_uuid(raw: &str) -> Result<[u8; UUID_LEN], DomainError> {
    let bytes = raw.as_bytes();
    if bytes.len() != UUID_HEX_LEN {
        return Err(DomainError::DatabaseCorrupt);
    }
    let mut out = [0u8; UUID_LEN];
    for (slot, pair) in out.iter_mut().zip(bytes.chunks_exact(2)) {
        let [hi, lo] = pair else {
            return Err(DomainError::DatabaseCorrupt);
        };
        let h = hex_nibble(*hi).ok_or(DomainError::DatabaseCorrupt)?;
        let l = hex_nibble(*lo).ok_or(DomainError::DatabaseCorrupt)?;
        *slot = (h << 4) | l;
    }
    Ok(out)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

fn init_owner_meta(
    tx: &Transaction<'_>,
    tenant_id: &[u8; UUID_LEN],
    device_id: &[u8; UUID_LEN],
) -> Result<(), DomainError> {
    let tenant_hex = encode_hex_lower(tenant_id);
    let device_hex = encode_hex_lower(device_id);
    for (key, value) in [
        (KEY_SCHEMA_VERSION, OWNER_SCHEMA_VERSION),
        (KEY_TENANT_ID, tenant_hex.as_str()),
        (KEY_DEVICE_ID, device_hex.as_str()),
    ] {
        tx.execute(SQL_INSERT_META, params![key, value])
            .map_err(map_statement_error)?;
    }
    Ok(())
}

fn verify_owner_meta(
    tx: &Transaction<'_>,
    expected_tenant: &[u8; UUID_LEN],
    expected_device: &[u8; UUID_LEN],
) -> Result<(), DomainError> {
    let version = read_meta_opt(tx, KEY_SCHEMA_VERSION)?.ok_or(DomainError::DatabaseCorrupt)?;
    if version != OWNER_SCHEMA_VERSION {
        return Err(DomainError::DatabaseCorrupt);
    }
    let tenant_raw = read_meta_opt(tx, KEY_TENANT_ID)?.ok_or(DomainError::DatabaseCorrupt)?;
    let stored_tenant = validate_lower_hex_uuid(&tenant_raw)?;
    let device_raw = read_meta_opt(tx, KEY_DEVICE_ID)?.ok_or(DomainError::DatabaseCorrupt)?;
    let stored_device = validate_lower_hex_uuid(&device_raw)?;
    if stored_tenant != *expected_tenant || stored_device != *expected_device {
        return Err(DomainError::LocalDeviceIdMismatch);
    }
    Ok(())
}

/// Initializes `owner_meta` on a new `owner_vault.db` or verifies exact anti-swap binding on reopen.
pub(crate) fn ensure_or_verify_owner_meta(
    conn: &Connection,
    tenant_id: &[u8; UUID_LEN],
    device_id: &[u8; UUID_LEN],
) -> Result<(), DomainError> {
    let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)
        .map_err(map_statement_error)?;
    let count: i64 = tx
        .query_row(SQL_COUNT_META, [], |row| row.get(0))
        .map_err(map_statement_error)?;
    if count == 0 {
        init_owner_meta(&tx, tenant_id, device_id)?;
    } else {
        verify_owner_meta(&tx, tenant_id, device_id)?;
    }
    tx.commit().map_err(map_statement_error)
}
