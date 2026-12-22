//! Zero-copy `rkyv` snapshot blobs for the local catalog and owner cost caches (ADR-0164).
//!
//! The cashier catalog type carries no cost field at all:
//!
//! ```compile_fail
//! fn cashier_catalog_has_no_cost(item: &atago_vault_sql::snapshot::ArchivedCatalogItem) {
//!     let _ = &item.cost_price_minor;
//! }
//! ```

use std::fmt;

use atago_core::error::DomainError;
use rkyv::rancor::Error as RkyvError;
use rkyv::util::AlignedVec;
use rkyv::{Archive, Serialize};
use rusqlite::{params, Connection, OptionalExtension};
use zeroize::Zeroize;

use crate::map_statement_error;

pub const LEGACY_SNAPSHOT_FORMAT_VERSION: i64 = 1;
pub const SNAPSHOT_FORMAT_VERSION: i64 = 2;
pub const CACHE_ZSTD_LEVEL: i32 = 3;
/// Upper bound for one serialized snapshot, checked on both write and read.
pub const MAX_SNAPSHOT_BLOB_BYTES: usize = 16 * 1024 * 1024;

const SNAPSHOT_ALIGN: usize = 16;
const SNAPSHOT_FIELD: &str = "snapshot_blob";

type SnapshotBuf = AlignedVec<SNAPSHOT_ALIGN>;

/// Cashier-safe catalog row. Never add cost, margin, or payout fields here.
#[derive(Debug, Clone, PartialEq, Eq, Archive, Serialize)]
pub struct CatalogItem {
    pub item_id: [u8; 16],
    pub sku: Option<String>,
    pub item_name: Option<String>,
    pub selling_price_minor: Option<i64>,
    pub stock_qty_scaled: i64,
    pub oversell_flag: bool,
    pub is_active: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Archive, Serialize)]
pub struct CatalogSnapshot {
    pub items: Vec<CatalogItem>,
}

/// Owner-only cost row (`i64` minor units). `Debug` redacts cost data.
#[derive(Clone, PartialEq, Eq, Archive, Serialize)]
pub struct OwnerCostRecord {
    pub item_id: [u8; 16],
    pub cost_price_minor: Option<i64>,
    pub selling_price_minor: Option<i64>,
    pub margin_minor: Option<i64>,
    pub payout_minor: i64,
    pub cost_hlc_us: i64,
}

impl fmt::Debug for OwnerCostRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OwnerCostRecord")
            .field("item_id", &self.item_id)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Archive, Serialize)]
pub struct OwnerSnapshot {
    pub items: Vec<OwnerCostRecord>,
}

impl Drop for OwnerSnapshot {
    fn drop(&mut self) {
        for row in &mut self.items {
            row.cost_price_minor.zeroize();
            row.margin_minor.zeroize();
            row.payout_minor.zeroize();
        }
    }
}

/// Aligned copy of the catalog blob; one allocation per load, none per field read.
pub struct CatalogSnapshotBytes(SnapshotBuf);

impl CatalogSnapshotBytes {
    /// Validated zero-copy view (`rkyv::access`, no `unsafe`).
    pub fn view(&self) -> Result<&ArchivedCatalogSnapshot, DomainError> {
        rkyv::access::<ArchivedCatalogSnapshot, RkyvError>(&self.0)
            .map_err(|_| DomainError::DatabaseCorrupt)
    }
}

/// Aligned copy of the owner blob, zeroized on drop.
pub struct OwnerSnapshotBytes(SnapshotBuf);

impl OwnerSnapshotBytes {
    /// Validated zero-copy view (`rkyv::access`, no `unsafe`).
    pub fn view(&self) -> Result<&ArchivedOwnerSnapshot, DomainError> {
        rkyv::access::<ArchivedOwnerSnapshot, RkyvError>(&self.0)
            .map_err(|_| DomainError::DatabaseCorrupt)
    }
}

impl Drop for OwnerSnapshotBytes {
    fn drop(&mut self) {
        self.0.as_mut_slice().zeroize();
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum SnapshotKind {
    Catalog,
    Owner,
}

impl SnapshotKind {
    const fn upsert_sql(self) -> &'static str {
        match self {
            Self::Catalog => {
                "INSERT OR REPLACE INTO catalog_snapshot_blob \
                 (snapshot_id, format_version, payload) VALUES (1, ?1, ?2)"
            }
            Self::Owner => {
                "INSERT OR REPLACE INTO owner_snapshot_blob \
                 (snapshot_id, format_version, payload) VALUES (1, ?1, ?2)"
            }
        }
    }

    const fn select_sql(self) -> &'static str {
        match self {
            Self::Catalog => {
                "SELECT format_version, payload FROM catalog_snapshot_blob WHERE snapshot_id = 1"
            }
            Self::Owner => {
                "SELECT format_version, payload FROM owner_snapshot_blob WHERE snapshot_id = 1"
            }
        }
    }
}

pub(crate) fn write_snapshot_blob(
    conn: &Connection,
    kind: SnapshotKind,
    bytes: &[u8],
) -> Result<(), DomainError> {
    if bytes.len() > MAX_SNAPSHOT_BLOB_BYTES {
        return Err(DomainError::InvalidLength {
            field: SNAPSHOT_FIELD,
            expected: MAX_SNAPSHOT_BLOB_BYTES,
            actual: bytes.len(),
        });
    }
    conn.execute(kind.upsert_sql(), params![SNAPSHOT_FORMAT_VERSION, bytes])
        .map_err(map_statement_error)?;
    Ok(())
}

fn encode_raw_framed(mut raw: SnapshotBuf) -> Result<Vec<u8>, DomainError> {
    if raw.len() > MAX_SNAPSHOT_BLOB_BYTES {
        let len = raw.len();
        raw.as_mut_slice().zeroize();
        return Err(DomainError::InvalidLength {
            field: SNAPSHOT_FIELD,
            expected: MAX_SNAPSHOT_BLOB_BYTES,
            actual: len,
        });
    }
    let framed = atago_zstd_frame::compress_zstd_dict_or_plain(
        &raw,
        Some(atago_zstd_frame::DICT_ID_V1),
        CACHE_ZSTD_LEVEL,
    )
    .map_err(|_| DomainError::DatabaseFailed);
    raw.as_mut_slice().zeroize();
    framed
}

fn encode_catalog_framed(snapshot: &CatalogSnapshot) -> Result<Vec<u8>, DomainError> {
    let raw: SnapshotBuf =
        rkyv::to_bytes::<RkyvError>(snapshot).map_err(|_| DomainError::DatabaseFailed)?;
    encode_raw_framed(raw)
}

fn encode_owner_framed(snapshot: &OwnerSnapshot) -> Result<Vec<u8>, DomainError> {
    let raw: SnapshotBuf =
        rkyv::to_bytes::<RkyvError>(snapshot).map_err(|_| DomainError::DatabaseFailed)?;
    encode_raw_framed(raw)
}

pub(crate) fn write_catalog_snapshot(
    conn: &Connection,
    snapshot: &CatalogSnapshot,
) -> Result<(), DomainError> {
    let mut framed = encode_catalog_framed(snapshot)?;
    let res = write_snapshot_blob(conn, SnapshotKind::Catalog, &framed);
    framed.zeroize();
    res
}

pub(crate) fn write_owner_snapshot(
    conn: &Connection,
    snapshot: &OwnerSnapshot,
) -> Result<(), DomainError> {
    let mut framed = encode_owner_framed(snapshot)?;
    let res = write_snapshot_blob(conn, SnapshotKind::Owner, &framed);
    framed.zeroize();
    res
}

fn decode_aligned(version: i64, blob: &[u8]) -> Result<SnapshotBuf, DomainError> {
    if blob.len() > MAX_SNAPSHOT_BLOB_BYTES {
        return Err(DomainError::DatabaseCorrupt);
    }
    let mut decoded = match version {
        LEGACY_SNAPSHOT_FORMAT_VERSION => blob.to_vec(),
        SNAPSHOT_FORMAT_VERSION => {
            atago_zstd_frame::decompress_zstd_dict_or_plain_bounded(blob, MAX_SNAPSHOT_BLOB_BYTES)
                .map_err(|_| DomainError::DatabaseCorrupt)?
        }
        _ => return Err(DomainError::DatabaseCorrupt),
    };
    if decoded.len() > MAX_SNAPSHOT_BLOB_BYTES {
        decoded.zeroize();
        return Err(DomainError::DatabaseCorrupt);
    }
    let mut buf = SnapshotBuf::with_capacity(decoded.len());
    buf.extend_from_slice(&decoded);
    decoded.zeroize();
    Ok(buf)
}

fn load_blob(conn: &Connection, kind: SnapshotKind) -> Result<Option<SnapshotBuf>, DomainError> {
    conn.query_row(kind.select_sql(), [], |row| {
        Ok(decode_aligned(row.get(0)?, row.get_ref(1)?.as_blob()?))
    })
    .optional()
    .map_err(map_statement_error)?
    .transpose()
}

pub(crate) fn load_catalog_snapshot_bytes(
    conn: &Connection,
) -> Result<Option<CatalogSnapshotBytes>, DomainError> {
    Ok(load_blob(conn, SnapshotKind::Catalog)?.map(CatalogSnapshotBytes))
}

pub(crate) fn read_catalog_snapshot(
    conn: &Connection,
) -> Result<Option<CatalogSnapshotBytes>, DomainError> {
    let Some(bytes) = load_catalog_snapshot_bytes(conn)? else {
        return Ok(None);
    };
    bytes.view()?;
    Ok(Some(bytes))
}

pub(crate) fn read_owner_snapshot(
    conn: &Connection,
) -> Result<Option<OwnerSnapshotBytes>, DomainError> {
    let Some(buf) = load_blob(conn, SnapshotKind::Owner)? else {
        return Ok(None);
    };
    let bytes = OwnerSnapshotBytes(buf);
    bytes.view()?;
    Ok(Some(bytes))
}

/// Serializes a Zero-HPP `CatalogSnapshot` to raw `rkyv` bytes for verified transport (`P6`).
pub fn encode_catalog_snapshot_raw_bytes(
    snapshot: &CatalogSnapshot,
) -> Result<Vec<u8>, DomainError> {
    let raw: SnapshotBuf =
        rkyv::to_bytes::<RkyvError>(snapshot).map_err(|_| DomainError::DatabaseFailed)?;
    if raw.len() > MAX_SNAPSHOT_BLOB_BYTES {
        return Err(DomainError::InvalidLength {
            field: SNAPSHOT_FIELD,
            expected: MAX_SNAPSHOT_BLOB_BYTES,
            actual: raw.len(),
        });
    }
    Ok(raw.into_vec())
}

/// Validates untrusted raw `rkyv` `CatalogSnapshot` bytes via `rkyv::access` (zero `unsafe`),
/// rejects oversize or corrupt payloads fail-closed, compresses, and persists to `vault.db`.
pub(crate) fn validate_and_write_catalog_snapshot_raw(
    conn: &Connection,
    raw_bytes: &[u8],
) -> Result<usize, DomainError> {
    if raw_bytes.is_empty() || raw_bytes.len() > MAX_SNAPSHOT_BLOB_BYTES {
        return Err(DomainError::DatabaseCorrupt);
    }
    let mut buf = SnapshotBuf::with_capacity(raw_bytes.len());
    buf.extend_from_slice(raw_bytes);
    let item_count = rkyv::access::<ArchivedCatalogSnapshot, RkyvError>(&buf)
        .map_err(|_| DomainError::DatabaseCorrupt)?
        .items
        .len();
    let mut framed = encode_raw_framed(buf)?;
    let res = write_snapshot_blob(conn, SnapshotKind::Catalog, &framed);
    framed.zeroize();
    res?;
    Ok(item_count)
}

#[doc(hidden)]
pub fn write_catalog_snapshot_for_test(
    conn: &Connection,
    s: &CatalogSnapshot,
) -> Result<(), DomainError> {
    write_catalog_snapshot(conn, s)
}
#[doc(hidden)]
pub fn read_catalog_snapshot_for_test(
    conn: &Connection,
) -> Result<Option<CatalogSnapshotBytes>, DomainError> {
    read_catalog_snapshot(conn)
}
#[doc(hidden)]
pub fn write_owner_snapshot_for_test(
    conn: &Connection,
    s: &OwnerSnapshot,
) -> Result<(), DomainError> {
    write_owner_snapshot(conn, s)
}
#[doc(hidden)]
pub fn read_owner_snapshot_for_test(
    conn: &Connection,
) -> Result<Option<OwnerSnapshotBytes>, DomainError> {
    read_owner_snapshot(conn)
}
