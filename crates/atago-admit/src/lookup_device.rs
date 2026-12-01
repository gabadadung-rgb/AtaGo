//! Read-only device lookup for `admit()` (SAD 5.5 items 1 and 3, SAD 4.6, ADR-0082, ADR-0111).
//!
//! Returns the registry record, server-side device chain head (`device_head_hash`), and monotonic
//! `last_accepted_occurred_at` high-water mark of one device in the verified tenant. `Ok(None)`
//! means "looked up and not found". Any `Err` means the caller must not call `admit()`.

use atago_core::constants::{ED25519_PUBKEY_LEN, MLDSA65_PUBKEY_LEN};
use atago_core::device_record::{DeviceKind, DeviceRecord, DeviceStatus};
use atago_core::ids::{DeviceId, Hash32};

use crate::error::WorkerError;
use crate::pg_error::map_pg_error;
use crate::session::VerifiedTx;

/// `tenant_devices.status` text for an active device (migration 0002 CHECK).
pub const DEVICE_STATUS_ACTIVE: &str = "ACTIVE";
/// `tenant_devices.status` text for a stale device.
pub const DEVICE_STATUS_STALE: &str = "STALE";
/// `tenant_devices.status` text for a revoked device.
pub const DEVICE_STATUS_REVOKED: &str = "REVOKED";

/// A device record, its current chain head, and its last accepted event timestamp.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceLookup {
    pub record: DeviceRecord,
    /// `tenant_devices.device_head_hash`: input `device_head` of `admit()` (SAD 4.6).
    pub head: Hash32,
    /// `tenant_devices.last_accepted_occurred_at` (ADR-0111, migration 0014).
    pub last_accepted_occurred_at: Option<i64>,
}

/// Maps the stored status text. Any other text is a corrupt value.
pub fn parse_device_status(text: &str) -> Result<DeviceStatus, WorkerError> {
    match text {
        DEVICE_STATUS_ACTIVE => Ok(DeviceStatus::Active),
        DEVICE_STATUS_STALE => Ok(DeviceStatus::Stale),
        DEVICE_STATUS_REVOKED => Ok(DeviceStatus::Revoked),
        _ => Err(WorkerError::InvalidDatabaseValue),
    }
}

/// Maps the stored `device_kind` text. Any unexpected value indicates corrupt DB state.
pub fn parse_device_kind(text: &str) -> Result<DeviceKind, WorkerError> {
    DeviceKind::parse(text).ok_or(WorkerError::InvalidDatabaseValue)
}

/// Builds a lookup from raw column values. Pure. Every length and timestamp sign is checked.
pub fn device_from_columns(
    device_id: DeviceId,
    status: &str,
    ed25519_pub: &[u8],
    mldsa65_pub: Option<&[u8]>,
    head: &[u8],
    last_accepted_occurred_at: Option<i64>,
) -> Result<DeviceLookup, WorkerError> {
    let status = parse_device_status(status)?;
    let ed25519_pub = <[u8; ED25519_PUBKEY_LEN]>::try_from(ed25519_pub)
        .map_err(|_| WorkerError::InvalidDatabaseValue)?;
    let mldsa_raw = mldsa65_pub.ok_or(WorkerError::InvalidDatabaseValue)?;
    let mldsa65_pub = <[u8; MLDSA65_PUBKEY_LEN]>::try_from(mldsa_raw)
        .map_err(|_| WorkerError::InvalidDatabaseValue)?;
    let head = Hash32::try_from_slice(head).map_err(|_| WorkerError::InvalidDatabaseValue)?;
    if matches!(last_accepted_occurred_at, Some(ts) if ts < 0) {
        return Err(WorkerError::InvalidDatabaseValue);
    }
    Ok(DeviceLookup {
        record: DeviceRecord {
            device_id,
            status,
            ed25519_pub,
            mldsa65_pub,
        },
        head,
        last_accepted_occurred_at,
    })
}

/// Reads one device of the verified tenant. Read-only.
pub fn read_device(
    tx: &mut VerifiedTx<'_>,
    device_id: &DeviceId,
) -> Result<Option<DeviceLookup>, WorkerError> {
    let tenant_id = tx.tenant_id();
    let tenant_bytes: &[u8] = &tenant_id;
    let device_bytes: &[u8] = device_id.as_bytes();

    let row = tx
        .transaction()
        .query_opt(
            "SELECT status, ed25519_pub, mldsa65_pub, device_head_hash, last_accepted_occurred_at, device_kind \
             FROM atago.tenant_devices \
             WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
               AND device_id = encode($2::bytea, 'hex')::uuid",
            &[&tenant_bytes, &device_bytes],
        )
        .map_err(|error| map_pg_error(&error))?;

    let Some(row) = row else {
        return Ok(None);
    };

    let status: String = row
        .try_get(0)
        .map_err(|_| WorkerError::InvalidDatabaseValue)?;
    let ed25519_pub: Vec<u8> = row
        .try_get(1)
        .map_err(|_| WorkerError::InvalidDatabaseValue)?;
    let mldsa65_pub: Option<Vec<u8>> = row
        .try_get(2)
        .map_err(|_| WorkerError::InvalidDatabaseValue)?;
    let head: Vec<u8> = row
        .try_get(3)
        .map_err(|_| WorkerError::InvalidDatabaseValue)?;
    let last_accepted_occurred_at: Option<i64> = row
        .try_get(4)
        .map_err(|_| WorkerError::InvalidDatabaseValue)?;
    let device_kind: String = row
        .try_get(5)
        .map_err(|_| WorkerError::InvalidDatabaseValue)?;
    let _ = parse_device_kind(&device_kind)?;

    device_from_columns(
        *device_id,
        &status,
        &ed25519_pub,
        mldsa65_pub.as_deref(),
        &head,
        last_accepted_occurred_at,
    )
    .map(Some)
}
