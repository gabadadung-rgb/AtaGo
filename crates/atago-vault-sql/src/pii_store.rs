//! Local SQLCipher storage for the PII side-channel (`RFC party-pii-sidechannel-v1`
//! Addendum `H5-beta` `E-08`, `E-09`, `E-12`, `U-01`, `U-06`, `U-09`, `N-03`).
//!
//! Stores opaque canonical envelope and tombstone bytes only: zero plaintext name/phone columns,
//! zero SQL indexes on PII content, and manual redacted `Debug` on every struct carrying PII bytes.

use std::fmt;

use atago_core::constants::{ED25519_PUBKEY_LEN, HASH_LEN, UUID_LEN};
use atago_core::error::DomainError;
use atago_core::pii_envelope::{
    merge, MergeOutcome, PartyState, PiiOp, PiiRejectCode, PiiServerKey, ServerKeyState,
    VerifiedPii, VerifiedTombstone,
};
use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};

use crate::map_statement_error;
use crate::record::read_meta_text;

pub const PARTY_KIND_CUSTOMER: i64 = 1;
pub const MAX_PII_ENVELOPE_BYTES: usize = 4096;
pub const MAX_PII_TOMBSTONE_BYTES: usize = 8192;
pub const PII_OUTBOX_STATUS_PENDING: i64 = 0;
pub const PII_OUTBOX_STATUS_SENT: i64 = 1;
pub const PII_OUTBOX_STATUS_REJECTED_PERMANENT: i64 = 2;
pub const VERIFY_KEY_STATE_ACTIVE: i64 = 0;
pub const VERIFY_KEY_STATE_VERIFY_ONLY: i64 = 1;
pub const META_KEY_PII_SYNC_SEQ: &str = "pii_sync_seq";

/// Structured error returned by `pii_store` operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PiiStoreError {
    Database(DomainError),
    Rejected(PiiRejectCode),
    VerifyKeyConflict,
    SyncSeqRegression,
    InvalidInput,
}

impl From<DomainError> for PiiStoreError {
    fn from(err: DomainError) -> Self {
        Self::Database(err)
    }
}

impl fmt::Display for PiiStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Database(err) => write!(f, "pii store database error: {err:?}"),
            Self::Rejected(code) => write!(f, "pii store rejected: {code}"),
            Self::VerifyKeyConflict => f.write_str("pii verify key conflict"),
            Self::SyncSeqRegression => f.write_str("pii_sync_seq regression rejected"),
            Self::InvalidInput => f.write_str("pii store invalid input"),
        }
    }
}

impl std::error::Error for PiiStoreError {}

/// Stored opaque active PII envelope row from `local_party_pii`.
#[derive(Clone, PartialEq, Eq)]
pub struct StoredPartyPii {
    pub tenant_id: [u8; UUID_LEN],
    pub party_ref: [u8; UUID_LEN],
    pub version_occurred_at_us: i64,
    pub version_hash: [u8; HASH_LEN],
    pub envelope: Vec<u8>,
}

impl fmt::Debug for StoredPartyPii {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredPartyPii")
            .field("tenant_id", &self.tenant_id)
            .field("party_ref", &self.party_ref)
            .field("version_occurred_at_us", &self.version_occurred_at_us)
            .field("envelope_len", &self.envelope.len())
            .finish_non_exhaustive()
    }
}

/// Stored absorbing tombstone row from `local_party_tombstones`.
#[derive(Clone, PartialEq, Eq)]
pub struct StoredPartyTombstone {
    pub tenant_id: [u8; UUID_LEN],
    pub party_ref: [u8; UUID_LEN],
    pub erase_envelope_hash: [u8; HASH_LEN],
    pub erased_at_us: i64,
    pub tombstone: Vec<u8>,
}

impl fmt::Debug for StoredPartyTombstone {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredPartyTombstone")
            .field("tenant_id", &self.tenant_id)
            .field("party_ref", &self.party_ref)
            .field("erased_at_us", &self.erased_at_us)
            .field("tombstone_len", &self.tombstone.len())
            .finish_non_exhaustive()
    }
}

/// Pending upload row from `pii_outbox`.
#[derive(Clone, PartialEq, Eq)]
pub struct PendingPiiOutboxEntry {
    pub envelope_hash: [u8; HASH_LEN],
    pub tenant_id: [u8; UUID_LEN],
    pub party_ref: [u8; UUID_LEN],
    pub envelope: Vec<u8>,
}

impl fmt::Debug for PendingPiiOutboxEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingPiiOutboxEntry")
            .field("tenant_id", &self.tenant_id)
            .field("party_ref", &self.party_ref)
            .field("envelope_len", &self.envelope.len())
            .finish_non_exhaustive()
    }
}

/// Drain status summary for `pii_outbox` (`U-09`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PiiOutboxDrainStatus {
    pub pending_count: usize,
    pub sent_count: usize,
    pub permanent_failed_count: usize,
}

impl PiiOutboxDrainStatus {
    /// True when no `Pending` (`0`) or `Sent` (`1`) entries remain.
    pub const fn is_drained(self) -> bool {
        self.pending_count == 0 && self.sent_count == 0
    }
}

fn validate_nonzero_uuid(id: &[u8; UUID_LEN]) -> Result<(), PiiStoreError> {
    if id.iter().all(|b| *b == 0) {
        return Err(PiiStoreError::InvalidInput);
    }
    Ok(())
}

fn validate_envelope_len(bytes: &[u8], max: usize) -> Result<(), PiiStoreError> {
    if bytes.is_empty() || bytes.len() > max {
        return Err(PiiStoreError::InvalidInput);
    }
    Ok(())
}

fn vec_to_uuid(bytes: &[u8]) -> Result<[u8; UUID_LEN], PiiStoreError> {
    <[u8; UUID_LEN]>::try_from(bytes)
        .map_err(|_| PiiStoreError::Database(DomainError::DatabaseCorrupt))
}

fn vec_to_hash32(bytes: &[u8]) -> Result<[u8; HASH_LEN], PiiStoreError> {
    <[u8; HASH_LEN]>::try_from(bytes)
        .map_err(|_| PiiStoreError::Database(DomainError::DatabaseCorrupt))
}

fn i64_to_usize(value: i64) -> Result<usize, PiiStoreError> {
    usize::try_from(value).map_err(|_| PiiStoreError::Database(DomainError::DatabaseCorrupt))
}

fn key_state_code(state: ServerKeyState) -> i64 {
    match state {
        ServerKeyState::Active => VERIFY_KEY_STATE_ACTIVE,
        ServerKeyState::VerifyOnly => VERIFY_KEY_STATE_VERIFY_ONLY,
    }
}

fn parse_key_state(code: i64) -> Result<ServerKeyState, PiiStoreError> {
    match code {
        VERIFY_KEY_STATE_ACTIVE => Ok(ServerKeyState::Active),
        VERIFY_KEY_STATE_VERIFY_ONLY => Ok(ServerKeyState::VerifyOnly),
        _ => Err(PiiStoreError::Database(DomainError::DatabaseCorrupt)),
    }
}

fn read_party_state(
    tx: &Transaction<'_>,
    tenant_id: &[u8; UUID_LEN],
    party_ref: &[u8; UUID_LEN],
) -> Result<PartyState, PiiStoreError> {
    let erased: Option<i64> = tx
        .query_row(
            "SELECT 1 FROM local_party_tombstones WHERE tenant_id = ?1 AND party_ref = ?2",
            params![tenant_id.as_slice(), party_ref.as_slice()],
            |row| row.get(0),
        )
        .optional()
        .map_err(map_statement_error)?;
    if erased.is_some() {
        return Ok(PartyState::Erased);
    }
    let active: Option<(i64, Vec<u8>)> = tx
        .query_row(
            "SELECT version_occurred_at_us, version_hash FROM local_party_pii \
             WHERE tenant_id = ?1 AND party_ref = ?2",
            params![tenant_id.as_slice(), party_ref.as_slice()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(map_statement_error)?;
    match active {
        None => Ok(PartyState::Absent),
        Some((occurred_at_us, hash_vec)) => Ok(PartyState::Active {
            occurred_at_us,
            envelope_hash: vec_to_hash32(&hash_vec)?,
        }),
    }
}

fn apply_upsert_in_tx(
    tx: &Transaction<'_>,
    verified: &VerifiedPii,
    envelope_cbor: &[u8],
) -> Result<MergeOutcome, PiiStoreError> {
    if verified.op != PiiOp::Upsert {
        return Err(PiiStoreError::InvalidInput);
    }
    validate_nonzero_uuid(&verified.tenant_id)?;
    validate_nonzero_uuid(&verified.party_ref)?;
    validate_envelope_len(envelope_cbor, MAX_PII_ENVELOPE_BYTES)?;
    let current = read_party_state(tx, &verified.tenant_id, &verified.party_ref)?;
    let outcome = merge(&current, verified).map_err(PiiStoreError::Rejected)?;
    if let MergeOutcome::Apply(PartyState::Active {
        occurred_at_us,
        envelope_hash,
    }) = outcome
    {
        tx.execute(
            "INSERT OR REPLACE INTO local_party_pii \
             (tenant_id, party_ref, party_kind, version_occurred_at_us, version_hash, envelope) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                verified.tenant_id.as_slice(),
                verified.party_ref.as_slice(),
                PARTY_KIND_CUSTOMER,
                occurred_at_us,
                envelope_hash.as_slice(),
                envelope_cbor,
            ],
        )
        .map_err(map_statement_error)?;
    }
    Ok(outcome)
}

/// Applies a verified `PII_UPSERT` inside a single `BEGIN IMMEDIATE` transaction.
pub fn apply_verified_pii_upsert(
    conn: &mut Connection,
    verified: &VerifiedPii,
    envelope_cbor: &[u8],
) -> Result<MergeOutcome, PiiStoreError> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(map_statement_error)?;
    let outcome = apply_upsert_in_tx(&tx, verified, envelope_cbor)?;
    tx.commit().map_err(map_statement_error)?;
    Ok(outcome)
}

/// Atomically applies a verified `PII_UPSERT` and enqueues it as `Pending` in `pii_outbox`.
/// On `MergeOutcome::NoOp`, no duplicate outbox row is created.
pub fn enqueue_local_pii_upsert(
    conn: &mut Connection,
    verified: &VerifiedPii,
    envelope_cbor: &[u8],
) -> Result<MergeOutcome, PiiStoreError> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(map_statement_error)?;
    let outcome = apply_upsert_in_tx(&tx, verified, envelope_cbor)?;
    if matches!(outcome, MergeOutcome::Apply(PartyState::Active { .. })) {
        tx.execute(
            "INSERT OR IGNORE INTO pii_outbox \
             (envelope_hash, tenant_id, party_ref, envelope, status, reject_code) \
             VALUES (?1, ?2, ?3, ?4, ?5, NULL)",
            params![
                verified.envelope_hash.as_slice(),
                verified.tenant_id.as_slice(),
                verified.party_ref.as_slice(),
                envelope_cbor,
                PII_OUTBOX_STATUS_PENDING,
            ],
        )
        .map_err(map_statement_error)?;
    }
    tx.commit().map_err(map_statement_error)?;
    Ok(outcome)
}

fn insert_tombstone_and_purge_outbox(
    tx: &Transaction<'_>,
    verified: &VerifiedTombstone,
    tombstone_cbor: &[u8],
) -> Result<bool, PiiStoreError> {
    validate_nonzero_uuid(&verified.tenant_id)?;
    validate_nonzero_uuid(&verified.party_ref)?;
    validate_envelope_len(tombstone_cbor, MAX_PII_TOMBSTONE_BYTES)?;
    let inserted = tx
        .execute(
            "INSERT OR IGNORE INTO local_party_tombstones \
             (tenant_id, party_ref, erase_envelope_hash, erased_at_us, tombstone) \
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                verified.tenant_id.as_slice(),
                verified.party_ref.as_slice(),
                verified.erase_envelope_hash.as_slice(),
                verified.erased_at,
                tombstone_cbor,
            ],
        )
        .map_err(map_statement_error)?;
    tx.execute(
        "DELETE FROM pii_outbox WHERE tenant_id = ?1 AND party_ref = ?2",
        params![verified.tenant_id.as_slice(), verified.party_ref.as_slice()],
    )
    .map_err(map_statement_error)?;
    Ok(inserted > 0)
}

/// Applies a verified tombstone idempotently, deletes `local_party_pii` and `pii_outbox` rows
/// for `(tenant_id, party_ref)`, and runs a light `PRAGMA incremental_vacuum;` when PII was removed.
/// Returns `true` if newly inserted, `false` if already present (idempotent).
pub fn apply_verified_pii_tombstone(
    conn: &mut Connection,
    verified: &VerifiedTombstone,
    tombstone_cbor: &[u8],
) -> Result<bool, PiiStoreError> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(map_statement_error)?;
    let inserted = insert_tombstone_and_purge_outbox(&tx, verified, tombstone_cbor)?;
    let deleted_pii = tx
        .execute(
            "DELETE FROM local_party_pii WHERE tenant_id = ?1 AND party_ref = ?2",
            params![verified.tenant_id.as_slice(), verified.party_ref.as_slice()],
        )
        .map_err(map_statement_error)?;
    tx.commit().map_err(map_statement_error)?;
    if deleted_pii > 0 {
        let _ = run_light_incremental_vacuum(conn);
    }
    Ok(inserted)
}

/// Applies a verified tombstone during `RecoveryDrainOnly` (`U-09`): inserts the tombstone
/// idempotently and removes matching `pii_outbox` rows without touching `local_party_pii`.
pub fn apply_drain_tombstone(
    conn: &mut Connection,
    verified: &VerifiedTombstone,
    tombstone_cbor: &[u8],
) -> Result<bool, PiiStoreError> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(map_statement_error)?;
    let inserted = insert_tombstone_and_purge_outbox(&tx, verified, tombstone_cbor)?;
    tx.commit().map_err(map_statement_error)?;
    Ok(inserted)
}

fn run_light_incremental_vacuum(conn: &Connection) -> Result<(), DomainError> {
    if !conn.is_autocommit() {
        return Ok(());
    }
    let mut stmt = conn
        .prepare("PRAGMA incremental_vacuum;")
        .map_err(map_statement_error)?;
    let mut rows = stmt.query([]).map_err(map_statement_error)?;
    while rows.next().map_err(map_statement_error)?.is_some() {}
    Ok(())
}

/// Lists all active `local_party_pii` rows for `tenant_id` (used to build the RAM index in `H5-eta1`).
pub fn list_active_party_pii(
    conn: &Connection,
    tenant_id: &[u8; UUID_LEN],
) -> Result<Vec<StoredPartyPii>, PiiStoreError> {
    let mut stmt = conn
        .prepare(
            "SELECT tenant_id, party_ref, version_occurred_at_us, version_hash, envelope \
             FROM local_party_pii WHERE tenant_id = ?1 ORDER BY party_ref ASC",
        )
        .map_err(map_statement_error)?;
    let mut rows = stmt
        .query(params![tenant_id.as_slice()])
        .map_err(map_statement_error)?;
    let mut out = Vec::new();
    while let Some(row) = rows.next().map_err(map_statement_error)? {
        let t_vec: Vec<u8> = row.get(0).map_err(map_statement_error)?;
        let p_vec: Vec<u8> = row.get(1).map_err(map_statement_error)?;
        let version_occurred_at_us: i64 = row.get(2).map_err(map_statement_error)?;
        let h_vec: Vec<u8> = row.get(3).map_err(map_statement_error)?;
        let envelope: Vec<u8> = row.get(4).map_err(map_statement_error)?;
        out.push(StoredPartyPii {
            tenant_id: vec_to_uuid(&t_vec)?,
            party_ref: vec_to_uuid(&p_vec)?,
            version_occurred_at_us,
            version_hash: vec_to_hash32(&h_vec)?,
            envelope,
        });
    }
    Ok(out)
}

/// Reads the opaque envelope bytes for `(tenant_id, party_ref)` if active.
pub fn get_party_pii_envelope(
    conn: &Connection,
    tenant_id: &[u8; UUID_LEN],
    party_ref: &[u8; UUID_LEN],
) -> Result<Option<Vec<u8>>, PiiStoreError> {
    conn.query_row(
        "SELECT envelope FROM local_party_pii WHERE tenant_id = ?1 AND party_ref = ?2",
        params![tenant_id.as_slice(), party_ref.as_slice()],
        |row| row.get(0),
    )
    .optional()
    .map_err(|e| PiiStoreError::Database(map_statement_error(e)))
}

/// Returns `true` if a tombstone exists for `(tenant_id, party_ref)`.
pub fn has_party_tombstone(
    conn: &Connection,
    tenant_id: &[u8; UUID_LEN],
    party_ref: &[u8; UUID_LEN],
) -> Result<bool, PiiStoreError> {
    let found: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM local_party_tombstones WHERE tenant_id = ?1 AND party_ref = ?2",
            params![tenant_id.as_slice(), party_ref.as_slice()],
            |row| row.get(0),
        )
        .optional()
        .map_err(map_statement_error)?;
    Ok(found.is_some())
}

/// Lists all tombstones for `tenant_id`.
pub fn list_party_tombstones(
    conn: &Connection,
    tenant_id: &[u8; UUID_LEN],
) -> Result<Vec<StoredPartyTombstone>, PiiStoreError> {
    let mut stmt = conn
        .prepare(
            "SELECT tenant_id, party_ref, erase_envelope_hash, erased_at_us, tombstone \
             FROM local_party_tombstones WHERE tenant_id = ?1 ORDER BY party_ref ASC",
        )
        .map_err(map_statement_error)?;
    let mut rows = stmt
        .query(params![tenant_id.as_slice()])
        .map_err(map_statement_error)?;
    let mut out = Vec::new();
    while let Some(row) = rows.next().map_err(map_statement_error)? {
        let t_vec: Vec<u8> = row.get(0).map_err(map_statement_error)?;
        let p_vec: Vec<u8> = row.get(1).map_err(map_statement_error)?;
        let h_vec: Vec<u8> = row.get(2).map_err(map_statement_error)?;
        let erased_at_us: i64 = row.get(3).map_err(map_statement_error)?;
        let tombstone: Vec<u8> = row.get(4).map_err(map_statement_error)?;
        out.push(StoredPartyTombstone {
            tenant_id: vec_to_uuid(&t_vec)?,
            party_ref: vec_to_uuid(&p_vec)?,
            erase_envelope_hash: vec_to_hash32(&h_vec)?,
            erased_at_us,
            tombstone,
        });
    }
    Ok(out)
}

/// Lists up to `limit` `Pending` or in-flight `Sent` rows from `pii_outbox` for `tenant_id`.
/// Including `Sent` prevents post-crash/wipe drain deadlock (upload is idempotent by hash).
pub fn list_pending_pii_outbox(
    conn: &Connection,
    tenant_id: &[u8; UUID_LEN],
    limit: usize,
) -> Result<Vec<PendingPiiOutboxEntry>, PiiStoreError> {
    let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
    let mut stmt = conn
        .prepare(
            "SELECT envelope_hash, tenant_id, party_ref, envelope \
             FROM pii_outbox WHERE tenant_id = ?1 AND status IN (?2, ?3) \
             ORDER BY envelope_hash ASC LIMIT ?4",
        )
        .map_err(map_statement_error)?;
    let mut rows = stmt
        .query(params![
            tenant_id.as_slice(),
            PII_OUTBOX_STATUS_PENDING,
            PII_OUTBOX_STATUS_SENT,
            limit_i64
        ])
        .map_err(map_statement_error)?;
    let mut out = Vec::new();
    while let Some(row) = rows.next().map_err(map_statement_error)? {
        let h_vec: Vec<u8> = row.get(0).map_err(map_statement_error)?;
        let t_vec: Vec<u8> = row.get(1).map_err(map_statement_error)?;
        let p_vec: Vec<u8> = row.get(2).map_err(map_statement_error)?;
        let envelope: Vec<u8> = row.get(3).map_err(map_statement_error)?;
        out.push(PendingPiiOutboxEntry {
            envelope_hash: vec_to_hash32(&h_vec)?,
            tenant_id: vec_to_uuid(&t_vec)?,
            party_ref: vec_to_uuid(&p_vec)?,
            envelope,
        });
    }
    Ok(out)
}

/// Marks a `Pending` `pii_outbox` entry as `Sent`. Returns `true` if updated.
pub fn mark_pii_outbox_sent(
    conn: &Connection,
    envelope_hash: &[u8; HASH_LEN],
) -> Result<bool, PiiStoreError> {
    let changed = conn
        .execute(
            "UPDATE pii_outbox SET status = ?1 \
             WHERE envelope_hash = ?2 AND status = ?3",
            params![
                PII_OUTBOX_STATUS_SENT,
                envelope_hash.as_slice(),
                PII_OUTBOX_STATUS_PENDING
            ],
        )
        .map_err(map_statement_error)?;
    Ok(changed > 0)
}

/// Deletes an acknowledged `pii_outbox` entry. Returns `true` if a row was removed.
pub fn delete_acked_pii_outbox(
    conn: &Connection,
    envelope_hash: &[u8; HASH_LEN],
) -> Result<bool, PiiStoreError> {
    let deleted = conn
        .execute(
            "DELETE FROM pii_outbox WHERE envelope_hash = ?1",
            params![envelope_hash.as_slice()],
        )
        .map_err(map_statement_error)?;
    Ok(deleted > 0)
}

/// Marks a `pii_outbox` entry as permanently rejected with `reject_code`. Returns `true` if updated.
pub fn mark_pii_outbox_permanent_rejected(
    conn: &Connection,
    envelope_hash: &[u8; HASH_LEN],
    reject_code: &str,
) -> Result<bool, PiiStoreError> {
    let changed = conn
        .execute(
            "UPDATE pii_outbox SET status = ?1, reject_code = ?2 WHERE envelope_hash = ?3",
            params![
                PII_OUTBOX_STATUS_REJECTED_PERMANENT,
                reject_code,
                envelope_hash.as_slice()
            ],
        )
        .map_err(map_statement_error)?;
    Ok(changed > 0)
}

/// Counts `Pending`, `Sent`, and `RejectedPermanent` rows in `pii_outbox` for `tenant_id`.
pub fn pii_outbox_drain_status(
    conn: &Connection,
    tenant_id: &[u8; UUID_LEN],
) -> Result<PiiOutboxDrainStatus, PiiStoreError> {
    let (pending, sent, failed): (i64, i64, i64) = conn
        .query_row(
            "SELECT \
                 COALESCE(SUM(CASE WHEN status = ?2 THEN 1 ELSE 0 END), 0), \
                 COALESCE(SUM(CASE WHEN status = ?3 THEN 1 ELSE 0 END), 0), \
                 COALESCE(SUM(CASE WHEN status = ?4 THEN 1 ELSE 0 END), 0) \
             FROM pii_outbox WHERE tenant_id = ?1",
            params![
                tenant_id.as_slice(),
                PII_OUTBOX_STATUS_PENDING,
                PII_OUTBOX_STATUS_SENT,
                PII_OUTBOX_STATUS_REJECTED_PERMANENT
            ],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .map_err(map_statement_error)?;
    Ok(PiiOutboxDrainStatus {
        pending_count: i64_to_usize(pending)?,
        sent_count: i64_to_usize(sent)?,
        permanent_failed_count: i64_to_usize(failed)?,
    })
}

fn insert_verify_key(
    tx: &Transaction<'_>,
    tenant_id: &[u8; UUID_LEN],
    key: &PiiServerKey,
) -> Result<bool, PiiStoreError> {
    tx.execute(
        "INSERT INTO local_pii_verify_keys \
         (tenant_id, server_key_id, ed25519_pub, key_state) VALUES (?1, ?2, ?3, ?4)",
        params![
            tenant_id.as_slice(),
            key.key_id.as_slice(),
            key.ed25519_pub.as_slice(),
            key_state_code(key.state),
        ],
    )
    .map_err(map_statement_error)?;
    Ok(true)
}

fn upsert_one_verify_key(
    tx: &Transaction<'_>,
    tenant_id: &[u8; UUID_LEN],
    key: &PiiServerKey,
) -> Result<bool, PiiStoreError> {
    validate_nonzero_uuid(&key.key_id)?;
    let existing: Option<(Vec<u8>, i64)> = tx
        .query_row(
            "SELECT ed25519_pub, key_state FROM local_pii_verify_keys \
             WHERE tenant_id = ?1 AND server_key_id = ?2",
            params![tenant_id.as_slice(), key.key_id.as_slice()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(map_statement_error)?;
    let Some((pub_vec, cur_state)) = existing else {
        return insert_verify_key(tx, tenant_id, key);
    };
    if pub_vec.as_slice() != key.ed25519_pub.as_slice() {
        return Err(PiiStoreError::VerifyKeyConflict);
    }
    if cur_state == VERIFY_KEY_STATE_ACTIVE && key.state == ServerKeyState::VerifyOnly {
        tx.execute(
            "UPDATE local_pii_verify_keys SET key_state = ?1 \
             WHERE tenant_id = ?2 AND server_key_id = ?3",
            params![
                VERIFY_KEY_STATE_VERIFY_ONLY,
                tenant_id.as_slice(),
                key.key_id.as_slice()
            ],
        )
        .map_err(map_statement_error)?;
        return Ok(true);
    }
    Ok(false)
}

/// Append-only upsert of server tombstone verification keys (`N-03`).
/// Rejects conflicting `ed25519_pub` for an existing `(tenant_id, server_key_id)`, allows
/// `Active -> VerifyOnly` transitions, and never deletes keys.
pub fn upsert_pii_verify_keys(
    conn: &mut Connection,
    tenant_id: &[u8; UUID_LEN],
    keys: &[PiiServerKey],
) -> Result<usize, PiiStoreError> {
    validate_nonzero_uuid(tenant_id)?;
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(map_statement_error)?;
    let mut changed = 0usize;
    for key in keys {
        if upsert_one_verify_key(&tx, tenant_id, key)? {
            changed = changed.saturating_add(1);
        }
    }
    tx.commit().map_err(map_statement_error)?;
    Ok(changed)
}

/// Lists all stored server tombstone verification keys for `tenant_id`.
pub fn list_pii_verify_keys(
    conn: &Connection,
    tenant_id: &[u8; UUID_LEN],
) -> Result<Vec<PiiServerKey>, PiiStoreError> {
    let mut stmt = conn
        .prepare(
            "SELECT server_key_id, ed25519_pub, key_state FROM local_pii_verify_keys \
             WHERE tenant_id = ?1 ORDER BY server_key_id ASC",
        )
        .map_err(map_statement_error)?;
    let mut rows = stmt
        .query(params![tenant_id.as_slice()])
        .map_err(map_statement_error)?;
    let mut out = Vec::new();
    while let Some(row) = rows.next().map_err(map_statement_error)? {
        let id_vec: Vec<u8> = row.get(0).map_err(map_statement_error)?;
        let pub_vec: Vec<u8> = row.get(1).map_err(map_statement_error)?;
        let state_code: i64 = row.get(2).map_err(map_statement_error)?;
        let ed25519_pub = <[u8; ED25519_PUBKEY_LEN]>::try_from(pub_vec.as_slice())
            .map_err(|_| PiiStoreError::Database(DomainError::DatabaseCorrupt))?;
        out.push(PiiServerKey {
            key_id: vec_to_uuid(&id_vec)?,
            ed25519_pub,
            state: parse_key_state(state_code)?,
        });
    }
    Ok(out)
}

/// Reads the monotonic `local_meta['pii_sync_seq']` watermark (returns `0` when absent).
pub fn read_pii_sync_seq(conn: &Connection) -> Result<i64, PiiStoreError> {
    let raw: Option<String> = conn
        .query_row(
            "SELECT value FROM local_meta WHERE key = ?1",
            params![META_KEY_PII_SYNC_SEQ],
            |row| row.get(0),
        )
        .optional()
        .map_err(map_statement_error)?;
    match raw {
        None => Ok(0),
        Some(text) => text
            .parse::<i64>()
            .ok()
            .filter(|v| *v >= 0)
            .ok_or(PiiStoreError::Database(DomainError::DatabaseCorrupt)),
    }
}

/// Advances `local_meta['pii_sync_seq']` monotonically.
/// Fails closed with [`PiiStoreError::SyncSeqRegression`] when `next_seq < 0` or `next_seq < current`.
pub fn advance_pii_sync_seq(conn: &mut Connection, next_seq: i64) -> Result<i64, PiiStoreError> {
    if next_seq < 0 {
        return Err(PiiStoreError::SyncSeqRegression);
    }
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(map_statement_error)?;
    let current = match read_meta_text(&tx, META_KEY_PII_SYNC_SEQ)? {
        None => 0,
        Some(text) => text
            .parse::<i64>()
            .ok()
            .filter(|v| *v >= 0)
            .ok_or(PiiStoreError::Database(DomainError::DatabaseCorrupt))?,
    };
    if next_seq < current {
        return Err(PiiStoreError::SyncSeqRegression);
    }
    tx.execute(
        "INSERT OR REPLACE INTO local_meta (key, value) VALUES (?1, ?2)",
        params![META_KEY_PII_SYNC_SEQ, next_seq.to_string()],
    )
    .map_err(map_statement_error)?;
    tx.commit().map_err(map_statement_error)?;
    Ok(next_seq)
}
