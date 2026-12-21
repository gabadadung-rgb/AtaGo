//! SQLCipher primitives for `H4-zeta` vault recovery (`RFC vault-recovery-v1` §3.5, §6.4, §7.2–§7.3).
//!
//! Provides:
//! 1. Post-decryption `(tenant_id, device_id)` cross-checking against `local_meta` and the four
//!    `tenant_id`-scoped tables (and paired verification against `owner_vault.db`).
//! 2. Atomic `BEGIN IMMEDIATE` `RecoveryDrainOnly` purge returning Zero-HPP
//!    [`PurgedExternalTenderWarning`] records while keeping `local_events` and `sync_outbox` intact.
//! 3. Honest outbox drain status (`D7`) reporting `NeedsRecovery` rows separately.
//! 4. Early-exit integer-only `SYNC_OVERDUE` scan (`D8`) backed by `idx_local_events_created_at`.

use std::path::Path;

use atago_core::cbor::{decode_deterministic, CborValue};
use atago_core::clock_drift_check::OfflinePolicy;
use atago_core::constants::{
    HASH_LEN, KEY_PAYLOAD, KEY_TYPE, MIN_OFFLINE_NORMAL_AGE_MICROS, UUID_LEN, VAULT_DEK_LEN,
};
use atago_core::error::DomainError;
use atago_core::ids::DeviceId;
use atago_core::pii_envelope::{PiiServerKey, VerifiedTombstone};
use atago_core::type_registry::{TimePolicy, TypeRegistry};
use rusqlite::{params, OptionalExtension, Transaction, TransactionBehavior};

use crate::owner_vault::OwnerVaultDb;
use crate::pii_store::{self, PendingPiiOutboxEntry, PiiOutboxDrainStatus, PiiStoreError};
use crate::record::{
    read_last_local_occurred_at, read_meta_text, verify_tx_device_id, META_KEY_MLDSA_BLOB,
    OUTBOX_STATUS_NEEDS_RECOVERY, OUTBOX_STATUS_PENDING, OUTBOX_STATUS_SENT,
};
use crate::tender_sagas::TenderSagaStatus;
use crate::{map_statement_error, LocalDb};

/// Percentage thresholds defined by `RFC vault-recovery-v1` §7.4 (`D9`).
pub const SYNC_OVERDUE_WARNING_PCT: u8 = 50;
pub const SYNC_OVERDUE_URGENT_PCT: u8 = 80;
pub const SYNC_OVERDUE_OVERDUE_PCT: u8 = 100;

const SQL_CHECK_PRESET_TENANT: &str =
    "SELECT 1 FROM tenant_preset_state WHERE tenant_id <> ?1 LIMIT 1";
const SQL_CHECK_ROSTER_TENANT: &str =
    "SELECT 1 FROM store_roster_cache WHERE tenant_id <> ?1 LIMIT 1";
const SQL_CHECK_PARKED_TENANT: &str = "SELECT 1 FROM parked_carts WHERE tenant_id <> ?1 LIMIT 1";
const SQL_CHECK_SAGA_TENANT: &str = "SELECT 1 FROM tender_sagas WHERE tenant_id <> ?1 LIMIT 1";
const SQL_CHECK_PII_TENANT: &str = "SELECT 1 FROM local_party_pii WHERE tenant_id <> ?1 LIMIT 1";
const SQL_CHECK_TOMBSTONE_TENANT: &str =
    "SELECT 1 FROM local_party_tombstones WHERE tenant_id <> ?1 LIMIT 1";
const SQL_CHECK_PII_OUTBOX_TENANT: &str = "SELECT 1 FROM pii_outbox WHERE tenant_id <> ?1 LIMIT 1";
const SQL_CHECK_PII_KEYS_TENANT: &str =
    "SELECT 1 FROM local_pii_verify_keys WHERE tenant_id <> ?1 LIMIT 1";

const SQL_SELECT_RISKY_SAGAS: &str = "
    SELECT saga_id, owner_actor_id, status, net_payable_minor,
           captured_external_legs, pending_external_legs
    FROM tender_sagas
    WHERE status NOT IN ('SEALED', 'ABORTED_COMPENSATED')
      AND (captured_external_legs > 0
           OR pending_external_legs > 0
           OR status = 'COMPENSATING_REQUIRED')
    ORDER BY updated_at ASC, saga_id ASC
";

const SQL_DELETE_MLDSA_BLOB: &str = "DELETE FROM local_meta WHERE key = ?1";
const SQL_DELETE_PARKED_CARTS: &str = "DELETE FROM parked_carts";
const SQL_DELETE_TENDER_SAGAS: &str = "DELETE FROM tender_sagas";
const SQL_DELETE_LOCAL_PARTY_PII: &str = "DELETE FROM local_party_pii";

const SQL_OUTBOX_DRAIN_COUNTS: &str = "
    SELECT
        COALESCE(SUM(CASE WHEN status = ?1 THEN 1 ELSE 0 END), 0),
        COALESCE(SUM(CASE WHEN status = ?2 THEN 1 ELSE 0 END), 0),
        COALESCE(SUM(CASE WHEN status = ?3 THEN 1 ELSE 0 END), 0)
    FROM sync_outbox
";

/// SQL query backing the early-exit `SYNC_OVERDUE` scan via `idx_local_events_created_at`.
pub const SQL_SYNC_OVERDUE_SCAN: &str = "
    SELECT e.created_at, e.cbor
    FROM local_events e
    INNER JOIN sync_outbox o ON o.event_id = e.event_id
    WHERE o.status IN (?1, ?2)
    ORDER BY e.created_at ASC
";

/// Zero-HPP warning for a purged non-terminal `tender_sagas` row carrying external legs or
/// requiring compensation (`RFC vault-recovery-v1` §6.4, `D6`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PurgedExternalTenderWarning {
    pub saga_id: [u8; UUID_LEN],
    pub owner_actor_id: [u8; UUID_LEN],
    pub status: TenderSagaStatus,
    pub net_payable_minor: i64,
    pub captured_external_leg_count: usize,
    pub pending_external_leg_count: usize,
}

/// Summary of local `sync_outbox` drain progress (`D7`, `RFC vault-recovery-v1` §6.4.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutboxDrainStatus {
    pub pending_count: usize,
    pub sent_count: usize,
    pub unrecoverable_needs_recovery_count: usize,
}

impl OutboxDrainStatus {
    /// True when no `PENDING` (`0`) or `SENT` (`1`) rows remain.
    /// `NeedsRecovery` (`5`) rows do not block draining and are reported separately.
    pub const fn is_outbox_drained(self) -> bool {
        self.pending_count == 0 && self.sent_count == 0
    }
}

/// Output of the early-exit `SYNC_OVERDUE` scan (`D8`, `RFC vault-recovery-v1` §7.2–§7.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyncOverdueScan {
    pub oldest_strict_lww_age_us: Option<u64>,
    pub oldest_offline_pos_age_us: Option<u64>,
    pub now_us: i64,
    pub scanned_rows: usize,
}

impl SyncOverdueScan {
    /// Returns true if either category meets or exceeds `pct`% of its policy window (integer-only).
    pub fn meets_threshold_pct(self, offline_policy: OfflinePolicy, pct: u8) -> bool {
        let strict_window = u64::try_from(MIN_OFFLINE_NORMAL_AGE_MICROS).unwrap_or(0);
        let offline_window = u64::try_from(offline_policy.max_normal_age_micros()).unwrap_or(0);
        let strict_hit = self
            .oldest_strict_lww_age_us
            .is_some_and(|age| meets_overdue_threshold_pct(age, strict_window, pct));
        let offline_hit = self
            .oldest_offline_pos_age_us
            .is_some_and(|age| meets_overdue_threshold_pct(age, offline_window, pct));
        strict_hit || offline_hit
    }

    /// Returns the highest crossed threshold among `100`, `80`, and `50`, or `None`.
    pub fn highest_threshold_pct(self, offline_policy: OfflinePolicy) -> Option<u8> {
        [
            SYNC_OVERDUE_OVERDUE_PCT,
            SYNC_OVERDUE_URGENT_PCT,
            SYNC_OVERDUE_WARNING_PCT,
        ]
        .into_iter()
        .find(|&pct| self.meets_threshold_pct(offline_policy, pct))
    }
}

/// Computes `max(local_wall_clock_us, last_local_occurred_at_us)` for monotonic age checks.
pub const fn compute_effective_now_us(
    local_wall_clock_us: i64,
    last_local_occurred_at_us: Option<i64>,
) -> i64 {
    match last_local_occurred_at_us {
        Some(last) if last > local_wall_clock_us => last,
        _ => local_wall_clock_us,
    }
}

/// Computes non-negative integer age in microseconds, clamping negative differences to `0`.
pub fn compute_age_us(now_us: i64, event_created_at_us: i64) -> u64 {
    let diff = i128::from(now_us) - i128::from(event_created_at_us);
    if diff <= 0 {
        0
    } else {
        u64::try_from(diff).unwrap_or(u64::MAX)
    }
}

/// Integer-only overdue threshold check: `age_us * 100 >= window_us * pct`.
pub fn meets_overdue_threshold_pct(age_us: u64, window_us: u64, pct: u8) -> bool {
    if window_us == 0 {
        return false;
    }
    u128::from(age_us).saturating_mul(100) >= u128::from(window_us).saturating_mul(u128::from(pct))
}

/// SQLCipher handle opened directly with `DEK_main` for `RecoveryDrainOnly` operations
/// without requiring a normal Owner session.
pub struct RecoveryVaultDb {
    db: LocalDb,
}

impl RecoveryVaultDb {
    /// Opens `vault.db` directly with `dek_main`.
    pub fn open(path: &Path, dek_main: &[u8; VAULT_DEK_LEN]) -> Result<Self, DomainError> {
        let db = LocalDb::open(path, dek_main)?;
        Ok(Self { db })
    }

    /// Verifies `local_meta['device_id']` and every populated `tenant_id`-scoped table
    /// (`tenant_preset_state`, `store_roster_cache`, `parked_carts`, `tender_sagas`,
    /// `local_party_pii`, `local_party_tombstones`, `pii_outbox`, `local_pii_verify_keys`).
    pub fn verify_identity(
        &self,
        expected_tenant_id: &[u8; UUID_LEN],
        expected_device_id: &DeviceId,
    ) -> Result<(), DomainError> {
        let tx = Transaction::new_unchecked(&self.db.conn, TransactionBehavior::Deferred)
            .map_err(map_statement_error)?;
        verify_tx_device_id(&tx, expected_device_id)?;
        for sql in [
            SQL_CHECK_PRESET_TENANT,
            SQL_CHECK_ROSTER_TENANT,
            SQL_CHECK_PARKED_TENANT,
            SQL_CHECK_SAGA_TENANT,
            SQL_CHECK_PII_TENANT,
            SQL_CHECK_TOMBSTONE_TENANT,
            SQL_CHECK_PII_OUTBOX_TENANT,
            SQL_CHECK_PII_KEYS_TENANT,
        ] {
            check_table_tenant_id(&tx, sql, expected_tenant_id)?;
        }
        tx.commit().map_err(map_statement_error)
    }

    /// Runs the atomic `BEGIN IMMEDIATE` `RecoveryDrainOnly` purge (`RFC §6.4`, `D6`, `U-09`).
    /// Reads risky non-terminal `tender_sagas` before deleting `mldsa65_seed_blob`,
    /// `parked_carts`, `tender_sagas`, and `local_party_pii`; preserves `local_events`,
    /// `sync_outbox`, `local_party_tombstones`, `local_pii_verify_keys`, `pii_outbox`, and
    /// all other `local_meta` keys byte-for-byte.
    pub fn purge_for_recovery_drain(
        &mut self,
    ) -> Result<Vec<PurgedExternalTenderWarning>, DomainError> {
        let tx = self
            .db
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_statement_error)?;
        let warnings = read_risky_tender_sagas(&tx)?;
        tx.execute(SQL_DELETE_MLDSA_BLOB, params![META_KEY_MLDSA_BLOB])
            .map_err(map_statement_error)?;
        tx.execute(SQL_DELETE_PARKED_CARTS, [])
            .map_err(map_statement_error)?;
        tx.execute(SQL_DELETE_TENDER_SAGAS, [])
            .map_err(map_statement_error)?;
        tx.execute(SQL_DELETE_LOCAL_PARTY_PII, [])
            .map_err(map_statement_error)?;
        tx.commit().map_err(map_statement_error)?;
        Ok(warnings)
    }

    /// Returns `pii_outbox` drain progress for `upload_only` recovery sync (`U-09`).
    pub fn pii_outbox_drain_status(
        &self,
        tenant_id: &[u8; UUID_LEN],
    ) -> Result<PiiOutboxDrainStatus, PiiStoreError> {
        pii_store::pii_outbox_drain_status(&self.db.conn, tenant_id)
    }

    /// Lists up to `limit` `Pending` rows in `pii_outbox` for `upload_only` drain.
    pub fn list_pending_pii_outbox(
        &self,
        tenant_id: &[u8; UUID_LEN],
        limit: usize,
    ) -> Result<Vec<PendingPiiOutboxEntry>, PiiStoreError> {
        pii_store::list_pending_pii_outbox(&self.db.conn, tenant_id, limit)
    }

    /// Deletes an acknowledged row from `pii_outbox` during `upload_only` drain.
    pub fn delete_acked_pii_outbox(
        &mut self,
        envelope_hash: &[u8; HASH_LEN],
    ) -> Result<bool, PiiStoreError> {
        pii_store::delete_acked_pii_outbox(&self.db.conn, envelope_hash)
    }

    /// Marks a `pii_outbox` row permanently rejected during `upload_only` drain.
    pub fn mark_pii_outbox_permanent_rejected(
        &mut self,
        envelope_hash: &[u8; HASH_LEN],
        reject_code: &str,
    ) -> Result<bool, PiiStoreError> {
        pii_store::mark_pii_outbox_permanent_rejected(&self.db.conn, envelope_hash, reject_code)
    }

    /// Lists append-only server tombstone verification keys preserved across `RecoveryDrainOnly`.
    pub fn list_pii_verify_keys(
        &self,
        tenant_id: &[u8; UUID_LEN],
    ) -> Result<Vec<PiiServerKey>, PiiStoreError> {
        pii_store::list_pii_verify_keys(&self.db.conn, tenant_id)
    }

    /// Applies a verified tombstone during `upload_only` drain without writing `local_party_pii`.
    pub fn apply_drain_tombstone(
        &mut self,
        verified: &VerifiedTombstone,
        tombstone_cbor: &[u8],
    ) -> Result<bool, PiiStoreError> {
        pii_store::apply_drain_tombstone(&mut self.db.conn, verified, tombstone_cbor)
    }

    /// Returns true if `local_meta['mldsa65_seed_blob']` is still present.
    /// Supports anti-rollback (`2 -> 1`) detection in `H4-η`.
    pub fn has_mldsa65_seed_blob(&self) -> Result<bool, DomainError> {
        self.db.has_mldsa65_seed_blob()
    }

    /// Reads current `sync_outbox` drain status (`D7`, `RFC §6.4.4`).
    pub fn outbox_drain_status(&self) -> Result<OutboxDrainStatus, DomainError> {
        self.db.outbox_drain_status()
    }

    /// Scans active (`PENDING`/`SENT`) `local_events` ordered by `created_at ASC` with
    /// early-exit once the oldest row for both `StrictLww` and `OfflinePos` is found (`D8`).
    pub fn scan_sync_overdue(
        &self,
        local_wall_clock_us: i64,
        registry: &TypeRegistry,
    ) -> Result<SyncOverdueScan, DomainError> {
        self.db.scan_sync_overdue(local_wall_clock_us, registry)
    }

    /// Returns the SQLite `EXPLAIN QUERY PLAN` detail lines for [`SQL_SYNC_OVERDUE_SCAN`].
    pub fn explain_sync_overdue_plan(&self) -> Result<Vec<String>, DomainError> {
        let mut stmt = self
            .db
            .conn
            .prepare(&format!("EXPLAIN QUERY PLAN {SQL_SYNC_OVERDUE_SCAN}"))
            .map_err(map_statement_error)?;
        let mut rows = stmt
            .query(params![OUTBOX_STATUS_PENDING, OUTBOX_STATUS_SENT])
            .map_err(map_statement_error)?;
        let mut details = Vec::new();
        while let Some(row) = rows.next().map_err(map_statement_error)? {
            details.push(row.get::<_, String>(3).map_err(map_statement_error)?);
        }
        Ok(details)
    }
}

impl LocalDb {
    /// Returns true if `local_meta['mldsa65_seed_blob']` is still present.
    pub fn has_mldsa65_seed_blob(&self) -> Result<bool, DomainError> {
        let tx = Transaction::new_unchecked(&self.conn, TransactionBehavior::Deferred)
            .map_err(map_statement_error)?;
        let present = read_meta_text(&tx, META_KEY_MLDSA_BLOB)?.is_some();
        tx.commit().map_err(map_statement_error)?;
        Ok(present)
    }

    /// Reads current `sync_outbox` drain status (`D7`, `RFC §6.4.4`).
    pub fn outbox_drain_status(&self) -> Result<OutboxDrainStatus, DomainError> {
        let (pending, sent, needs_recovery): (i64, i64, i64) = self
            .conn
            .query_row(
                SQL_OUTBOX_DRAIN_COUNTS,
                params![
                    OUTBOX_STATUS_PENDING,
                    OUTBOX_STATUS_SENT,
                    OUTBOX_STATUS_NEEDS_RECOVERY
                ],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .map_err(map_statement_error)?;
        Ok(OutboxDrainStatus {
            pending_count: i64_to_usize(pending)?,
            sent_count: i64_to_usize(sent)?,
            unrecoverable_needs_recovery_count: i64_to_usize(needs_recovery)?,
        })
    }

    /// Scans active (`PENDING`/`SENT`) `local_events` ordered by `created_at ASC` with
    /// early-exit once the oldest row for both `StrictLww` and `OfflinePos` is found (`D8`).
    pub fn scan_sync_overdue(
        &self,
        local_wall_clock_us: i64,
        registry: &TypeRegistry,
    ) -> Result<SyncOverdueScan, DomainError> {
        let tx = Transaction::new_unchecked(&self.conn, TransactionBehavior::Deferred)
            .map_err(map_statement_error)?;
        let last_local = read_last_local_occurred_at(&tx)?;
        let now_us = compute_effective_now_us(local_wall_clock_us, last_local);
        let scan = scan_overdue_rows(&tx, now_us, registry)?;
        tx.commit().map_err(map_statement_error)?;
        Ok(scan)
    }
}

/// Verifies `(expected_tenant_id, expected_device_id)` across an existing `owner_vault.db`
/// (`ensure_or_verify_owner_meta`) and `vault.db` (`local_meta` + 4 `tenant_id` tables).
pub fn verify_paired_recovery_identity(
    vault_path: &Path,
    dek_main: &[u8; VAULT_DEK_LEN],
    owner_path: &Path,
    dek_owner: &[u8; VAULT_DEK_LEN],
    expected_tenant_id: &[u8; UUID_LEN],
    expected_device_id: &DeviceId,
) -> Result<RecoveryVaultDb, DomainError> {
    if !owner_path.is_file() || !vault_path.is_file() {
        return Err(DomainError::DatabaseUnavailable);
    }
    let owner_db = OwnerVaultDb::open(
        owner_path,
        dek_owner,
        expected_tenant_id,
        expected_device_id.as_bytes(),
    )?;
    drop(owner_db);
    let vault_db = RecoveryVaultDb::open(vault_path, dek_main)?;
    vault_db.verify_identity(expected_tenant_id, expected_device_id)?;
    Ok(vault_db)
}

fn check_table_tenant_id(
    tx: &Transaction<'_>,
    sql: &str,
    expected_tenant_id: &[u8; UUID_LEN],
) -> Result<(), DomainError> {
    let mismatch: Option<i64> = tx
        .query_row(sql, params![expected_tenant_id.as_slice()], |row| {
            row.get(0)
        })
        .optional()
        .map_err(map_statement_error)?;
    if mismatch.is_some() {
        return Err(DomainError::LocalDeviceIdMismatch);
    }
    Ok(())
}

fn read_risky_tender_sagas(
    tx: &Transaction<'_>,
) -> Result<Vec<PurgedExternalTenderWarning>, DomainError> {
    let mut stmt = tx
        .prepare(SQL_SELECT_RISKY_SAGAS)
        .map_err(map_statement_error)?;
    let mut rows = stmt.query([]).map_err(map_statement_error)?;
    let mut warnings = Vec::new();
    while let Some(row) = rows.next().map_err(map_statement_error)? {
        warnings.push(decode_warning_row(row)?);
    }
    Ok(warnings)
}

fn decode_warning_row(row: &rusqlite::Row<'_>) -> Result<PurgedExternalTenderWarning, DomainError> {
    let saga_vec: Vec<u8> = row.get(0).map_err(map_statement_error)?;
    let owner_vec: Vec<u8> = row.get(1).map_err(map_statement_error)?;
    let status_raw: String = row.get(2).map_err(map_statement_error)?;
    let net_payable_minor: i64 = row.get(3).map_err(map_statement_error)?;
    let captured: i64 = row.get(4).map_err(map_statement_error)?;
    let pending: i64 = row.get(5).map_err(map_statement_error)?;
    Ok(PurgedExternalTenderWarning {
        saga_id: vec_to_uuid(&saga_vec)?,
        owner_actor_id: vec_to_uuid(&owner_vec)?,
        status: TenderSagaStatus::parse_code(&status_raw)?,
        net_payable_minor,
        captured_external_leg_count: i64_to_usize(captured)?,
        pending_external_leg_count: i64_to_usize(pending)?,
    })
}

fn scan_overdue_rows(
    tx: &Transaction<'_>,
    now_us: i64,
    registry: &TypeRegistry,
) -> Result<SyncOverdueScan, DomainError> {
    let mut stmt = tx
        .prepare(SQL_SYNC_OVERDUE_SCAN)
        .map_err(map_statement_error)?;
    let mut rows = stmt
        .query(params![OUTBOX_STATUS_PENDING, OUTBOX_STATUS_SENT])
        .map_err(map_statement_error)?;
    let mut oldest_strict: Option<u64> = None;
    let mut oldest_offline: Option<u64> = None;
    let mut scanned_rows: usize = 0;
    while let Some(row) = rows.next().map_err(map_statement_error)? {
        let created_at: i64 = row.get(0).map_err(map_statement_error)?;
        let cbor_bytes: Vec<u8> = row.get(1).map_err(map_statement_error)?;
        scanned_rows = scanned_rows.saturating_add(1);
        record_policy_age(
            registry,
            &cbor_bytes,
            compute_age_us(now_us, created_at),
            &mut oldest_strict,
            &mut oldest_offline,
        )?;
        if oldest_strict.is_some() && oldest_offline.is_some() {
            break;
        }
    }
    Ok(SyncOverdueScan {
        oldest_strict_lww_age_us: oldest_strict,
        oldest_offline_pos_age_us: oldest_offline,
        now_us,
        scanned_rows,
    })
}

fn record_policy_age(
    registry: &TypeRegistry,
    envelope_cbor: &[u8],
    age_us: u64,
    oldest_strict: &mut Option<u64>,
    oldest_offline: &mut Option<u64>,
) -> Result<(), DomainError> {
    let event_type = extract_envelope_event_type(envelope_cbor)?;
    match registry.time_policy(&event_type) {
        TimePolicy::StrictLww if oldest_strict.is_none() => *oldest_strict = Some(age_us),
        TimePolicy::OfflinePos if oldest_offline.is_none() => *oldest_offline = Some(age_us),
        _ => {}
    }
    Ok(())
}

fn extract_envelope_event_type(envelope_cbor: &[u8]) -> Result<String, DomainError> {
    let root = decode_deterministic(envelope_cbor).map_err(|_| DomainError::DatabaseCorrupt)?;
    let CborValue::Map(entries) = root else {
        return Err(DomainError::DatabaseCorrupt);
    };
    let payload_bytes = entries
        .iter()
        .find_map(|(k, v)| match (*k, v) {
            (KEY_PAYLOAD, CborValue::Bytes(bytes)) => Some(*bytes),
            _ => None,
        })
        .ok_or(DomainError::DatabaseCorrupt)?;
    let payload = decode_deterministic(payload_bytes).map_err(|_| DomainError::DatabaseCorrupt)?;
    let CborValue::Map(payload_entries) = payload else {
        return Err(DomainError::DatabaseCorrupt);
    };
    payload_entries
        .iter()
        .find_map(|(k, v)| match (*k, v) {
            (KEY_TYPE, CborValue::Text(event_type)) => Some((*event_type).to_owned()),
            _ => None,
        })
        .ok_or(DomainError::DatabaseCorrupt)
}

fn vec_to_uuid(bytes: &[u8]) -> Result<[u8; UUID_LEN], DomainError> {
    <[u8; UUID_LEN]>::try_from(bytes).map_err(|_| DomainError::DatabaseCorrupt)
}

fn i64_to_usize(value: i64) -> Result<usize, DomainError> {
    usize::try_from(value).map_err(|_| DomainError::DatabaseCorrupt)
}
