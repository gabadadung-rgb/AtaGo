//! Idle-lock, actor-key, and ML-DSA-65 key gate for the local database (SAD 4.10, 6, §9 #15).
//!
//! The SQLCipher connection (DEK), unlocked actor signer (`ActorSignerPort`), and unlocked device
//! ML-DSA-65 signer (`DeviceMldsaSignerPort`) live inside `GuardedDb` only while a
//! [`VaultSessionPort`] (`VaultSession` or durable `DiskVault`) is unlocked. On idle expiry,
//! shift change, key wipe signal, or `Drop`, all handles are dropped immediately so key material
//! is zeroized.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use atago_core::constants::MLDSA65_PUBKEY_LEN;
use atago_core::constants::{ED25519_PUBKEY_LEN, UUID_LEN};
use atago_core::error::DomainError;
use atago_core::idle_lock::{LockState, MonotonicMicros};
use atago_core::ids::{DeviceId, EventId, Hash32, ItemId};
use atago_core::ports::EntropyPort;
use atago_core::signer::{
    ActorSignerPort, DeviceMldsaSignerPort, DeviceSignerPort, SoftwareMldsa65DeviceSigner,
};
use atago_core::vault_policy::ProtectionAssessment;
use atago_core::vault_unlock::VaultSessionPort;

use crate::catalog_read::{find_catalog_row, list_active_complete_rows};
use crate::lan_bucket_rows::{for_each_lan_bucket_row, LanBucketRow, LanBucketRowsError};
use crate::peer_roster::{
    load_store_roster, read_peer_device_head, save_store_roster, RosterSaveOutcome,
    StoreRosterSnapshot, StoredStoreRoster,
};
use crate::peer_store::{
    classify_existing_peer_event, store_peer_event, store_peer_event_with_clock,
    store_verified_peer_event, PeerClockEffect, PeerEventInput, PeerEventStoreOutcome,
    VerifiedPeerStoreInput,
};
use crate::projection::{
    rebuild_catalog_projection_cache, rebuild_catalog_projection_cache_from_epoch,
    rebuild_catalog_projection_cache_from_epoch_lww, rebuild_catalog_projection_cache_with_lww,
    CatalogCacheEpochCheckpoint, CatalogCacheSnapshotItem, LocalCatalogCacheRow,
    LwwCatalogEpochCheckpoint, LwwCatalogSnapshotItem, LwwServerTailEvent, RebuildCacheReport,
    ServerTailEvent,
};
use crate::record::{
    ensure_or_verify_device_id_with_policy, load_existing_mldsa_signer,
    load_or_provision_mldsa_signer, read_db_last_local_occurred_at, read_local_event_cbor,
    read_protection_report, record_signed, SignedRecordInput, StoredProtectionReport,
};
use crate::recovery::{
    abandon_recovery_event, list_outbox_entries, list_pending_envelopes,
    mark_outbox_sent_and_advance_hwm, read_outbox_entry, read_outbox_envelopes,
    reconcile_sync_status, resign_after_reject, OutboxEntry, ReconcileReport, ResignInput,
    StoredOutboxEnvelope, SyncStatusReply,
};
use crate::snapshot::{CatalogSnapshotBytes, OwnerSnapshot, OwnerSnapshotBytes};
use crate::LocalDb;

mod onboarding_impl;
mod owner_grosir_impl;
pub use onboarding_impl::{AtomicQuickSkuCreateInput, AtomicQuickSkuMergeInput};

/// Local database, actor signer, and ML-DSA-65 signer gated by [`VaultSessionPort`].
pub struct GuardedDb<A: ActorSignerPort, M: DeviceMldsaSignerPort> {
    path: PathBuf,
    device_id: DeviceId,
    db: Option<LocalDb>,
    actor: Option<A>,
    mldsa: Option<M>,
}

impl<A: ActorSignerPort, M: DeviceMldsaSignerPort> Drop for GuardedDb<A, M> {
    fn drop(&mut self) {
        self.purge_secrets();
    }
}

fn open_verified<V: VaultSessionPort>(
    path: &Path,
    session: &mut V,
    device_id: &DeviceId,
    assessment: Option<&ProtectionAssessment>,
    now: MonotonicMicros,
) -> Result<LocalDb, DomainError> {
    let db = session.with_dek(now, |dek| LocalDb::open(path, dek))??;
    ensure_or_verify_device_id_with_policy(&db, device_id, assessment)?;
    Ok(db)
}

impl<A: ActorSignerPort, M: DeviceMldsaSignerPort> GuardedDb<A, M> {
    /// Opens SQLCipher with the session DEK, verifies/initializes `device_id`, and binds keys.
    pub fn open<V: VaultSessionPort>(
        path: &Path,
        session: &mut V,
        device_id: DeviceId,
        actor: A,
        mldsa: M,
        now: MonotonicMicros,
    ) -> Result<Self, DomainError> {
        Self::open_internal(path, session, device_id, actor, mldsa, None, now)
    }

    /// Opens SQLCipher and atomically persists the device protection report in `local_meta`.
    pub fn open_with_policy<V: VaultSessionPort>(
        path: &Path,
        session: &mut V,
        device_id: DeviceId,
        actor: A,
        mldsa: M,
        assessment: &ProtectionAssessment,
        now: MonotonicMicros,
    ) -> Result<Self, DomainError> {
        Self::open_internal(
            path,
            session,
            device_id,
            actor,
            mldsa,
            Some(assessment),
            now,
        )
    }

    fn open_internal<V: VaultSessionPort>(
        path: &Path,
        session: &mut V,
        device_id: DeviceId,
        actor: A,
        mldsa: M,
        assessment: Option<&ProtectionAssessment>,
        now: MonotonicMicros,
    ) -> Result<Self, DomainError> {
        if session.take_key_wipe_request() {
            drop(actor);
            drop(mldsa);
            return Err(DomainError::VaultLocked);
        }
        if mldsa.device_id() != device_id {
            drop(actor);
            drop(mldsa);
            return Err(DomainError::LocalDeviceIdMismatch);
        }
        let db = match open_verified(path, session, &device_id, assessment, now) {
            Ok(db) => db,
            Err(err) => {
                drop(actor);
                drop(mldsa);
                return Err(err);
            }
        };
        Ok(Self {
            path: path.to_path_buf(),
            device_id,
            db: Some(db),
            actor: Some(actor),
            mldsa: Some(mldsa),
        })
    }

    /// Re-opens SQLCipher and binds freshly unlocked actor and ML-DSA-65 keys after PIN re-entry.
    pub fn reopen<V: VaultSessionPort>(
        &mut self,
        session: &mut V,
        actor: A,
        mldsa: M,
        now: MonotonicMicros,
    ) -> Result<(), DomainError> {
        if session.take_key_wipe_request() {
            self.purge_secrets();
            drop(actor);
            drop(mldsa);
            return Err(DomainError::VaultLocked);
        }
        if mldsa.device_id() != self.device_id {
            self.purge_secrets();
            drop(actor);
            drop(mldsa);
            return Err(DomainError::LocalDeviceIdMismatch);
        }
        let db = match open_verified(&self.path, session, &self.device_id, None, now) {
            Ok(db) => db,
            Err(err) => {
                self.purge_secrets();
                drop(actor);
                drop(mldsa);
                return Err(err);
            }
        };
        self.db = Some(db);
        self.actor = Some(actor);
        self.mldsa = Some(mldsa);
        Ok(())
    }

    /// Assembles, signs (Ed25519 + hedged ML-DSA-65), and atomically records one event.
    /// Locks and purges DB connection, actor key, and ML-DSA-65 key if locked or wiped.
    pub fn record<V: VaultSessionPort, D: DeviceSignerPort>(
        &mut self,
        session: &mut V,
        device_signer: &D,
        entropy: &mut dyn EntropyPort,
        now: MonotonicMicros,
        input: &SignedRecordInput<'_>,
    ) -> Result<i64, DomainError> {
        if session.take_key_wipe_request() {
            self.purge_secrets();
            return Err(DomainError::VaultLocked);
        }
        if let Err(error) = session.require_unlocked(now) {
            self.purge_secrets();
            let _ = session.take_key_wipe_request();
            return Err(error);
        }
        if device_signer.device_id() != self.device_id {
            return Err(DomainError::LocalDeviceIdMismatch);
        }
        let db = self.db.as_ref().ok_or(DomainError::VaultLocked)?;
        let actor = self
            .actor
            .as_ref()
            .ok_or(DomainError::ActorKeyUnavailable)?;
        let mldsa = self
            .mldsa
            .as_ref()
            .ok_or(DomainError::DeviceMldsaKeyUnavailable)?;
        if mldsa.device_id() != self.device_id {
            return Err(DomainError::LocalDeviceIdMismatch);
        }
        let occurred_at = record_signed(db, device_signer, mldsa, actor, entropy, input)?;
        if session.touch(now).is_err() {
            self.purge_secrets();
        }
        Ok(occurred_at)
    }

    /// Reconciles a Jalur A `SyncStatusReply` into local state (`sync_outbox`, `device_head`, HLC).
    pub fn reconcile_sync_status<V: VaultSessionPort>(
        &mut self,
        session: &mut V,
        now: MonotonicMicros,
        reply: &SyncStatusReply,
    ) -> Result<ReconcileReport, DomainError> {
        if session.take_key_wipe_request() {
            self.purge_secrets();
            return Err(DomainError::VaultLocked);
        }
        if let Err(error) = session.require_unlocked(now) {
            self.purge_secrets();
            let _ = session.take_key_wipe_request();
            return Err(error);
        }
        let db = self.db.as_ref().ok_or(DomainError::VaultLocked)?;
        let report = reconcile_sync_status(db, &self.device_id, reply)?;
        if session.touch(now).is_err() {
            self.purge_secrets();
        }
        Ok(report)
    }

    /// Re-signs a single `NEEDS_RECOVERY` or `REJECTED(DEVICE_CHAIN_GAP)` event onto the repaired chain.
    pub fn resign_after_reject<V: VaultSessionPort, D: DeviceSignerPort>(
        &mut self,
        session: &mut V,
        device_signer: &D,
        entropy: &mut dyn EntropyPort,
        now: MonotonicMicros,
        input: &ResignInput<'_>,
    ) -> Result<i64, DomainError> {
        if session.take_key_wipe_request() {
            self.purge_secrets();
            return Err(DomainError::VaultLocked);
        }
        if let Err(error) = session.require_unlocked(now) {
            self.purge_secrets();
            let _ = session.take_key_wipe_request();
            return Err(error);
        }
        if device_signer.device_id() != self.device_id {
            return Err(DomainError::LocalDeviceIdMismatch);
        }
        let db = self.db.as_ref().ok_or(DomainError::VaultLocked)?;
        let actor = self
            .actor
            .as_ref()
            .ok_or(DomainError::ActorKeyUnavailable)?;
        let mldsa = self
            .mldsa
            .as_ref()
            .ok_or(DomainError::DeviceMldsaKeyUnavailable)?;
        if mldsa.device_id() != self.device_id {
            return Err(DomainError::LocalDeviceIdMismatch);
        }
        let occurred_at = resign_after_reject(db, device_signer, mldsa, actor, entropy, input)?;
        if session.touch(now).is_err() {
            self.purge_secrets();
        }
        Ok(occurred_at)
    }

    /// Abandons a `NEEDS_RECOVERY` or `REJECTED(DEVICE_CHAIN_GAP)` outbox event by marking it `SUPERSEDED`.
    pub fn abandon_recovery_event<V: VaultSessionPort>(
        &mut self,
        session: &mut V,
        now: MonotonicMicros,
        event_id: EventId,
    ) -> Result<(), DomainError> {
        if session.take_key_wipe_request() {
            self.purge_secrets();
            return Err(DomainError::VaultLocked);
        }
        if let Err(error) = session.require_unlocked(now) {
            self.purge_secrets();
            let _ = session.take_key_wipe_request();
            return Err(error);
        }
        let db = self.db.as_ref().ok_or(DomainError::VaultLocked)?;
        abandon_recovery_event(db, &self.device_id, &event_id)?;
        if session.touch(now).is_err() {
            self.purge_secrets();
        }
        Ok(())
    }

    /// Returns the bound device identifier for this guarded database.
    pub fn device_id(&self) -> DeviceId {
        self.device_id
    }

    /// Reads one `sync_outbox` entry if present.
    pub fn outbox_entry(&self, event_id: &EventId) -> Result<Option<OutboxEntry>, DomainError> {
        let db = self.db.as_ref().ok_or(DomainError::VaultLocked)?;
        read_outbox_entry(db, event_id)
    }

    /// Reads the raw stored deterministic CBOR envelope for one `event_id` if present.
    pub fn read_local_event_cbor(
        &self,
        event_id: &EventId,
    ) -> Result<Option<Vec<u8>>, DomainError> {
        let db = self.db.as_ref().ok_or(DomainError::VaultLocked)?;
        read_local_event_cbor(db, event_id)
    }

    /// Stores one verified LAN peer event. Answers `Inserted` or `AlreadyPresent`.
    pub fn store_peer_event(
        &self,
        input: &PeerEventInput<'_>,
    ) -> Result<PeerEventStoreOutcome, DomainError> {
        let db = self.db.as_ref().ok_or(DomainError::VaultLocked)?;
        if input.device_id == self.device_id {
            return Ok(PeerEventStoreOutcome::OwnDeviceEvent);
        }
        store_peer_event(db, input)
    }

    /// Stores one verified LAN peer event and, in the same transaction, optionally raises
    /// `last_local_occurred_at` to the event time (never lowers it, never for a warned event).
    pub fn store_peer_event_with_clock(
        &self,
        input: &PeerEventInput<'_>,
        effect: PeerClockEffect,
    ) -> Result<PeerEventStoreOutcome, DomainError> {
        let db = self.db.as_ref().ok_or(DomainError::VaultLocked)?;
        if input.device_id == self.device_id {
            return Ok(PeerEventStoreOutcome::OwnDeviceEvent);
        }
        store_peer_event_with_clock(db, input, effect)
    }

    /// Saves a store roster snapshot into `store_roster_cache` with anti-rollback protection.
    pub fn save_store_roster(
        &self,
        snapshot: &StoreRosterSnapshot,
        received_at_micros: i64,
        trusted_server_roster_pub: Option<&[u8; ED25519_PUBKEY_LEN]>,
    ) -> Result<RosterSaveOutcome, DomainError> {
        let db = self.db.as_ref().ok_or(DomainError::VaultLocked)?;
        save_store_roster(db, snapshot, received_at_micros, trusted_server_roster_pub)
    }

    /// Loads the latest cached store roster for `tenant_id`, if present.
    pub fn load_store_roster(
        &self,
        tenant_id: &[u8; UUID_LEN],
    ) -> Result<Option<StoredStoreRoster>, DomainError> {
        let db = self.db.as_ref().ok_or(DomainError::VaultLocked)?;
        load_store_roster(db, tenant_id)
    }

    /// Reads the authoritative local peer chain head for `device_id` (`peer_device_heads`).
    pub fn peer_device_head(&self, device_id: &DeviceId) -> Result<Option<Hash32>, DomainError> {
        let db = self.db.as_ref().ok_or(DomainError::VaultLocked)?;
        read_peer_device_head(db, device_id)
    }

    /// Classifies an incoming peer event before head checks (already present / equivocation / conflict).
    pub fn classify_existing_peer_event(
        &self,
        device_id: &DeviceId,
        event_id: &EventId,
        envelope_cbor: &[u8],
    ) -> Result<Option<PeerEventStoreOutcome>, DomainError> {
        let db = self.db.as_ref().ok_or(DomainError::VaultLocked)?;
        if *device_id == self.device_id {
            return Ok(Some(PeerEventStoreOutcome::OwnDeviceEvent));
        }
        classify_existing_peer_event(db, device_id, event_id, envelope_cbor)
    }

    /// Atomically commits a verified peer event, advances `peer_device_heads`, and updates HLC if requested.
    pub fn store_verified_peer_event(
        &self,
        input: &VerifiedPeerStoreInput<'_>,
    ) -> Result<PeerEventStoreOutcome, DomainError> {
        let db = self.db.as_ref().ok_or(DomainError::VaultLocked)?;
        if input.event.device_id == self.device_id {
            return Ok(PeerEventStoreOutcome::OwnDeviceEvent);
        }
        store_verified_peer_event(db, input)
    }

    /// Streams the rows that feed LAN bucket hashes for `[from_us, to_us_exclusive)`: local
    /// events with outbox status `Pending`/`Sent`/`Acked` plus every peer row, ordered by time
    /// then `event_id`. Rows are never accumulated; the visitor may stop with its own error.
    pub fn for_each_lan_bucket_row<E>(
        &self,
        from_us: i64,
        to_us_exclusive: i64,
        visit: impl FnMut(LanBucketRow<'_>) -> Result<(), E>,
    ) -> Result<(), LanBucketRowsError<E>> {
        let db = self
            .db
            .as_ref()
            .ok_or(LanBucketRowsError::Database(DomainError::VaultLocked))?;
        for_each_lan_bucket_row(db, from_us, to_us_exclusive, visit)
    }

    /// Lists all `sync_outbox` rows ordered by append sequence.
    pub fn list_outbox_entries(&self) -> Result<Vec<OutboxEntry>, DomainError> {
        let db = self.db.as_ref().ok_or(DomainError::VaultLocked)?;
        list_outbox_entries(db)
    }

    /// Lists up to `limit` `PENDING` envelopes ordered by append sequence for Jalur A upload.
    pub fn list_pending_envelopes(
        &self,
        limit: usize,
    ) -> Result<Vec<StoredOutboxEnvelope>, DomainError> {
        let db = self.db.as_ref().ok_or(DomainError::VaultLocked)?;
        list_pending_envelopes(db, limit)
    }

    /// Loads stored envelopes and outbox metadata for a specific slice of `event_ids`.
    pub fn read_outbox_envelopes(
        &self,
        event_ids: &[EventId],
    ) -> Result<Vec<StoredOutboxEnvelope>, DomainError> {
        let db = self.db.as_ref().ok_or(DomainError::VaultLocked)?;
        read_outbox_envelopes(db, event_ids)
    }

    /// Transitions accepted `PENDING` outbox entries to `SENT` and advances HLC high-water mark.
    pub fn mark_outbox_sent_and_advance_hwm<V: VaultSessionPort>(
        &mut self,
        session: &mut V,
        now: MonotonicMicros,
        sent_event_ids: &[EventId],
        server_now_micros: i64,
    ) -> Result<usize, DomainError> {
        if session.take_key_wipe_request() {
            self.purge_secrets();
            return Err(DomainError::VaultLocked);
        }
        if let Err(error) = session.require_unlocked(now) {
            self.purge_secrets();
            let _ = session.take_key_wipe_request();
            return Err(error);
        }
        let db = self.db.as_ref().ok_or(DomainError::VaultLocked)?;
        let updated = mark_outbox_sent_and_advance_hwm(
            db,
            &self.device_id,
            sent_event_ids,
            server_now_micros,
        )?;
        if session.touch(now).is_err() {
            self.purge_secrets();
        }
        Ok(updated)
    }

    /// Rebuilds the local `catalog_snapshot_blob` via deterministic full-fold over a server
    /// snapshot plus local `{ACKED, PENDING, SENT}` events, excluding rejected, superseded,
    /// recovery-pending, and unreleased quarantined events (ADR-0121 Irisan E, ADR-0164 §15).
    pub fn rebuild_projection_cache<V: VaultSessionPort>(
        &mut self,
        session: &mut V,
        now: MonotonicMicros,
        snapshot: &[CatalogCacheSnapshotItem],
        quarantined_unreleased_ids: &BTreeSet<EventId>,
    ) -> Result<RebuildCacheReport, DomainError> {
        if session.take_key_wipe_request() {
            self.purge_secrets();
            return Err(DomainError::VaultLocked);
        }
        if let Err(error) = session.require_unlocked(now) {
            self.purge_secrets();
            let _ = session.take_key_wipe_request();
            return Err(error);
        }
        let db = self.db.as_ref().ok_or(DomainError::VaultLocked)?;
        let report = rebuild_catalog_projection_cache(
            db,
            &self.device_id,
            snapshot,
            quarantined_unreleased_ids,
        )?;
        if session.touch(now).is_err() {
            self.purge_secrets();
        }
        Ok(report)
    }

    /// Rebuilds the local `catalog_snapshot_blob` from a verified server epoch checkpoint,
    /// server tail events (`seq > checkpoint.last_server_seq`), and uncompacted local events
    /// (ADR-0134 Fase 9D-2, ADR-0164 §15).
    pub fn rebuild_projection_cache_from_epoch<V: VaultSessionPort>(
        &mut self,
        session: &mut V,
        now: MonotonicMicros,
        checkpoint: Option<&CatalogCacheEpochCheckpoint>,
        server_tail: &[ServerTailEvent],
        quarantined_unreleased_ids: &BTreeSet<EventId>,
    ) -> Result<RebuildCacheReport, DomainError> {
        if session.take_key_wipe_request() {
            self.purge_secrets();
            return Err(DomainError::VaultLocked);
        }
        if let Err(error) = session.require_unlocked(now) {
            self.purge_secrets();
            let _ = session.take_key_wipe_request();
            return Err(error);
        }
        let db = self.db.as_ref().ok_or(DomainError::VaultLocked)?;
        let report = rebuild_catalog_projection_cache_from_epoch(
            db,
            &self.device_id,
            checkpoint,
            server_tail,
            quarantined_unreleased_ids,
        )?;
        if session.touch(now).is_err() {
            self.purge_secrets();
        }
        Ok(report)
    }

    /// Rebuilds the local `catalog_snapshot_blob` with per-attribute LWW watermarks (`ADR-0135`, `ADR-0164` §15).
    pub fn rebuild_projection_cache_with_lww<V: VaultSessionPort>(
        &mut self,
        session: &mut V,
        now: MonotonicMicros,
        snapshot: &[LwwCatalogSnapshotItem],
        quarantined_unreleased_ids: &BTreeSet<EventId>,
    ) -> Result<RebuildCacheReport, DomainError> {
        if session.take_key_wipe_request() {
            self.purge_secrets();
            return Err(DomainError::VaultLocked);
        }
        if let Err(error) = session.require_unlocked(now) {
            self.purge_secrets();
            let _ = session.take_key_wipe_request();
            return Err(error);
        }
        let db = self.db.as_ref().ok_or(DomainError::VaultLocked)?;
        let report = rebuild_catalog_projection_cache_with_lww(
            db,
            &self.device_id,
            snapshot,
            quarantined_unreleased_ids,
        )?;
        if session.touch(now).is_err() {
            self.purge_secrets();
        }
        Ok(report)
    }

    /// Rebuilds the local `catalog_snapshot_blob` from an LWW-aware epoch checkpoint,
    /// server tail with timestamps, and local outbox events (`ADR-0135`, `ADR-0164` §15).
    pub fn rebuild_projection_cache_from_epoch_lww<V: VaultSessionPort>(
        &mut self,
        session: &mut V,
        now: MonotonicMicros,
        checkpoint: Option<&LwwCatalogEpochCheckpoint>,
        server_tail: &[LwwServerTailEvent],
        quarantined_unreleased_ids: &BTreeSet<EventId>,
    ) -> Result<RebuildCacheReport, DomainError> {
        if session.take_key_wipe_request() {
            self.purge_secrets();
            return Err(DomainError::VaultLocked);
        }
        if let Err(error) = session.require_unlocked(now) {
            self.purge_secrets();
            let _ = session.take_key_wipe_request();
            return Err(error);
        }
        let db = self.db.as_ref().ok_or(DomainError::VaultLocked)?;
        let report = rebuild_catalog_projection_cache_from_epoch_lww(
            db,
            &self.device_id,
            checkpoint,
            server_tail,
            quarantined_unreleased_ids,
        )?;
        if session.touch(now).is_err() {
            self.purge_secrets();
        }
        Ok(report)
    }

    /// Reads one item from the materialized local `catalog_snapshot_blob` (ADR-0164 §15).
    pub fn catalog_cache_item(
        &self,
        item_id: &ItemId,
    ) -> Result<Option<LocalCatalogCacheRow>, DomainError> {
        let db = self.db.as_ref().ok_or(DomainError::VaultLocked)?;
        find_catalog_row(&db.conn, item_id)
    }

    /// Lists active, complete catalog items (`sku`, `item_name`, `selling_price_minor` present).
    pub fn active_cashier_catalog_cache(&self) -> Result<Vec<LocalCatalogCacheRow>, DomainError> {
        let db = self.db.as_ref().ok_or(DomainError::VaultLocked)?;
        list_active_complete_rows(&db.conn)
    }

    /// Reads the `rkyv` catalog snapshot written by the last rebuild (ADR-0164).
    pub fn read_catalog_snapshot(&self) -> Result<Option<CatalogSnapshotBytes>, DomainError> {
        let db = self.db.as_ref().ok_or(DomainError::VaultLocked)?;
        crate::snapshot::read_catalog_snapshot(&db.conn)
    }

    fn require_live_session<V: VaultSessionPort>(
        &mut self,
        session: &mut V,
        now: MonotonicMicros,
    ) -> Result<(), DomainError> {
        if session.take_key_wipe_request() {
            self.purge_secrets();
            return Err(DomainError::VaultLocked);
        }
        if let Err(error) = session.require_unlocked(now) {
            self.purge_secrets();
            let _ = session.take_key_wipe_request();
            return Err(error);
        }
        Ok(())
    }

    /// Replaces the owner cost snapshot. This crate cannot name `Session<Owner>`, so the
    /// caller must enforce the owner role before calling (ADR-0164).
    pub fn write_owner_snapshot<V: VaultSessionPort>(
        &mut self,
        session: &mut V,
        now: MonotonicMicros,
        snapshot: &OwnerSnapshot,
    ) -> Result<(), DomainError> {
        self.require_live_session(session, now)?;
        let db = self.db.as_ref().ok_or(DomainError::VaultLocked)?;
        crate::snapshot::write_owner_snapshot(&db.conn, snapshot)?;
        if session.touch(now).is_err() {
            self.purge_secrets();
        }
        Ok(())
    }

    /// Reads the owner cost snapshot. Same caller obligation as `write_owner_snapshot`.
    pub fn read_owner_snapshot<V: VaultSessionPort>(
        &mut self,
        session: &mut V,
        now: MonotonicMicros,
    ) -> Result<Option<OwnerSnapshotBytes>, DomainError> {
        self.require_live_session(session, now)?;
        let db = self.db.as_ref().ok_or(DomainError::VaultLocked)?;
        let snapshot = crate::snapshot::read_owner_snapshot(&db.conn)?;
        if session.touch(now).is_err() {
            self.purge_secrets();
        }
        Ok(snapshot)
    }

    /// Reads the persisted local HLC high-water mark from `local_meta`.
    pub fn last_local_occurred_at(&self) -> Result<Option<i64>, DomainError> {
        let db = self.db.as_ref().ok_or(DomainError::VaultLocked)?;
        read_db_last_local_occurred_at(db)
    }

    /// Effective lock state. Drops DB connection, actor key, and ML-DSA-65 key when locked.
    pub fn sync_lock<V: VaultSessionPort>(
        &mut self,
        session: &mut V,
        now: MonotonicMicros,
    ) -> LockState {
        if session.take_key_wipe_request() {
            self.purge_secrets();
            return LockState::Locked;
        }
        let state = session.state(now);
        if state == LockState::Locked {
            self.purge_secrets();
            let _ = session.take_key_wipe_request();
        }
        state
    }

    /// Locks the vault on a shift change and drops DB connection, actor key, and ML-DSA-65 key.
    pub fn lock_on_shift_change<V: VaultSessionPort>(&mut self, session: &mut V) {
        session.lock_on_shift_change();
        self.purge_secrets();
        let _ = session.take_key_wipe_request();
    }

    /// Reads the persisted device protection report from `local_meta`.
    pub fn protection_report(&self) -> Result<Option<StoredProtectionReport>, DomainError> {
        let db = self.db.as_ref().ok_or(DomainError::VaultLocked)?;
        read_protection_report(db)
    }

    /// Non-secret outcome of the `auto_vacuum` setup done when the database was opened.
    pub fn auto_vacuum_outcome(&self) -> Result<crate::vacuum::AutoVacuumOutcome, DomainError> {
        let db = self.db.as_ref().ok_or(DomainError::VaultLocked)?;
        Ok(db.auto_vacuum)
    }

    /// Runs one bounded `incremental_vacuum` step when the freelist exceeds the threshold.
    /// Deliberately takes no session and never touches the idle timer (SAD §9 idle lock).
    pub fn run_storage_maintenance(
        &self,
    ) -> Result<Option<crate::vacuum::VacuumStepReport>, DomainError> {
        let db = self.db.as_ref().ok_or(DomainError::VaultLocked)?;
        let free = crate::vacuum::read_freelist_count(&db.conn)?;
        if free < crate::vacuum::INCREMENTAL_VACUUM_FREELIST_THRESHOLD_PAGES {
            return Ok(None);
        }
        crate::vacuum::run_incremental_vacuum_step(
            &db.conn,
            crate::vacuum::INCREMENTAL_VACUUM_PAGES_PER_STEP,
        )
        .map(Some)
    }

    /// Whether a SQLCipher connection is currently open.
    pub fn is_open(&self) -> bool {
        self.db.is_some()
    }

    /// Whether an unlocked actor signing key is currently held in memory.
    pub fn has_actor_key(&self) -> bool {
        self.actor.is_some()
    }

    /// Whether an unlocked ML-DSA-65 device signing key is currently held in memory.
    pub fn has_mldsa_key(&self) -> bool {
        self.mldsa.is_some()
    }

    /// Returns the ML-DSA-65 public key if the signer is currently unlocked.
    pub fn mldsa_public_key(&self) -> Option<[u8; MLDSA65_PUBKEY_LEN]> {
        self.mldsa
            .as_ref()
            .map(DeviceMldsaSignerPort::public_key_bytes)
    }

    fn purge_secrets(&mut self) {
        self.db = None;
        self.actor = None;
        self.mldsa = None;
    }
}

/// Input parameters for opening [`GuardedDb`] with a DEK-wrapped ML-DSA-65 signer (`ADR-0165`).
pub struct MldsaGuardOpen<'a, A> {
    pub path: &'a Path,
    pub device_id: DeviceId,
    pub actor: A,
    pub assessment: Option<&'a ProtectionAssessment>,
}

impl<A: ActorSignerPort, M: DeviceMldsaSignerPort> GuardedDb<A, M> {
    /// Opens SQLCipher with the session DEK, unwraps or provisions the ML-DSA-65 seed, and
    /// moves the software signer through `wrap_mldsa` (e.g., into an OS-locked key page).
    pub fn open_with_mldsa_builder<V, F>(
        session: &mut V,
        open: MldsaGuardOpen<'_, A>,
        entropy: &mut impl EntropyPort,
        now: MonotonicMicros,
        wrap_mldsa: F,
    ) -> Result<Self, DomainError>
    where
        V: VaultSessionPort,
        F: FnOnce(SoftwareMldsa65DeviceSigner) -> Result<M, DomainError>,
    {
        let MldsaGuardOpen {
            path,
            device_id,
            actor,
            assessment,
        } = open;
        if session.take_key_wipe_request() {
            drop(actor);
            return Err(DomainError::VaultLocked);
        }
        let opened = session.with_dek(now, |dek| {
            let db = LocalDb::open(path, dek)?;
            ensure_or_verify_device_id_with_policy(&db, &device_id, assessment)?;
            let raw_mldsa = load_or_provision_mldsa_signer(&db, dek, &device_id, entropy)?;
            Ok::<(LocalDb, SoftwareMldsa65DeviceSigner), DomainError>((db, raw_mldsa))
        });
        let (db, raw_mldsa) = match opened {
            Ok(Ok(pair)) => pair,
            Ok(Err(err)) | Err(err) => {
                drop(actor);
                return Err(err);
            }
        };
        let mldsa = match wrap_mldsa(raw_mldsa) {
            Ok(m) => m,
            Err(err) => {
                drop(db);
                drop(actor);
                return Err(err);
            }
        };
        Ok(Self {
            path: path.to_path_buf(),
            device_id,
            db: Some(db),
            actor: Some(actor),
            mldsa: Some(mldsa),
        })
    }
}

impl<A: ActorSignerPort> GuardedDb<A, SoftwareMldsa65DeviceSigner> {
    /// Opens SQLCipher with the session DEK and loads or provisions the DEK-wrapped ML-DSA-65 seed.
    pub fn open_with_dek_mldsa<V: VaultSessionPort>(
        path: &Path,
        session: &mut V,
        device_id: DeviceId,
        actor: A,
        entropy: &mut impl EntropyPort,
        now: MonotonicMicros,
    ) -> Result<Self, DomainError> {
        Self::open_dek_mldsa_internal(path, session, device_id, actor, None, entropy, now)
    }

    /// Opens SQLCipher, persists the protection report in `local_meta`, and unwraps/provisions ML-DSA-65.
    pub fn open_with_dek_mldsa_policy<V: VaultSessionPort>(
        path: &Path,
        session: &mut V,
        device_id: DeviceId,
        actor: A,
        assessment: &ProtectionAssessment,
        entropy: &mut impl EntropyPort,
        now: MonotonicMicros,
    ) -> Result<Self, DomainError> {
        Self::open_dek_mldsa_internal(
            path,
            session,
            device_id,
            actor,
            Some(assessment),
            entropy,
            now,
        )
    }

    fn open_dek_mldsa_internal<V: VaultSessionPort>(
        path: &Path,
        session: &mut V,
        device_id: DeviceId,
        actor: A,
        assessment: Option<&ProtectionAssessment>,
        entropy: &mut impl EntropyPort,
        now: MonotonicMicros,
    ) -> Result<Self, DomainError> {
        GuardedDb::open_with_mldsa_builder(
            session,
            MldsaGuardOpen {
                path,
                device_id,
                actor,
                assessment,
            },
            entropy,
            now,
            Ok,
        )
    }

    /// Re-opens SQLCipher after PIN re-entry and unwraps the persisted ML-DSA-65 seed.
    /// Fails closed (`DeviceMldsaKeyUnavailable`) if no wrapped ML-DSA-65 seed exists.
    pub fn reopen_with_dek_mldsa<V: VaultSessionPort>(
        &mut self,
        session: &mut V,
        actor: A,
        now: MonotonicMicros,
    ) -> Result<(), DomainError> {
        if session.take_key_wipe_request() {
            self.purge_secrets();
            drop(actor);
            return Err(DomainError::VaultLocked);
        }
        let opened = session.with_dek(now, |dek| {
            let db = LocalDb::open(&self.path, dek)?;
            ensure_or_verify_device_id_with_policy(&db, &self.device_id, None)?;
            let mldsa = load_existing_mldsa_signer(&db, dek, &self.device_id)?;
            Ok::<(LocalDb, SoftwareMldsa65DeviceSigner), DomainError>((db, mldsa))
        });
        let (db, mldsa) = match opened {
            Ok(Ok(pair)) => pair,
            Ok(Err(err)) | Err(err) => {
                self.purge_secrets();
                drop(actor);
                return Err(err);
            }
        };
        self.db = Some(db);
        self.actor = Some(actor);
        self.mldsa = Some(mldsa);
        Ok(())
    }
}

impl<A: ActorSignerPort, M: DeviceMldsaSignerPort> GuardedDb<A, M> {
    fn ensure_unlocked_db_mut<V: VaultSessionPort>(
        &mut self,
        session: &mut V,
        now: MonotonicMicros,
    ) -> Result<&mut LocalDb, DomainError> {
        if session.take_key_wipe_request() {
            self.purge_secrets();
            return Err(DomainError::VaultLocked);
        }
        if let Err(err) = session.require_unlocked(now) {
            self.purge_secrets();
            return Err(err);
        }
        self.db.as_mut().ok_or(DomainError::VaultLocked)
    }

    /// Saves or clears the per-actor automatic idle-lock recovery cart slot.
    pub fn save_auto_idle_cart<V: VaultSessionPort>(
        &mut self,
        session: &mut V,
        now: MonotonicMicros,
        input: &crate::parked_carts::AutoIdleCartInput<'_>,
    ) -> Result<(), DomainError> {
        let db = self.ensure_unlocked_db_mut(session, now)?;
        crate::parked_carts::save_auto_idle_cart(db, input)
    }

    /// Clears the per-actor automatic idle-lock recovery cart slot.
    pub fn clear_auto_idle_cart<V: VaultSessionPort>(
        &mut self,
        session: &mut V,
        now: MonotonicMicros,
        tenant_id: &[u8; UUID_LEN],
        actor_id: &atago_core::ids::ActorId,
    ) -> Result<(), DomainError> {
        let db = self.ensure_unlocked_db_mut(session, now)?;
        crate::parked_carts::clear_auto_idle_cart(db, tenant_id, actor_id)
    }

    /// Loads the per-actor automatic idle-lock recovery cart slot, if present.
    pub fn load_auto_idle_cart(
        &self,
        tenant_id: &[u8; UUID_LEN],
        actor_id: &atago_core::ids::ActorId,
    ) -> Result<Option<crate::parked_carts::StoredParkedCart>, DomainError> {
        let db = self.db.as_ref().ok_or(DomainError::VaultLocked)?;
        crate::parked_carts::load_auto_idle_cart(db, tenant_id, actor_id)
    }

    /// Persists a manual parked cart (`open bill`) scoped to `(tenant_id, actor_id)`.
    pub fn save_manual_parked_cart<V: VaultSessionPort>(
        &mut self,
        session: &mut V,
        now: MonotonicMicros,
        input: &crate::parked_carts::ManualParkedCartInput<'_>,
    ) -> Result<(), DomainError> {
        let db = self.ensure_unlocked_db_mut(session, now)?;
        crate::parked_carts::save_manual_parked_cart(db, input)
    }

    /// Lists all manual parked carts belonging strictly to `(tenant_id, actor_id)`.
    pub fn list_manual_parked_carts(
        &self,
        tenant_id: &[u8; UUID_LEN],
        actor_id: &atago_core::ids::ActorId,
    ) -> Result<Vec<crate::parked_carts::StoredParkedCart>, DomainError> {
        let db = self.db.as_ref().ok_or(DomainError::VaultLocked)?;
        crate::parked_carts::list_manual_parked_carts(db, tenant_id, actor_id)
    }

    /// Atomically pops one manual parked cart belonging to `(tenant_id, actor_id)`.
    pub fn take_manual_parked_cart<V: VaultSessionPort>(
        &mut self,
        session: &mut V,
        now: MonotonicMicros,
        tenant_id: &[u8; UUID_LEN],
        actor_id: &atago_core::ids::ActorId,
        cart_id: &[u8; UUID_LEN],
    ) -> Result<Option<crate::parked_carts::StoredParkedCart>, DomainError> {
        let db = self.ensure_unlocked_db_mut(session, now)?;
        crate::parked_carts::take_manual_parked_cart(db, tenant_id, actor_id, cart_id)
    }

    /// Deletes one manual parked cart belonging to `(tenant_id, actor_id)`.
    pub fn delete_manual_parked_cart<V: VaultSessionPort>(
        &mut self,
        session: &mut V,
        now: MonotonicMicros,
        tenant_id: &[u8; UUID_LEN],
        actor_id: &atago_core::ids::ActorId,
        cart_id: &[u8; UUID_LEN],
    ) -> Result<bool, DomainError> {
        let db = self.ensure_unlocked_db_mut(session, now)?;
        crate::parked_carts::delete_manual_parked_cart(db, tenant_id, actor_id, cart_id)
    }

    /// Upserts a `TenderSaga` record durably in SQLCipher (`RFC 12B-4 §2.4`).
    pub fn upsert_tender_saga<V: VaultSessionPort>(
        &mut self,
        session: &mut V,
        now: MonotonicMicros,
        record: &crate::tender_sagas::TenderSagaRecord,
    ) -> Result<(), DomainError> {
        let db = self.ensure_unlocked_db_mut(session, now)?;
        crate::tender_sagas::upsert_tender_saga(db, record)
    }

    /// Loads the active non-terminal `TenderSaga` owned by `(tenant_id, owner_actor_id)`.
    pub fn load_active_tender_saga(
        &self,
        tenant_id: &[u8; UUID_LEN],
        owner_actor_id: &atago_core::ids::ActorId,
    ) -> Result<Option<crate::tender_sagas::TenderSagaRecord>, DomainError> {
        let db = self.db.as_ref().ok_or(DomainError::VaultLocked)?;
        crate::tender_sagas::load_active_saga_for_actor(db, tenant_id, owner_actor_id)
    }

    /// Loads one `TenderSaga` by `(tenant_id, saga_id)`.
    pub fn load_tender_saga_by_id(
        &self,
        tenant_id: &[u8; UUID_LEN],
        saga_id: &[u8; UUID_LEN],
    ) -> Result<Option<crate::tender_sagas::TenderSagaRecord>, DomainError> {
        let db = self.db.as_ref().ok_or(DomainError::VaultLocked)?;
        crate::tender_sagas::load_saga_by_id(db, tenant_id, saga_id)
    }

    /// Lists other actors' non-terminal sagas carrying captured or pending external legs.
    pub fn list_claimable_tender_sagas(
        &self,
        tenant_id: &[u8; UUID_LEN],
        active_actor_id: &atago_core::ids::ActorId,
    ) -> Result<Vec<crate::tender_sagas::TenderSagaRecord>, DomainError> {
        let db = self.db.as_ref().ok_or(DomainError::VaultLocked)?;
        crate::tender_sagas::list_claimable_sagas_for_other_actors(db, tenant_id, active_actor_id)
    }

    /// Discards uncommitted local-only draft sagas of `owner_actor_id` on shift change.
    pub fn discard_uncommitted_draft_sagas<V: VaultSessionPort>(
        &mut self,
        session: &mut V,
        now: MonotonicMicros,
        tenant_id: &[u8; UUID_LEN],
        owner_actor_id: &atago_core::ids::ActorId,
    ) -> Result<usize, DomainError> {
        let db = self.ensure_unlocked_db_mut(session, now)?;
        crate::tender_sagas::discard_uncommitted_draft_sagas_for_actor(
            db,
            tenant_id,
            owner_actor_id,
        )
    }

    /// Deletes one uncommitted draft saga (requires zero captured and zero pending external legs).
    pub fn delete_uncommitted_tender_saga<V: VaultSessionPort>(
        &mut self,
        session: &mut V,
        now: MonotonicMicros,
        tenant_id: &[u8; UUID_LEN],
        owner_actor_id: &atago_core::ids::ActorId,
        saga_id: &[u8; UUID_LEN],
    ) -> Result<bool, DomainError> {
        let db = self.ensure_unlocked_db_mut(session, now)?;
        crate::tender_sagas::delete_uncommitted_saga(db, tenant_id, owner_actor_id, saga_id)
    }

    /// Upserts one generic Cashier-safe trigger into `review_inbox_triggers`.
    pub fn upsert_review_inbox_trigger<V: VaultSessionPort>(
        &mut self,
        session: &mut V,
        now: MonotonicMicros,
        input: &crate::review_inbox_triggers::NewReviewInboxTrigger<'_>,
    ) -> Result<(), DomainError> {
        let db = self.ensure_unlocked_db_mut(session, now)?;
        crate::review_inbox_triggers::upsert_review_inbox_trigger_in_conn(&db.conn, input)
    }

    /// Lists generic Cashier-safe triggers from `review_inbox_triggers`.
    pub fn list_review_inbox_triggers(
        &self,
        tenant_id: &[u8; UUID_LEN],
        queue: crate::review_resolutions::ReviewQueueKind,
    ) -> Result<Vec<crate::review_inbox_triggers::StoredReviewInboxTrigger>, DomainError> {
        let db = self.db.as_ref().ok_or(DomainError::VaultLocked)?;
        crate::review_inbox_triggers::list_review_inbox_triggers_in_conn(&db.conn, tenant_id, queue)
    }

    /// Deletes one generic Cashier-safe trigger from `review_inbox_triggers`.
    pub fn delete_review_inbox_trigger<V: VaultSessionPort>(
        &mut self,
        session: &mut V,
        now: MonotonicMicros,
        tenant_id: &[u8; UUID_LEN],
        queue: crate::review_resolutions::ReviewQueueKind,
        item_key: &[u8],
    ) -> Result<bool, DomainError> {
        let db = self.ensure_unlocked_db_mut(session, now)?;
        crate::review_inbox_triggers::delete_review_inbox_trigger_in_conn(
            &db.conn, tenant_id, queue, item_key,
        )
    }
}
