//! `GuardedDb` wrappers for the local PII side-channel store (`pii_store`).

use atago_core::constants::{HASH_LEN, UUID_LEN};
use atago_core::error::DomainError;
use atago_core::idle_lock::MonotonicMicros;
use atago_core::pii_envelope::{MergeOutcome, PiiServerKey, VerifiedPii, VerifiedTombstone};
use atago_core::signer::{ActorSignerPort, DeviceMldsaSignerPort};
use atago_core::vault_unlock::VaultSessionPort;

use crate::pii_store::{
    self, PendingPiiOutboxEntry, PiiOutboxDrainStatus, PiiStoreError, StoredPartyPii,
    StoredPartyTombstone,
};

use super::GuardedDb;

impl<A: ActorSignerPort, M: DeviceMldsaSignerPort> GuardedDb<A, M> {
    pub fn apply_verified_pii_upsert<V: VaultSessionPort>(
        &mut self,
        session: &mut V,
        now: MonotonicMicros,
        verified: &VerifiedPii,
        envelope_cbor: &[u8],
    ) -> Result<MergeOutcome, PiiStoreError> {
        let db = self.ensure_unlocked_db_mut(session, now)?;
        pii_store::apply_verified_pii_upsert(&mut db.conn, verified, envelope_cbor)
    }

    pub fn enqueue_local_pii_upsert<V: VaultSessionPort>(
        &mut self,
        session: &mut V,
        now: MonotonicMicros,
        verified: &VerifiedPii,
        envelope_cbor: &[u8],
    ) -> Result<MergeOutcome, PiiStoreError> {
        let db = self.ensure_unlocked_db_mut(session, now)?;
        pii_store::enqueue_local_pii_upsert(&mut db.conn, verified, envelope_cbor)
    }

    pub fn apply_verified_pii_tombstone<V: VaultSessionPort>(
        &mut self,
        session: &mut V,
        now: MonotonicMicros,
        verified: &VerifiedTombstone,
        tombstone_cbor: &[u8],
    ) -> Result<bool, PiiStoreError> {
        let db = self.ensure_unlocked_db_mut(session, now)?;
        pii_store::apply_verified_pii_tombstone(&mut db.conn, verified, tombstone_cbor)
    }

    pub fn list_active_party_pii(
        &self,
        tenant_id: &[u8; UUID_LEN],
    ) -> Result<Vec<StoredPartyPii>, PiiStoreError> {
        let db = self.db.as_ref().ok_or(DomainError::VaultLocked)?;
        pii_store::list_active_party_pii(&db.conn, tenant_id)
    }

    pub fn get_party_pii_envelope(
        &self,
        tenant_id: &[u8; UUID_LEN],
        party_ref: &[u8; UUID_LEN],
    ) -> Result<Option<Vec<u8>>, PiiStoreError> {
        let db = self.db.as_ref().ok_or(DomainError::VaultLocked)?;
        pii_store::get_party_pii_envelope(&db.conn, tenant_id, party_ref)
    }

    pub fn has_party_tombstone(
        &self,
        tenant_id: &[u8; UUID_LEN],
        party_ref: &[u8; UUID_LEN],
    ) -> Result<bool, PiiStoreError> {
        let db = self.db.as_ref().ok_or(DomainError::VaultLocked)?;
        pii_store::has_party_tombstone(&db.conn, tenant_id, party_ref)
    }

    pub fn list_party_tombstones(
        &self,
        tenant_id: &[u8; UUID_LEN],
    ) -> Result<Vec<StoredPartyTombstone>, PiiStoreError> {
        let db = self.db.as_ref().ok_or(DomainError::VaultLocked)?;
        pii_store::list_party_tombstones(&db.conn, tenant_id)
    }

    pub fn list_pending_pii_outbox(
        &self,
        tenant_id: &[u8; UUID_LEN],
        limit: usize,
    ) -> Result<Vec<PendingPiiOutboxEntry>, PiiStoreError> {
        let db = self.db.as_ref().ok_or(DomainError::VaultLocked)?;
        pii_store::list_pending_pii_outbox(&db.conn, tenant_id, limit)
    }

    pub fn mark_pii_outbox_sent<V: VaultSessionPort>(
        &mut self,
        session: &mut V,
        now: MonotonicMicros,
        envelope_hash: &[u8; HASH_LEN],
    ) -> Result<bool, PiiStoreError> {
        let db = self.ensure_unlocked_db_mut(session, now)?;
        pii_store::mark_pii_outbox_sent(&db.conn, envelope_hash)
    }

    pub fn delete_acked_pii_outbox<V: VaultSessionPort>(
        &mut self,
        session: &mut V,
        now: MonotonicMicros,
        envelope_hash: &[u8; HASH_LEN],
    ) -> Result<bool, PiiStoreError> {
        let db = self.ensure_unlocked_db_mut(session, now)?;
        pii_store::delete_acked_pii_outbox(&db.conn, envelope_hash)
    }

    pub fn mark_pii_outbox_permanent_rejected<V: VaultSessionPort>(
        &mut self,
        session: &mut V,
        now: MonotonicMicros,
        envelope_hash: &[u8; HASH_LEN],
        reject_code: &str,
    ) -> Result<bool, PiiStoreError> {
        let db = self.ensure_unlocked_db_mut(session, now)?;
        pii_store::mark_pii_outbox_permanent_rejected(&db.conn, envelope_hash, reject_code)
    }

    pub fn pii_outbox_drain_status(
        &self,
        tenant_id: &[u8; UUID_LEN],
    ) -> Result<PiiOutboxDrainStatus, PiiStoreError> {
        let db = self.db.as_ref().ok_or(DomainError::VaultLocked)?;
        pii_store::pii_outbox_drain_status(&db.conn, tenant_id)
    }

    pub fn upsert_pii_verify_keys<V: VaultSessionPort>(
        &mut self,
        session: &mut V,
        now: MonotonicMicros,
        tenant_id: &[u8; UUID_LEN],
        keys: &[PiiServerKey],
    ) -> Result<usize, PiiStoreError> {
        let db = self.ensure_unlocked_db_mut(session, now)?;
        pii_store::upsert_pii_verify_keys(&mut db.conn, tenant_id, keys)
    }

    pub fn list_pii_verify_keys(
        &self,
        tenant_id: &[u8; UUID_LEN],
    ) -> Result<Vec<PiiServerKey>, PiiStoreError> {
        let db = self.db.as_ref().ok_or(DomainError::VaultLocked)?;
        pii_store::list_pii_verify_keys(&db.conn, tenant_id)
    }

    pub fn read_pii_sync_seq(&self) -> Result<i64, PiiStoreError> {
        let db = self.db.as_ref().ok_or(DomainError::VaultLocked)?;
        pii_store::read_pii_sync_seq(&db.conn)
    }

    pub fn advance_pii_sync_seq<V: VaultSessionPort>(
        &mut self,
        session: &mut V,
        now: MonotonicMicros,
        next_seq: i64,
    ) -> Result<i64, PiiStoreError> {
        let db = self.ensure_unlocked_db_mut(session, now)?;
        pii_store::advance_pii_sync_seq(&mut db.conn, next_seq)
    }
}
