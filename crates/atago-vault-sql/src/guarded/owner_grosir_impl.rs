//! `GuardedDb` accessors for Owner-only `SembakoGrosir` local tables (`RFC 12B-5 S2/S3/S5`).
//!
//! This crate cannot name `Session<Owner>`; callers in `atago-client-engine` MUST gate every
//! `owner_*` call behind a `Session<Owner>` witness.

use atago_core::constants::UUID_LEN;
use atago_core::error::DomainError;
use atago_core::idle_lock::MonotonicMicros;
use atago_core::signer::{ActorSignerPort, DeviceMldsaSignerPort};
use atago_core::vault_unlock::VaultSessionPort;

use super::GuardedDb;
use crate::owner_audit_queue::{OwnerAuditStatusUpdate, StoredOwnerAuditQueueItem};
use crate::owner_margin_policy::StoredOwnerMarginPolicy;

impl<A: ActorSignerPort, M: DeviceMldsaSignerPort> GuardedDb<A, M> {
    /// Persists an Owner-only per-SKU margin policy under a live vault session.
    pub fn save_owner_margin_policy<V: VaultSessionPort>(
        &mut self,
        session: &mut V,
        now: MonotonicMicros,
        tenant_id: &[u8; UUID_LEN],
        policy: &StoredOwnerMarginPolicy,
    ) -> Result<(), DomainError> {
        let db = self.ensure_unlocked_db_mut(session, now)?;
        crate::owner_margin_policy::save_owner_margin_policy(db, tenant_id, policy)
    }

    /// Loads one Owner-only per-SKU margin policy, if present.
    pub fn load_owner_margin_policy(
        &self,
        tenant_id: &[u8; UUID_LEN],
        item_id: &[u8; UUID_LEN],
    ) -> Result<Option<StoredOwnerMarginPolicy>, DomainError> {
        let db = self.db.as_ref().ok_or(DomainError::VaultLocked)?;
        crate::owner_margin_policy::load_owner_margin_policy(db, tenant_id, item_id)
    }

    /// Lists Owner-only margin policies for `tenant_id`.
    pub fn list_owner_margin_policies(
        &self,
        tenant_id: &[u8; UUID_LEN],
    ) -> Result<Vec<StoredOwnerMarginPolicy>, DomainError> {
        let db = self.db.as_ref().ok_or(DomainError::VaultLocked)?;
        crate::owner_margin_policy::list_owner_margin_policies(db, tenant_id)
    }

    /// Atomically replaces the Owner-only daily rolling audit queue under a live vault session.
    pub fn replace_owner_audit_queue<V: VaultSessionPort>(
        &mut self,
        session: &mut V,
        now: MonotonicMicros,
        tenant_id: &[u8; UUID_LEN],
        utc_day_bucket: i64,
        items: &[StoredOwnerAuditQueueItem],
    ) -> Result<(), DomainError> {
        let db = self.ensure_unlocked_db_mut(session, now)?;
        crate::owner_audit_queue::replace_owner_audit_queue(db, tenant_id, utc_day_bucket, items)
    }

    /// Lists the Owner-only daily rolling audit queue for `(tenant_id, utc_day_bucket)`.
    pub fn list_owner_audit_queue(
        &self,
        tenant_id: &[u8; UUID_LEN],
        utc_day_bucket: i64,
    ) -> Result<Vec<StoredOwnerAuditQueueItem>, DomainError> {
        let db = self.db.as_ref().ok_or(DomainError::VaultLocked)?;
        crate::owner_audit_queue::list_owner_audit_queue(db, tenant_id, utc_day_bucket)
    }

    /// Updates the status of one Owner-only daily rolling audit queue item.
    pub fn update_owner_audit_item_status<V: VaultSessionPort>(
        &mut self,
        session: &mut V,
        now: MonotonicMicros,
        tenant_id: &[u8; UUID_LEN],
        update: &OwnerAuditStatusUpdate,
    ) -> Result<bool, DomainError> {
        let db = self.ensure_unlocked_db_mut(session, now)?;
        crate::owner_audit_queue::update_owner_audit_item_status(db, tenant_id, update)
    }
}
