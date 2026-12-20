//! Session-gated handle for `owner_vault.db`.

use std::path::{Path, PathBuf};

use atago_core::constants::UUID_LEN;
use atago_core::error::DomainError;
use atago_core::idle_lock::{LockState, MonotonicMicros};

use crate::owner_audit_queue::{
    list_owner_audit_queue_in_conn, replace_owner_audit_queue_in_conn,
    update_owner_audit_item_status_in_conn, OwnerAuditStatusUpdate, StoredOwnerAuditQueueItem,
};
use crate::owner_margin_policy::{
    list_owner_margin_policies_in_conn, load_owner_margin_policy_in_conn,
    save_owner_margin_policy_in_conn, StoredOwnerMarginPolicy,
};
use crate::review_resolutions::{
    append_review_resolution_in_conn, has_review_resolution_in_conn,
    list_review_resolutions_in_conn, NewReviewResolution, ReviewQueueKind, StoredReviewResolution,
};
use crate::snapshot::{
    read_owner_snapshot, write_owner_snapshot, OwnerSnapshot, OwnerSnapshotBytes,
};

use super::db::OwnerVaultDb;
use super::OwnerVaultSessionPort;

/// Session-gated wrapper over `owner_vault.db`.
pub struct OwnerGuardedDb {
    path: PathBuf,
    tenant_id: [u8; UUID_LEN],
    device_id: [u8; UUID_LEN],
    db: Option<OwnerVaultDb>,
}

impl Drop for OwnerGuardedDb {
    fn drop(&mut self) {
        self.db = None;
    }
}

fn open_verified<V: OwnerVaultSessionPort>(
    path: &Path,
    session: &mut V,
    tenant_id: &[u8; UUID_LEN],
    device_id: &[u8; UUID_LEN],
    now: MonotonicMicros,
) -> Result<OwnerVaultDb, DomainError> {
    if session.take_key_wipe_request() {
        return Err(DomainError::VaultLocked);
    }
    session.with_owner_dek(now, |dek| {
        OwnerVaultDb::open(path, dek, tenant_id, device_id)
    })?
}

impl OwnerGuardedDb {
    /// Opens `owner_vault.db` under an active `OwnerVaultSessionPort`.
    pub fn open<V: OwnerVaultSessionPort>(
        path: &Path,
        session: &mut V,
        tenant_id: [u8; UUID_LEN],
        device_id: [u8; UUID_LEN],
        now: MonotonicMicros,
    ) -> Result<Self, DomainError> {
        let db = open_verified(path, session, &tenant_id, &device_id, now)?;
        Ok(Self {
            path: path.to_path_buf(),
            tenant_id,
            device_id,
            db: Some(db),
        })
    }

    /// Reopens `owner_vault.db` after Owner re-authentication.
    pub fn reopen<V: OwnerVaultSessionPort>(
        &mut self,
        session: &mut V,
        now: MonotonicMicros,
    ) -> Result<(), DomainError> {
        match open_verified(&self.path, session, &self.tenant_id, &self.device_id, now) {
            Ok(db) => {
                self.db = Some(db);
                Ok(())
            }
            Err(err) => {
                self.db = None;
                Err(err)
            }
        }
    }

    /// Reports whether the SQLCipher handle is currently open.
    pub fn is_open(&self) -> bool {
        self.db.is_some()
    }

    /// Drops the connection if the Owner session locked or requested a wipe. Returns `true` if dropped.
    pub fn sync_lock<V: OwnerVaultSessionPort>(
        &mut self,
        session: &mut V,
        now: MonotonicMicros,
    ) -> bool {
        let wiped = session.take_key_wipe_request();
        if wiped || session.state(now) != LockState::Unlocked {
            let had_db = self.db.take().is_some();
            return had_db;
        }
        false
    }

    /// Immediately locks the Owner session and closes `owner_vault.db`.
    pub fn lock_on_shift_change<V: OwnerVaultSessionPort>(&mut self, session: &mut V) {
        self.db = None;
        session.lock_on_shift_change();
    }

    fn ensure_unlocked_db_mut<V: OwnerVaultSessionPort>(
        &mut self,
        session: &mut V,
        now: MonotonicMicros,
    ) -> Result<&mut OwnerVaultDb, DomainError> {
        if session.take_key_wipe_request() {
            self.db = None;
            return Err(DomainError::VaultLocked);
        }
        if let Err(err) = session.require_unlocked(now) {
            self.db = None;
            let _ = session.take_key_wipe_request();
            return Err(err);
        }
        if self.db.is_none() {
            return Err(DomainError::VaultLocked);
        }
        if session.touch(now).is_err() {
            self.db = None;
            return Err(DomainError::VaultLocked);
        }
        self.db.as_mut().ok_or(DomainError::VaultLocked)
    }

    fn require_db(&self) -> Result<&OwnerVaultDb, DomainError> {
        self.db.as_ref().ok_or(DomainError::VaultLocked)
    }

    pub fn write_owner_snapshot<V: OwnerVaultSessionPort>(
        &mut self,
        session: &mut V,
        now: MonotonicMicros,
        snapshot: &OwnerSnapshot,
    ) -> Result<(), DomainError> {
        let db = self.ensure_unlocked_db_mut(session, now)?;
        write_owner_snapshot(db.conn(), snapshot)
    }

    pub fn read_owner_snapshot(&self) -> Result<Option<OwnerSnapshotBytes>, DomainError> {
        read_owner_snapshot(self.require_db()?.conn())
    }

    pub fn append_review_resolution<V: OwnerVaultSessionPort>(
        &mut self,
        session: &mut V,
        now: MonotonicMicros,
        input: &NewReviewResolution<'_>,
    ) -> Result<(), DomainError> {
        let db = self.ensure_unlocked_db_mut(session, now)?;
        append_review_resolution_in_conn(db.conn(), input)
    }

    pub fn has_review_resolution(
        &self,
        tenant_id: &[u8; UUID_LEN],
        queue: ReviewQueueKind,
        item_key: &[u8],
    ) -> Result<bool, DomainError> {
        has_review_resolution_in_conn(self.require_db()?.conn(), tenant_id, queue, item_key)
    }

    pub fn list_review_resolutions(
        &self,
        tenant_id: &[u8; UUID_LEN],
        queue: ReviewQueueKind,
    ) -> Result<Vec<StoredReviewResolution>, DomainError> {
        list_review_resolutions_in_conn(self.require_db()?.conn(), tenant_id, queue)
    }

    pub fn save_owner_margin_policy<V: OwnerVaultSessionPort>(
        &mut self,
        session: &mut V,
        now: MonotonicMicros,
        tenant_id: &[u8; UUID_LEN],
        policy: &StoredOwnerMarginPolicy,
    ) -> Result<(), DomainError> {
        let db = self.ensure_unlocked_db_mut(session, now)?;
        save_owner_margin_policy_in_conn(db.conn(), tenant_id, policy)
    }

    pub fn load_owner_margin_policy(
        &self,
        tenant_id: &[u8; UUID_LEN],
        item_id: &[u8; UUID_LEN],
    ) -> Result<Option<StoredOwnerMarginPolicy>, DomainError> {
        load_owner_margin_policy_in_conn(self.require_db()?.conn(), tenant_id, item_id)
    }

    pub fn list_owner_margin_policies(
        &self,
        tenant_id: &[u8; UUID_LEN],
    ) -> Result<Vec<StoredOwnerMarginPolicy>, DomainError> {
        list_owner_margin_policies_in_conn(self.require_db()?.conn(), tenant_id)
    }

    pub fn replace_owner_audit_queue<V: OwnerVaultSessionPort>(
        &mut self,
        session: &mut V,
        now: MonotonicMicros,
        tenant_id: &[u8; UUID_LEN],
        utc_day_bucket: i64,
        items: &[StoredOwnerAuditQueueItem],
    ) -> Result<(), DomainError> {
        let db = self.ensure_unlocked_db_mut(session, now)?;
        replace_owner_audit_queue_in_conn(db.conn_mut(), tenant_id, utc_day_bucket, items)
    }

    pub fn list_owner_audit_queue(
        &self,
        tenant_id: &[u8; UUID_LEN],
        utc_day_bucket: i64,
    ) -> Result<Vec<StoredOwnerAuditQueueItem>, DomainError> {
        list_owner_audit_queue_in_conn(self.require_db()?.conn(), tenant_id, utc_day_bucket)
    }

    pub fn update_owner_audit_item_status<V: OwnerVaultSessionPort>(
        &mut self,
        session: &mut V,
        now: MonotonicMicros,
        tenant_id: &[u8; UUID_LEN],
        update: &OwnerAuditStatusUpdate,
    ) -> Result<bool, DomainError> {
        let db = self.ensure_unlocked_db_mut(session, now)?;
        update_owner_audit_item_status_in_conn(db.conn(), tenant_id, update)
    }
}
