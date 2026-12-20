//! Lifecycle helpers for the physically isolated Owner SQLCipher database (`owner_vault.db`).
//!
//! Strictly keyed with `DEK_owner` via `V2OwnerVaultSession` (`OwnerVaultSessionPort`); never
//! reads `key_page` / `DEK_main` (`RFC owner-vault-split-v1`).

use std::path::{Path, PathBuf};

use atago_core::constants::UUID_LEN;
use atago_core::idle_lock::{LockState, MonotonicMicros};
use atago_core::ports::{DeviceSecretPort, DeviceSecurityPort, EntropyPort};
use atago_core::signer::DeviceSignerPort;
use atago_vault_platform::{DynSecretMemoryLocker, SharedLockedKeyPage};
use atago_vault_sql::owner_vault::{OwnerGuardedDb, OWNER_VAULT_DB_FILENAME};
use atago_vault_sql::review_resolutions::{NewReviewResolution, ReviewQueueKind};
use atago_vault_sql::snapshot::{OwnerSnapshot, OwnerSnapshotBytes};

use super::vault_v2_session::{V2IdleTracker, V2OwnerVaultSession};
use super::ClientEngineCore;
use crate::error::ClientEngineError;
use crate::types::TimeSource;

const OWNER_VAULT_SIDECARS: [&str; 3] = ["-wal", "-shm", "-journal"];

/// Resolves `owner_vault.db` adjacent to `vault.db`.
pub(super) fn resolve_owner_vault_path(db_path: &Path) -> PathBuf {
    match db_path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(OWNER_VAULT_DB_FILENAME),
        _ => PathBuf::from(OWNER_VAULT_DB_FILENAME),
    }
}

/// Best-effort deletion of `owner_vault.db` and its SQLite sidecars on `PinWipe`.
pub(super) fn best_effort_remove_owner_vault_files(owner_path: &Path) {
    let _ = std::fs::remove_file(owner_path);
    let base = owner_path.as_os_str().to_string_lossy();
    for suffix in OWNER_VAULT_SIDECARS {
        let sidecar = PathBuf::from(format!("{base}{suffix}"));
        let _ = std::fs::remove_file(sidecar);
    }
}

impl<S, P, D, E, T> ClientEngineCore<S, P, D, E, T>
where
    S: DeviceSecretPort,
    P: DeviceSecurityPort,
    D: DeviceSignerPort,
    E: EntropyPort,
    T: TimeSource,
{
    pub(super) fn owner_vault_path(&self) -> PathBuf {
        resolve_owner_vault_path(&self.config.db_path)
    }

    pub(super) fn open_owner_guarded_db(
        &self,
        owner_page: &SharedLockedKeyPage<DynSecretMemoryLocker>,
        tracker: &mut V2IdleTracker,
        now: MonotonicMicros,
    ) -> Result<OwnerGuardedDb, ClientEngineError> {
        let owner_path = self.owner_vault_path();
        let mut owner_session = V2OwnerVaultSession {
            tracker,
            owner_page,
        };
        let guarded = OwnerGuardedDb::open(
            &owner_path,
            &mut owner_session,
            self.config.tenant_id,
            *self.config.device_id.as_bytes(),
            now,
        )?;
        Ok(guarded)
    }

    pub(super) fn sync_owner_guard_lock(&mut self, now: MonotonicMicros) -> bool {
        let Some(owner_guard) = self.owner_guard.as_mut() else {
            return false;
        };
        match (self.v2_idle_tracker.as_mut(), self.owner_dek_page.as_ref()) {
            (Some(tracker), Some(owner_page)) => {
                let mut owner_session = V2OwnerVaultSession {
                    tracker,
                    owner_page,
                };
                owner_guard.sync_lock(&mut owner_session, now)
            }
            _ => {
                self.owner_guard = None;
                true
            }
        }
    }

    pub(super) fn lock_owner_guard_on_shift_change(&mut self) {
        if let Some(mut owner_guard) = self.owner_guard.take() {
            if let (Some(tracker), Some(owner_page)) =
                (self.v2_idle_tracker.as_mut(), self.owner_dek_page.as_ref())
            {
                let mut owner_session = V2OwnerVaultSession {
                    tracker,
                    owner_page,
                };
                owner_guard.lock_on_shift_change(&mut owner_session);
            }
        }
    }

    pub(super) fn read_owner_snapshot_from_owner_vault(
        &self,
    ) -> Result<Option<OwnerSnapshotBytes>, ClientEngineError> {
        let owner_guard = self
            .owner_guard
            .as_ref()
            .ok_or(ClientEngineError::VaultLocked)?;
        Ok(owner_guard.read_owner_snapshot()?)
    }

    pub(super) fn write_owner_snapshot_to_owner_vault(
        &mut self,
        now: MonotonicMicros,
        snapshot: &OwnerSnapshot,
    ) -> Result<(), ClientEngineError> {
        let owner_guard = self
            .owner_guard
            .as_mut()
            .ok_or(ClientEngineError::VaultLocked)?;
        let tracker = self
            .v2_idle_tracker
            .as_mut()
            .ok_or(ClientEngineError::VaultLocked)?;
        let owner_page = self
            .owner_dek_page
            .as_ref()
            .ok_or(ClientEngineError::VaultLocked)?;
        if tracker.state(now) == LockState::Locked {
            return Err(ClientEngineError::VaultLocked);
        }
        let mut owner_session = V2OwnerVaultSession {
            tracker,
            owner_page,
        };
        Ok(owner_guard.write_owner_snapshot(&mut owner_session, now, snapshot)?)
    }

    pub(super) fn append_review_resolution_to_owner_vault(
        &mut self,
        now: MonotonicMicros,
        input: &NewReviewResolution<'_>,
    ) -> Result<(), ClientEngineError> {
        let owner_guard = self
            .owner_guard
            .as_mut()
            .ok_or(ClientEngineError::VaultLocked)?;
        let tracker = self
            .v2_idle_tracker
            .as_mut()
            .ok_or(ClientEngineError::VaultLocked)?;
        let owner_page = self
            .owner_dek_page
            .as_ref()
            .ok_or(ClientEngineError::VaultLocked)?;
        if tracker.state(now) == LockState::Locked {
            return Err(ClientEngineError::VaultLocked);
        }
        let mut owner_session = V2OwnerVaultSession {
            tracker,
            owner_page,
        };
        Ok(owner_guard.append_review_resolution(&mut owner_session, now, input)?)
    }

    pub(super) fn has_review_resolution_in_owner_vault(
        &self,
        tenant_id: &[u8; UUID_LEN],
        queue: ReviewQueueKind,
        item_key: &[u8],
    ) -> Result<bool, ClientEngineError> {
        let owner_guard = self
            .owner_guard
            .as_ref()
            .ok_or(ClientEngineError::VaultLocked)?;
        Ok(owner_guard.has_review_resolution(tenant_id, queue, item_key)?)
    }
}
