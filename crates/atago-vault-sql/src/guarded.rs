//! Idle-lock and actor-key gate for the local database (SAD 6, section 9 scenario 15, Irisan 4E-3).
//!
//! Both the SQLCipher connection (DEK) and the unlocked actor signer (`ActorSignerPort`) live
//! inside `GuardedDb` only while `VaultSession` is unlocked. On idle expiry, shift change, key
//! wipe signal, or `Drop`, both handles are dropped immediately so key material is zeroized.

use std::path::{Path, PathBuf};

use atago_core::error::DomainError;
use atago_core::idle_lock::{LockState, MonotonicMicros};
use atago_core::ids::DeviceId;
use atago_core::pin_attempt_store::PinAttemptStore;
use atago_core::signer::{ActorSignerPort, DeviceSignerPort};
use atago_core::vault_unlock::VaultSession;

use crate::record::{ensure_or_verify_device_id, record_signed, SignedRecordInput};
use crate::LocalDb;

/// Local database and actor signing session gated by `VaultSession`.
pub struct GuardedDb<A: ActorSignerPort> {
    path: PathBuf,
    device_id: DeviceId,
    db: Option<LocalDb>,
    actor: Option<A>,
}

impl<A: ActorSignerPort> Drop for GuardedDb<A> {
    fn drop(&mut self) {
        self.purge_secrets();
    }
}

fn open_verified<S: PinAttemptStore>(
    path: &Path,
    session: &mut VaultSession<S>,
    device_id: &DeviceId,
    now: MonotonicMicros,
) -> Result<LocalDb, DomainError> {
    let db = session.with_dek(now, |dek| LocalDb::open(path, dek))??;
    ensure_or_verify_device_id(&db, device_id)?;
    Ok(db)
}

impl<A: ActorSignerPort> GuardedDb<A> {
    /// Opens SQLCipher with the session DEK, verifies/initializes `device_id`, and binds `actor`.
    pub fn open<S: PinAttemptStore>(
        path: &Path,
        session: &mut VaultSession<S>,
        device_id: DeviceId,
        actor: A,
        now: MonotonicMicros,
    ) -> Result<Self, DomainError> {
        if session.take_key_wipe_request() {
            drop(actor);
            return Err(DomainError::VaultLocked);
        }
        let db = match open_verified(path, session, &device_id, now) {
            Ok(db) => db,
            Err(err) => {
                drop(actor);
                return Err(err);
            }
        };
        Ok(Self {
            path: path.to_path_buf(),
            device_id,
            db: Some(db),
            actor: Some(actor),
        })
    }

    /// Re-opens SQLCipher and binds a freshly unlocked actor key after PIN re-entry.
    pub fn reopen<S: PinAttemptStore>(
        &mut self,
        session: &mut VaultSession<S>,
        actor: A,
        now: MonotonicMicros,
    ) -> Result<(), DomainError> {
        if session.take_key_wipe_request() {
            self.purge_secrets();
            drop(actor);
            return Err(DomainError::VaultLocked);
        }
        let db = match open_verified(&self.path, session, &self.device_id, now) {
            Ok(db) => db,
            Err(err) => {
                self.purge_secrets();
                drop(actor);
                return Err(err);
            }
        };
        self.db = Some(db);
        self.actor = Some(actor);
        Ok(())
    }

    /// Assembles, signs, and atomically records one event. Locks and purges both DEK connection
    /// and actor key if the session is locked or wiped.
    pub fn record<S: PinAttemptStore, D: DeviceSignerPort>(
        &mut self,
        session: &mut VaultSession<S>,
        device_signer: &D,
        now: MonotonicMicros,
        input: &SignedRecordInput<'_>,
    ) -> Result<(), DomainError> {
        if session.take_key_wipe_request() {
            self.purge_secrets();
            return Err(DomainError::VaultLocked);
        }
        if let Err(error) = session.require_unlocked(now) {
            self.purge_secrets();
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
        record_signed(db, device_signer, actor, input)?;
        if session.touch(now).is_err() {
            self.purge_secrets();
        }
        Ok(())
    }

    /// Effective lock state. Drops both SQLCipher connection and actor key when found locked.
    pub fn sync_lock<S: PinAttemptStore>(
        &mut self,
        session: &mut VaultSession<S>,
        now: MonotonicMicros,
    ) -> LockState {
        if session.take_key_wipe_request() {
            self.purge_secrets();
            return LockState::Locked;
        }
        let state = session.state(now);
        if state == LockState::Locked {
            self.purge_secrets();
        }
        state
    }

    /// Locks the vault on a shift change and drops both SQLCipher connection and actor key.
    pub fn lock_on_shift_change<S: PinAttemptStore>(&mut self, session: &mut VaultSession<S>) {
        session.lock_on_shift_change();
        self.purge_secrets();
    }

    /// Whether a SQLCipher connection is currently open.
    pub fn is_open(&self) -> bool {
        self.db.is_some()
    }

    /// Whether an unlocked actor signing key is currently held in memory.
    pub fn has_actor_key(&self) -> bool {
        self.actor.is_some()
    }

    fn purge_secrets(&mut self) {
        self.db = None;
        self.actor = None;
    }
}
