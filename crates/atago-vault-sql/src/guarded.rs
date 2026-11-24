//! Idle-lock, actor-key, and ML-DSA-65 key gate for the local database (SAD 4.10, 6, §9 #15).
//!
//! The SQLCipher connection (DEK), unlocked actor signer (`ActorSignerPort`), and unlocked device
//! ML-DSA-65 signer (`DeviceMldsaSignerPort`) live inside `GuardedDb` only while `VaultSession`
//! is unlocked. On idle expiry, shift change, key wipe signal, or `Drop`, all handles are dropped
//! immediately so key material is zeroized.

use std::path::{Path, PathBuf};

use atago_core::constants::MLDSA65_PUBKEY_LEN;
use atago_core::error::DomainError;
use atago_core::idle_lock::{LockState, MonotonicMicros};
use atago_core::ids::DeviceId;
use atago_core::pin_attempt_store::PinAttemptStore;
use atago_core::ports::EntropyPort;
use atago_core::signer::{
    ActorSignerPort, DeviceMldsaSignerPort, DeviceSignerPort, SoftwareMldsa65DeviceSigner,
};
use atago_core::vault_unlock::VaultSession;

use crate::record::{
    ensure_or_verify_device_id, load_existing_mldsa_signer, load_or_provision_mldsa_signer,
    record_signed, SignedRecordInput,
};
use crate::LocalDb;

/// Local database, actor signer, and ML-DSA-65 signer gated by `VaultSession`.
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

impl<A: ActorSignerPort, M: DeviceMldsaSignerPort> GuardedDb<A, M> {
    /// Opens SQLCipher with the session DEK, verifies/initializes `device_id`, and binds keys.
    pub fn open<S: PinAttemptStore>(
        path: &Path,
        session: &mut VaultSession<S>,
        device_id: DeviceId,
        actor: A,
        mldsa: M,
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
        let db = match open_verified(path, session, &device_id, now) {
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
    pub fn reopen<S: PinAttemptStore>(
        &mut self,
        session: &mut VaultSession<S>,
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
        let db = match open_verified(&self.path, session, &self.device_id, now) {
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
    pub fn record<S: PinAttemptStore, D: DeviceSignerPort>(
        &mut self,
        session: &mut VaultSession<S>,
        device_signer: &D,
        entropy: &mut dyn EntropyPort,
        now: MonotonicMicros,
        input: &SignedRecordInput<'_>,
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
        record_signed(db, device_signer, mldsa, actor, entropy, input)?;
        if session.touch(now).is_err() {
            self.purge_secrets();
        }
        Ok(())
    }

    /// Effective lock state. Drops DB connection, actor key, and ML-DSA-65 key when locked.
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
            let _ = session.take_key_wipe_request();
        }
        state
    }

    /// Locks the vault on a shift change and drops DB connection, actor key, and ML-DSA-65 key.
    pub fn lock_on_shift_change<S: PinAttemptStore>(&mut self, session: &mut VaultSession<S>) {
        session.lock_on_shift_change();
        self.purge_secrets();
        let _ = session.take_key_wipe_request();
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

impl<A: ActorSignerPort> GuardedDb<A, SoftwareMldsa65DeviceSigner> {
    /// Opens SQLCipher with the session DEK and loads or provisions the DEK-wrapped ML-DSA-65 seed.
    pub fn open_with_dek_mldsa<S: PinAttemptStore>(
        path: &Path,
        session: &mut VaultSession<S>,
        device_id: DeviceId,
        actor: A,
        entropy: &mut impl EntropyPort,
        now: MonotonicMicros,
    ) -> Result<Self, DomainError> {
        if session.take_key_wipe_request() {
            drop(actor);
            return Err(DomainError::VaultLocked);
        }
        let opened = session.with_dek(now, |dek| {
            let db = LocalDb::open(path, dek)?;
            ensure_or_verify_device_id(&db, &device_id)?;
            let mldsa = load_or_provision_mldsa_signer(&db, dek, &device_id, entropy)?;
            Ok::<(LocalDb, SoftwareMldsa65DeviceSigner), DomainError>((db, mldsa))
        });
        let (db, mldsa) = match opened {
            Ok(Ok(pair)) => pair,
            Ok(Err(err)) | Err(err) => {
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

    /// Re-opens SQLCipher after PIN re-entry and unwraps the persisted ML-DSA-65 seed.
    /// Fails closed (`DeviceMldsaKeyUnavailable`) if no wrapped ML-DSA-65 seed exists.
    pub fn reopen_with_dek_mldsa<S: PinAttemptStore>(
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
        let opened = session.with_dek(now, |dek| {
            let db = LocalDb::open(&self.path, dek)?;
            ensure_or_verify_device_id(&db, &self.device_id)?;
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
