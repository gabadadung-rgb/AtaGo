//! Locked-page-backed actor and ML-DSA-65 signers (`SAD v0.5.0 §6.1`, `ADR-0165`).

use std::sync::{Arc, Mutex};

use atago_core::constants::{
    ED25519_SEED_LEN, ED25519_SIG_LEN, MLDSA65_PUBKEY_LEN, MLDSA65_SEED_LEN, MLDSA65_SIG_LEN,
    VAULT_DEK_LEN,
};
use atago_core::error::DomainError;
use atago_core::ids::{ActorId, DeviceId};
use atago_core::ports::EntropyPort;
use atago_core::signer::{
    sign_ed25519_with_seed, sign_mldsa65_with_seed_hedged, ActorSignerPort, DeviceMldsaSignerPort,
};
use zeroize::Zeroizing;

use super::{DynSecretMemoryLocker, LockedKeyPage, MemlockStatus, SecretMemoryLocker};

/// Thread-safe handle to a single [`LockedKeyPage`] shared across vault, actor, and ML-DSA signers.
pub struct SharedLockedKeyPage<L: SecretMemoryLocker = DynSecretMemoryLocker> {
    inner: Arc<Mutex<LockedKeyPage<L>>>,
}

impl<L: SecretMemoryLocker> Clone for SharedLockedKeyPage<L> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<L: SecretMemoryLocker> SharedLockedKeyPage<L> {
    /// Allocates and OS-locks a new shared key page.
    pub fn new_locked(locker: L) -> Self {
        Self {
            inner: Arc::new(Mutex::new(LockedKeyPage::new_locked(locker))),
        }
    }

    /// Returns the locking status, failing closed (`Unlocked`) if the lock is poisoned.
    pub fn status(&self) -> MemlockStatus {
        match self.inner.lock() {
            Ok(guard) => guard.status(),
            Err(_) => MemlockStatus::Unlocked,
        }
    }

    /// Moves `dek` into the locked key page.
    pub fn store_dek(&self, dek: Zeroizing<[u8; VAULT_DEK_LEN]>) -> Result<(), DomainError> {
        let mut guard = self.inner.lock().map_err(|_| DomainError::VaultLocked)?;
        guard.store_dek(dek)
    }

    /// Moves an actor Ed25519 seed into the locked key page and returns an [`ActorSignerPort`].
    pub fn store_actor_signer(
        &self,
        actor_id: ActorId,
        seed: Zeroizing<[u8; ED25519_SEED_LEN]>,
    ) -> Result<LockedActorSigner<L>, DomainError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| DomainError::ActorKeyUnavailable)?;
        guard.store_actor_seed(actor_id, seed)?;
        Ok(LockedActorSigner {
            actor_id,
            page: Arc::clone(&self.inner),
        })
    }

    /// Moves a device ML-DSA-65 seed into the locked key page and returns a [`DeviceMldsaSignerPort`].
    pub fn store_mldsa_signer(
        &self,
        device_id: DeviceId,
        seed: Zeroizing<[u8; MLDSA65_SEED_LEN]>,
        public_key: [u8; MLDSA65_PUBKEY_LEN],
    ) -> Result<LockedMldsa65DeviceSigner<L>, DomainError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| DomainError::DeviceMldsaKeyUnavailable)?;
        guard.store_mldsa_seed(device_id, seed, public_key)?;
        Ok(LockedMldsa65DeviceSigner {
            device_id,
            public_key,
            page: Arc::clone(&self.inner),
        })
    }

    /// Borrows the active DEK inside `f`.
    pub fn with_dek<R>(&self, f: impl FnOnce(&[u8; VAULT_DEK_LEN]) -> R) -> Result<R, DomainError> {
        let guard = self.inner.lock().map_err(|_| DomainError::VaultLocked)?;
        guard.with_dek(f)
    }

    /// Provides an exclusive zeroized-on-exit scratch slice inside the locked page.
    pub fn with_unlock_scratch_mut<R>(
        &self,
        len: usize,
        f: impl FnOnce(&mut [u8]) -> R,
    ) -> Result<R, DomainError> {
        let mut guard = self.inner.lock().map_err(|_| DomainError::VaultLocked)?;
        guard.with_unlock_scratch_mut(len, f)
    }

    /// Zeroizes all secret bytes first and unlocks any OS memory lock (`idle lock` / `shift change`).
    pub fn zeroize_and_unlock(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.zeroize_and_unlock();
        }
    }
}

/// Unlocked actor Ed25519 signer whose seed lives solely inside [`SharedLockedKeyPage`].
pub struct LockedActorSigner<L: SecretMemoryLocker = DynSecretMemoryLocker> {
    actor_id: ActorId,
    page: Arc<Mutex<LockedKeyPage<L>>>,
}

impl<L: SecretMemoryLocker> LockedActorSigner<L> {
    fn sign_internal(&self, preimage: &[u8]) -> Result<[u8; ED25519_SIG_LEN], DomainError> {
        let guard = self
            .page
            .lock()
            .map_err(|_| DomainError::ActorKeyUnavailable)?;
        guard.with_actor_seed(|stored_id, seed| {
            if stored_id != self.actor_id {
                return Err(DomainError::ActorKeyUnavailable);
            }
            Ok(sign_ed25519_with_seed(seed, preimage))
        })?
    }
}

impl<L: SecretMemoryLocker> ActorSignerPort for LockedActorSigner<L> {
    fn actor_id(&self) -> ActorId {
        self.actor_id
    }

    fn sign_actor_preimage(&self, preimage: &[u8]) -> Result<[u8; ED25519_SIG_LEN], DomainError> {
        self.sign_internal(preimage)
    }

    fn sign_approver_preimage(
        &self,
        approve_preimage: &[u8],
    ) -> Result<[u8; ED25519_SIG_LEN], DomainError> {
        self.sign_internal(approve_preimage)
    }
}

/// Unlocked device ML-DSA-65 signer whose seed lives solely inside [`SharedLockedKeyPage`].
pub struct LockedMldsa65DeviceSigner<L: SecretMemoryLocker = DynSecretMemoryLocker> {
    device_id: DeviceId,
    public_key: [u8; MLDSA65_PUBKEY_LEN],
    page: Arc<Mutex<LockedKeyPage<L>>>,
}

impl<L: SecretMemoryLocker> DeviceMldsaSignerPort for LockedMldsa65DeviceSigner<L> {
    fn device_id(&self) -> DeviceId {
        self.device_id
    }

    fn public_key_bytes(&self) -> [u8; MLDSA65_PUBKEY_LEN] {
        self.public_key
    }

    fn sign_device_preimage_mldsa65(
        &self,
        preimage: &[u8],
        entropy: &mut dyn EntropyPort,
    ) -> Result<[u8; MLDSA65_SIG_LEN], DomainError> {
        let guard = self
            .page
            .lock()
            .map_err(|_| DomainError::DeviceMldsaKeyUnavailable)?;
        guard.with_mldsa_seed(|stored_id, seed, _| {
            if stored_id != self.device_id {
                return Err(DomainError::DeviceMldsaKeyUnavailable);
            }
            sign_mldsa65_with_seed_hedged(seed, preimage, entropy)
        })?
    }
}
