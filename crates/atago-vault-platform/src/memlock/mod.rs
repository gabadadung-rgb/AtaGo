//! OS RAM key-page locking (`mlock` / `VirtualLock`) with graceful `RLIMIT_MEMLOCK`
//! degradation and zeroize-before-unlock lifecycle (`SAD v0.5.0 §6.1`, `ADR-0165`).
//!
//! Safety isolation (`CLAUDE.md §3`): this module retains `#![forbid(unsafe_code)]`; all raw OS
//! FFI calls are isolated in `atago-memlock-sys`.

pub mod signers;

use core::fmt;
use std::sync::Arc;

use atago_core::constants::{
    ED25519_SEED_LEN, MLDSA65_PUBKEY_LEN, MLDSA65_SEED_LEN, VAULT_DEK_LEN,
};
use atago_core::error::DomainError;
use atago_core::ids::{ActorId, DeviceId};
use atago_memlock_sys::{raw_lock_region, raw_unlock_region, MemlockRawError};
use zeroize::{Zeroize, Zeroizing};

pub use signers::{LockedActorSigner, LockedMldsa65DeviceSigner, SharedLockedKeyPage};

/// Minimum OS-locked key page size (`4 KiB`, `SAD v0.5.0 §6.1`).
pub const MIN_KEY_PAGE_BYTES: usize = 4_096;
/// Maximum OS-locked key page size (`16 KiB` for 16K-page targets, `SAD v0.5.0 §6.1`).
pub const MAX_KEY_PAGE_BYTES: usize = 16_384;

/// Active page size matched to the target OS page granularity (`4 KiB` or `16 KiB`).
#[cfg(any(target_arch = "aarch64", target_vendor = "apple"))]
pub const ACTIVE_KEY_PAGE_BYTES: usize = MAX_KEY_PAGE_BYTES;
/// Active page size matched to the target OS page granularity (`4 KiB` or `16 KiB`).
#[cfg(not(any(target_arch = "aarch64", target_vendor = "apple")))]
pub const ACTIVE_KEY_PAGE_BYTES: usize = MIN_KEY_PAGE_BYTES;

const SLOT_DEK_OFFSET: usize = 0;
const SLOT_ACTOR_SEED_OFFSET: usize = SLOT_DEK_OFFSET + VAULT_DEK_LEN;
const SLOT_MLDSA_SEED_OFFSET: usize = SLOT_ACTOR_SEED_OFFSET + ED25519_SEED_LEN;
const SLOT_END_OFFSET: usize = SLOT_MLDSA_SEED_OFFSET + MLDSA65_SEED_LEN;

const _: () = assert!(SLOT_END_OFFSET <= MIN_KEY_PAGE_BYTES);
const _: () = assert!(ACTIVE_KEY_PAGE_BYTES >= MIN_KEY_PAGE_BYTES);
const _: () = assert!(ACTIVE_KEY_PAGE_BYTES <= MAX_KEY_PAGE_BYTES);

#[cfg(any(target_arch = "aarch64", target_vendor = "apple"))]
#[repr(C, align(16384))]
struct AlignedKeyPage {
    bytes: [u8; ACTIVE_KEY_PAGE_BYTES],
}

#[cfg(not(any(target_arch = "aarch64", target_vendor = "apple")))]
#[repr(C, align(4096))]
struct AlignedKeyPage {
    bytes: [u8; ACTIVE_KEY_PAGE_BYTES],
}

impl AlignedKeyPage {
    fn new_zeroed() -> Box<Self> {
        Box::new(Self {
            bytes: [0u8; ACTIVE_KEY_PAGE_BYTES],
        })
    }

    fn write_slot<const N: usize>(&mut self, offset: usize, src: &[u8; N]) -> bool {
        let Some(end) = offset.checked_add(N) else {
            return false;
        };
        let Some(dst) = self.bytes.get_mut(offset..end) else {
            return false;
        };
        dst.copy_from_slice(src);
        true
    }

    fn with_slot<const N: usize, R>(
        &self,
        offset: usize,
        f: impl FnOnce(&[u8; N]) -> R,
    ) -> Option<R> {
        let end = offset.checked_add(N)?;
        let slice = self.bytes.get(offset..end)?;
        let array_ref: &[u8; N] = slice.try_into().ok()?;
        Some(f(array_ref))
    }
}

/// Non-secret reason why OS RAM page locking degraded (`SAD v0.5.0 §6.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemlockDegradedReason {
    QuotaExceeded,
    PermissionDenied,
    UnsupportedPlatform,
    OsCallFailed(i32),
}

/// Runtime status of the active OS-locked secret key page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemlockStatus {
    Locked { locked_bytes: usize },
    Degraded { reason: MemlockDegradedReason },
    Unlocked,
}

/// Safe abstraction over OS memory page locking (`mlock`/`VirtualLock`, `ADR-0165`).
pub trait SecretMemoryLocker: Send + Sync {
    fn lock_page(&self, page: &[u8]) -> Result<(), MemlockDegradedReason>;
    fn unlock_page(&self, page: &[u8]) -> Result<(), MemlockDegradedReason>;
}

impl<T: SecretMemoryLocker + ?Sized> SecretMemoryLocker for Arc<T> {
    fn lock_page(&self, page: &[u8]) -> Result<(), MemlockDegradedReason> {
        (**self).lock_page(page)
    }

    fn unlock_page(&self, page: &[u8]) -> Result<(), MemlockDegradedReason> {
        (**self).unlock_page(page)
    }
}

/// Type-erased shared [`SecretMemoryLocker`] handle.
pub type DynSecretMemoryLocker = Arc<dyn SecretMemoryLocker>;

/// Production OS memory locker delegating to `atago-memlock-sys` (`mlock`/`VirtualLock`).
#[derive(Debug, Default, Clone, Copy)]
pub struct OsSecretMemoryLocker;

impl SecretMemoryLocker for OsSecretMemoryLocker {
    fn lock_page(&self, page: &[u8]) -> Result<(), MemlockDegradedReason> {
        raw_lock_region(page).map_err(map_raw_error)
    }

    fn unlock_page(&self, page: &[u8]) -> Result<(), MemlockDegradedReason> {
        raw_unlock_region(page).map_err(map_raw_error)
    }
}

fn map_raw_error(err: MemlockRawError) -> MemlockDegradedReason {
    match err {
        MemlockRawError::QuotaExceeded(_) => MemlockDegradedReason::QuotaExceeded,
        MemlockRawError::PermissionDenied(_) => MemlockDegradedReason::PermissionDenied,
        MemlockRawError::UnsupportedPlatform => MemlockDegradedReason::UnsupportedPlatform,
        MemlockRawError::EmptyRegion => MemlockDegradedReason::OsCallFailed(0),
        MemlockRawError::OsError(code) => MemlockDegradedReason::OsCallFailed(code),
    }
}

/// Page-aligned heap buffer holding active vault secrets (DEK, actor seed, ML-DSA-65 seed).
///
/// Degrades gracefully if `RLIMIT_MEMLOCK` is exhausted, zeroizes all bytes before calling
/// `munlock`/`VirtualUnlock`, and wipes on `Drop`.
pub struct LockedKeyPage<L: SecretMemoryLocker = OsSecretMemoryLocker> {
    page: Box<AlignedKeyPage>,
    locker: L,
    is_os_locked: bool,
    status: MemlockStatus,
    has_dek: bool,
    actor_id: Option<ActorId>,
    mldsa_device_id: Option<DeviceId>,
    mldsa_pubkey: Option<[u8; MLDSA65_PUBKEY_LEN]>,
}

impl<L: SecretMemoryLocker> fmt::Debug for LockedKeyPage<L> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LockedKeyPage")
            .field("status", &self.status)
            .field("page_bytes", &ACTIVE_KEY_PAGE_BYTES)
            .field("has_dek", &self.has_dek)
            .field("actor_id", &self.actor_id)
            .field("mldsa_device_id", &self.mldsa_device_id)
            .field("secrets", &"<redacted>")
            .finish()
    }
}

impl<L: SecretMemoryLocker> Drop for LockedKeyPage<L> {
    fn drop(&mut self) {
        self.zeroize_and_unlock();
    }
}

impl<L: SecretMemoryLocker> LockedKeyPage<L> {
    /// Allocates a page-aligned key buffer and attempts to lock it in RAM via `locker`.
    pub fn new_locked(locker: L) -> Self {
        let page = AlignedKeyPage::new_zeroed();
        let (is_os_locked, status) = match locker.lock_page(&page.bytes) {
            Ok(()) => (
                true,
                MemlockStatus::Locked {
                    locked_bytes: ACTIVE_KEY_PAGE_BYTES,
                },
            ),
            Err(reason) => (false, MemlockStatus::Degraded { reason }),
        };
        Self {
            page,
            locker,
            is_os_locked,
            status,
            has_dek: false,
            actor_id: None,
            mldsa_device_id: None,
            mldsa_pubkey: None,
        }
    }

    /// Current locking status (`Locked`, `Degraded`, or `Unlocked`).
    pub fn status(&self) -> MemlockStatus {
        self.status
    }

    /// Locked page size in bytes (`4096` or `16384`).
    pub fn page_len(&self) -> usize {
        ACTIVE_KEY_PAGE_BYTES
    }

    /// Virtual address of the aligned backing page (for alignment and stability verification).
    pub fn page_ptr_addr(&self) -> usize {
        self.page.bytes.as_ptr() as usize
    }

    /// Moves a 256-bit Vault DEK into the locked page and zeroizes the source wrapper.
    pub fn store_dek(
        &mut self,
        mut dek: Zeroizing<[u8; VAULT_DEK_LEN]>,
    ) -> Result<(), DomainError> {
        if self.status == MemlockStatus::Unlocked {
            return Err(DomainError::VaultLocked);
        }
        if !self.page.write_slot(SLOT_DEK_OFFSET, &dek) {
            return Err(DomainError::VaultSealFailed);
        }
        dek.zeroize();
        self.has_dek = true;
        Ok(())
    }

    /// Moves an actor Ed25519 seed into the locked page and zeroizes the source wrapper.
    pub fn store_actor_seed(
        &mut self,
        actor_id: ActorId,
        mut seed: Zeroizing<[u8; ED25519_SEED_LEN]>,
    ) -> Result<(), DomainError> {
        if self.status == MemlockStatus::Unlocked {
            return Err(DomainError::VaultLocked);
        }
        if !self.page.write_slot(SLOT_ACTOR_SEED_OFFSET, &seed) {
            return Err(DomainError::VaultSealFailed);
        }
        seed.zeroize();
        self.actor_id = Some(actor_id);
        Ok(())
    }

    /// Moves a device ML-DSA-65 seed into the locked page and zeroizes the source wrapper.
    pub fn store_mldsa_seed(
        &mut self,
        device_id: DeviceId,
        mut seed: Zeroizing<[u8; MLDSA65_SEED_LEN]>,
        public_key: [u8; MLDSA65_PUBKEY_LEN],
    ) -> Result<(), DomainError> {
        if self.status == MemlockStatus::Unlocked {
            return Err(DomainError::VaultLocked);
        }
        if !self.page.write_slot(SLOT_MLDSA_SEED_OFFSET, &seed) {
            return Err(DomainError::VaultSealFailed);
        }
        seed.zeroize();
        self.mldsa_device_id = Some(device_id);
        self.mldsa_pubkey = Some(public_key);
        Ok(())
    }

    /// Borrows the DEK inside `f` while the key page remains active.
    pub fn with_dek<R>(&self, f: impl FnOnce(&[u8; VAULT_DEK_LEN]) -> R) -> Result<R, DomainError> {
        if self.status == MemlockStatus::Unlocked || !self.has_dek {
            return Err(DomainError::VaultLocked);
        }
        self.page
            .with_slot::<VAULT_DEK_LEN, R>(SLOT_DEK_OFFSET, f)
            .ok_or(DomainError::VaultLocked)
    }

    /// Borrows the actor seed inside `f` while the key page remains active.
    pub fn with_actor_seed<R>(
        &self,
        f: impl FnOnce(ActorId, &[u8; ED25519_SEED_LEN]) -> R,
    ) -> Result<R, DomainError> {
        if self.status == MemlockStatus::Unlocked {
            return Err(DomainError::ActorKeyUnavailable);
        }
        let actor_id = self.actor_id.ok_or(DomainError::ActorKeyUnavailable)?;
        self.page
            .with_slot::<ED25519_SEED_LEN, R>(SLOT_ACTOR_SEED_OFFSET, |seed| f(actor_id, seed))
            .ok_or(DomainError::ActorKeyUnavailable)
    }

    /// Borrows the ML-DSA-65 seed and public key inside `f` while the key page remains active.
    pub fn with_mldsa_seed<R>(
        &self,
        f: impl FnOnce(DeviceId, &[u8; MLDSA65_SEED_LEN], &[u8; MLDSA65_PUBKEY_LEN]) -> R,
    ) -> Result<R, DomainError> {
        if self.status == MemlockStatus::Unlocked {
            return Err(DomainError::DeviceMldsaKeyUnavailable);
        }
        let device_id = self
            .mldsa_device_id
            .ok_or(DomainError::DeviceMldsaKeyUnavailable)?;
        let pubkey = self
            .mldsa_pubkey
            .as_ref()
            .ok_or(DomainError::DeviceMldsaKeyUnavailable)?;
        self.page
            .with_slot::<MLDSA65_SEED_LEN, R>(SLOT_MLDSA_SEED_OFFSET, |seed| {
                f(device_id, seed, pubkey)
            })
            .ok_or(DomainError::DeviceMldsaKeyUnavailable)
    }

    /// Zeroizes all secret bytes FIRST, then releases any OS `mlock`/`VirtualLock` region.
    pub fn zeroize_and_unlock(&mut self) {
        self.page.bytes.zeroize();
        self.has_dek = false;
        self.actor_id = None;
        self.mldsa_device_id = None;
        self.mldsa_pubkey = None;
        if self.is_os_locked {
            let _ = self.locker.unlock_page(&self.page.bytes);
            self.is_os_locked = false;
        }
        self.status = MemlockStatus::Unlocked;
    }
}
