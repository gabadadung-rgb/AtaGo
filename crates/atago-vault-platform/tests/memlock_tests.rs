#![forbid(unsafe_code)]

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use atago_core::constants::{ED25519_SEED_LEN, MLDSA65_SEED_LEN, UUID_LEN, VAULT_DEK_LEN};
use atago_core::error::DomainError;
use atago_core::ids::{ActorId, DeviceId};
use atago_core::mldsa_signature::verify_mldsa65;
use atago_core::ports::EntropyPort;
use atago_core::signature::verify_ed25519;
use atago_core::signer::{
    ActorSignerPort, DeviceMldsaSignerPort, SoftwareEd25519ActorSigner, SoftwareMldsa65DeviceSigner,
};
use atago_vault_platform::{
    LockedKeyPage, MemlockDegradedReason, MemlockStatus, OsSecretMemoryLocker, SecretMemoryLocker,
    SharedLockedKeyPage, ACTIVE_KEY_PAGE_BYTES, MAX_KEY_PAGE_BYTES, MIN_KEY_PAGE_BYTES,
};
use zeroize::Zeroizing;

struct SeqEntropy(u8);
impl EntropyPort for SeqEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), DomainError> {
        for b in out.iter_mut() {
            self.0 = self.0.wrapping_add(1);
            *b = self.0;
        }
        Ok(())
    }
}

struct SpyLocker {
    fail_with: Option<MemlockDegradedReason>,
    lock_calls: AtomicUsize,
    unlock_calls: AtomicUsize,
    saw_all_zero_at_unlock: AtomicBool,
    unlocked_len: Mutex<Option<usize>>,
}

impl SpyLocker {
    fn succeeding() -> Arc<Self> {
        Arc::new(Self {
            fail_with: None,
            lock_calls: AtomicUsize::new(0),
            unlock_calls: AtomicUsize::new(0),
            saw_all_zero_at_unlock: AtomicBool::new(false),
            unlocked_len: Mutex::new(None),
        })
    }

    fn failing(reason: MemlockDegradedReason) -> Arc<Self> {
        Arc::new(Self {
            fail_with: Some(reason),
            lock_calls: AtomicUsize::new(0),
            unlock_calls: AtomicUsize::new(0),
            saw_all_zero_at_unlock: AtomicBool::new(false),
            unlocked_len: Mutex::new(None),
        })
    }
}

impl SecretMemoryLocker for SpyLocker {
    fn lock_page(&self, page: &[u8]) -> Result<(), MemlockDegradedReason> {
        self.lock_calls.fetch_add(1, Ordering::SeqCst);
        match self.fail_with {
            Some(reason) => Err(reason),
            None => {
                assert_eq!(page.len(), ACTIVE_KEY_PAGE_BYTES);
                Ok(())
            }
        }
    }

    fn unlock_page(&self, page: &[u8]) -> Result<(), MemlockDegradedReason> {
        self.unlock_calls.fetch_add(1, Ordering::SeqCst);
        let all_zero = page.iter().all(|b| *b == 0);
        self.saw_all_zero_at_unlock
            .store(all_zero, Ordering::SeqCst);
        if let Ok(mut guard) = self.unlocked_len.lock() {
            *guard = Some(page.len());
        }
        Ok(())
    }
}

#[test]
fn locked_key_page_is_4_to_16_kib_page_aligned_and_address_stable() {
    let mut page = LockedKeyPage::new_locked(SpyLocker::succeeding());
    let len = page.page_len();
    assert!((MIN_KEY_PAGE_BYTES..=MAX_KEY_PAGE_BYTES).contains(&len));
    assert_eq!(len, ACTIVE_KEY_PAGE_BYTES);
    let addr_before = page.page_ptr_addr();
    assert_eq!(addr_before % ACTIVE_KEY_PAGE_BYTES, 0);

    // Move struct across stack frames; heap-backed page address must remain unchanged.
    let moved_page = std::mem::replace(
        &mut page,
        LockedKeyPage::new_locked(SpyLocker::succeeding()),
    );
    assert_eq!(moved_page.page_ptr_addr(), addr_before);
}

#[test]
fn zeroize_runs_strictly_before_unlock_and_unlock_is_idempotent() -> Result<(), DomainError> {
    let spy = SpyLocker::succeeding();
    let mut page = LockedKeyPage::new_locked(Arc::clone(&spy));
    assert_eq!(
        page.status(),
        MemlockStatus::Locked {
            locked_bytes: ACTIVE_KEY_PAGE_BYTES
        }
    );
    page.store_dek(Zeroizing::new([0x99; VAULT_DEK_LEN]))?;
    page.store_actor_seed(
        ActorId::from_bytes([0x12; UUID_LEN]),
        Zeroizing::new([0x88; ED25519_SEED_LEN]),
    )?;

    page.zeroize_and_unlock();
    assert_eq!(page.status(), MemlockStatus::Unlocked);
    assert_eq!(spy.lock_calls.load(Ordering::SeqCst), 1);
    assert_eq!(spy.unlock_calls.load(Ordering::SeqCst), 1);
    assert!(spy.saw_all_zero_at_unlock.load(Ordering::SeqCst));
    assert_eq!(
        *spy.unlocked_len.lock().expect("lock"),
        Some(ACTIVE_KEY_PAGE_BYTES)
    );
    assert_eq!(page.with_dek(|d| *d).err(), Some(DomainError::VaultLocked));
    assert_eq!(
        page.store_dek(Zeroizing::new([0x11; VAULT_DEK_LEN])).err(),
        Some(DomainError::VaultLocked)
    );

    // Second zeroize_and_unlock and Drop must not double-unlock.
    page.zeroize_and_unlock();
    drop(page);
    assert_eq!(spy.unlock_calls.load(Ordering::SeqCst), 1);
    Ok(())
}

#[test]
fn quota_exhausted_degrades_gracefully_without_blocking_crypto_or_zeroize(
) -> Result<(), DomainError> {
    let spy = SpyLocker::failing(MemlockDegradedReason::QuotaExceeded);
    let shared = SharedLockedKeyPage::new_locked(Arc::clone(&spy) as Arc<dyn SecretMemoryLocker>);
    assert_eq!(
        shared.status(),
        MemlockStatus::Degraded {
            reason: MemlockDegradedReason::QuotaExceeded
        }
    );

    let dek = [0x42; VAULT_DEK_LEN];
    shared.store_dek(Zeroizing::new(dek))?;
    assert_eq!(shared.with_dek(|d| *d)?, dek);

    let actor_id = ActorId::from_bytes([0x31; UUID_LEN]);
    let actor_raw = SoftwareEd25519ActorSigner::new(actor_id, Zeroizing::new([0x53; 32]));
    let actor_pub = actor_raw.public_key_bytes();
    let (_, actor_seed) = actor_raw.into_parts();
    let actor_signer = shared.store_actor_signer(actor_id, actor_seed)?;

    let device_id = DeviceId::from_bytes([0x32; UUID_LEN]);
    let mldsa_raw =
        SoftwareMldsa65DeviceSigner::new(device_id, Zeroizing::new([0x64; MLDSA65_SEED_LEN]))?;
    let (_, mldsa_seed, mldsa_pub) = mldsa_raw.into_parts();
    let mldsa_signer = shared.store_mldsa_signer(device_id, mldsa_seed, mldsa_pub)?;

    let msg = b"k3-alpha-degraded-signing";
    let actor_sig = actor_signer.sign_actor_preimage(msg)?;
    verify_ed25519(&actor_pub, msg, &actor_sig)?;

    let mut entropy = SeqEntropy(3);
    let mldsa_sig = mldsa_signer.sign_device_preimage_mldsa65(msg, &mut entropy)?;
    verify_mldsa65(&mldsa_pub, msg, &mldsa_sig)?;

    shared.zeroize_and_unlock();
    assert_eq!(shared.status(), MemlockStatus::Unlocked);
    assert_eq!(spy.lock_calls.load(Ordering::SeqCst), 1);
    assert_eq!(spy.unlock_calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        actor_signer.sign_actor_preimage(msg).err(),
        Some(DomainError::ActorKeyUnavailable)
    );
    assert_eq!(
        mldsa_signer
            .sign_device_preimage_mldsa65(msg, &mut entropy)
            .err(),
        Some(DomainError::DeviceMldsaKeyUnavailable)
    );
    Ok(())
}

#[test]
fn os_locker_roundtrip_and_debug_redacts_secrets() -> Result<(), DomainError> {
    let locker: Arc<dyn SecretMemoryLocker> = Arc::new(OsSecretMemoryLocker);
    let shared = SharedLockedKeyPage::new_locked(locker);
    assert!(matches!(
        shared.status(),
        MemlockStatus::Locked { .. }
            | MemlockStatus::Degraded {
                reason: MemlockDegradedReason::QuotaExceeded
                    | MemlockDegradedReason::PermissionDenied
            }
    ));

    let dek = [0x7Au8; VAULT_DEK_LEN];
    shared.store_dek(Zeroizing::new(dek))?;
    assert_eq!(shared.with_dek(|d| *d)?, dek);

    let mut single = LockedKeyPage::new_locked(OsSecretMemoryLocker);
    single.store_dek(Zeroizing::new(dek))?;
    let dbg = format!("{single:?}");
    assert!(dbg.contains("<redacted>"));
    assert!(!dbg.contains("122"));
    shared.zeroize_and_unlock();
    assert_eq!(shared.status(), MemlockStatus::Unlocked);
    Ok(())
}
