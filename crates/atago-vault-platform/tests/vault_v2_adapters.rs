//! Integration tests for `OsMonotonicClock`, `HostMonotonicClock`, and `UnsupportedDeviceSecretDestroyer`.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use atago_core::constants::VAULT_DEK_LEN;
use atago_core::error::DomainError;
use atago_core::vault_v2::error::ClockError;
use atago_core::vault_v2::ports::{DeviceSecretDestroyPort, MonotonicClockPort};
use atago_core::vault_v2::types::DestroyOutcome;
use atago_vault_platform::{
    HostMonotonicClock, MemlockDegradedReason, OsMonotonicClock, SecretMemoryLocker,
    SharedLockedKeyPage, UnsupportedDeviceSecretDestroyer, UNLOCK_SCRATCH_LEN,
};
use zeroize::Zeroizing;

#[cfg(target_os = "linux")]
#[test]
fn os_monotonic_clock_is_non_decreasing() {
    let clock = OsMonotonicClock;
    let t1 = clock.now_mono_ms();
    let t2 = clock.now_mono_ms();
    assert!(t1.is_ok(), "t1 failed: {t1:?}");
    assert!(t2.is_ok(), "t2 failed: {t2:?}");
    if let (Ok(a), Ok(b)) = (t1, t2) {
        assert!(b >= a, "clock went backward: {a} -> {b}");
    }
}

#[test]
fn host_monotonic_clock_forwards_values_and_errors() {
    let tick = Arc::new(AtomicU64::new(500));
    let tick_clone = Arc::clone(&tick);
    let clock = HostMonotonicClock::new(move || Ok(tick_clone.fetch_add(250, Ordering::Relaxed)));
    assert_eq!(clock.now_mono_ms(), Ok(500));
    assert_eq!(clock.now_mono_ms(), Ok(750));

    let failing = HostMonotonicClock::new(|| Err(ClockError::Unavailable));
    assert_eq!(failing.now_mono_ms(), Err(ClockError::Unavailable));
}

#[test]
fn unsupported_destroyer_returns_unsupported() {
    let mut destroyer = UnsupportedDeviceSecretDestroyer;
    assert_eq!(
        destroyer.destroy_device_secret(),
        Ok(DestroyOutcome::Unsupported)
    );
}

#[derive(Clone, Copy)]
struct NoopLocker;
impl SecretMemoryLocker for NoopLocker {
    fn lock_page(&self, _page: &[u8]) -> Result<(), MemlockDegradedReason> {
        Ok(())
    }
    fn unlock_page(&self, _page: &[u8]) -> Result<(), MemlockDegradedReason> {
        Ok(())
    }
}

#[test]
fn shared_page_unlock_scratch_and_separate_owner_dek_page() {
    let main_page = SharedLockedKeyPage::new_locked(NoopLocker);
    let owner_dek_page = SharedLockedKeyPage::new_locked(NoopLocker);
    let len = main_page.with_unlock_scratch_mut(96, |buf| {
        buf.fill(0x42);
        buf.len()
    });
    assert_eq!(len, Ok(96));
    assert_eq!(
        main_page.with_unlock_scratch_mut(UNLOCK_SCRATCH_LEN + 1, |_| ()),
        Err(DomainError::VaultSealFailed)
    );

    assert!(owner_dek_page
        .store_dek(Zeroizing::new([0xE5u8; VAULT_DEK_LEN]))
        .is_ok());
    assert_eq!(owner_dek_page.with_dek(|d| *d), Ok([0xE5u8; VAULT_DEK_LEN]));
    assert_eq!(main_page.with_dek(|d| *d), Err(DomainError::VaultLocked));

    owner_dek_page.zeroize_and_unlock();
    assert_eq!(
        owner_dek_page.with_dek(|d| *d),
        Err(DomainError::VaultLocked)
    );
    assert_eq!(
        owner_dek_page.with_unlock_scratch_mut(32, |_| ()),
        Err(DomainError::VaultLocked)
    );
}
