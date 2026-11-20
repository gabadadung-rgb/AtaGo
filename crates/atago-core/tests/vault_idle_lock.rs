//! Idle lock logic (ADR-0054, SAD section 6, section 9 scenario 15). Pure: the clock is an argument.
//! Since ADR-0055 the vault is opened only through `VaultGate::submit_pin`; `IdleLock::unlock` is
//! `pub(crate)`, so these tests go through the gate. The assertions are unchanged from ADR-0054.
#![allow(clippy::expect_used)]

use atago_core::constants::{IDLE_LOCK_TIMEOUT_SECS, MICROS_PER_SEC};
use atago_core::error::DomainError;
use atago_core::idle_lock::{IdleLock, LockState, MonotonicMicros};
use atago_core::vault_gate::{PinAttempt, SubmitPinOutcome, VaultGate};

mod pin_store_fakes;
use pin_store_fakes::FakeStore;

type Gate = VaultGate<FakeStore>;

fn secs(n: u64) -> MonotonicMicros {
    MonotonicMicros(n * MICROS_PER_SEC)
}

fn new_lock(timeout_secs: u64) -> Gate {
    Gate::open(FakeStore::not_provisioned(), timeout_secs).expect("valid timeout")
}

fn open(lock: &mut Gate, now: MonotonicMicros) {
    assert_eq!(
        lock.submit_pin(|| Ok(PinAttempt::Correct), now),
        Ok(SubmitPinOutcome::Unlocked)
    );
}

fn unlocked_at_zero() -> Gate {
    let mut lock = new_lock(IDLE_LOCK_TIMEOUT_SECS);
    open(&mut lock, secs(0));
    lock
}

#[test]
fn the_default_timeout_is_five_minutes() {
    assert_eq!(IDLE_LOCK_TIMEOUT_SECS, 300);
}

#[test]
fn zero_timeout_is_rejected_because_the_lock_cannot_be_switched_off() {
    assert_eq!(
        IdleLock::new(0).err(),
        Some(DomainError::InvalidIdleTimeout)
    );
}

#[test]
fn a_timeout_above_the_maximum_is_rejected() {
    let too_long = IDLE_LOCK_TIMEOUT_SECS + 1;
    assert_eq!(
        IdleLock::new(too_long).err(),
        Some(DomainError::InvalidIdleTimeout)
    );
}

#[test]
fn timeouts_between_one_second_and_the_maximum_are_accepted() {
    assert!(IdleLock::new(1).is_ok());
    assert!(IdleLock::new(IDLE_LOCK_TIMEOUT_SECS).is_ok());
}

#[test]
fn a_new_vault_starts_locked() {
    let mut lock = new_lock(IDLE_LOCK_TIMEOUT_SECS);
    assert_eq!(lock.state(secs(0)), LockState::Locked);
    assert_eq!(
        lock.require_unlocked(secs(0)),
        Err(DomainError::VaultLocked)
    );
}

#[test]
fn unlock_opens_the_vault() {
    let mut lock = unlocked_at_zero();
    assert_eq!(lock.state(secs(1)), LockState::Unlocked);
    assert_eq!(lock.require_unlocked(secs(1)), Ok(()));
}

#[test]
fn one_microsecond_before_the_limit_is_still_unlocked() {
    let mut lock = unlocked_at_zero();
    let just_before = MonotonicMicros(IDLE_LOCK_TIMEOUT_SECS * MICROS_PER_SEC - 1);
    assert_eq!(lock.require_unlocked(just_before), Ok(()));
}

#[test]
fn exactly_at_the_limit_is_locked() {
    let mut lock = unlocked_at_zero();
    let at_limit = secs(IDLE_LOCK_TIMEOUT_SECS);
    assert_eq!(
        lock.require_unlocked(at_limit),
        Err(DomainError::VaultLocked)
    );
}

#[test]
fn a_shorter_tenant_timeout_is_respected() {
    let mut lock = new_lock(60);
    open(&mut lock, secs(0));
    assert_eq!(lock.require_unlocked(secs(59)), Ok(()));
    assert_eq!(
        lock.require_unlocked(secs(60)),
        Err(DomainError::VaultLocked)
    );
}

#[test]
fn touch_restarts_the_idle_period() {
    let mut lock = unlocked_at_zero();
    assert_eq!(lock.touch(secs(299)), Ok(()));
    assert_eq!(lock.touch(secs(299 + 299)), Ok(()));
    assert_eq!(
        lock.touch(secs(299 + 299 + 300)),
        Err(DomainError::VaultLocked)
    );
}

#[test]
fn touch_on_a_locked_vault_does_not_unlock_it() {
    let mut lock = new_lock(IDLE_LOCK_TIMEOUT_SECS);
    assert_eq!(lock.touch(secs(1)), Err(DomainError::VaultLocked));
    assert_eq!(lock.state(secs(2)), LockState::Locked);
}

#[test]
fn once_locked_by_idle_it_stays_locked_even_if_the_clock_goes_back() {
    let mut lock = unlocked_at_zero();
    assert_eq!(lock.state(secs(IDLE_LOCK_TIMEOUT_SECS)), LockState::Locked);
    assert_eq!(lock.state(secs(0)), LockState::Locked);
    assert_eq!(
        lock.require_unlocked(secs(1)),
        Err(DomainError::VaultLocked)
    );
}

#[test]
fn a_clock_that_goes_backwards_locks_and_stays_locked() {
    let mut lock = new_lock(IDLE_LOCK_TIMEOUT_SECS);
    open(&mut lock, secs(100));
    assert_eq!(
        lock.require_unlocked(secs(50)),
        Err(DomainError::VaultLocked)
    );
    assert_eq!(
        lock.require_unlocked(secs(100)),
        Err(DomainError::VaultLocked)
    );
    assert_eq!(
        lock.require_unlocked(secs(150)),
        Err(DomainError::VaultLocked)
    );
}

#[test]
fn a_shift_change_locks_the_vault_until_the_next_unlock() {
    let mut lock = unlocked_at_zero();
    lock.lock_on_shift_change();
    assert_eq!(
        lock.require_unlocked(secs(1)),
        Err(DomainError::VaultLocked)
    );
    open(&mut lock, secs(2));
    assert_eq!(lock.require_unlocked(secs(3)), Ok(()));
}

#[test]
fn extreme_clock_values_do_not_panic_and_fail_closed() {
    let mut lock = unlocked_at_zero();
    assert_eq!(
        lock.require_unlocked(MonotonicMicros(u64::MAX)),
        Err(DomainError::VaultLocked)
    );
    open(&mut lock, MonotonicMicros(u64::MAX));
    assert_eq!(lock.require_unlocked(MonotonicMicros(u64::MAX)), Ok(()));
    assert_eq!(
        lock.require_unlocked(MonotonicMicros(0)),
        Err(DomainError::VaultLocked)
    );
}

#[test]
fn section9_scenario_15_idle_five_minutes_blocks_record_until_unlock() {
    let mut lock = unlocked_at_zero();
    assert_eq!(lock.require_unlocked(secs(10)), Ok(()));
    let after_idle = secs(10 + IDLE_LOCK_TIMEOUT_SECS);
    assert_eq!(
        lock.require_unlocked(after_idle),
        Err(DomainError::VaultLocked)
    );
    assert_eq!(
        lock.require_unlocked(after_idle),
        Err(DomainError::VaultLocked)
    );
    open(&mut lock, after_idle);
    assert_eq!(lock.require_unlocked(after_idle), Ok(()));
}
