//! Key-wipe signal of the vault gate (ADR-0055 items 8 to 10, SAD 6, section 9 scenario 15).
//! The signal means: the open DEK and the actor key must be wiped from RAM. It is raised once per
//! open -> locked transition and stays until taken. It is not the PIN-limit signal.

use atago_core::error::DomainError;
use atago_core::idle_lock::{LockState, MonotonicMicros};
use atago_core::vault_gate::{PinAttempt, SubmitPinOutcome, VaultGate};

mod pin_store_fakes;
use pin_store_fakes::FakeStore;

type Gate = VaultGate<FakeStore>;

type TestResult = Result<(), DomainError>;

const TIMEOUT_SECS: u64 = 300;
const MICROS_PER_SEC: u64 = 1_000_000;
const TIMEOUT_MICROS: u64 = TIMEOUT_SECS * MICROS_PER_SEC;

fn at(micros: u64) -> MonotonicMicros {
    MonotonicMicros(micros)
}

fn open_gate() -> Result<Gate, DomainError> {
    let mut gate = Gate::open(FakeStore::not_provisioned(), TIMEOUT_SECS)?;
    assert_eq!(
        gate.submit_pin(|| Ok(PinAttempt::Correct), at(0)),
        Ok(SubmitPinOutcome::Unlocked)
    );
    Ok(gate)
}

#[test]
fn a_new_locked_vault_raises_no_signal() -> TestResult {
    let mut gate = Gate::open(FakeStore::not_provisioned(), TIMEOUT_SECS)?;
    assert!(!gate.take_key_wipe_request());
    Ok(())
}

#[test]
fn an_open_vault_without_a_transition_raises_no_signal() -> TestResult {
    let mut gate = open_gate()?;
    gate.touch(at(MICROS_PER_SEC))?;
    assert!(!gate.take_key_wipe_request());
    Ok(())
}

#[test]
fn idle_timeout_raises_the_signal_exactly_once() -> TestResult {
    let mut gate = open_gate()?;
    assert_eq!(gate.state(at(TIMEOUT_MICROS)), LockState::Locked);
    assert!(gate.take_key_wipe_request());
    assert!(!gate.take_key_wipe_request());
    Ok(())
}

#[test]
fn a_clock_going_backwards_raises_the_signal() -> TestResult {
    let mut gate = Gate::open(FakeStore::not_provisioned(), TIMEOUT_SECS)?;
    let opened = 10 * MICROS_PER_SEC;
    gate.submit_pin(|| Ok(PinAttempt::Correct), at(opened))?;
    assert_eq!(gate.state(at(5 * MICROS_PER_SEC)), LockState::Locked);
    assert!(gate.take_key_wipe_request());
    Ok(())
}

#[test]
fn a_shift_change_on_an_open_vault_raises_the_signal() -> TestResult {
    let mut gate = open_gate()?;
    gate.lock_on_shift_change();
    assert!(gate.take_key_wipe_request());
    Ok(())
}

#[test]
fn a_shift_change_on_a_locked_vault_raises_no_signal() -> TestResult {
    let mut gate = Gate::open(FakeStore::not_provisioned(), TIMEOUT_SECS)?;
    gate.lock_on_shift_change();
    assert!(!gate.take_key_wipe_request());
    Ok(())
}

#[test]
fn the_fifth_wrong_pin_on_an_open_vault_raises_the_signal() -> TestResult {
    let mut gate = open_gate()?;
    for remaining in [4, 3, 2, 1] {
        assert_eq!(
            gate.submit_pin(|| Ok(PinAttempt::Wrong), at(1)),
            Ok(SubmitPinOutcome::Rejected { remaining })
        );
        assert!(!gate.take_key_wipe_request());
    }
    assert_eq!(
        gate.submit_pin(|| Ok(PinAttempt::Wrong), at(1)),
        Ok(SubmitPinOutcome::WipeRequired)
    );
    assert!(gate.take_key_wipe_request());
    Ok(())
}

#[test]
fn the_fifth_wrong_pin_on_a_locked_vault_raises_no_signal() -> TestResult {
    let mut gate = Gate::open(FakeStore::not_provisioned(), TIMEOUT_SECS)?;
    for _ in 0..4 {
        gate.submit_pin(|| Ok(PinAttempt::Wrong), at(1))?;
    }
    assert_eq!(
        gate.submit_pin(|| Ok(PinAttempt::Wrong), at(1)),
        Ok(SubmitPinOutcome::WipeRequired)
    );
    assert!(!gate.take_key_wipe_request());
    Ok(())
}

#[test]
fn the_signal_stays_until_it_is_taken() -> TestResult {
    let mut gate = open_gate()?;
    gate.lock_on_shift_change();
    assert_eq!(gate.state(at(1)), LockState::Locked);
    assert_eq!(gate.state(at(TIMEOUT_MICROS)), LockState::Locked);
    assert!(gate.take_key_wipe_request());
    Ok(())
}

#[test]
fn opening_again_does_not_clear_a_pending_signal() -> TestResult {
    let mut gate = open_gate()?;
    gate.lock_on_shift_change();
    assert_eq!(
        gate.submit_pin(|| Ok(PinAttempt::Correct), at(2)),
        Ok(SubmitPinOutcome::Unlocked)
    );
    assert_eq!(gate.state(at(3)), LockState::Unlocked);
    assert!(gate.take_key_wipe_request());
    assert!(!gate.take_key_wipe_request());
    Ok(())
}

#[test]
fn an_unchecked_idle_expiry_is_caught_before_a_wrong_pin_is_processed() -> TestResult {
    let mut gate = open_gate()?;
    assert_eq!(
        gate.submit_pin(|| Ok(PinAttempt::Wrong), at(TIMEOUT_MICROS)),
        Ok(SubmitPinOutcome::Rejected { remaining: 4 })
    );
    assert!(gate.take_key_wipe_request());
    Ok(())
}

#[test]
fn touch_after_idle_expiry_fails_and_raises_the_signal() -> TestResult {
    let mut gate = open_gate()?;
    assert_eq!(
        gate.touch(at(TIMEOUT_MICROS)),
        Err(DomainError::VaultLocked)
    );
    assert!(gate.take_key_wipe_request());
    Ok(())
}

#[test]
fn require_unlocked_after_idle_expiry_fails_and_raises_the_signal() -> TestResult {
    let mut gate = open_gate()?;
    assert_eq!(
        gate.require_unlocked(at(TIMEOUT_MICROS)),
        Err(DomainError::VaultLocked)
    );
    assert!(gate.take_key_wipe_request());
    Ok(())
}

#[test]
fn the_signal_does_not_change_the_pin_count() -> TestResult {
    let mut gate = open_gate()?;
    gate.lock_on_shift_change();
    assert!(gate.take_key_wipe_request());
    assert!(!gate.is_wipe_required());
    assert_eq!(
        gate.submit_pin(|| Ok(PinAttempt::Wrong), at(1)),
        Ok(SubmitPinOutcome::Rejected { remaining: 4 })
    );
    Ok(())
}

#[test]
fn a_correct_pin_after_the_pin_limit_is_refused_without_a_second_signal() -> TestResult {
    let mut gate = open_gate()?;
    for _ in 0..5 {
        gate.submit_pin(|| Ok(PinAttempt::Wrong), at(1))?;
    }
    assert!(gate.take_key_wipe_request());
    assert_eq!(
        gate.submit_pin(|| Ok(PinAttempt::Correct), at(2)),
        Err(DomainError::PinWipeRequired)
    );
    assert!(!gate.take_key_wipe_request());
    assert_eq!(gate.state(at(2)), LockState::Locked);
    Ok(())
}
