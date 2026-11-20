//! Vault gate: the PIN is the only way to open the vault (ADR-0055 items 1 to 7).
//! Pure: the clock is an argument. Locking on idle and shift change is covered by
//! `vault_idle_lock.rs`; the PIN counter alone is covered by `vault_pin_guard.rs`.
#![allow(clippy::expect_used)]

use atago_core::constants::{IDLE_LOCK_TIMEOUT_SECS, MAX_PIN_ATTEMPTS, MICROS_PER_SEC};
use atago_core::error::DomainError;
use atago_core::idle_lock::{LockState, MonotonicMicros};
use atago_core::vault_gate::{PinAttempt, SubmitPinOutcome, VaultGate};

mod pin_store_fakes;
use pin_store_fakes::FakeStore;

type Gate = VaultGate<FakeStore>;

fn secs(n: u64) -> MonotonicMicros {
    MonotonicMicros(n * MICROS_PER_SEC)
}

fn new_gate() -> Gate {
    Gate::open(FakeStore::not_provisioned(), IDLE_LOCK_TIMEOUT_SECS).expect("valid timeout")
}

fn unlocked_gate_at_zero() -> Gate {
    let mut gate = new_gate();
    assert_eq!(
        gate.submit_pin(|| Ok(PinAttempt::Correct), secs(0)),
        Ok(SubmitPinOutcome::Unlocked)
    );
    gate
}

fn wrong_n_times(gate: &mut Gate, n: u8, now: MonotonicMicros) {
    for _ in 0..n {
        let _ = gate.submit_pin(|| Ok(PinAttempt::Wrong), now);
    }
}

#[test]
fn a_new_gate_starts_locked() {
    let mut gate = new_gate();
    assert_eq!(gate.state(secs(0)), LockState::Locked);
    assert_eq!(
        gate.require_unlocked(secs(0)),
        Err(DomainError::VaultLocked)
    );
}

#[test]
fn the_timeout_is_validated_through_the_gate() {
    assert_eq!(
        Gate::open(FakeStore::not_provisioned(), 0).err(),
        Some(DomainError::InvalidIdleTimeout)
    );
    assert_eq!(
        Gate::open(FakeStore::not_provisioned(), IDLE_LOCK_TIMEOUT_SECS + 1).err(),
        Some(DomainError::InvalidIdleTimeout)
    );
    assert!(Gate::open(FakeStore::not_provisioned(), 1).is_ok());
}

#[test]
fn a_correct_pin_unlocks_the_vault() {
    let mut gate = new_gate();
    assert_eq!(
        gate.submit_pin(|| Ok(PinAttempt::Correct), secs(5)),
        Ok(SubmitPinOutcome::Unlocked)
    );
    assert_eq!(gate.require_unlocked(secs(6)), Ok(()));
}

#[test]
fn a_wrong_pin_is_rejected_and_the_vault_stays_locked() {
    let mut gate = new_gate();
    assert_eq!(
        gate.submit_pin(|| Ok(PinAttempt::Wrong), secs(1)),
        Ok(SubmitPinOutcome::Rejected { remaining: 4 })
    );
    assert_eq!(
        gate.require_unlocked(secs(2)),
        Err(DomainError::VaultLocked)
    );
}

#[test]
fn wrong_pins_one_to_four_report_the_remaining_attempts() {
    let mut gate = new_gate();
    for remaining in [4u8, 3, 2, 1] {
        assert_eq!(
            gate.submit_pin(|| Ok(PinAttempt::Wrong), secs(1)),
            Ok(SubmitPinOutcome::Rejected { remaining })
        );
    }
}

#[test]
fn the_fifth_wrong_pin_requires_a_wipe() {
    let mut gate = new_gate();
    wrong_n_times(&mut gate, MAX_PIN_ATTEMPTS - 1, secs(1));
    assert!(!gate.is_wipe_required());
    assert_eq!(
        gate.submit_pin(|| Ok(PinAttempt::Wrong), secs(1)),
        Ok(SubmitPinOutcome::WipeRequired)
    );
    assert!(gate.is_wipe_required());
}

#[test]
fn the_fifth_wrong_pin_locks_a_vault_that_was_open() {
    let mut gate = unlocked_gate_at_zero();
    wrong_n_times(&mut gate, MAX_PIN_ATTEMPTS, secs(1));
    assert_eq!(
        gate.require_unlocked(secs(2)),
        Err(DomainError::VaultLocked)
    );
}

#[test]
fn four_wrong_pins_do_not_lock_a_vault_that_was_open() {
    let mut gate = unlocked_gate_at_zero();
    wrong_n_times(&mut gate, MAX_PIN_ATTEMPTS - 1, secs(1));
    assert_eq!(gate.require_unlocked(secs(2)), Ok(()));
}

#[test]
fn after_the_wipe_a_correct_pin_is_refused_and_the_vault_stays_locked() {
    let mut gate = new_gate();
    wrong_n_times(&mut gate, MAX_PIN_ATTEMPTS, secs(1));
    assert_eq!(
        gate.submit_pin(|| Ok(PinAttempt::Correct), secs(2)),
        Err(DomainError::PinWipeRequired)
    );
    assert_eq!(
        gate.require_unlocked(secs(3)),
        Err(DomainError::VaultLocked)
    );
    assert_eq!(gate.state(secs(3)), LockState::Locked);
}

#[test]
fn the_wipe_cannot_be_undone_by_repeating_the_correct_pin() {
    let mut gate = new_gate();
    wrong_n_times(&mut gate, MAX_PIN_ATTEMPTS, secs(1));
    for i in 0..100 {
        assert_eq!(
            gate.submit_pin(|| Ok(PinAttempt::Correct), secs(2 + i)),
            Err(DomainError::PinWipeRequired)
        );
    }
    assert_eq!(
        gate.require_unlocked(secs(200)),
        Err(DomainError::VaultLocked)
    );
}

#[test]
fn the_wipe_survives_a_shift_change() {
    let mut gate = new_gate();
    wrong_n_times(&mut gate, MAX_PIN_ATTEMPTS, secs(1));
    gate.lock_on_shift_change();
    assert_eq!(
        gate.submit_pin(|| Ok(PinAttempt::Correct), secs(2)),
        Err(DomainError::PinWipeRequired)
    );
}

#[test]
fn a_correct_pin_resets_the_consecutive_count() {
    let mut gate = new_gate();
    wrong_n_times(&mut gate, MAX_PIN_ATTEMPTS - 1, secs(1));
    assert_eq!(
        gate.submit_pin(|| Ok(PinAttempt::Correct), secs(2)),
        Ok(SubmitPinOutcome::Unlocked)
    );
    wrong_n_times(&mut gate, MAX_PIN_ATTEMPTS - 1, secs(3));
    assert!(!gate.is_wipe_required());
    assert_eq!(
        gate.submit_pin(|| Ok(PinAttempt::Wrong), secs(3)),
        Ok(SubmitPinOutcome::WipeRequired)
    );
}

#[test]
fn a_shift_change_does_not_reset_the_pin_count() {
    let mut gate = unlocked_gate_at_zero();
    wrong_n_times(&mut gate, MAX_PIN_ATTEMPTS - 1, secs(1));
    gate.lock_on_shift_change();
    assert_eq!(
        gate.submit_pin(|| Ok(PinAttempt::Wrong), secs(2)),
        Ok(SubmitPinOutcome::WipeRequired)
    );
}

#[test]
fn idle_locking_does_not_reset_the_pin_count() {
    let mut gate = unlocked_gate_at_zero();
    wrong_n_times(&mut gate, MAX_PIN_ATTEMPTS - 1, secs(1));
    let after_idle = secs(IDLE_LOCK_TIMEOUT_SECS + 1);
    assert_eq!(gate.state(after_idle), LockState::Locked);
    assert_eq!(
        gate.submit_pin(|| Ok(PinAttempt::Wrong), after_idle),
        Ok(SubmitPinOutcome::WipeRequired)
    );
}

#[test]
fn a_wrong_pin_does_not_count_as_activity() {
    let mut gate = unlocked_gate_at_zero();
    assert_eq!(
        gate.submit_pin(|| Ok(PinAttempt::Wrong), secs(IDLE_LOCK_TIMEOUT_SECS - 1)),
        Ok(SubmitPinOutcome::Rejected { remaining: 4 })
    );
    assert_eq!(
        gate.require_unlocked(secs(IDLE_LOCK_TIMEOUT_SECS)),
        Err(DomainError::VaultLocked)
    );
}

#[test]
fn a_correct_pin_on_an_open_vault_restarts_the_idle_period() {
    let mut gate = unlocked_gate_at_zero();
    assert_eq!(
        gate.submit_pin(|| Ok(PinAttempt::Correct), secs(IDLE_LOCK_TIMEOUT_SECS - 1)),
        Ok(SubmitPinOutcome::Unlocked)
    );
    assert_eq!(
        gate.require_unlocked(secs(
            IDLE_LOCK_TIMEOUT_SECS - 1 + IDLE_LOCK_TIMEOUT_SECS - 1
        )),
        Ok(())
    );
    assert_eq!(
        gate.require_unlocked(secs(IDLE_LOCK_TIMEOUT_SECS - 1 + IDLE_LOCK_TIMEOUT_SECS)),
        Err(DomainError::VaultLocked)
    );
}

#[test]
fn a_correct_pin_reopens_the_vault_after_the_idle_lock() {
    let mut gate = unlocked_gate_at_zero();
    assert_eq!(
        gate.require_unlocked(secs(IDLE_LOCK_TIMEOUT_SECS)),
        Err(DomainError::VaultLocked)
    );
    assert_eq!(
        gate.submit_pin(|| Ok(PinAttempt::Correct), secs(IDLE_LOCK_TIMEOUT_SECS + 1)),
        Ok(SubmitPinOutcome::Unlocked)
    );
    assert_eq!(
        gate.require_unlocked(secs(IDLE_LOCK_TIMEOUT_SECS + 2)),
        Ok(())
    );
}

#[test]
fn a_shift_change_locks_until_the_next_correct_pin() {
    let mut gate = unlocked_gate_at_zero();
    gate.lock_on_shift_change();
    assert_eq!(
        gate.require_unlocked(secs(1)),
        Err(DomainError::VaultLocked)
    );
    assert_eq!(
        gate.submit_pin(|| Ok(PinAttempt::Correct), secs(2)),
        Ok(SubmitPinOutcome::Unlocked)
    );
    assert_eq!(gate.require_unlocked(secs(3)), Ok(()));
}

#[test]
fn touch_works_on_an_open_vault_and_never_unlocks_a_locked_one() {
    let mut gate = unlocked_gate_at_zero();
    assert_eq!(gate.touch(secs(299)), Ok(()));
    assert_eq!(gate.require_unlocked(secs(598)), Ok(()));
    let mut locked = new_gate();
    assert_eq!(locked.touch(secs(1)), Err(DomainError::VaultLocked));
    assert_eq!(locked.state(secs(2)), LockState::Locked);
}

#[test]
fn a_backwards_clock_locks_and_only_a_correct_pin_reopens() {
    let mut gate = new_gate();
    assert_eq!(
        gate.submit_pin(|| Ok(PinAttempt::Correct), secs(100)),
        Ok(SubmitPinOutcome::Unlocked)
    );
    assert_eq!(
        gate.require_unlocked(secs(50)),
        Err(DomainError::VaultLocked)
    );
    assert_eq!(
        gate.require_unlocked(secs(150)),
        Err(DomainError::VaultLocked)
    );
    assert_eq!(
        gate.submit_pin(|| Ok(PinAttempt::Correct), secs(151)),
        Ok(SubmitPinOutcome::Unlocked)
    );
}

#[test]
fn extreme_clock_values_do_not_panic_and_fail_closed() {
    let mut gate = unlocked_gate_at_zero();
    assert_eq!(
        gate.require_unlocked(MonotonicMicros(u64::MAX)),
        Err(DomainError::VaultLocked)
    );
    assert_eq!(
        gate.submit_pin(|| Ok(PinAttempt::Correct), MonotonicMicros(u64::MAX)),
        Ok(SubmitPinOutcome::Unlocked)
    );
    assert_eq!(gate.require_unlocked(MonotonicMicros(u64::MAX)), Ok(()));
    assert_eq!(
        gate.require_unlocked(MonotonicMicros(0)),
        Err(DomainError::VaultLocked)
    );
}

#[test]
fn section9_scenario_15_idle_blocks_record_until_the_pin_is_entered_again() {
    let mut gate = unlocked_gate_at_zero();
    assert_eq!(gate.require_unlocked(secs(10)), Ok(()));
    let after_idle = secs(10 + IDLE_LOCK_TIMEOUT_SECS);
    assert_eq!(
        gate.require_unlocked(after_idle),
        Err(DomainError::VaultLocked)
    );
    assert_eq!(
        gate.submit_pin(|| Ok(PinAttempt::Wrong), after_idle),
        Ok(SubmitPinOutcome::Rejected { remaining: 4 })
    );
    assert_eq!(
        gate.require_unlocked(after_idle),
        Err(DomainError::VaultLocked)
    );
    assert_eq!(
        gate.submit_pin(|| Ok(PinAttempt::Correct), after_idle),
        Ok(SubmitPinOutcome::Unlocked)
    );
    assert_eq!(gate.require_unlocked(after_idle), Ok(()));
}
