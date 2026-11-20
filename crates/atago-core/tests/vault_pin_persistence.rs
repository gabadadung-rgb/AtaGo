//! PIN attempt counter that survives a restart (ADR-0059, SAD section 6, section 9 scenario 15).
//! Pure: the store is a test double and the clock is an argument. Written before the code (red).
#![allow(clippy::expect_used)]

mod pin_store_fakes;

use atago_core::constants::{IDLE_LOCK_TIMEOUT_SECS, MAX_PIN_ATTEMPTS, MICROS_PER_SEC};
use atago_core::error::DomainError;
use atago_core::idle_lock::MonotonicMicros;
use atago_core::pin_attempt_store::StoredPinState;
use atago_core::vault_gate::{PinAttempt, SubmitPinOutcome, VaultGate};
use pin_store_fakes::{assert_store_contract, Event, FakeStore};

type TestResult = Result<(), DomainError>;

fn at(secs: u64) -> MonotonicMicros {
    MonotonicMicros(secs * MICROS_PER_SEC)
}

fn open(store: &FakeStore) -> Result<VaultGate<FakeStore>, DomainError> {
    VaultGate::open(store.clone(), IDLE_LOCK_TIMEOUT_SECS)
}

fn failures(n: u8) -> StoredPinState {
    StoredPinState::Provisioned { failures: n }
}

#[test]
fn a_correct_pin_persists_before_verifying_and_resets_after() -> TestResult {
    let store = FakeStore::not_provisioned();
    let mut gate = open(&store)?;
    assert_eq!(
        gate.submit_pin(store.verifier(Ok(PinAttempt::Correct)), at(0)),
        Ok(SubmitPinOutcome::Unlocked)
    );
    assert_eq!(
        store.log(),
        vec![Event::Persist(1), Event::Verify, Event::Persist(0)]
    );
    Ok(())
}

#[test]
fn the_count_is_durable_before_the_verifier_runs() -> TestResult {
    let store = FakeStore::provisioned(2);
    let mut gate = open(&store)?;
    let _ = gate.submit_pin(store.verifier(Ok(PinAttempt::Wrong)), at(1))?;
    assert_eq!(store.seen_at_verify(), vec![failures(3)]);
    Ok(())
}

#[test]
fn four_wrong_pins_with_a_restart_each_time_still_end_in_a_wipe() -> TestResult {
    let store = FakeStore::not_provisioned();
    for remaining in [4u8, 3, 2, 1] {
        let mut gate = open(&store)?;
        assert_eq!(
            gate.submit_pin(store.verifier(Ok(PinAttempt::Wrong)), at(1)),
            Ok(SubmitPinOutcome::Rejected { remaining })
        );
    }
    let mut gate = open(&store)?;
    assert_eq!(
        gate.submit_pin(store.verifier(Ok(PinAttempt::Wrong)), at(1)),
        Ok(SubmitPinOutcome::WipeRequired)
    );
    assert_eq!(store.state(), failures(MAX_PIN_ATTEMPTS));
    Ok(())
}

#[test]
fn an_attempt_cut_off_after_the_write_ahead_still_counts_after_restart() -> TestResult {
    // State left behind by a process killed between persist(1) and the verdict.
    let store = FakeStore::provisioned(1);
    let mut gate = open(&store)?;
    assert_eq!(
        gate.submit_pin(store.verifier(Ok(PinAttempt::Wrong)), at(1)),
        Ok(SubmitPinOutcome::Rejected { remaining: 3 })
    );
    Ok(())
}

#[test]
fn a_failed_write_ahead_refuses_the_attempt_and_never_runs_the_verifier() -> TestResult {
    let store = FakeStore::not_provisioned();
    store.fail_persist_on(1);
    let mut gate = open(&store)?;
    assert_eq!(
        gate.submit_pin(store.verifier(Ok(PinAttempt::Correct)), at(1)),
        Err(DomainError::PinStoreUnavailable)
    );
    assert!(!store.log().contains(&Event::Verify));
    assert_eq!(store.state(), StoredPinState::NotProvisioned);
    assert_eq!(gate.require_unlocked(at(2)), Err(DomainError::VaultLocked));
    Ok(())
}

#[test]
fn a_failed_reset_after_a_correct_pin_keeps_the_vault_locked_and_memory_in_sync() -> TestResult {
    let store = FakeStore::provisioned(2);
    store.fail_persist_on(0);
    let mut gate = open(&store)?;
    assert_eq!(
        gate.submit_pin(store.verifier(Ok(PinAttempt::Correct)), at(1)),
        Err(DomainError::PinStoreUnavailable)
    );
    assert_eq!(gate.require_unlocked(at(2)), Err(DomainError::VaultLocked));
    assert_eq!(store.state(), failures(3));
    // Memory equals the store (3), so the next wrong PIN is the fourth, not the third.
    assert_eq!(
        gate.submit_pin(store.verifier(Ok(PinAttempt::Wrong)), at(3)),
        Ok(SubmitPinOutcome::Rejected { remaining: 1 })
    );
    Ok(())
}

#[test]
fn a_failed_reset_on_the_last_attempt_leaves_the_gate_in_the_wipe_state() -> TestResult {
    let store = FakeStore::provisioned(4);
    store.fail_persist_on(0);
    let mut gate = open(&store)?;
    assert_eq!(
        gate.submit_pin(store.verifier(Ok(PinAttempt::Correct)), at(1)),
        Err(DomainError::PinStoreUnavailable)
    );
    assert!(gate.is_wipe_required());
    assert_eq!(
        gate.submit_pin(store.verifier(Ok(PinAttempt::Correct)), at(2)),
        Err(DomainError::PinWipeRequired)
    );
    Ok(())
}

#[test]
fn a_verifier_error_still_counts_and_keeps_memory_in_sync() -> TestResult {
    let store = FakeStore::provisioned(0);
    let mut gate = open(&store)?;
    assert_eq!(
        gate.submit_pin(store.verifier(Err(DomainError::InvalidPublicKey)), at(1)),
        Err(DomainError::InvalidPublicKey)
    );
    assert_eq!(store.state(), failures(1));
    assert_eq!(
        gate.submit_pin(store.verifier(Ok(PinAttempt::Wrong)), at(2)),
        Ok(SubmitPinOutcome::Rejected { remaining: 3 })
    );
    Ok(())
}

#[test]
fn a_fresh_install_starts_at_zero() -> TestResult {
    let store = FakeStore::not_provisioned();
    let mut gate = open(&store)?;
    assert!(!gate.is_wipe_required());
    assert_eq!(
        gate.submit_pin(store.verifier(Ok(PinAttempt::Wrong)), at(1)),
        Ok(SubmitPinOutcome::Rejected { remaining: 4 })
    );
    Ok(())
}

#[test]
fn an_unreadable_or_out_of_range_count_means_the_limit_is_reached() -> TestResult {
    let bad_states = [
        StoredPinState::Unreadable,
        failures(MAX_PIN_ATTEMPTS),
        failures(MAX_PIN_ATTEMPTS + 1),
        failures(200),
        failures(u8::MAX),
    ];
    for state in bad_states {
        let store = FakeStore::with_state(state);
        let mut gate = open(&store)?;
        assert!(gate.is_wipe_required());
        assert_eq!(
            gate.submit_pin(store.verifier(Ok(PinAttempt::Correct)), at(1)),
            Err(DomainError::PinWipeRequired)
        );
        assert!(store.log().is_empty());
    }
    Ok(())
}

#[test]
fn a_load_error_fails_the_open_without_a_wipe() {
    let result = VaultGate::open(FakeStore::failing_load(), IDLE_LOCK_TIMEOUT_SECS);
    assert_eq!(result.err(), Some(DomainError::PinStoreUnavailable));
}

#[test]
fn after_the_wipe_state_the_verifier_never_runs_and_nothing_is_persisted() -> TestResult {
    let store = FakeStore::provisioned(MAX_PIN_ATTEMPTS);
    for i in 0..100u64 {
        let mut gate = open(&store)?;
        let result = if i % 2 == 0 {
            PinAttempt::Correct
        } else {
            PinAttempt::Wrong
        };
        assert_eq!(
            gate.submit_pin(store.verifier(Ok(result)), at(i)),
            Err(DomainError::PinWipeRequired)
        );
    }
    assert!(store.log().is_empty());
    Ok(())
}

#[test]
fn shift_change_and_idle_checks_do_not_touch_the_stored_count() -> TestResult {
    let store = FakeStore::provisioned(3);
    let mut gate = open(&store)?;
    gate.lock_on_shift_change();
    let _ = gate.state(at(IDLE_LOCK_TIMEOUT_SECS + 1));
    assert_eq!(store.state(), failures(3));
    assert!(store.log().is_empty());
    Ok(())
}

#[test]
fn a_correct_pin_on_the_fifth_attempt_unlocks_and_resets_the_store() -> TestResult {
    let store = FakeStore::provisioned(MAX_PIN_ATTEMPTS - 1);
    let mut gate = open(&store)?;
    assert_eq!(
        gate.submit_pin(store.verifier(Ok(PinAttempt::Correct)), at(1)),
        Ok(SubmitPinOutcome::Unlocked)
    );
    assert_eq!(store.state(), failures(0));
    assert_eq!(
        store.log(),
        vec![
            Event::Persist(MAX_PIN_ATTEMPTS),
            Event::Verify,
            Event::Persist(0)
        ]
    );
    Ok(())
}

#[test]
fn without_a_correct_pin_the_stored_count_never_goes_down() -> TestResult {
    let store = FakeStore::provisioned(0);
    let mut gate = open(&store)?;
    let _ = gate.submit_pin(store.verifier(Ok(PinAttempt::Wrong)), at(1))?;
    let _ = gate.submit_pin(store.verifier(Err(DomainError::BadSignature)), at(2));
    let _ = gate.submit_pin(store.verifier(Ok(PinAttempt::Wrong)), at(3))?;
    let persisted: Vec<u8> = store
        .log()
        .iter()
        .filter_map(|event| match event {
            Event::Persist(n) => Some(*n),
            Event::Verify => None,
        })
        .collect();
    assert_eq!(persisted, vec![1, 2, 3]);
    assert!(persisted.windows(2).all(|w| w.first() <= w.get(1)));
    Ok(())
}

#[test]
fn section9_scenario_15_still_holds_with_a_store() -> TestResult {
    let store = FakeStore::not_provisioned();
    let mut gate = open(&store)?;
    assert_eq!(
        gate.submit_pin(store.verifier(Ok(PinAttempt::Correct)), at(0)),
        Ok(SubmitPinOutcome::Unlocked)
    );
    let after_idle = IDLE_LOCK_TIMEOUT_SECS + 10;
    assert_eq!(
        gate.require_unlocked(at(after_idle)),
        Err(DomainError::VaultLocked)
    );
    assert_eq!(
        gate.submit_pin(store.verifier(Ok(PinAttempt::Wrong)), at(after_idle)),
        Ok(SubmitPinOutcome::Rejected { remaining: 4 })
    );
    assert_eq!(
        gate.submit_pin(store.verifier(Ok(PinAttempt::Correct)), at(after_idle)),
        Ok(SubmitPinOutcome::Unlocked)
    );
    assert_eq!(gate.require_unlocked(at(after_idle)), Ok(()));
    Ok(())
}

#[test]
fn the_fake_store_passes_the_store_contract_harness() -> TestResult {
    assert_store_contract::<FakeStore>()
}

#[test]
fn an_unreadable_store_is_not_a_fresh_install() -> TestResult {
    let store = FakeStore::unreadable();
    let gate = open(&store)?;
    assert!(gate.is_wipe_required());
    Ok(())
}

// Added in the green phase (ADR-0059): guard pieces and lock effects on an open vault.
use atago_core::pin_guard::PinGuard;

#[test]
fn from_persisted_clamps_out_of_range_counts() {
    assert_eq!(PinGuard::from_persisted(0).consecutive_failures(), 0);
    assert_eq!(
        PinGuard::from_persisted(MAX_PIN_ATTEMPTS).consecutive_failures(),
        MAX_PIN_ATTEMPTS
    );
    assert_eq!(
        PinGuard::from_persisted(200).consecutive_failures(),
        MAX_PIN_ATTEMPTS
    );
    assert!(PinGuard::from_persisted(u8::MAX).is_wipe_required());
}

#[test]
fn the_next_failure_count_is_one_more_and_capped() {
    assert_eq!(PinGuard::from_persisted(0).count_after_next_failure(), 1);
    assert_eq!(
        PinGuard::from_persisted(MAX_PIN_ATTEMPTS - 1).count_after_next_failure(),
        MAX_PIN_ATTEMPTS
    );
    assert_eq!(
        PinGuard::from_persisted(MAX_PIN_ATTEMPTS).count_after_next_failure(),
        MAX_PIN_ATTEMPTS
    );
    assert_eq!(
        PinGuard::from_persisted(u8::MAX).count_after_next_failure(),
        MAX_PIN_ATTEMPTS
    );
}

#[test]
fn a_verifier_error_on_the_last_attempt_locks_an_open_vault() -> TestResult {
    let store = FakeStore::not_provisioned();
    let mut gate = open(&store)?;
    assert_eq!(
        gate.submit_pin(store.verifier(Ok(PinAttempt::Correct)), at(0)),
        Ok(SubmitPinOutcome::Unlocked)
    );
    for _ in 0..(MAX_PIN_ATTEMPTS - 1) {
        let _ = gate.submit_pin(store.verifier(Ok(PinAttempt::Wrong)), at(1))?;
    }
    assert_eq!(gate.require_unlocked(at(2)), Ok(()));
    assert_eq!(
        gate.submit_pin(store.verifier(Err(DomainError::BadSignature)), at(3)),
        Err(DomainError::BadSignature)
    );
    assert!(gate.is_wipe_required());
    assert_eq!(gate.require_unlocked(at(4)), Err(DomainError::VaultLocked));
    assert!(gate.take_key_wipe_request());
    Ok(())
}

#[test]
fn a_failed_reset_on_the_last_attempt_locks_an_open_vault() -> TestResult {
    let store = FakeStore::not_provisioned();
    let mut gate = open(&store)?;
    assert_eq!(
        gate.submit_pin(store.verifier(Ok(PinAttempt::Correct)), at(0)),
        Ok(SubmitPinOutcome::Unlocked)
    );
    store.fail_persist_on(0);
    for _ in 0..(MAX_PIN_ATTEMPTS - 1) {
        let _ = gate.submit_pin(store.verifier(Ok(PinAttempt::Wrong)), at(1))?;
    }
    assert_eq!(
        gate.submit_pin(store.verifier(Ok(PinAttempt::Correct)), at(2)),
        Err(DomainError::PinStoreUnavailable)
    );
    assert!(gate.is_wipe_required());
    assert_eq!(gate.require_unlocked(at(3)), Err(DomainError::VaultLocked));
    assert!(gate.take_key_wipe_request());
    Ok(())
}
