//! `open_vault` wired into the PIN gate through `VaultSession` (ADR-0064 draft; ADR-0063 item 4,
//! ADR-0059 item 6, ADR-0055 item 8). Uses the real golden blob (Vektor Emas 005, hardware tier).
//!
//! RED PHASE: `atago_core::vault_unlock` does not exist yet, so this file must fail to compile
//! with E0432. Do not add the module before that failure has been seen.
//!
//! Limit: these tests prove API-level behavior (the DEK cannot be reached after a lock). They
//! cannot prove that the bytes are gone from RAM; that needs `unsafe` or `miri` (ADR-0062).

mod pin_store_fakes;
mod vault_blob_data;

use std::cell::{Cell, RefCell};

use atago_core::constants::{
    IDLE_LOCK_TIMEOUT_SECS, KDF_MAX_M_COST_KIB, KDF_MAX_P_COST, KDF_MAX_T_COST, KDF_MIN_M_COST_KIB,
    KDF_MIN_P_COST, KDF_MIN_T_COST, MAX_PIN_ATTEMPTS, MICROS_PER_SEC, VAULT_BLOB_LEN,
    VAULT_OFF_ALG, VAULT_OFF_M, VAULT_OFF_P, VAULT_OFF_T, VAULT_OFF_VERSION,
};
use atago_core::error::DomainError;
use atago_core::idle_lock::{LockState, MonotonicMicros};
use atago_core::pin_attempt_store::StoredPinState;
use atago_core::ports::DeviceSecretPort;
use atago_core::vault_blob::VaultContext;
use atago_core::vault_gate::SubmitPinOutcome;
use atago_core::vault_unlock::VaultSession;
use pin_store_fakes::{Event, FakeStore};
use vault_blob_data::HARDWARE_BLOB_HEX;
use zeroize::Zeroizing;

type TestResult = Result<(), DomainError>;
type Session = VaultSession<FakeStore>;

const DEVICE: [u8; 16] = [
    0x01, 0x9a, 0x11, 0x01, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xd1,
];
const TENANT: [u8; 16] = [
    0x01, 0x9a, 0x11, 0x01, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xb1,
];
const PIN: &[u8] = b"1234";
const WRONG_PIN: &[u8] = b"1235";

fn secret_bytes() -> [u8; 32] {
    std::array::from_fn(|i| 0x20 + i as u8)
}

fn dek_bytes() -> [u8; 32] {
    std::array::from_fn(|i| 0x80 + i as u8)
}

fn at(secs: u64) -> MonotonicMicros {
    MonotonicMicros(secs * MICROS_PER_SEC)
}

fn after_idle() -> u64 {
    IDLE_LOCK_TIMEOUT_SECS + 1
}

fn failures(n: u8) -> StoredPinState {
    StoredPinState::Provisioned { failures: n }
}

fn hardware_blob() -> Vec<u8> {
    hex::decode(HARDWARE_BLOB_HEX).expect("golden blob is valid hex")
}

fn ctx() -> VaultContext<'static> {
    VaultContext {
        device_id: &DEVICE,
        tenant_id: &TENANT,
    }
}

struct FixedSecret([u8; 32]);
impl DeviceSecretPort for FixedSecret {
    fn device_secret(&self) -> Result<Zeroizing<[u8; 32]>, DomainError> {
        Ok(Zeroizing::new(self.0))
    }
}

/// What the store held at the moment the port was called, i.e. inside `open_vault`.
#[derive(Debug, PartialEq)]
struct Observation {
    stored: StoredPinState,
    log: Vec<Event>,
}

/// Returns the real secret and records the store state on every call. `open_vault` runs after
/// `persist(next)`, so this is the write-ahead witness (ADR-0059 item 4) with no verifier double.
struct SpySecret {
    store: FakeStore,
    calls: RefCell<Vec<Observation>>,
}

impl SpySecret {
    fn on(store: &FakeStore) -> Self {
        Self {
            store: store.clone(),
            calls: RefCell::new(Vec::new()),
        }
    }

    fn call_count(&self) -> usize {
        self.calls.borrow().len()
    }
}

impl DeviceSecretPort for SpySecret {
    fn device_secret(&self) -> Result<Zeroizing<[u8; 32]>, DomainError> {
        self.calls.borrow_mut().push(Observation {
            stored: self.store.state(),
            log: self.store.log(),
        });
        Ok(Zeroizing::new(secret_bytes()))
    }
}

/// Fails the first `failures` calls with `DeviceSecretUnavailable`, then returns the real secret.
/// Records the store state at every call, so it also witnesses ordering against `persist`.
struct ScriptedSecret {
    store: FakeStore,
    failures_left: Cell<u32>,
    calls: RefCell<Vec<Observation>>,
}

impl ScriptedSecret {
    fn failing_first(store: &FakeStore, failures: u32) -> Self {
        Self {
            store: store.clone(),
            failures_left: Cell::new(failures),
            calls: RefCell::new(Vec::new()),
        }
    }

    fn call_count(&self) -> usize {
        self.calls.borrow().len()
    }
}

impl DeviceSecretPort for ScriptedSecret {
    fn device_secret(&self) -> Result<Zeroizing<[u8; 32]>, DomainError> {
        self.calls.borrow_mut().push(Observation {
            stored: self.store.state(),
            log: self.store.log(),
        });
        let left = self.failures_left.get();
        if left > 0 {
            self.failures_left.set(left.saturating_sub(1));
            return Err(DomainError::DeviceSecretUnavailable);
        }
        Ok(Zeroizing::new(secret_bytes()))
    }
}

fn session_on(store: &FakeStore) -> Result<Session, DomainError> {
    VaultSession::open(store.clone(), IDLE_LOCK_TIMEOUT_SECS)
}

fn unlock_blob(
    session: &mut Session,
    blob: &[u8],
    secret: &impl DeviceSecretPort,
    pin: &[u8],
    now: MonotonicMicros,
) -> Result<SubmitPinOutcome, DomainError> {
    session.unlock_with_pin(blob, pin, &ctx(), secret, now)
}

fn unlock(
    session: &mut Session,
    secret: &impl DeviceSecretPort,
    pin: &[u8],
    now: MonotonicMicros,
) -> Result<SubmitPinOutcome, DomainError> {
    unlock_blob(session, &hardware_blob(), secret, pin, now)
}

fn dek_is_golden(session: &mut Session, now: MonotonicMicros) -> bool {
    session.with_dek(now, |dek| *dek == dek_bytes()) == Ok(true)
}

fn assert_locked_without_dek(session: &mut Session, now: MonotonicMicros) {
    assert!(!session.has_dek());
    assert_eq!(
        session.with_dek(now, |dek| *dek),
        Err(DomainError::VaultLocked)
    );
}

/// The poll itself is the first notice of the lock, so the DEK may only disappear during it.
fn assert_with_dek_refuses_and_drops(session: &mut Session, now: MonotonicMicros) {
    assert!(session.has_dek());
    assert_eq!(
        session.with_dek(now, |dek| *dek),
        Err(DomainError::VaultLocked)
    );
    assert!(!session.has_dek());
}

// ---------------------------------------------------------------- mapping gate <-> open_vault

#[test]
fn a_correct_pin_unlocks_and_with_dek_returns_the_golden_dek() -> TestResult {
    let store = FakeStore::not_provisioned();
    let mut session = session_on(&store)?;
    let secret = FixedSecret(secret_bytes());
    assert_eq!(
        unlock(&mut session, &secret, PIN, at(0)),
        Ok(SubmitPinOutcome::Unlocked)
    );
    assert!(dek_is_golden(&mut session, at(1)));
    assert_eq!(store.state(), failures(0));
    assert_eq!(session.state(at(1)), LockState::Unlocked);
    Ok(())
}

#[test]
fn a_wrong_pin_is_rejected_without_a_dek() -> TestResult {
    let store = FakeStore::not_provisioned();
    let mut session = session_on(&store)?;
    let secret = FixedSecret(secret_bytes());
    assert_eq!(
        unlock(&mut session, &secret, WRONG_PIN, at(0)),
        Ok(SubmitPinOutcome::Rejected { remaining: 4 })
    );
    assert_locked_without_dek(&mut session, at(1));
    assert_eq!(store.state(), failures(1));
    Ok(())
}

#[test]
fn five_wrong_pins_with_a_restart_each_time_end_in_pin_wipe_required() -> TestResult {
    let store = FakeStore::not_provisioned();
    let secret = FixedSecret(secret_bytes());
    for remaining in [4u8, 3, 2, 1] {
        let mut session = session_on(&store)?;
        assert_eq!(
            unlock(&mut session, &secret, WRONG_PIN, at(1)),
            Ok(SubmitPinOutcome::Rejected { remaining })
        );
        assert!(!session.has_dek());
    }
    let mut last = session_on(&store)?;
    assert_eq!(
        unlock(&mut last, &secret, WRONG_PIN, at(1)),
        Ok(SubmitPinOutcome::WipeRequired)
    );
    assert!(last.is_wipe_required());
    assert_eq!(store.state(), failures(MAX_PIN_ATTEMPTS));
    Ok(())
}

#[test]
fn after_the_wipe_state_a_correct_pin_never_reaches_open_vault() -> TestResult {
    let store = FakeStore::provisioned(MAX_PIN_ATTEMPTS);
    let probe = SpySecret::on(&store);
    let mut session = session_on(&store)?;
    assert_eq!(
        unlock(&mut session, &probe, PIN, at(1)),
        Err(DomainError::PinWipeRequired)
    );
    assert_eq!(probe.call_count(), 0);
    assert!(store.log().is_empty());
    assert_locked_without_dek(&mut session, at(2));
    Ok(())
}

// ------------------------------------------------ pre-flight errors do not spend an attempt (ADR-0065)

#[test]
fn platform_error_does_not_consume_an_attempt() -> TestResult {
    let store = FakeStore::not_provisioned();
    let secret = ScriptedSecret::failing_first(&store, 1);
    let mut session = session_on(&store)?;
    assert_eq!(
        unlock(&mut session, &secret, PIN, at(1)),
        Err(DomainError::DeviceSecretUnavailable)
    );
    assert_eq!(store.state(), StoredPinState::NotProvisioned);
    assert!(store.log().is_empty());
    assert_eq!(secret.call_count(), 1);
    assert_locked_without_dek(&mut session, at(2));
    // The platform recovers: the same correct PIN now opens the vault.
    assert_eq!(
        unlock(&mut session, &secret, PIN, at(3)),
        Ok(SubmitPinOutcome::Unlocked)
    );
    assert!(dek_is_golden(&mut session, at(4)));
    Ok(())
}

#[test]
fn five_platform_errors_do_not_reach_the_wipe_state() -> TestResult {
    let store = FakeStore::not_provisioned();
    let secret = ScriptedSecret::failing_first(&store, u32::from(MAX_PIN_ATTEMPTS));
    let mut session = session_on(&store)?;
    for _ in 0..MAX_PIN_ATTEMPTS {
        assert_eq!(
            unlock(&mut session, &secret, PIN, at(1)),
            Err(DomainError::DeviceSecretUnavailable)
        );
    }
    assert!(!session.is_wipe_required());
    assert_eq!(store.state(), StoredPinState::NotProvisioned);
    assert_eq!(
        unlock(&mut session, &secret, PIN, at(2)),
        Ok(SubmitPinOutcome::Unlocked)
    );
    assert!(dek_is_golden(&mut session, at(3)));
    Ok(())
}

#[test]
fn a_malformed_blob_is_an_error_not_a_wrong_pin_and_does_not_spend_an_attempt() -> TestResult {
    let good = hardware_blob();
    let mut cases: Vec<(&str, Vec<u8>)> = vec![
        ("too short", good[..VAULT_BLOB_LEN - 1].to_vec()),
        ("too long", [good.clone(), vec![0u8]].concat()),
    ];
    for (label, offset, value) in [
        ("version 0", VAULT_OFF_VERSION, 0u8),
        ("version 2", VAULT_OFF_VERSION, 2),
        ("algorithm 0", VAULT_OFF_ALG, 0),
        ("algorithm 2", VAULT_OFF_ALG, 2),
    ] {
        let mut bad = good.clone();
        bad[offset] = value;
        cases.push((label, bad));
    }
    for (label, blob) in cases {
        let store = FakeStore::not_provisioned();
        let probe = SpySecret::on(&store);
        let mut session = session_on(&store)?;
        assert_eq!(
            unlock_blob(&mut session, &blob, &probe, PIN, at(1)),
            Err(DomainError::InvalidVaultBlob),
            "{label}"
        );
        assert_eq!(store.state(), StoredPinState::NotProvisioned, "{label}");
        assert!(store.log().is_empty(), "{label}");
        assert_eq!(
            probe.call_count(),
            0,
            "{label}: parse comes before the port"
        );
        assert!(!session.has_dek(), "{label}");
    }
    Ok(())
}

#[test]
fn out_of_bounds_kdf_params_are_an_error_and_the_secret_port_is_never_called() -> TestResult {
    let good = hardware_blob();
    let cases: [(usize, u32); 6] = [
        (VAULT_OFF_M, KDF_MIN_M_COST_KIB - 1),
        (VAULT_OFF_M, KDF_MAX_M_COST_KIB + 1),
        (VAULT_OFF_T, KDF_MIN_T_COST - 1),
        (VAULT_OFF_T, KDF_MAX_T_COST + 1),
        (VAULT_OFF_P, KDF_MIN_P_COST - 1),
        (VAULT_OFF_P, KDF_MAX_P_COST + 1),
    ];
    for (offset, value) in cases {
        let mut bad = good.clone();
        bad[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
        let store = FakeStore::not_provisioned();
        let probe = SpySecret::on(&store);
        let mut session = session_on(&store)?;
        assert_eq!(
            unlock_blob(&mut session, &bad, &probe, PIN, at(1)),
            Err(DomainError::InvalidKdfParams),
            "offset {offset}"
        );
        assert_eq!(probe.call_count(), 0, "offset {offset}");
        assert_eq!(
            store.state(),
            StoredPinState::NotProvisioned,
            "offset {offset}"
        );
    }
    Ok(())
}

// ------------------------------------------------------------------ write-ahead witness

#[test]
fn the_device_secret_is_fetched_before_the_attempt_is_persisted() -> TestResult {
    let store = FakeStore::not_provisioned();
    let probe = SpySecret::on(&store);
    let mut session = session_on(&store)?;
    assert_eq!(
        unlock(&mut session, &probe, PIN, at(0)),
        Ok(SubmitPinOutcome::Unlocked)
    );
    // Exactly one call: a second fetch inside the verifier would be a bug (ADR-0065 item 10).
    assert_eq!(probe.call_count(), 1);
    assert_eq!(
        *probe.calls.borrow(),
        vec![Observation {
            stored: StoredPinState::NotProvisioned,
            log: vec![],
        }]
    );
    assert_eq!(store.log(), vec![Event::Persist(1), Event::Persist(0)]);
    Ok(())
}

#[test]
fn the_device_secret_is_fetched_while_the_count_is_still_two() -> TestResult {
    let store = FakeStore::provisioned(2);
    let probe = SpySecret::on(&store);
    let mut session = session_on(&store)?;
    assert_eq!(
        unlock(&mut session, &probe, WRONG_PIN, at(1)),
        Ok(SubmitPinOutcome::Rejected { remaining: 2 })
    );
    assert_eq!(probe.call_count(), 1);
    let seen: Vec<StoredPinState> = probe.calls.borrow().iter().map(|o| o.stored).collect();
    assert_eq!(seen, vec![failures(2)]);
    Ok(())
}

// ------------------------------------------------- the DEK follows the lock (ADR-0055 item 8)

#[test]
fn the_dek_is_dropped_when_idle_expiry_is_noticed_through_with_dek() -> TestResult {
    let store = FakeStore::not_provisioned();
    let mut session = session_on(&store)?;
    unlock(&mut session, &FixedSecret(secret_bytes()), PIN, at(0))?;
    assert_with_dek_refuses_and_drops(&mut session, at(after_idle()));
    Ok(())
}

#[test]
fn the_dek_is_dropped_when_idle_expiry_is_noticed_through_state_or_touch() -> TestResult {
    let secret = FixedSecret(secret_bytes());
    let store = FakeStore::not_provisioned();
    let mut by_state = session_on(&store)?;
    unlock(&mut by_state, &secret, PIN, at(0))?;
    assert_eq!(by_state.state(at(after_idle())), LockState::Locked);
    assert!(!by_state.has_dek());

    let mut by_touch = session_on(&store)?;
    unlock(&mut by_touch, &secret, PIN, at(0))?;
    assert_eq!(
        by_touch.touch(at(after_idle())),
        Err(DomainError::VaultLocked)
    );
    assert!(!by_touch.has_dek());
    Ok(())
}

#[test]
fn a_shift_change_drops_the_dek_at_once() -> TestResult {
    let store = FakeStore::not_provisioned();
    let mut session = session_on(&store)?;
    unlock(&mut session, &FixedSecret(secret_bytes()), PIN, at(0))?;
    session.lock_on_shift_change();
    assert_locked_without_dek(&mut session, at(1));
    Ok(())
}

#[test]
fn a_backwards_clock_drops_the_dek() -> TestResult {
    let store = FakeStore::not_provisioned();
    let mut session = session_on(&store)?;
    unlock(&mut session, &FixedSecret(secret_bytes()), PIN, at(100))?;
    assert_with_dek_refuses_and_drops(&mut session, at(50));
    Ok(())
}

#[test]
fn a_failed_reset_after_a_correct_pin_leaves_no_dek_behind() -> TestResult {
    let store = FakeStore::not_provisioned();
    store.fail_persist_on(0);
    let mut session = session_on(&store)?;
    assert_eq!(
        unlock(&mut session, &FixedSecret(secret_bytes()), PIN, at(1)),
        Err(DomainError::PinStoreUnavailable)
    );
    assert_locked_without_dek(&mut session, at(2));
    assert_eq!(store.state(), failures(1));
    Ok(())
}

#[test]
fn the_fifth_wrong_pin_on_an_open_vault_drops_the_dek_and_raises_the_signal() -> TestResult {
    let store = FakeStore::not_provisioned();
    let secret = FixedSecret(secret_bytes());
    let mut session = session_on(&store)?;
    unlock(&mut session, &secret, PIN, at(0))?;
    for _ in 0..(MAX_PIN_ATTEMPTS - 1) {
        let _ = unlock(&mut session, &secret, WRONG_PIN, at(1))?;
    }
    assert!(session.has_dek());
    assert_eq!(
        unlock(&mut session, &secret, WRONG_PIN, at(1)),
        Ok(SubmitPinOutcome::WipeRequired)
    );
    assert!(!session.has_dek());
    assert!(session.take_key_wipe_request());
    Ok(())
}

#[test]
fn unlocking_an_open_vault_again_keeps_a_valid_dek() -> TestResult {
    let store = FakeStore::not_provisioned();
    let secret = FixedSecret(secret_bytes());
    let mut session = session_on(&store)?;
    unlock(&mut session, &secret, PIN, at(0))?;
    assert_eq!(
        unlock(&mut session, &secret, PIN, at(1)),
        Ok(SubmitPinOutcome::Unlocked)
    );
    assert!(dek_is_golden(&mut session, at(2)));
    Ok(())
}

// ---------------------------------------------- the wipe signal is never swallowed (ADR-0055 item 9)

#[test]
fn polling_state_drops_the_dek_but_leaves_the_signal_for_the_caller() -> TestResult {
    let store = FakeStore::not_provisioned();
    let mut session = session_on(&store)?;
    unlock(&mut session, &FixedSecret(secret_bytes()), PIN, at(0))?;
    // state() is idempotent: polling twice must not consume the one-shot signal.
    assert_eq!(session.state(at(after_idle())), LockState::Locked);
    assert_eq!(session.state(at(after_idle())), LockState::Locked);
    assert!(!session.has_dek());
    assert!(session.take_key_wipe_request());
    assert!(!session.take_key_wipe_request());
    Ok(())
}

#[test]
fn a_stale_signal_after_reopening_drops_the_fresh_dek_and_relocks_fail_closed() -> TestResult {
    let store = FakeStore::not_provisioned();
    let secret = FixedSecret(secret_bytes());
    let mut session = session_on(&store)?;
    unlock(&mut session, &secret, PIN, at(0))?;
    assert_eq!(session.state(at(after_idle())), LockState::Locked);
    // IdleLock::unlock does not clear the signal (TODO(spec) in IdleLock), so it is now stale.
    assert_eq!(
        unlock(&mut session, &secret, PIN, at(after_idle() + 1)),
        Ok(SubmitPinOutcome::Unlocked)
    );
    assert!(session.has_dek());
    assert!(session.take_key_wipe_request());
    assert_locked_without_dek(&mut session, at(after_idle() + 2));
    assert_eq!(session.state(at(after_idle() + 2)), LockState::Locked);
    // The re-lock we triggered ourselves must not leave a second signal behind.
    assert!(!session.take_key_wipe_request());
    assert_eq!(
        unlock(&mut session, &secret, PIN, at(after_idle() + 3)),
        Ok(SubmitPinOutcome::Unlocked)
    );
    assert!(dek_is_golden(&mut session, at(after_idle() + 4)));
    Ok(())
}

#[test]
fn idle_expiry_is_not_noticed_until_the_session_is_polled_todo_spec() -> TestResult {
    // Characterization of a known limit (ADR-0064 TODO(spec), same as VaultGate): nobody polled,
    // so the gate has not noticed the expiry and the DEK is still held. Not a regression.
    let store = FakeStore::not_provisioned();
    let mut session = session_on(&store)?;
    unlock(&mut session, &FixedSecret(secret_bytes()), PIN, at(0))?;
    assert!(!session.take_key_wipe_request());
    assert!(session.has_dek());
    Ok(())
}

// ------------------------------------------------------------------------------- redaction

#[test]
fn session_debug_never_prints_the_dek() -> TestResult {
    let store = FakeStore::not_provisioned();
    let mut session = session_on(&store)?;
    unlock(&mut session, &FixedSecret(secret_bytes()), PIN, at(0))?;
    let shown = format!("{session:?}");
    assert!(shown.contains("<redacted>"));
    assert!(!shown.contains("128, 129"), "raw DEK bytes leaked: {shown}");
    Ok(())
}

// Added in the green phase: mutant U14 (require_unlocked no longer drops the DEK) survived the
// first suite, because no test called `VaultSession::require_unlocked` directly (ADR-0064).
#[test]
fn require_unlocked_keeps_the_dek_while_open_and_drops_it_when_it_finds_the_vault_locked(
) -> TestResult {
    let store = FakeStore::not_provisioned();
    let mut session = session_on(&store)?;
    unlock(&mut session, &FixedSecret(secret_bytes()), PIN, at(0))?;
    assert_eq!(session.require_unlocked(at(1)), Ok(()));
    assert!(session.has_dek());
    assert_eq!(
        session.require_unlocked(at(after_idle())),
        Err(DomainError::VaultLocked)
    );
    assert!(!session.has_dek());
    Ok(())
}

// ------------------------------------------------------------ pre-flight ordering (ADR-0065)

#[test]
fn unlock_with_pin_at_expired_idle_drops_the_dek_before_pre_flight_fails() -> TestResult {
    let store = FakeStore::not_provisioned();
    let secret = FixedSecret(secret_bytes());
    let mut session = session_on(&store)?;
    unlock(&mut session, &secret, PIN, at(0))?;
    assert!(session.has_dek());
    let broken = hardware_blob()[..VAULT_BLOB_LEN - 1].to_vec();
    assert_eq!(
        unlock_blob(&mut session, &broken, &secret, PIN, at(after_idle())),
        Err(DomainError::InvalidVaultBlob)
    );
    assert!(!session.has_dek());
    assert_eq!(store.state(), failures(0));
    Ok(())
}

#[test]
fn in_the_wipe_state_a_malformed_blob_reports_pin_wipe_required() -> TestResult {
    let store = FakeStore::provisioned(MAX_PIN_ATTEMPTS);
    let probe = SpySecret::on(&store);
    let mut session = session_on(&store)?;
    let broken = hardware_blob()[..VAULT_BLOB_LEN - 1].to_vec();
    assert_eq!(
        unlock_blob(&mut session, &broken, &probe, PIN, at(1)),
        Err(DomainError::PinWipeRequired)
    );
    assert_eq!(probe.call_count(), 0);
    assert!(store.log().is_empty());
    Ok(())
}

#[test]
fn unlock_with_pin_with_failed_write_ahead_returns_err_and_keeps_vault_locked() -> TestResult {
    let store = FakeStore::not_provisioned();
    store.fail_persist_on(1);
    let probe = SpySecret::on(&store);
    let mut session = session_on(&store)?;
    assert_eq!(
        unlock(&mut session, &probe, PIN, at(1)),
        Err(DomainError::PinStoreUnavailable)
    );
    assert!(!session.has_dek());
    assert_eq!(store.state(), StoredPinState::NotProvisioned);
    // Pre-flight already fetched the secret; the verifier never ran.
    assert_eq!(probe.call_count(), 1);
    Ok(())
}

#[test]
fn preflight_failure_on_open_unexpired_vault_keeps_the_dek() -> TestResult {
    let store = FakeStore::not_provisioned();
    let secret = FixedSecret(secret_bytes());
    let mut session = session_on(&store)?;
    unlock(&mut session, &secret, PIN, at(0))?;
    let broken = hardware_blob()[..VAULT_BLOB_LEN - 1].to_vec();
    assert_eq!(
        unlock_blob(&mut session, &broken, &secret, PIN, at(1)),
        Err(DomainError::InvalidVaultBlob)
    );
    assert!(session.has_dek());
    assert_eq!(store.state(), failures(0));
    Ok(())
}

#[test]
fn take_dek_for_locked_page_evicts_dek_while_keeping_idle_lock_tracking() -> TestResult {
    let store = FakeStore::not_provisioned();
    let secret = FixedSecret(secret_bytes());
    let mut session = session_on(&store)?;
    unlock(&mut session, &secret, PIN, at(0))?;

    let taken = session.take_dek_for_locked_page(at(1))?;
    assert_eq!(*taken, dek_bytes());
    assert!(!session.has_dek());
    assert_eq!(
        session.take_dek_for_locked_page(at(2)).err(),
        Some(DomainError::VaultLocked)
    );
    assert_eq!(session.state(at(2)), LockState::Unlocked);
    assert_eq!(session.require_unlocked(at(2)), Ok(()));
    assert_eq!(session.touch(at(2)), Ok(()));
    assert_eq!(session.state(at(2 + after_idle())), LockState::Locked);
    Ok(())
}
