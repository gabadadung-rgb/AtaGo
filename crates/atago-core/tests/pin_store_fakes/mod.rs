//! Test doubles for the PIN attempt store (ADR-0059). Lives under tests/, never in src/, so a
//! non-durable store cannot reach a production build.
#![allow(dead_code)]

use std::cell::RefCell;
use std::rc::Rc;

use atago_core::error::DomainError;
use atago_core::pin_attempt_store::{PinAttemptStore, StoredPinState};
use atago_core::vault_gate::PinAttempt;

/// One observable step, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    Persist(u8),
    Verify,
}

#[derive(Debug)]
pub struct Shared {
    pub state: StoredPinState,
    pub log: Vec<Event>,
    pub fail_persist_on: Vec<u8>,
    pub fail_load: bool,
    pub seen_at_verify: Vec<StoredPinState>,
}

/// In-memory store. Clones share one state, so a test can "restart" by opening a new gate on a
/// clone of the same store.
#[derive(Debug, Clone)]
pub struct FakeStore(Rc<RefCell<Shared>>);

impl FakeStore {
    pub fn with_state(state: StoredPinState) -> Self {
        Self(Rc::new(RefCell::new(Shared {
            state,
            log: Vec::new(),
            fail_persist_on: Vec::new(),
            fail_load: false,
            seen_at_verify: Vec::new(),
        })))
    }

    pub fn not_provisioned() -> Self {
        Self::with_state(StoredPinState::NotProvisioned)
    }

    pub fn provisioned(failures: u8) -> Self {
        Self::with_state(StoredPinState::Provisioned { failures })
    }

    pub fn unreadable() -> Self {
        Self::with_state(StoredPinState::Unreadable)
    }

    pub fn failing_load() -> Self {
        let store = Self::not_provisioned();
        store.0.borrow_mut().fail_load = true;
        store
    }

    /// Makes `persist(value)` fail with `PinStoreUnavailable`.
    pub fn fail_persist_on(&self, value: u8) {
        self.0.borrow_mut().fail_persist_on.push(value);
    }

    pub fn state(&self) -> StoredPinState {
        self.0.borrow().state
    }

    pub fn log(&self) -> Vec<Event> {
        self.0.borrow().log.clone()
    }

    pub fn seen_at_verify(&self) -> Vec<StoredPinState> {
        self.0.borrow().seen_at_verify.clone()
    }

    /// A verifier that records what the store held at the moment it ran, then returns `result`.
    pub fn verifier(
        &self,
        result: Result<PinAttempt, DomainError>,
    ) -> impl FnOnce() -> Result<PinAttempt, DomainError> {
        let handle = self.clone();
        move || {
            let mut shared = handle.0.borrow_mut();
            let snapshot = shared.state;
            shared.seen_at_verify.push(snapshot);
            shared.log.push(Event::Verify);
            result
        }
    }
}

impl PinAttemptStore for FakeStore {
    fn load(&self) -> Result<StoredPinState, DomainError> {
        let shared = self.0.borrow();
        if shared.fail_load {
            return Err(DomainError::PinStoreUnavailable);
        }
        Ok(shared.state)
    }

    fn persist(&mut self, failures: u8) -> Result<(), DomainError> {
        let mut shared = self.0.borrow_mut();
        if shared.fail_persist_on.contains(&failures) {
            return Err(DomainError::PinStoreUnavailable);
        }
        shared.state = StoredPinState::Provisioned { failures };
        shared.log.push(Event::Persist(failures));
        Ok(())
    }
}

/// Contract every real store must pass (ADR-0059, item 3 of Step 4). A store that answers
/// `NotProvisioned` for a lost count would let an attacker reset the counter by deleting a file.
pub trait ContractStore: PinAttemptStore + Sized {
    fn fresh() -> Self;
    /// The provisioned marker stays, the count is gone.
    fn lose_count_keep_marker(&mut self);
    /// The count is present but cannot be parsed.
    fn garble_count(&mut self);
}

pub fn assert_store_contract<S: ContractStore>() -> Result<(), DomainError> {
    let mut store = S::fresh();
    assert_eq!(store.load()?, StoredPinState::NotProvisioned);
    store.persist(3)?;
    assert_eq!(store.load()?, StoredPinState::Provisioned { failures: 3 });
    store.lose_count_keep_marker();
    assert_eq!(store.load()?, StoredPinState::Unreadable);

    let mut garbled = S::fresh();
    garbled.persist(1)?;
    garbled.garble_count();
    assert_eq!(garbled.load()?, StoredPinState::Unreadable);
    Ok(())
}

// Limit: for the fake the two corruption hooks just set `Unreadable`, so this run proves the
// harness, not a real store. The real check happens when step 4 item 3 supplies a real store.
impl ContractStore for FakeStore {
    fn fresh() -> Self {
        Self::not_provisioned()
    }

    fn lose_count_keep_marker(&mut self) {
        self.0.borrow_mut().state = StoredPinState::Unreadable;
    }

    fn garble_count(&mut self) {
        self.0.borrow_mut().state = StoredPinState::Unreadable;
    }
}
