//! Shared fake and spy ports for H1-alpha tests (`vault_v2`).
//! Lives strictly under `tests/`, never in `src/`.
#![allow(dead_code)]

use std::cell::RefCell;
use std::rc::Rc;

use atago_core::error::DomainError;
use atago_core::ports::{DeviceSecretPort, EntropyPort};
use atago_core::vault_v2::error::{DestroyError, StoreError};
use atago_core::vault_v2::ports::{
    AnchoredServerTimePort, DeviceSecretDestroyPort, KeyringV2StorePort, PinStateStoreV2Port,
};
use atago_core::vault_v2::types::{ActorId, DestroyOutcome, DeviceId, TenantId};
use zeroize::Zeroizing;

pub const TENANT: TenantId = TenantId([
    0x01, 0x9a, 0x11, 0x01, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xb1,
]);
pub const DEVICE: DeviceId = DeviceId([
    0x01, 0x9a, 0x11, 0x01, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xd1,
]);
pub const OWNER_ID: ActorId = ActorId([
    0x01, 0x9a, 0x11, 0x01, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
]);
pub const CASHIER_A_ID: ActorId = ActorId([
    0x01, 0x9a, 0x11, 0x01, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
]);
pub const CASHIER_B_ID: ActorId = ActorId([
    0x01, 0x9a, 0x11, 0x01, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03,
]);

pub const OWNER_PIN: &[u8] = b"654321";
pub const OWNER_PIN_NEW: &[u8] = b"987654";
pub const CASHIER_A_PIN: &[u8] = b"112233";
pub const CASHIER_B_PIN: &[u8] = b"445566";
pub const WRONG_PIN: &[u8] = b"000000";

pub fn device_secret_bytes() -> [u8; 32] {
    std::array::from_fn(|i| 0x20 + i as u8)
}

pub fn dek_main_bytes() -> [u8; 32] {
    std::array::from_fn(|i| 0x40 + i as u8)
}

pub fn dek_owner_bytes() -> [u8; 32] {
    std::array::from_fn(|i| 0x60 + i as u8)
}

pub fn actor_seed_bytes(tag: u8) -> [u8; 32] {
    std::array::from_fn(|i| tag.wrapping_add(i as u8))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpyEvent {
    DeviceSecret,
    KeyringLoad,
    KeyringPersist,
    KeyringZeroAndDelete,
    PinStateLoad,
    PinStatePersist {
        device_failed_count: u16,
        actor_count: usize,
    },
    DestroyDeviceSecret,
    KdfCall,
}

#[derive(Debug, Default, Clone)]
pub struct SpyLog(Rc<RefCell<Vec<SpyEvent>>>);

impl SpyLog {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&self, ev: SpyEvent) {
        self.0.borrow_mut().push(ev);
    }

    pub fn take(&self) -> Vec<SpyEvent> {
        std::mem::take(&mut *self.0.borrow_mut())
    }

    pub fn snapshot(&self) -> Vec<SpyEvent> {
        self.0.borrow().clone()
    }

    pub fn clone_handle(&self) -> Self {
        Self(Rc::clone(&self.0))
    }

    pub fn kdf_count(&self) -> usize {
        self.0
            .borrow()
            .iter()
            .filter(|e| matches!(e, SpyEvent::KdfCall))
            .count()
    }
}

pub struct FixedSecret {
    secret: [u8; 32],
    log: Option<SpyLog>,
}

impl FixedSecret {
    pub fn new(secret: [u8; 32]) -> Self {
        Self { secret, log: None }
    }

    pub fn with_log(secret: [u8; 32], log: SpyLog) -> Self {
        Self {
            secret,
            log: Some(log),
        }
    }
}

impl DeviceSecretPort for FixedSecret {
    fn device_secret(&self) -> Result<Zeroizing<[u8; 32]>, DomainError> {
        if let Some(log) = &self.log {
            log.push(SpyEvent::DeviceSecret);
        }
        Ok(Zeroizing::new(self.secret))
    }
}

pub struct FailingSecret;

impl DeviceSecretPort for FailingSecret {
    fn device_secret(&self) -> Result<Zeroizing<[u8; 32]>, DomainError> {
        Err(DomainError::DeviceSecretUnavailable)
    }
}

pub struct DeterministicEntropy {
    counter: u8,
    fail: bool,
}

impl DeterministicEntropy {
    pub fn new(seed: u8) -> Self {
        Self {
            counter: seed,
            fail: false,
        }
    }

    pub fn failing() -> Self {
        Self {
            counter: 0,
            fail: true,
        }
    }
}

impl EntropyPort for DeterministicEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), DomainError> {
        if self.fail {
            return Err(DomainError::EntropyUnavailable);
        }
        for b in out.iter_mut() {
            *b = self.counter;
            self.counter = self.counter.wrapping_add(1).max(1);
        }
        Ok(())
    }
}

pub struct ScriptedEntropy(Vec<Vec<u8>>);

impl ScriptedEntropy {
    pub fn new(chunks: Vec<Vec<u8>>) -> Self {
        Self(chunks)
    }
}

impl EntropyPort for ScriptedEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), DomainError> {
        if self.0.is_empty() {
            return Err(DomainError::EntropyUnavailable);
        }
        let chunk = self.0.remove(0);
        if chunk.len() != out.len() {
            return Err(DomainError::EntropyUnavailable);
        }
        out.copy_from_slice(&chunk);
        Ok(())
    }
}

#[derive(Clone, Default)]
pub struct FakeServerTime(Rc<RefCell<Option<i64>>>);

impl FakeServerTime {
    pub fn new(initial: Option<i64>) -> Self {
        Self(Rc::new(RefCell::new(initial)))
    }

    pub fn set(&self, us: Option<i64>) {
        *self.0.borrow_mut() = us;
    }
}

impl AnchoredServerTimePort for FakeServerTime {
    fn anchored_server_now_micros(&self) -> Option<i64> {
        *self.0.borrow()
    }
}

#[derive(Clone)]
pub struct SpyKeyringStore {
    bytes: Rc<RefCell<Option<Vec<u8>>>>,
    fail_load: Rc<RefCell<bool>>,
    fail_persist: Rc<RefCell<bool>>,
    fail_wipe: Rc<RefCell<bool>>,
    wiped: Rc<RefCell<bool>>,
    log: SpyLog,
}

impl SpyKeyringStore {
    pub fn empty(log: SpyLog) -> Self {
        Self {
            bytes: Rc::new(RefCell::new(None)),
            fail_load: Rc::new(RefCell::new(false)),
            fail_persist: Rc::new(RefCell::new(false)),
            fail_wipe: Rc::new(RefCell::new(false)),
            wiped: Rc::new(RefCell::new(false)),
            log,
        }
    }

    pub fn raw(&self) -> Option<Vec<u8>> {
        self.bytes.borrow().clone()
    }

    pub fn set_raw(&self, data: Option<Vec<u8>>) {
        *self.bytes.borrow_mut() = data;
    }

    pub fn set_fail_load(&self, v: bool) {
        *self.fail_load.borrow_mut() = v;
    }

    pub fn set_fail_persist(&self, v: bool) {
        *self.fail_persist.borrow_mut() = v;
    }

    pub fn set_fail_wipe(&self, v: bool) {
        *self.fail_wipe.borrow_mut() = v;
    }

    pub fn was_wiped(&self) -> bool {
        *self.wiped.borrow()
    }
}

impl KeyringV2StorePort for SpyKeyringStore {
    fn load_bytes(&self) -> Result<Option<Vec<u8>>, StoreError> {
        self.log.push(SpyEvent::KeyringLoad);
        if *self.fail_load.borrow() {
            return Err(StoreError::IoFailure);
        }
        Ok(self.bytes.borrow().clone())
    }

    fn persist_bytes(&mut self, bytes: &[u8]) -> Result<(), StoreError> {
        if *self.fail_persist.borrow() {
            return Err(StoreError::IoFailure);
        }
        self.log.push(SpyEvent::KeyringPersist);
        *self.bytes.borrow_mut() = Some(bytes.to_vec());
        Ok(())
    }

    fn zero_and_delete(&mut self) -> Result<(), StoreError> {
        if *self.fail_wipe.borrow() {
            return Err(StoreError::IoFailure);
        }
        self.log.push(SpyEvent::KeyringZeroAndDelete);
        *self.bytes.borrow_mut() = None;
        *self.wiped.borrow_mut() = true;
        Ok(())
    }
}

#[derive(Clone)]
pub struct SpyPinStateStore {
    bytes: Rc<RefCell<Option<Vec<u8>>>>,
    fail_load: Rc<RefCell<bool>>,
    fail_persist_call: Rc<RefCell<Option<usize>>>,
    persist_calls: Rc<RefCell<usize>>,
    log: SpyLog,
}

impl SpyPinStateStore {
    pub fn empty(log: SpyLog) -> Self {
        Self {
            bytes: Rc::new(RefCell::new(None)),
            fail_load: Rc::new(RefCell::new(false)),
            fail_persist_call: Rc::new(RefCell::new(None)),
            persist_calls: Rc::new(RefCell::new(0)),
            log,
        }
    }

    pub fn raw(&self) -> Option<Vec<u8>> {
        self.bytes.borrow().clone()
    }

    pub fn set_raw(&self, data: Option<Vec<u8>>) {
        *self.bytes.borrow_mut() = data;
    }

    pub fn set_fail_load(&self, v: bool) {
        *self.fail_load.borrow_mut() = v;
    }

    pub fn fail_on_persist_call(&self, call_index: usize) {
        *self.fail_persist_call.borrow_mut() = Some(call_index);
    }

    pub fn reset_persist_counter(&self) {
        *self.persist_calls.borrow_mut() = 0;
        *self.fail_persist_call.borrow_mut() = None;
    }

    pub fn persist_calls(&self) -> usize {
        *self.persist_calls.borrow()
    }
}

impl PinStateStoreV2Port for SpyPinStateStore {
    fn load_bytes(&self) -> Result<Option<Vec<u8>>, StoreError> {
        self.log.push(SpyEvent::PinStateLoad);
        if *self.fail_load.borrow() {
            return Err(StoreError::IoFailure);
        }
        Ok(self.bytes.borrow().clone())
    }

    fn persist_bytes(&mut self, bytes: &[u8]) -> Result<(), StoreError> {
        let idx = {
            let mut c = self.persist_calls.borrow_mut();
            let cur = *c;
            *c += 1;
            cur
        };
        if *self.fail_persist_call.borrow() == Some(idx) {
            return Err(StoreError::IoFailure);
        }
        // Extract device_failed_count (offset 38..40) and actor_count (offset 106) for spy log.
        let device_failed_count = if bytes.len() >= 40 {
            u16::from_be_bytes([bytes[38], bytes[39]])
        } else {
            0
        };
        let actor_count = if bytes.len() > 106 {
            bytes[106] as usize
        } else {
            0
        };
        self.log.push(SpyEvent::PinStatePersist {
            device_failed_count,
            actor_count,
        });
        *self.bytes.borrow_mut() = Some(bytes.to_vec());
        Ok(())
    }
}

#[derive(Clone)]
pub struct SpyDestroyPort {
    outcome: Rc<RefCell<Result<DestroyOutcome, DestroyError>>>,
    calls: Rc<RefCell<usize>>,
    log: SpyLog,
}

impl SpyDestroyPort {
    pub fn new(outcome: Result<DestroyOutcome, DestroyError>, log: SpyLog) -> Self {
        Self {
            outcome: Rc::new(RefCell::new(outcome)),
            calls: Rc::new(RefCell::new(0)),
            log,
        }
    }

    pub fn calls(&self) -> usize {
        *self.calls.borrow()
    }
}

impl DeviceSecretDestroyPort for SpyDestroyPort {
    fn destroy_device_secret(&mut self) -> Result<DestroyOutcome, DestroyError> {
        *self.calls.borrow_mut() += 1;
        self.log.push(SpyEvent::DestroyDeviceSecret);
        *self.outcome.borrow()
    }
}
