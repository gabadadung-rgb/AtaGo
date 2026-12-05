//! At most one live LAN session per `(tenant_id, device_id)` (`ADR-0144` §2.6).
//!
//! A newer physical connection for the same pair closes the older one, including a read that is
//! still waiting. Dropping a stale registration never removes a newer one.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::lan_transport::{LanSession, LanSessionCloseHandle};

type SessionKey = (Vec<u8>, Vec<u8>);

struct Slot {
    generation: u64,
    handle: LanSessionCloseHandle,
}

#[derive(Default)]
struct Slots {
    next_generation: u64,
    by_key: BTreeMap<SessionKey, Slot>,
}

fn lock(slots: &Mutex<Slots>) -> MutexGuard<'_, Slots> {
    slots.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Clone, Default)]
pub struct LanSessionRegistry {
    slots: Arc<Mutex<Slots>>,
}

/// Proof that a session is the registered one; dropping it frees the slot if still current.
pub struct LanSessionRegistration {
    slots: Arc<Mutex<Slots>>,
    key: SessionKey,
    generation: u64,
    handle: LanSessionCloseHandle,
}

impl LanSessionRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers `session`, closing any older session of the same `(tenant_id, device_id)`.
    pub fn register(&self, session: &LanSession) -> LanSessionRegistration {
        let identity = session.identity();
        let key: SessionKey = (
            identity.tenant_id.to_vec(),
            identity.device_id.as_bytes().to_vec(),
        );
        let handle = session.close_handle();
        let mut slots = lock(&self.slots);
        slots.next_generation = slots.next_generation.saturating_add(1);
        let generation = slots.next_generation;
        let slot = Slot {
            generation,
            handle: handle.clone(),
        };
        if let Some(previous) = slots.by_key.insert(key.clone(), slot) {
            previous.handle.close();
        }
        LanSessionRegistration {
            slots: Arc::clone(&self.slots),
            key,
            generation,
            handle,
        }
    }

    pub fn active_count(&self) -> usize {
        lock(&self.slots).by_key.len()
    }

    /// Closes every registered session and frees every slot (vault lock, shift change).
    pub fn close_all(&self) {
        let drained = std::mem::take(&mut lock(&self.slots).by_key);
        for slot in drained.into_values() {
            slot.handle.close();
        }
    }
}

impl LanSessionRegistration {
    /// True once a newer session replaced this one or the session was closed.
    pub fn is_closed(&self) -> bool {
        self.handle.is_closed()
    }
}

impl Drop for LanSessionRegistration {
    fn drop(&mut self) {
        let mut slots = lock(&self.slots);
        let is_current = slots
            .by_key
            .get(&self.key)
            .is_some_and(|slot| slot.generation == self.generation);
        if is_current {
            slots.by_key.remove(&self.key);
        }
    }
}
