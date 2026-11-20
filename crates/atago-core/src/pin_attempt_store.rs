//! Port for the persisted PIN attempt counter (ADR-0059, SAD 6).
//!
//! Pure: this module only describes the contract. A concrete store (Keystore or a MAC-protected
//! file outside the vault) comes with the real vault (Step 4 item 3, TODO(spec)).
//!
//! Contract every implementation must keep:
//! - `persist` is durable when it returns `Ok` (the equivalent of a synced write).
//! - `NotProvisioned` only when the provisioned marker is truly absent (fresh install).
//! - A marker that exists while the count is missing, damaged, or unparsable is `Unreadable`,
//!   never `NotProvisioned`: otherwise deleting the count would reset the counter.
//! - An I/O failure is an `Err`, not a state.
//!
//! TODO(spec): creating the vault must call `persist(0)` so the marker exists before the first
//! attempt. Residual risk (ADR-0059): an attacker who can roll the store back to an older value
//! resets the counter; this limit is not defended against.

use crate::error::DomainError;

/// What the store holds at load time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoredPinState {
    /// Fresh install: no marker, count is zero.
    NotProvisioned,
    /// Marker and count are present. The count may be out of range; the gate clamps it.
    Provisioned { failures: u8 },
    /// Marker present, count unusable. Treated as the limit being reached (fail closed).
    Unreadable,
}

/// Durable storage of the consecutive wrong-PIN count.
pub trait PinAttemptStore {
    /// Reads the state. `Err` means the store could not be read at all.
    fn load(&self) -> Result<StoredPinState, DomainError>;
    /// Writes the count. Must be durable when it returns `Ok`.
    fn persist(&mut self, failures: u8) -> Result<(), DomainError>;
}
