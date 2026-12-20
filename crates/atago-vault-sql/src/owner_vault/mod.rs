//! Dedicated SQLCipher database wrapper for Owner-only local state (`owner_vault.db`).
//!
//! `OwnerVaultSessionPort` is intentionally distinct from `atago_core::vault_unlock::VaultSessionPort`
//! so a Cashier session type cannot open `OwnerGuardedDb`:
//!
//! ```compile_fail
//! use std::path::Path;
//! use atago_core::idle_lock::MonotonicMicros;
//! use atago_core::vault_unlock::VaultSessionPort;
//! use atago_vault_sql::owner_vault::OwnerGuardedDb;
//!
//! fn cashier_session_cannot_open_owner_vault<V: VaultSessionPort>(
//!     session: &mut V,
//!     tenant_id: [u8; 16],
//!     device_id: [u8; 16],
//! ) {
//!     let _ = OwnerGuardedDb::open(
//!         Path::new("owner_vault.db"),
//!         session,
//!         tenant_id,
//!         device_id,
//!         MonotonicMicros(0),
//!     );
//! }
//! ```

mod db;
mod guarded;
mod meta;
mod schema;

use atago_core::constants::VAULT_DEK_LEN;
use atago_core::error::DomainError;
use atago_core::idle_lock::{LockState, MonotonicMicros};

pub use db::OwnerVaultDb;
pub use guarded::OwnerGuardedDb;

/// Canonical filename for the physically separated Owner SQLCipher database.
pub const OWNER_VAULT_DB_FILENAME: &str = "owner_vault.db";

/// Session port exclusively providing `DEK_owner` for `owner_vault.db`.
///
/// Intentionally separate from `atago_core::vault_unlock::VaultSessionPort` so a Cashier
/// session cannot be passed to `OwnerGuardedDb::open` or `OwnerGuardedDb::reopen`.
pub trait OwnerVaultSessionPort {
    fn with_owner_dek<R>(
        &mut self,
        now: MonotonicMicros,
        f: impl FnOnce(&[u8; VAULT_DEK_LEN]) -> R,
    ) -> Result<R, DomainError>;
    fn state(&mut self, now: MonotonicMicros) -> LockState;
    fn require_unlocked(&mut self, now: MonotonicMicros) -> Result<(), DomainError>;
    fn touch(&mut self, now: MonotonicMicros) -> Result<(), DomainError>;
    fn lock_on_shift_change(&mut self);
    fn take_key_wipe_request(&mut self) -> bool;
}
