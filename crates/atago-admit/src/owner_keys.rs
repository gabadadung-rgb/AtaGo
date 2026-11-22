//! Port for the trusted owner public key of a tenant (SAD 5.5 item 2, ADR-0021).

use crate::error::WorkerError;

/// Source of the owner public key. The schema has no table for it, so it comes through this
/// port. TODO(spec): the production source is not decided.
///
/// `Ok(None)` means "looked up, no key exists". `Err` means the lookup itself failed, and then
/// the worker must not call `admit()`: the owner key decides whether a certificate is genuine.
pub trait TrustedOwnerKeys {
    fn owner_pub(&self, tenant_id: &[u8; 16]) -> Result<Option<[u8; 32]>, WorkerError>;
}
