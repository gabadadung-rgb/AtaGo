//! Port for trusted tenant owner public keys (SAD 5.5 item 2, ADR-0021, ADR-0099, ADR-0133).

use atago_core::constants::ED25519_PUBKEY_LEN;

use crate::error::WorkerError;
use crate::pg_error::map_pg_error;
use crate::session::VerifiedTx;

/// Lifecycle state of a trusted tenant owner public key in memory or in `tenant_owner_keys`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnerKeyStatus {
    Active,
    Grace,
}

/// One non-revoked trusted owner key ordered with `Active` before `Grace`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrustedOwnerKey {
    pub pub_key: [u8; ED25519_PUBKEY_LEN],
    pub status: OwnerKeyStatus,
}

/// Source of trusted owner public keys for a tenant.
///
/// `Ok(None)` means "looked up, no active key exists". `Err` means the lookup itself failed,
/// and then the worker must not call `admit()`.
pub trait TrustedOwnerKeys {
    fn owner_pub(&self, tenant_id: &[u8; 16]) -> Result<Option<[u8; 32]>, WorkerError>;

    /// All non-revoked keys (`Active` first, then `Grace`) usable for verifying existing
    /// certificates or signed commands during key rotation (ADR-0099, ADR-0133).
    fn trusted_owner_pubs(&self, tenant_id: &[u8; 16]) -> Result<Vec<[u8; 32]>, WorkerError> {
        Ok(self.owner_pub(tenant_id)?.into_iter().collect())
    }
}

/// Outcome of reading `atago.tenant_owner_keys` inside a verified RLS transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DbOwnerKeysLookup {
    /// Tenant has no rows in `tenant_owner_keys`; caller may fall back to `TrustedOwnerKeys`.
    NotProvisioned,
    /// Tenant has rows in `tenant_owner_keys`, so DB is authoritative (empty = all revoked).
    Authoritative(Vec<TrustedOwnerKey>),
}

/// Reads all key rows for `tx.tenant_id()` from `atago.tenant_owner_keys` under RLS.
pub fn read_db_owner_keys(tx: &mut VerifiedTx<'_>) -> Result<DbOwnerKeysLookup, WorkerError> {
    let tenant_id = tx.tenant_id();
    let tenant_bytes: &[u8] = &tenant_id;
    let rows = tx
        .transaction()
        .query(
            "SELECT ed25519_pub, status              FROM atago.tenant_owner_keys              WHERE tenant_id = encode($1::bytea, 'hex')::uuid              ORDER BY                  CASE status WHEN 'ACTIVE' THEN 0 WHEN 'GRACE' THEN 1 ELSE 2 END,                  key_version DESC",
            &[&tenant_bytes],
        )
        .map_err(|error| map_pg_error(&error))?;

    if rows.is_empty() {
        return Ok(DbOwnerKeysLookup::NotProvisioned);
    }

    let mut trusted = Vec::new();
    for row in rows {
        let raw_pub: Vec<u8> = row
            .try_get(0)
            .map_err(|_| WorkerError::InvalidDatabaseValue)?;
        let pub_key = <[u8; ED25519_PUBKEY_LEN]>::try_from(raw_pub)
            .map_err(|_| WorkerError::InvalidDatabaseValue)?;
        let status_text: String = row
            .try_get(1)
            .map_err(|_| WorkerError::InvalidDatabaseValue)?;
        match status_text.as_str() {
            "ACTIVE" => trusted.push(TrustedOwnerKey {
                pub_key,
                status: OwnerKeyStatus::Active,
            }),
            "GRACE" => trusted.push(TrustedOwnerKey {
                pub_key,
                status: OwnerKeyStatus::Grace,
            }),
            "REVOKED" => {}
            _ => return Err(WorkerError::InvalidDatabaseValue),
        }
    }
    Ok(DbOwnerKeysLookup::Authoritative(trusted))
}

/// Resolves trusted owner keys (`ACTIVE` first, then `GRACE`). When `tenant_owner_keys` has
/// rows for the tenant, DB state is authoritative (so `REVOKED` takes effect immediately even if
/// static config still holds an older entry); otherwise falls back to `owner_keys`.
pub fn resolve_trusted_owner_pubs_in_tx(
    tx: &mut VerifiedTx<'_>,
    owner_keys: &dyn TrustedOwnerKeys,
) -> Result<Vec<[u8; ED25519_PUBKEY_LEN]>, WorkerError> {
    match read_db_owner_keys(tx)? {
        DbOwnerKeysLookup::Authoritative(keys) => {
            if keys.is_empty() {
                return Err(WorkerError::OwnerKeyUnavailable);
            }
            Ok(keys.into_iter().map(|k| k.pub_key).collect())
        }
        DbOwnerKeysLookup::NotProvisioned => {
            let tenant_id = tx.tenant_id();
            let pubs = owner_keys.trusted_owner_pubs(&tenant_id)?;
            if pubs.is_empty() {
                return Err(WorkerError::OwnerKeyUnavailable);
            }
            Ok(pubs)
        }
    }
}
