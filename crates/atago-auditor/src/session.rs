//! Read-only RLS-verified PostgreSQL transaction boundary for `atago_auditor`
//! (SAD 7.5; ADR-0130).

use atago_core::constants::UUID_LEN;
use postgres::{Client, Transaction};

use crate::error::AuditorError;

/// Identifies the active `AUDITOR` session and tenant for one read-only audit snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditorSession {
    pub session_id: [u8; UUID_LEN],
    pub tenant_id: [u8; UUID_LEN],
}

/// A PostgreSQL `READ ONLY` transaction whose active RLS tenant matches `tenant_id`.
pub struct VerifiedReadOnlyTx<'c> {
    tx: Transaction<'c>,
    tenant_id: [u8; UUID_LEN],
}

impl<'c> VerifiedReadOnlyTx<'c> {
    pub fn tenant_id(&self) -> &[u8; UUID_LEN] {
        &self.tenant_id
    }

    pub(crate) fn transaction(&mut self) -> &mut Transaction<'c> {
        &mut self.tx
    }

    pub fn commit(self) -> Result<(), AuditorError> {
        self.tx.commit().map_err(|e| AuditorError::DatabaseError {
            detail: e.to_string(),
        })
    }
}

/// Starts a `READ ONLY` transaction, binds `app.current_session_id`, and checks
/// `atago.current_tenant()` against `session.tenant_id`.
pub fn begin_auditor_readonly_tx<'c>(
    client: &'c mut Client,
    session: &AuditorSession,
) -> Result<VerifiedReadOnlyTx<'c>, AuditorError> {
    let mut tx = client
        .transaction()
        .map_err(|e| AuditorError::DatabaseError {
            detail: e.to_string(),
        })?;

    tx.batch_execute("SET TRANSACTION READ ONLY")
        .map_err(|e| AuditorError::DatabaseError {
            detail: e.to_string(),
        })?;

    let sid_bytes: &[u8] = &session.session_id;
    let _: String = tx
        .query_one(
            "SELECT set_config('app.current_session_id', encode($1::bytea, 'hex'), true)",
            &[&sid_bytes],
        )
        .map_err(|e| AuditorError::DatabaseError {
            detail: e.to_string(),
        })?
        .try_get(0)
        .map_err(|e| AuditorError::DatabaseError {
            detail: e.to_string(),
        })?;

    let tenant_bytes: &[u8] = &session.tenant_id;
    let row = tx
        .query_one(
            "SELECT uuid_send(atago.current_tenant()), $1::bytea",
            &[&tenant_bytes],
        )
        .map_err(|e| AuditorError::DatabaseError {
            detail: e.to_string(),
        })?;

    let actual_opt: Option<Vec<u8>> = row.try_get(0).map_err(|e| AuditorError::DatabaseError {
        detail: e.to_string(),
    })?;
    let expected: Vec<u8> = row.try_get(1).map_err(|e| AuditorError::DatabaseError {
        detail: e.to_string(),
    })?;

    let actual = actual_opt.ok_or(AuditorError::SessionNotActive)?;
    if actual != expected {
        return Err(AuditorError::SessionTenantMismatch);
    }

    Ok(VerifiedReadOnlyTx {
        tx,
        tenant_id: session.tenant_id,
    })
}
