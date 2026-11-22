//! Worker session context and verified PostgreSQL transaction boundary.
//!
//! Session validity and tenant scope are checked by the database function
//! `atago.current_tenant()`. This does not verify `sessions.role_name = 'WORKER'`;
//! that role check remains outside the approved 6B-2 scope.

use postgres::{Client, Transaction};

use crate::error::WorkerError;
use crate::pg_error::map_pg_error;

/// Identifies the database session and tenant expected for one worker transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerSession {
    pub session_id: [u8; 16],
    pub tenant_id: [u8; 16],
}

/// A transaction whose active session tenant has been checked against the expected tenant.
///
/// The underlying PostgreSQL transaction remains private so callers cannot bypass the
/// transaction boundary through the public API.
pub struct VerifiedTx<'c> {
    transaction: Transaction<'c>,
    tenant_id: [u8; 16],
}

impl<'c> VerifiedTx<'c> {
    /// Tenant ID verified when this transaction began.
    pub fn tenant_id(&self) -> [u8; 16] {
        self.tenant_id
    }

    /// Access the transaction from trusted worker modules inside this crate only.
    pub(crate) fn transaction(&mut self) -> &mut Transaction<'c> {
        &mut self.transaction
    }

    /// Commit the verified transaction.
    pub fn commit(self) -> Result<(), WorkerError> {
        self.transaction
            .commit()
            .map_err(|error| map_pg_error(&error))
    }

    /// Roll back the verified transaction.
    pub fn rollback(self) -> Result<(), WorkerError> {
        self.transaction
            .rollback()
            .map_err(|error| map_pg_error(&error))
    }
}

/// Begin a transaction, set its local session context, and verify the active tenant.
///
/// UUID values are passed as 16-byte values. PostgreSQL converts them to normalized
/// hexadecimal form for its UUID input and comparison. Any failure drops the transaction,
/// causing PostgreSQL to roll it back.
pub fn begin_worker_tx<'c>(
    client: &'c mut Client,
    session: &WorkerSession,
) -> Result<VerifiedTx<'c>, WorkerError> {
    let mut transaction = client.transaction().map_err(|error| map_pg_error(&error))?;

    let session_id_bytes: &[u8] = &session.session_id;
    let setting_row = transaction
        .query_one(
            "SELECT set_config('app.current_session_id', encode($1::bytea, 'hex'), true)",
            &[&session_id_bytes],
        )
        .map_err(|error| map_pg_error(&error))?;

    let _: String = setting_row
        .try_get(0)
        .map_err(|_| WorkerError::InvalidDatabaseValue)?;

    let tenant_id_bytes: &[u8] = &session.tenant_id;
    let tenant_row = transaction
        .query_one(
            "SELECT encode(uuid_send(atago.current_tenant()), 'hex'), \
                    encode($1::bytea, 'hex')",
            &[&tenant_id_bytes],
        )
        .map_err(|error| map_pg_error(&error))?;

    let actual_tenant: Option<String> = tenant_row
        .try_get(0)
        .map_err(|_| WorkerError::InvalidDatabaseValue)?;
    let expected_tenant: String = tenant_row
        .try_get(1)
        .map_err(|_| WorkerError::InvalidDatabaseValue)?;

    let actual_tenant = actual_tenant.ok_or(WorkerError::SessionNotActive)?;

    if actual_tenant != expected_tenant {
        return Err(WorkerError::SessionTenantMismatch);
    }

    Ok(VerifiedTx {
        transaction,
        tenant_id: session.tenant_id,
    })
}
