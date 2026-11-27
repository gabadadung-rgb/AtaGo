//! Verified PostgreSQL API session boundary (`atago_api_user`, `role_name = 'API'`).

use atago_core::constants::UUID_LEN;
use postgres::{Client, Row, Transaction};

use crate::api_error::{map_pg_error, ServerError};

/// Expected API session identity for Jalur A ingest and recovery queries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApiSession {
    pub session_id: [u8; UUID_LEN],
    pub tenant_id: [u8; UUID_LEN],
    pub device_id: [u8; UUID_LEN],
}

/// PostgreSQL transaction verified against `atago.current_api_session()`.
pub struct VerifiedApiTx<'c> {
    transaction: Transaction<'c>,
    tenant_id: [u8; UUID_LEN],
    device_id: [u8; UUID_LEN],
}

impl<'c> VerifiedApiTx<'c> {
    pub fn tenant_id(&self) -> [u8; UUID_LEN] {
        self.tenant_id
    }

    pub fn device_id(&self) -> [u8; UUID_LEN] {
        self.device_id
    }

    pub(crate) fn transaction(&mut self) -> &mut Transaction<'c> {
        &mut self.transaction
    }

    pub fn commit(self) -> Result<(), ServerError> {
        self.transaction.commit().map_err(|e| map_pg_error(&e))
    }

    pub fn rollback(self) -> Result<(), ServerError> {
        self.transaction.rollback().map_err(|e| map_pg_error(&e))
    }
}

fn uuid_column(row: &Row, idx: usize) -> Result<[u8; UUID_LEN], ServerError> {
    let raw: Vec<u8> = row
        .try_get(idx)
        .map_err(|_| ServerError::InvalidDatabaseValue)?;
    <[u8; UUID_LEN]>::try_from(raw).map_err(|_| ServerError::InvalidDatabaseValue)
}

/// Starts a transaction bound to `app.current_session_id` and verifies active API role,
/// tenant, and device ownership via `atago.current_api_session()`.
pub fn begin_api_tx<'c>(
    client: &'c mut Client,
    session: &ApiSession,
) -> Result<VerifiedApiTx<'c>, ServerError> {
    let mut tx = client.transaction().map_err(|e| map_pg_error(&e))?;
    let sid_bytes: &[u8] = &session.session_id;
    let _: String = tx
        .query_one(
            "SELECT set_config('app.current_session_id', encode($1::bytea, 'hex'), true)",
            &[&sid_bytes],
        )
        .map_err(|e| map_pg_error(&e))?
        .try_get(0)
        .map_err(|_| ServerError::InvalidDatabaseValue)?;

    let active = tx
        .query_opt(
            "SELECT uuid_send(tenant_id), uuid_send(device_id) FROM atago.current_api_session()",
            &[],
        )
        .map_err(|e| map_pg_error(&e))?;
    let row = active.ok_or(ServerError::SessionNotActive)?;
    let actual_tenant = uuid_column(&row, 0)?;
    let actual_device = uuid_column(&row, 1)?;
    if actual_tenant != session.tenant_id {
        return Err(ServerError::SessionTenantMismatch);
    }
    if actual_device != session.device_id {
        return Err(ServerError::DeviceSessionMismatch);
    }

    Ok(VerifiedApiTx {
        transaction: tx,
        tenant_id: session.tenant_id,
        device_id: session.device_id,
    })
}
