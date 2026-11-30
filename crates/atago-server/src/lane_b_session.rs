//! Verified PostgreSQL Jalur B OWNER session boundary (`atago_auth_user`, ADR-0125).

use atago_core::constants::UUID_LEN;
use postgres::{Client, Row, Transaction};

use crate::api_error::{map_lane_b_pg_error, ServerError};

/// Expected Jalur B session identity extracted from request headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LaneBSession {
    pub session_id: [u8; UUID_LEN],
    pub tenant_id: [u8; UUID_LEN],
    pub device_id: [u8; UUID_LEN],
}

/// PostgreSQL transaction verified against `atago.current_lane_b_session()`.
pub struct VerifiedLaneBTx<'c> {
    transaction: Transaction<'c>,
    tenant_id: [u8; UUID_LEN],
    device_id: [u8; UUID_LEN],
    actor_id: [u8; UUID_LEN],
}

impl<'c> VerifiedLaneBTx<'c> {
    /// Authenticated tenant UUID bytes from the verified `OWNER` session.
    pub const fn tenant_id(&self) -> [u8; UUID_LEN] {
        self.tenant_id
    }

    /// Authenticated device UUID bytes from the verified `OWNER` session.
    pub const fn device_id(&self) -> [u8; UUID_LEN] {
        self.device_id
    }

    /// Authenticated actor UUID bytes from the verified `OWNER` session.
    pub const fn actor_id(&self) -> [u8; UUID_LEN] {
        self.actor_id
    }

    pub(crate) fn transaction(&mut self) -> &mut Transaction<'c> {
        &mut self.transaction
    }

    /// Commits the verified Jalur B transaction.
    pub fn commit(self) -> Result<(), ServerError> {
        self.transaction
            .commit()
            .map_err(|e| map_lane_b_pg_error(&e))
    }

    /// Rolls back the verified Jalur B transaction.
    pub fn rollback(self) -> Result<(), ServerError> {
        self.transaction
            .rollback()
            .map_err(|e| map_lane_b_pg_error(&e))
    }
}

/// Abstraction over session-scoped PostgreSQL execution for Jalur B handlers (`atago_auth_user`).
pub trait AuthDbConnector: Send + Sync + 'static {
    /// Opens an `atago_auth_user` transaction verified by `atago.current_lane_b_session()`,
    /// executes `op`, and commits on success.
    fn run_in_lane_b_session_dyn(
        &self,
        session: &LaneBSession,
        op: &mut (dyn FnMut(&mut VerifiedLaneBTx<'_>) -> Result<(), ServerError> + Send),
    ) -> Result<(), ServerError>;

    /// Opens a pre-authentication `atago_auth_user` transaction without requiring an
    /// active `app.current_session_id`, executes `op`, and commits on success.
    fn run_lane_b_auth_tx_dyn(
        &self,
        op: &mut (dyn FnMut(&mut Transaction<'_>) -> Result<(), ServerError> + Send),
    ) -> Result<(), ServerError>;
}

impl<'a> dyn AuthDbConnector + 'a {
    /// Runs a typed transactional closure inside a verified Jalur B session.
    pub fn run_in_lane_b_session<F, T>(
        &self,
        session: &LaneBSession,
        op: F,
    ) -> Result<T, ServerError>
    where
        F: FnOnce(&mut VerifiedLaneBTx<'_>) -> Result<T, ServerError> + Send,
        T: Send,
    {
        let mut op_slot = Some(op);
        let mut out_slot: Option<T> = None;
        let mut wrapper = |tx: &mut VerifiedLaneBTx<'_>| -> Result<(), ServerError> {
            let f = op_slot.take().ok_or(ServerError::InternalServerError)?;
            let val = f(tx)?;
            out_slot = Some(val);
            Ok(())
        };
        self.run_in_lane_b_session_dyn(session, &mut wrapper)?;
        out_slot.ok_or(ServerError::InternalServerError)
    }

    /// Runs a typed pre-authentication transaction for Jalur B challenge and login RPCs.
    pub fn run_lane_b_auth_tx<F, T>(&self, op: F) -> Result<T, ServerError>
    where
        F: FnOnce(&mut Transaction<'_>) -> Result<T, ServerError> + Send,
        T: Send,
    {
        let mut op_slot = Some(op);
        let mut out_slot: Option<T> = None;
        let mut wrapper = |tx: &mut Transaction<'_>| -> Result<(), ServerError> {
            let f = op_slot.take().ok_or(ServerError::InternalServerError)?;
            let val = f(tx)?;
            out_slot = Some(val);
            Ok(())
        };
        self.run_lane_b_auth_tx_dyn(&mut wrapper)?;
        out_slot.ok_or(ServerError::InternalServerError)
    }
}

fn uuid_column(row: &Row, idx: usize) -> Result<[u8; UUID_LEN], ServerError> {
    let raw: Vec<u8> = row
        .try_get(idx)
        .map_err(|_| ServerError::InvalidDatabaseValue)?;
    <[u8; UUID_LEN]>::try_from(raw).map_err(|_| ServerError::InvalidDatabaseValue)
}

/// Starts a transaction bound to `app.current_session_id` and verifies an active, unfrozen
/// Jalur B `OWNER` session alongside tenant and device header matching.
pub fn begin_lane_b_tx<'c>(
    client: &'c mut Client,
    session: &LaneBSession,
) -> Result<VerifiedLaneBTx<'c>, ServerError> {
    let mut tx = client.transaction().map_err(|e| map_lane_b_pg_error(&e))?;
    let sid_bytes: &[u8] = &session.session_id;
    let _: String = tx
        .query_one(
            "SELECT set_config('app.current_session_id', encode($1::bytea, 'hex'), true)",
            &[&sid_bytes],
        )
        .map_err(|e| map_lane_b_pg_error(&e))?
        .try_get(0)
        .map_err(|_| ServerError::InvalidDatabaseValue)?;

    let active = tx
        .query_opt(
            "SELECT uuid_send(tenant_id), uuid_send(device_id), uuid_send(actor_id) \
             FROM atago.current_lane_b_session()",
            &[],
        )
        .map_err(|e| map_lane_b_pg_error(&e))?;
    let row = active.ok_or(ServerError::SessionNotActive)?;
    let actual_tenant = uuid_column(&row, 0)?;
    let actual_device = uuid_column(&row, 1)?;
    let actor_id = uuid_column(&row, 2)?;
    if actual_tenant != session.tenant_id {
        return Err(ServerError::SessionTenantMismatch);
    }
    if actual_device != session.device_id {
        return Err(ServerError::DeviceSessionMismatch);
    }

    Ok(VerifiedLaneBTx {
        transaction: tx,
        tenant_id: session.tenant_id,
        device_id: session.device_id,
        actor_id,
    })
}
