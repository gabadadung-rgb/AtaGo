//! PostgreSQL RPC wrappers for Jalur B device, actor, and capability cert operations (ADR-0125).

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use atago_core::constants::UUID_LEN;
use postgres::Row;

use crate::api_error::{map_lane_b_pg_error, ServerError};
use crate::lane_b_protocol::{
    EnrollActorReply, EnrollActorRequest, EnrollDeviceReply, EnrollDeviceRequest,
    IssueCapCertReply, IssueCapCertRequest, RevokeActorReply, RevokeActorRequest,
    RevokeCapCertReply, RevokeCapCertRequest, RevokeDeviceReply, RevokeDeviceRequest,
};
use crate::lane_b_session::VerifiedLaneBTx;

fn uuid_col(row: &Row, idx: usize) -> Result<[u8; UUID_LEN], ServerError> {
    let raw: Vec<u8> = row
        .try_get(idx)
        .map_err(|_| ServerError::InvalidDatabaseValue)?;
    <[u8; UUID_LEN]>::try_from(raw).map_err(|_| ServerError::InvalidDatabaseValue)
}

fn text_col(row: &Row, idx: usize) -> Result<String, ServerError> {
    row.try_get(idx)
        .map_err(|_| ServerError::InvalidDatabaseValue)
}

fn system_time_from_micros(us: i64) -> Result<SystemTime, ServerError> {
    let unsigned = u64::try_from(us).map_err(|_| ServerError::DomainRuleRejected)?;
    UNIX_EPOCH
        .checked_add(Duration::from_micros(unsigned))
        .ok_or(ServerError::DomainRuleRejected)
}

fn micros_col(row: &Row, idx: usize) -> Result<i64, ServerError> {
    let ts: SystemTime = row
        .try_get(idx)
        .map_err(|_| ServerError::InvalidDatabaseValue)?;
    let elapsed = ts
        .duration_since(UNIX_EPOCH)
        .map_err(|_| ServerError::InvalidDatabaseValue)?;
    i64::try_from(elapsed.as_micros()).map_err(|_| ServerError::InvalidDatabaseValue)
}

fn read_server_now_micros(tx: &mut VerifiedLaneBTx<'_>) -> Result<i64, ServerError> {
    let row = tx
        .transaction()
        .query_one("SELECT clock_timestamp()", &[])
        .map_err(|e| map_lane_b_pg_error(&e))?;
    micros_col(&row, 0)
}

/// Executes `atago.lane_b_enroll_device` within a verified Jalur B `OWNER` transaction.
pub fn enroll_device(
    tx: &mut VerifiedLaneBTx<'_>,
    req: &EnrollDeviceRequest,
) -> Result<EnrollDeviceReply, ServerError> {
    let tenant_id = tx.tenant_id();
    let tenant_bytes: &[u8] = &tenant_id;
    let device_bytes: &[u8] = &req.device_id;
    let ed_bytes: &[u8] = &req.ed25519_pub;
    let mldsa_bytes: &[u8] = &req.mldsa65_pub;
    let lease_ts = system_time_from_micros(req.lease_expires_at_us)?;

    let row = tx
        .transaction()
        .query_one(
            "SELECT uuid_send(tenant_id), uuid_send(device_id), status, lease_expires_at \
             FROM atago.lane_b_enroll_device(\
                 encode($1::bytea, 'hex')::uuid, \
                 encode($2::bytea, 'hex')::uuid, \
                 $3, $4, $5)",
            &[
                &tenant_bytes,
                &device_bytes,
                &ed_bytes,
                &mldsa_bytes,
                &lease_ts,
            ],
        )
        .map_err(|e| map_lane_b_pg_error(&e))?;

    Ok(EnrollDeviceReply {
        tenant_id: uuid_col(&row, 0)?,
        device_id: uuid_col(&row, 1)?,
        status: text_col(&row, 2)?,
        lease_expires_at_us: micros_col(&row, 3)?,
        server_now_micros: read_server_now_micros(tx)?,
    })
}

/// Executes `atago.lane_b_revoke_device` and atomically revokes active sessions of that device.
pub fn revoke_device(
    tx: &mut VerifiedLaneBTx<'_>,
    req: &RevokeDeviceRequest,
) -> Result<RevokeDeviceReply, ServerError> {
    let tenant_id = tx.tenant_id();
    let tenant_bytes: &[u8] = &tenant_id;
    let device_bytes: &[u8] = &req.device_id;

    let row = tx
        .transaction()
        .query_one(
            "SELECT uuid_send(tenant_id), uuid_send(device_id), status, revoked_at \
             FROM atago.lane_b_revoke_device(\
                 encode($1::bytea, 'hex')::uuid, \
                 encode($2::bytea, 'hex')::uuid)",
            &[&tenant_bytes, &device_bytes],
        )
        .map_err(|e| map_lane_b_pg_error(&e))?;

    Ok(RevokeDeviceReply {
        tenant_id: uuid_col(&row, 0)?,
        device_id: uuid_col(&row, 1)?,
        status: text_col(&row, 2)?,
        revoked_at_us: micros_col(&row, 3)?,
        server_now_micros: read_server_now_micros(tx)?,
    })
}

/// Executes `atago.lane_b_enroll_actor` within a verified Jalur B `OWNER` transaction.
pub fn enroll_actor(
    tx: &mut VerifiedLaneBTx<'_>,
    req: &EnrollActorRequest,
) -> Result<EnrollActorReply, ServerError> {
    let tenant_id = tx.tenant_id();
    let tenant_bytes: &[u8] = &tenant_id;
    let actor_bytes: &[u8] = &req.actor_id;
    let ed_bytes: &[u8] = &req.ed25519_pub;

    let row = tx
        .transaction()
        .query_one(
            "SELECT uuid_send(tenant_id), uuid_send(actor_id), status, created_at \
             FROM atago.lane_b_enroll_actor(\
                 encode($1::bytea, 'hex')::uuid, \
                 encode($2::bytea, 'hex')::uuid, \
                 $3)",
            &[&tenant_bytes, &actor_bytes, &ed_bytes],
        )
        .map_err(|e| map_lane_b_pg_error(&e))?;

    Ok(EnrollActorReply {
        tenant_id: uuid_col(&row, 0)?,
        actor_id: uuid_col(&row, 1)?,
        status: text_col(&row, 2)?,
        created_at_us: micros_col(&row, 3)?,
        server_now_micros: read_server_now_micros(tx)?,
    })
}

/// Executes `atago.lane_b_revoke_actor` and atomically revokes active sessions of that actor.
pub fn revoke_actor(
    tx: &mut VerifiedLaneBTx<'_>,
    req: &RevokeActorRequest,
) -> Result<RevokeActorReply, ServerError> {
    let tenant_id = tx.tenant_id();
    let tenant_bytes: &[u8] = &tenant_id;
    let actor_bytes: &[u8] = &req.actor_id;

    let row = tx
        .transaction()
        .query_one(
            "SELECT uuid_send(tenant_id), uuid_send(actor_id), status \
             FROM atago.lane_b_revoke_actor(\
                 encode($1::bytea, 'hex')::uuid, \
                 encode($2::bytea, 'hex')::uuid)",
            &[&tenant_bytes, &actor_bytes],
        )
        .map_err(|e| map_lane_b_pg_error(&e))?;

    Ok(RevokeActorReply {
        tenant_id: uuid_col(&row, 0)?,
        actor_id: uuid_col(&row, 1)?,
        status: text_col(&row, 2)?,
        server_now_micros: read_server_now_micros(tx)?,
    })
}

/// Executes `atago.lane_b_issue_capability_cert` within a verified Jalur B `OWNER` transaction.
pub fn issue_capability_cert(
    tx: &mut VerifiedLaneBTx<'_>,
    req: &IssueCapCertRequest,
) -> Result<IssueCapCertReply, ServerError> {
    let tenant_id = tx.tenant_id();
    let tenant_bytes: &[u8] = &tenant_id;
    let cert_bytes: &[u8] = &req.cert_id;
    let subject_bytes: &[u8] = &req.subject_actor_id;
    let cbor_bytes: &[u8] = &req.cert_cbor;
    let sig_bytes: &[u8] = &req.owner_sig_ed25519;

    let row = tx
        .transaction()
        .query_one(
            "SELECT uuid_send(tenant_id), uuid_send(cert_id), uuid_send(subject_actor_id), issued_at \
             FROM atago.lane_b_issue_capability_cert(\
                 encode($1::bytea, 'hex')::uuid, \
                 encode($2::bytea, 'hex')::uuid, \
                 encode($3::bytea, 'hex')::uuid, \
                 $4, $5)",
            &[
                &tenant_bytes,
                &cert_bytes,
                &subject_bytes,
                &cbor_bytes,
                &sig_bytes,
            ],
        )
        .map_err(|e| map_lane_b_pg_error(&e))?;

    Ok(IssueCapCertReply {
        tenant_id: uuid_col(&row, 0)?,
        cert_id: uuid_col(&row, 1)?,
        subject_actor_id: uuid_col(&row, 2)?,
        issued_at_us: micros_col(&row, 3)?,
        server_now_micros: read_server_now_micros(tx)?,
    })
}

/// Executes `atago.lane_b_revoke_capability_cert` within a verified Jalur B `OWNER` transaction.
pub fn revoke_capability_cert(
    tx: &mut VerifiedLaneBTx<'_>,
    req: &RevokeCapCertRequest,
) -> Result<RevokeCapCertReply, ServerError> {
    let tenant_id = tx.tenant_id();
    let tenant_bytes: &[u8] = &tenant_id;
    let cert_bytes: &[u8] = &req.cert_id;

    let row = tx
        .transaction()
        .query_one(
            "SELECT uuid_send(tenant_id), uuid_send(cert_id), uuid_send(revoked_by_actor_id), revoked_at \
             FROM atago.lane_b_revoke_capability_cert(\
                 encode($1::bytea, 'hex')::uuid, \
                 encode($2::bytea, 'hex')::uuid)",
            &[&tenant_bytes, &cert_bytes],
        )
        .map_err(|e| map_lane_b_pg_error(&e))?;

    Ok(RevokeCapCertReply {
        tenant_id: uuid_col(&row, 0)?,
        cert_id: uuid_col(&row, 1)?,
        revoked_by_actor_id: uuid_col(&row, 2)?,
        revoked_at_us: micros_col(&row, 3)?,
        server_now_micros: read_server_now_micros(tx)?,
    })
}
