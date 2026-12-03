//! PostgreSQL RPC wrappers for Jalur B device, actor, and capability cert operations (ADR-0125).

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use atago_core::constants::{ED25519_PUBKEY_LEN, ED25519_SIG_LEN, UUID_LEN};
use postgres::{Row, Transaction};

use crate::api_error::{map_lane_b_pg_error, ServerError};
use crate::lane_b_protocol::{
    generate_challenge_bytes, generate_csprng_uuid_v4, verify_lane_b_login_signatures,
    verify_quarantine_dismiss_request, verify_quarantine_release_request, EnrollActorReply,
    EnrollActorRequest, EnrollDeviceReply, EnrollDeviceRequest, IssueCapCertReply,
    IssueCapCertRequest, LaneBChallengeReply, LaneBChallengeRequest, LaneBLoginReply,
    LaneBLoginRequest, LaneBRevokeSessionReply, QuarantineDismissItemReply, QuarantineDismissReply,
    QuarantineDismissRequest, QuarantineReleaseItemReply, QuarantineReleaseReply,
    QuarantineReleaseRequest, RevokeActorReply, RevokeActorRequest, RevokeCapCertReply,
    RevokeCapCertRequest, RevokeDeviceReply, RevokeDeviceRequest, LANE_B_CHALLENGE_LEN,
    LANE_B_CHALLENGE_TTL_SECS, LANE_B_LOCKOUT_SECS, LANE_B_MAX_LOGIN_ATTEMPTS,
    LANE_B_SESSION_TTL_SECS,
};
use crate::lane_b_session::{AuthDbConnector, VerifiedLaneBTx};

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

fn opt_fixed_bytes<const N: usize>(row: &Row, idx: usize) -> Result<[u8; N], ServerError> {
    let raw: Option<Vec<u8>> = row
        .try_get(idx)
        .map_err(|_| ServerError::InvalidDatabaseValue)?;
    let bytes = raw.ok_or(ServerError::InvalidDatabaseValue)?;
    <[u8; N]>::try_from(bytes).map_err(|_| ServerError::InvalidDatabaseValue)
}

fn read_server_now_from_tx(tx: &mut Transaction<'_>) -> Result<i64, ServerError> {
    let row = tx
        .query_one("SELECT clock_timestamp()", &[])
        .map_err(|e| map_lane_b_pg_error(&e))?;
    micros_col(&row, 0)
}

fn read_server_now_micros(tx: &mut VerifiedLaneBTx<'_>) -> Result<i64, ServerError> {
    read_server_now_from_tx(tx.transaction())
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

enum ConsumedChallenge {
    Ready {
        challenge: [u8; LANE_B_CHALLENGE_LEN],
        device_pub: [u8; ED25519_PUBKEY_LEN],
        actor_pub: [u8; ED25519_PUBKEY_LEN],
    },
    Rejected,
}

/// Issues a single-use Jalur B login challenge (anti-enumeration on non-eligible tuples).
pub fn issue_lane_b_challenge(
    auth: &dyn AuthDbConnector,
    req: &LaneBChallengeRequest,
) -> Result<LaneBChallengeReply, ServerError> {
    let challenge_id = generate_csprng_uuid_v4()?;
    let challenge = generate_challenge_bytes()?;
    let tenant_bytes: &[u8] = &req.tenant_id;
    let device_bytes: &[u8] = &req.device_id;
    let actor_bytes: &[u8] = &req.actor_id;
    let cid_bytes: &[u8] = &challenge_id;
    let ch_bytes: &[u8] = &challenge;

    let (expires_at_us, server_now_micros) = auth.run_lane_b_auth_tx(|tx| {
        let row = tx
            .query_one(
                "SELECT stored, expires_at                  FROM atago.lane_b_issue_challenge(                     encode($1::bytea, 'hex')::uuid,                      encode($2::bytea, 'hex')::uuid,                      encode($3::bytea, 'hex')::uuid,                      encode($4::bytea, 'hex')::uuid,                      $5, $6)",
                &[
                    &tenant_bytes,
                    &device_bytes,
                    &actor_bytes,
                    &cid_bytes,
                    &ch_bytes,
                    &LANE_B_CHALLENGE_TTL_SECS,
                ],
            )
            .map_err(|e| map_lane_b_pg_error(&e))?;
        let _stored: bool = row
            .try_get(0)
            .map_err(|_| ServerError::InvalidDatabaseValue)?;
        let exp = micros_col(&row, 1)?;
        let now = read_server_now_from_tx(tx)?;
        Ok((exp, now))
    })?;

    Ok(LaneBChallengeReply {
        tenant_id: req.tenant_id,
        device_id: req.device_id,
        actor_id: req.actor_id,
        challenge_id,
        challenge,
        expires_at_us,
        server_now_micros,
    })
}

fn consume_login_challenge_tx(
    auth: &dyn AuthDbConnector,
    req: &LaneBLoginRequest,
) -> Result<ConsumedChallenge, ServerError> {
    let tenant_bytes: &[u8] = &req.tenant_id;
    let device_bytes: &[u8] = &req.device_id;
    let actor_bytes: &[u8] = &req.actor_id;
    let cid_bytes: &[u8] = &req.challenge_id;

    auth.run_lane_b_auth_tx(|tx| {
        let row = tx
            .query_one(
                "SELECT outcome, challenge_bytes, device_ed25519_pub, actor_ed25519_pub                  FROM atago.lane_b_consume_login_challenge(                     encode($1::bytea, 'hex')::uuid,                      encode($2::bytea, 'hex')::uuid,                      encode($3::bytea, 'hex')::uuid,                      encode($4::bytea, 'hex')::uuid)",
                &[&tenant_bytes, &device_bytes, &actor_bytes, &cid_bytes],
            )
            .map_err(|e| map_lane_b_pg_error(&e))?;
        let outcome = text_col(&row, 0)?;
        match outcome.as_str() {
            "OK" => Ok(ConsumedChallenge::Ready {
                challenge: opt_fixed_bytes(&row, 1)?,
                device_pub: opt_fixed_bytes(&row, 2)?,
                actor_pub: opt_fixed_bytes(&row, 3)?,
            }),
            "NO_CHALLENGE" | "LOCKED" | "DENIED" => Ok(ConsumedChallenge::Rejected),
            _ => Err(ServerError::InvalidDatabaseValue),
        }
    })
}

fn record_login_failure_tx(
    auth: &dyn AuthDbConnector,
    tenant_id: &[u8; UUID_LEN],
    actor_id: &[u8; UUID_LEN],
) -> Result<(), ServerError> {
    let tenant_bytes: &[u8] = tenant_id;
    let actor_bytes: &[u8] = actor_id;
    auth.run_lane_b_auth_tx(|tx| {
        let _row = tx
            .query_one(
                "SELECT failed_attempts, locked_until                  FROM atago.lane_b_record_login_failure(                     encode($1::bytea, 'hex')::uuid,                      encode($2::bytea, 'hex')::uuid,                      $3, $4)",
                &[
                    &tenant_bytes,
                    &actor_bytes,
                    &LANE_B_MAX_LOGIN_ATTEMPTS,
                    &LANE_B_LOCKOUT_SECS,
                ],
            )
            .map_err(|e| map_lane_b_pg_error(&e))?;
        Ok(())
    })
}

fn create_owner_session_tx(
    auth: &dyn AuthDbConnector,
    req: &LaneBLoginRequest,
) -> Result<LaneBLoginReply, ServerError> {
    let session_id = generate_csprng_uuid_v4()?;
    let sid_bytes: &[u8] = &session_id;
    let tenant_bytes: &[u8] = &req.tenant_id;
    let device_bytes: &[u8] = &req.device_id;
    let actor_bytes: &[u8] = &req.actor_id;

    let maybe_reply = auth.run_lane_b_auth_tx(|tx| {
        let maybe_row = tx
            .query_opt(
                "SELECT uuid_send(session_id), uuid_send(tenant_id), uuid_send(device_id),                         uuid_send(actor_id), expires_at, server_now                  FROM atago.lane_b_create_owner_session(                     encode($1::bytea, 'hex')::uuid,                      encode($2::bytea, 'hex')::uuid,                      encode($3::bytea, 'hex')::uuid,                      encode($4::bytea, 'hex')::uuid,                      $5)",
                &[
                    &sid_bytes,
                    &tenant_bytes,
                    &device_bytes,
                    &actor_bytes,
                    &LANE_B_SESSION_TTL_SECS,
                ],
            )
            .map_err(|e| map_lane_b_pg_error(&e))?;
        match maybe_row {
            Some(row) => Ok(Some(LaneBLoginReply {
                session_id: uuid_col(&row, 0)?,
                tenant_id: uuid_col(&row, 1)?,
                device_id: uuid_col(&row, 2)?,
                actor_id: uuid_col(&row, 3)?,
                expires_at_us: micros_col(&row, 4)?,
                server_now_micros: micros_col(&row, 5)?,
            })),
            None => Ok(None),
        }
    })?;
    maybe_reply.ok_or(ServerError::LaneBAuthFailed)
}

/// Consumes the challenge atomically, verifies dual Ed25519 signatures, tracks lockout,
/// and issues a new Jalur B `OWNER` session on success (ADR-0126).
pub fn login_lane_b_session(
    auth: &dyn AuthDbConnector,
    req: &LaneBLoginRequest,
) -> Result<LaneBLoginReply, ServerError> {
    let ConsumedChallenge::Ready {
        challenge,
        device_pub,
        actor_pub,
    } = consume_login_challenge_tx(auth, req)?
    else {
        return Err(ServerError::LaneBAuthFailed);
    };
    if let Err(err) = verify_lane_b_login_signatures(&device_pub, &actor_pub, req, &challenge) {
        record_login_failure_tx(auth, &req.tenant_id, &req.actor_id)?;
        return Err(err);
    }
    create_owner_session_tx(auth, req)
}

/// Executes `atago.lane_b_revoke_current_session` inside the active Jalur B `OWNER` session.
pub fn revoke_lane_b_session(
    tx: &mut VerifiedLaneBTx<'_>,
) -> Result<LaneBRevokeSessionReply, ServerError> {
    let tenant_id = tx.tenant_id();
    let tenant_bytes: &[u8] = &tenant_id;
    let row = tx
        .transaction()
        .query_one(
            "SELECT uuid_send(session_id), uuid_send(tenant_id), uuid_send(device_id),                     uuid_send(actor_id), revoked_at              FROM atago.lane_b_revoke_current_session(encode($1::bytea, 'hex')::uuid)",
            &[&tenant_bytes],
        )
        .map_err(|e| map_lane_b_pg_error(&e))?;

    Ok(LaneBRevokeSessionReply {
        session_id: uuid_col(&row, 0)?,
        tenant_id: uuid_col(&row, 1)?,
        device_id: uuid_col(&row, 2)?,
        actor_id: uuid_col(&row, 3)?,
        revoked_at_us: micros_col(&row, 4)?,
        server_now_micros: read_server_now_micros(tx)?,
    })
}

const ACTIVE_ACTOR_STATUS: &str = "ACTIVE";

fn hex_uuid16(bytes: &[u8; UUID_LEN]) -> String {
    let mut out = String::with_capacity(UUID_LEN * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Verifies `req` against active actor material and non-revoked capability certificates,
/// then idempotently enqueues the quarantine release request into PostgreSQL (ADR-0127).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LaneBDbOwnerKeys {
    NotProvisioned,
    Authoritative {
        active: Option<[u8; ED25519_PUBKEY_LEN]>,
        trusted: Vec<[u8; ED25519_PUBKEY_LEN]>,
    },
}

/// Reads `atago.tenant_owner_keys` via Jalur B SECURITY DEFINER RPC.
pub fn read_lane_b_db_owner_keys(
    tx: &mut VerifiedLaneBTx<'_>,
) -> Result<LaneBDbOwnerKeys, ServerError> {
    let tenant_id = tx.tenant_id();
    let tenant_bytes: &[u8] = &tenant_id;
    let rows = tx
        .transaction()
        .query(
            "SELECT ed25519_pub, status FROM atago.lane_b_list_owner_keys(encode($1::bytea, 'hex')::uuid)",
            &[&tenant_bytes],
        )
        .map_err(|e| map_lane_b_pg_error(&e))?;
    if rows.is_empty() {
        return Ok(LaneBDbOwnerKeys::NotProvisioned);
    }
    let mut active = None;
    let mut trusted = Vec::new();
    for row in &rows {
        let raw_pub: Vec<u8> = row
            .try_get(0)
            .map_err(|_| ServerError::InvalidDatabaseValue)?;
        let pub_key = <[u8; ED25519_PUBKEY_LEN]>::try_from(raw_pub)
            .map_err(|_| ServerError::InvalidDatabaseValue)?;
        let status = text_col(row, 1)?;
        match status.as_str() {
            "ACTIVE" => {
                active = Some(pub_key);
                trusted.push(pub_key);
            }
            "GRACE" => trusted.push(pub_key),
            "REVOKED" => {}
            _ => return Err(ServerError::InvalidDatabaseValue),
        }
    }
    Ok(LaneBDbOwnerKeys::Authoritative { active, trusted })
}

type ActorCertPairs = Vec<(Vec<u8>, [u8; ED25519_SIG_LEN])>;

fn parse_actor_cert_pairs(material_rows: &[Row]) -> Result<ActorCertPairs, ServerError> {
    let mut cert_pairs = Vec::with_capacity(material_rows.len());
    for row in material_rows {
        let cert_cbor_opt: Option<Vec<u8>> = row
            .try_get(2)
            .map_err(|_| ServerError::InvalidDatabaseValue)?;
        let cert_sig_opt: Option<Vec<u8>> = row
            .try_get(3)
            .map_err(|_| ServerError::InvalidDatabaseValue)?;
        match (cert_cbor_opt, cert_sig_opt) {
            (Some(cbor), Some(sig_raw)) => {
                let sig = <[u8; ED25519_SIG_LEN]>::try_from(sig_raw)
                    .map_err(|_| ServerError::InvalidDatabaseValue)?;
                cert_pairs.push((cbor, sig));
            }
            (None, None) => {}
            _ => return Err(ServerError::InvalidDatabaseValue),
        }
    }
    Ok(cert_pairs)
}

fn read_active_actor_release_material(
    tx: &mut VerifiedLaneBTx<'_>,
    actor_id: &[u8; UUID_LEN],
    err_on_inactive: ServerError,
) -> Result<([u8; ED25519_PUBKEY_LEN], ActorCertPairs), ServerError> {
    let tenant_id = tx.tenant_id();
    let tenant_bytes: &[u8] = &tenant_id;
    let actor_bytes: &[u8] = actor_id;
    let material_rows = tx
        .transaction()
        .query(
            "SELECT actor_status, actor_ed25519_pub, cert_cbor, owner_sig_ed25519              FROM atago.lane_b_read_actor_release_material(                 encode($1::bytea, 'hex')::uuid,                  encode($2::bytea, 'hex')::uuid)",
            &[&tenant_bytes, &actor_bytes],
        )
        .map_err(|e| map_lane_b_pg_error(&e))?;

    let first_material = material_rows.first().ok_or(err_on_inactive.clone())?;
    if text_col(first_material, 0)? != ACTIVE_ACTOR_STATUS {
        return Err(err_on_inactive);
    }
    let actor_pub_raw: Vec<u8> = first_material
        .try_get(1)
        .map_err(|_| ServerError::InvalidDatabaseValue)?;
    let actor_pub = <[u8; ED25519_PUBKEY_LEN]>::try_from(actor_pub_raw)
        .map_err(|_| ServerError::InvalidDatabaseValue)?;
    let cert_pairs = parse_actor_cert_pairs(&material_rows)?;
    Ok((actor_pub, cert_pairs))
}

fn verify_release_with_keys(
    req: &QuarantineReleaseRequest,
    tenant_id: &[u8; UUID_LEN],
    owner_pubs: &[[u8; ED25519_PUBKEY_LEN]],
    actor_pub: &[u8; ED25519_PUBKEY_LEN],
    cert_pairs: &ActorCertPairs,
    clock_now_micros: i64,
) -> Result<(), ServerError> {
    if owner_pubs.is_empty() {
        return Err(ServerError::OwnerKeyUnavailable);
    }
    let cert_refs: Vec<(&[u8], &[u8; ED25519_SIG_LEN])> = cert_pairs
        .iter()
        .map(|(cbor, sig)| (cbor.as_slice(), sig))
        .collect();
    let verified = owner_pubs.iter().any(|owner_pub| {
        verify_quarantine_release_request(
            req,
            tenant_id,
            owner_pub,
            actor_pub,
            &cert_refs,
            clock_now_micros,
        )
        .is_ok()
    });
    if !verified {
        return Err(ServerError::InvalidQuarantineRelease);
    }
    Ok(())
}

fn parse_quarantine_release_reply(
    tenant_id: [u8; UUID_LEN],
    req: &QuarantineReleaseRequest,
    rows: &[Row],
    server_now_micros: i64,
) -> Result<QuarantineReleaseReply, ServerError> {
    let head = rows.first().ok_or(ServerError::InvalidDatabaseValue)?;
    let status = text_col(head, 0)?;
    let auth_error: Option<String> = head
        .try_get(1)
        .map_err(|_| ServerError::InvalidDatabaseValue)?;
    let enqueued_at_us = micros_col(head, 2)?;
    let mut items = Vec::with_capacity(rows.len());
    for row in rows {
        let ord: i32 = row
            .try_get(3)
            .map_err(|_| ServerError::InvalidDatabaseValue)?;
        let event_id = uuid_col(row, 4)?;
        let item_status = text_col(row, 5)?;
        let reject_code: Option<String> = row
            .try_get(6)
            .map_err(|_| ServerError::InvalidDatabaseValue)?;
        items.push(QuarantineReleaseItemReply {
            ord,
            event_id,
            status: item_status,
            reject_code,
        });
    }
    Ok(QuarantineReleaseReply {
        tenant_id,
        release_id: req.release_id,
        actor_id: req.actor_id,
        status,
        auth_error,
        enqueued_at_us,
        items,
        server_now_micros,
    })
}

pub fn enqueue_quarantine_release(
    tx: &mut VerifiedLaneBTx<'_>,
    owner_pub: &[u8; ED25519_PUBKEY_LEN],
    req: &QuarantineReleaseRequest,
) -> Result<QuarantineReleaseReply, ServerError> {
    enqueue_quarantine_release_with_keys(tx, &[*owner_pub], req)
}

pub fn enqueue_quarantine_release_with_keys(
    tx: &mut VerifiedLaneBTx<'_>,
    owner_pubs: &[[u8; ED25519_PUBKEY_LEN]],
    req: &QuarantineReleaseRequest,
) -> Result<QuarantineReleaseReply, ServerError> {
    let tenant_id = tx.tenant_id();
    if req.actor_id != tx.actor_id() {
        return Err(ServerError::InvalidQuarantineRelease);
    }
    let clock_now_micros = read_server_now_micros(tx)?;
    let (actor_pub, cert_pairs) = read_active_actor_release_material(
        tx,
        &req.actor_id,
        ServerError::InvalidQuarantineRelease,
    )?;
    verify_release_with_keys(
        req,
        &tenant_id,
        owner_pubs,
        &actor_pub,
        &cert_pairs,
        clock_now_micros,
    )?;

    let tenant_bytes: &[u8] = &tenant_id;
    let release_bytes: &[u8] = &req.release_id;
    let actor_bytes: &[u8] = &req.actor_id;
    let sig_bytes: &[u8] = &req.owner_sig_ed25519;
    let event_hexes: Vec<String> = req.event_ids.iter().map(hex_uuid16).collect();
    let rows = tx
        .transaction()
        .query(
            "SELECT request_status, auth_error, enqueued_at, item_ord,                     uuid_send(item_event_id), item_status, item_reject_code              FROM atago.lane_b_enqueue_quarantine_release(                 encode($1::bytea, 'hex')::uuid,                  encode($2::bytea, 'hex')::uuid,                  encode($3::bytea, 'hex')::uuid,                  $4::bigint,                  $5::text[]::uuid[],                  $6::bytea)",
            &[
                &tenant_bytes,
                &release_bytes,
                &actor_bytes,
                &req.issued_at_us,
                &event_hexes,
                &sig_bytes,
            ],
        )
        .map_err(|e| map_lane_b_pg_error(&e))?;
    parse_quarantine_release_reply(tenant_id, req, &rows, read_server_now_micros(tx)?)
}

fn verify_dismiss_with_keys(
    req: &QuarantineDismissRequest,
    tenant_id: &[u8; UUID_LEN],
    owner_pubs: &[[u8; ED25519_PUBKEY_LEN]],
    actor_pub: &[u8; ED25519_PUBKEY_LEN],
    cert_pairs: &ActorCertPairs,
    clock_now_micros: i64,
) -> Result<(), ServerError> {
    if owner_pubs.is_empty() {
        return Err(ServerError::OwnerKeyUnavailable);
    }
    let cert_refs: Vec<(&[u8], &[u8; ED25519_SIG_LEN])> = cert_pairs
        .iter()
        .map(|(cbor, sig)| (cbor.as_slice(), sig))
        .collect();
    let verified = owner_pubs.iter().any(|owner_pub| {
        verify_quarantine_dismiss_request(
            req,
            tenant_id,
            owner_pub,
            actor_pub,
            &cert_refs,
            clock_now_micros,
        )
        .is_ok()
    });
    if !verified {
        return Err(ServerError::InvalidQuarantineDismiss);
    }
    Ok(())
}

fn parse_quarantine_dismiss_reply(
    tenant_id: [u8; UUID_LEN],
    req: &QuarantineDismissRequest,
    rows: &[Row],
    server_now_micros: i64,
) -> Result<QuarantineDismissReply, ServerError> {
    let head = rows.first().ok_or(ServerError::InvalidDatabaseValue)?;
    let status = text_col(head, 0)?;
    let auth_error: Option<String> = head
        .try_get(1)
        .map_err(|_| ServerError::InvalidDatabaseValue)?;
    let enqueued_at_us = micros_col(head, 2)?;
    let mut items = Vec::with_capacity(rows.len());
    for row in rows {
        let ord: i32 = row
            .try_get(3)
            .map_err(|_| ServerError::InvalidDatabaseValue)?;
        let event_id = uuid_col(row, 4)?;
        let item_status = text_col(row, 5)?;
        items.push(QuarantineDismissItemReply {
            ord,
            event_id,
            status: item_status,
        });
    }
    Ok(QuarantineDismissReply {
        tenant_id,
        dismiss_id: req.dismiss_id,
        actor_id: req.actor_id,
        reason: req.reason.clone(),
        status,
        auth_error,
        enqueued_at_us,
        items,
        server_now_micros,
    })
}

/// Verifies actor material + `dismiss_quarantine` capability cert against `owner_pub` and
/// idempotently enqueues a quarantine dismiss command into PostgreSQL (ADR-0135).
pub fn enqueue_quarantine_dismiss(
    tx: &mut VerifiedLaneBTx<'_>,
    owner_pub: &[u8; ED25519_PUBKEY_LEN],
    req: &QuarantineDismissRequest,
) -> Result<QuarantineDismissReply, ServerError> {
    enqueue_quarantine_dismiss_with_keys(tx, &[*owner_pub], req)
}

/// Verifies actor material + `dismiss_quarantine` capability cert against rotated `owner_pubs`
/// and idempotently enqueues a quarantine dismiss command into PostgreSQL (ADR-0135).
pub fn enqueue_quarantine_dismiss_with_keys(
    tx: &mut VerifiedLaneBTx<'_>,
    owner_pubs: &[[u8; ED25519_PUBKEY_LEN]],
    req: &QuarantineDismissRequest,
) -> Result<QuarantineDismissReply, ServerError> {
    let tenant_id = tx.tenant_id();
    if req.actor_id != tx.actor_id() {
        return Err(ServerError::InvalidQuarantineDismiss);
    }
    let clock_now_micros = read_server_now_micros(tx)?;
    let (actor_pub, cert_pairs) = read_active_actor_release_material(
        tx,
        &req.actor_id,
        ServerError::InvalidQuarantineDismiss,
    )?;
    verify_dismiss_with_keys(
        req,
        &tenant_id,
        owner_pubs,
        &actor_pub,
        &cert_pairs,
        clock_now_micros,
    )?;

    let tenant_bytes: &[u8] = &tenant_id;
    let dismiss_bytes: &[u8] = &req.dismiss_id;
    let actor_bytes: &[u8] = &req.actor_id;
    let sig_bytes: &[u8] = &req.owner_sig_ed25519;
    let event_hexes: Vec<String> = req.event_ids.iter().map(hex_uuid16).collect();
    let rows = tx
        .transaction()
        .query(
            "SELECT request_status, auth_error, enqueued_at, item_ord,                     uuid_send(item_event_id), item_status              FROM atago.lane_b_enqueue_quarantine_dismiss(                 encode($1::bytea, 'hex')::uuid,                  encode($2::bytea, 'hex')::uuid,                  encode($3::bytea, 'hex')::uuid,                  $4::bigint,                  $5::text,                  $6::text[]::uuid[],                  $7::bytea)",
            &[
                &tenant_bytes,
                &dismiss_bytes,
                &actor_bytes,
                &req.issued_at_us,
                &req.reason,
                &event_hexes,
                &sig_bytes,
            ],
        )
        .map_err(|e| map_lane_b_pg_error(&e))?;
    parse_quarantine_dismiss_reply(tenant_id, req, &rows, read_server_now_micros(tx)?)
}
