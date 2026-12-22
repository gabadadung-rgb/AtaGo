//! PostgreSQL persistence port and adapter for device enrollment RPCs (`0057`, `ADR-0182`).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use atago_core::constants::{ED25519_PUBKEY_LEN, ED25519_SIG_LEN, UUID_LEN};

use crate::api_error::{is_pg_constraint_violation, map_genesis_pg_error, ServerError};
use crate::genesis_constants::{HASH32_LEN, JOIN_CODE_GENERATION_MAX_RETRIES};
use crate::genesis_db::{row_fixed, row_opt_fixed, CodeFailureOutcome};
use crate::genesis_gate::{compute_join_secret_hash, generate_human_code};
use crate::genesis_wire::EnrollmentRequestSummary;
use crate::lane_b_session::{AuthDbConnector, LaneBSession};

const JOIN_ROUTE_PK_CONSTRAINT: &str = "enrollment_code_routes_pkey";
const JOIN_LOOKUP_CONSTRAINT: &str = "uq_enrollment_join_codes_pending_lookup";

/// Row returned by `atago.enrollment_lookup_join_code`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinCodeLookupRow {
    pub join_code_id: [u8; UUID_LEN],
    pub tenant_id: [u8; UUID_LEN],
    pub join_secret_hash: [u8; HASH32_LEN],
    pub failed_attempts: i16,
    pub expires_at_us: i64,
    pub owner_ed25519_pub: [u8; ED25519_PUBKEY_LEN],
}

/// Parameters for `atago.enrollment_commit_initial_claim`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitialClaimCommitParams {
    pub join_code_id: [u8; UUID_LEN],
    pub join_secret_hash: [u8; HASH32_LEN],
    pub request_id: [u8; UUID_LEN],
    pub device_id: [u8; UUID_LEN],
    pub device_ed25519_pub: [u8; ED25519_PUBKEY_LEN],
    pub device_mldsa65_pub: Vec<u8>,
    pub actor_id: [u8; UUID_LEN],
    pub actor_ed25519_pub: [u8; ED25519_PUBKEY_LEN],
    pub display_name: String,
}

/// Outcome of `atago.enrollment_commit_initial_claim`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitialClaimCommitOutcome {
    pub request_id: [u8; UUID_LEN],
    pub tenant_id: [u8; UUID_LEN],
    pub status: String,
    pub expires_at_us: i64,
}

/// Row returned by `atago.enrollment_lookup_request_status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestStatusLookupRow {
    pub tenant_id: [u8; UUID_LEN],
    pub device_ed25519_pub: [u8; ED25519_PUBKEY_LEN],
    pub status: String,
    pub issued_cert_id: Option<[u8; UUID_LEN]>,
    pub reject_code: Option<String>,
    pub cert_cbor: Option<Vec<u8>>,
    pub owner_sig_ed25519: Option<[u8; ED25519_SIG_LEN]>,
    pub expires_at_us: i64,
}

/// Row returned by `atago.enrollment_load_renew_keys`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenewKeysRow {
    pub device_ed25519_pub: [u8; ED25519_PUBKEY_LEN],
    pub device_mldsa65_pub: Vec<u8>,
    pub actor_ed25519_pub: [u8; ED25519_PUBKEY_LEN],
    pub role_name: String,
}

/// Parameters for `atago.enrollment_create_renew_request`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenewRequestCreateParams {
    pub request_id: [u8; UUID_LEN],
    pub tenant_id: [u8; UUID_LEN],
    pub device_id: [u8; UUID_LEN],
    pub device_ed25519_pub: [u8; ED25519_PUBKEY_LEN],
    pub device_mldsa65_pub: Vec<u8>,
    pub actor_id: [u8; UUID_LEN],
    pub actor_ed25519_pub: [u8; ED25519_PUBKEY_LEN],
    pub display_name: String,
    pub role_name: String,
}

/// Outcome of `atago.enrollment_create_renew_request`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenewRequestCreateOutcome {
    pub request_id: [u8; UUID_LEN],
    pub status: String,
    pub expires_at_us: i64,
}

/// Outcome of `atago.enrollment_lane_b_create_join_code`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateJoinCodeOutcome {
    pub join_code_id: [u8; UUID_LEN],
    pub lookup_code: String,
    pub expires_at_us: i64,
}

/// Outcome of `atago.enrollment_lane_b_revoke_join_code`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokeJoinCodeOutcome {
    pub join_code_id: [u8; UUID_LEN],
    pub status: String,
}

/// Parameters for `atago.enrollment_lane_b_approve_request`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApproveRequestParams {
    pub request_id: [u8; UUID_LEN],
    pub cert_id: [u8; UUID_LEN],
    pub cert_cbor: Vec<u8>,
    pub owner_sig_ed25519: [u8; ED25519_SIG_LEN],
    pub role_name: String,
}

/// Outcome of `atago.enrollment_lane_b_approve_request`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApproveRequestOutcome {
    pub request_id: [u8; UUID_LEN],
    pub status: String,
    pub issued_cert_id: [u8; UUID_LEN],
}

/// Outcome of `atago.enrollment_lane_b_reject_request`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RejectRequestOutcome {
    pub request_id: [u8; UUID_LEN],
    pub status: String,
    pub reject_code: String,
}

/// Hexagonal persistence port for pre-tenant and Owner Jalur B enrollment endpoints.
pub trait EnrollmentStore: Send + Sync + 'static {
    fn lookup_join_code(
        &self,
        lookup_code: &str,
        ip_bucket_hash: &[u8; HASH32_LEN],
    ) -> Result<Option<JoinCodeLookupRow>, ServerError>;

    fn record_join_code_failure(
        &self,
        join_code_id: &[u8; UUID_LEN],
    ) -> Result<Option<CodeFailureOutcome>, ServerError>;

    fn commit_initial_claim(
        &self,
        params: &InitialClaimCommitParams,
    ) -> Result<InitialClaimCommitOutcome, ServerError>;

    fn lookup_request_status(
        &self,
        request_id: &[u8; UUID_LEN],
        ip_bucket_hash: &[u8; HASH32_LEN],
    ) -> Result<Option<RequestStatusLookupRow>, ServerError>;

    fn load_renew_keys(
        &self,
        tenant_id: &[u8; UUID_LEN],
        device_id: &[u8; UUID_LEN],
        actor_id: &[u8; UUID_LEN],
        ip_bucket_hash: &[u8; HASH32_LEN],
    ) -> Result<Option<RenewKeysRow>, ServerError>;

    fn create_renew_request(
        &self,
        params: &RenewRequestCreateParams,
    ) -> Result<RenewRequestCreateOutcome, ServerError>;

    fn create_join_code(
        &self,
        session: &LaneBSession,
        join_code_id: &[u8; UUID_LEN],
        lookup_code: &str,
        join_secret_hash: &[u8; HASH32_LEN],
    ) -> Result<CreateJoinCodeOutcome, ServerError>;

    fn create_join_code_with_retry(
        &self,
        session: &LaneBSession,
        join_code_id: &[u8; UUID_LEN],
    ) -> Result<(CreateJoinCodeOutcome, String), ServerError> {
        for _ in 0..JOIN_CODE_GENERATION_MAX_RETRIES {
            let (lookup, secret) = generate_human_code()?;
            let secret_hash = compute_join_secret_hash(&lookup, &secret);
            match self.create_join_code(session, join_code_id, &lookup, &secret_hash) {
                Ok(out) => return Ok((out, secret)),
                Err(ServerError::Conflict) => continue,
                Err(err) => return Err(err),
            }
        }
        Err(ServerError::Conflict)
    }

    fn revoke_join_code(
        &self,
        session: &LaneBSession,
        join_code_id: &[u8; UUID_LEN],
    ) -> Result<RevokeJoinCodeOutcome, ServerError>;

    fn list_requests(
        &self,
        session: &LaneBSession,
    ) -> Result<Vec<EnrollmentRequestSummary>, ServerError>;

    fn approve_request(
        &self,
        session: &LaneBSession,
        params: &ApproveRequestParams,
    ) -> Result<ApproveRequestOutcome, ServerError>;

    fn reject_request(
        &self,
        session: &LaneBSession,
        request_id: &[u8; UUID_LEN],
        reject_code: &str,
    ) -> Result<RejectRequestOutcome, ServerError>;
}

/// PostgreSQL adapter implementing `EnrollmentStore` via `atago_auth_user`.
pub struct PgEnrollmentStore {
    auth: Arc<dyn AuthDbConnector>,
}

impl PgEnrollmentStore {
    /// Creates a new `PgEnrollmentStore` backed by `auth`.
    pub fn new(auth: Arc<dyn AuthDbConnector>) -> Self {
        Self { auth }
    }
}

impl EnrollmentStore for PgEnrollmentStore {
    fn lookup_join_code(
        &self,
        lookup_code: &str,
        ip_bucket_hash: &[u8; HASH32_LEN],
    ) -> Result<Option<JoinCodeLookupRow>, ServerError> {
        let lookup = lookup_code.to_owned();
        let ip = ip_bucket_hash.to_vec();
        self.auth.run_lane_b_auth_tx(move |tx| {
            let row = tx
                .query_opt(
                    "SELECT uuid_send(join_code_id), uuid_send(tenant_id), join_secret_hash, \
                     failed_attempts, (EXTRACT(EPOCH FROM expires_at) * 1000000)::bigint, \
                     owner_ed25519_pub \
                     FROM atago.enrollment_lookup_join_code($1, $2)",
                    &[&lookup, &ip],
                )
                .map_err(|e| map_genesis_pg_error(&e))?;
            let Some(row) = row else {
                return Ok(None);
            };
            Ok(Some(JoinCodeLookupRow {
                join_code_id: row_fixed::<UUID_LEN>(&row, 0)?,
                tenant_id: row_fixed::<UUID_LEN>(&row, 1)?,
                join_secret_hash: row_fixed::<HASH32_LEN>(&row, 2)?,
                failed_attempts: row
                    .try_get(3)
                    .map_err(|_| ServerError::InvalidDatabaseValue)?,
                expires_at_us: row
                    .try_get(4)
                    .map_err(|_| ServerError::InvalidDatabaseValue)?,
                owner_ed25519_pub: row_fixed::<ED25519_PUBKEY_LEN>(&row, 5)?,
            }))
        })
    }

    fn record_join_code_failure(
        &self,
        join_code_id: &[u8; UUID_LEN],
    ) -> Result<Option<CodeFailureOutcome>, ServerError> {
        let jcid = join_code_id.to_vec();
        self.auth.run_lane_b_auth_tx(move |tx| {
            let row = tx
                .query_opt(
                    "SELECT failed_attempts, status \
                     FROM atago.enrollment_record_join_code_failure(encode($1::bytea, 'hex')::uuid)",
                    &[&jcid],
                )
                .map_err(|e| map_genesis_pg_error(&e))?;
            let Some(row) = row else {
                return Ok(None);
            };
            Ok(Some(CodeFailureOutcome {
                failed_attempts: row.try_get(0).map_err(|_| ServerError::InvalidDatabaseValue)?,
                status: row.try_get(1).map_err(|_| ServerError::InvalidDatabaseValue)?,
            }))
        })
    }

    fn commit_initial_claim(
        &self,
        params: &InitialClaimCommitParams,
    ) -> Result<InitialClaimCommitOutcome, ServerError> {
        let p = params.clone();
        self.auth.run_lane_b_auth_tx(move |tx| {
            let row = tx
                .query_one(
                    "SELECT uuid_send(request_id), uuid_send(tenant_id), status, \
                     (EXTRACT(EPOCH FROM expires_at) * 1000000)::bigint \
                     FROM atago.enrollment_commit_initial_claim(\
                       encode($1::bytea, 'hex')::uuid, $2, encode($3::bytea, 'hex')::uuid, \
                       encode($4::bytea, 'hex')::uuid, $5, $6, \
                       encode($7::bytea, 'hex')::uuid, $8, $9)",
                    &[
                        &p.join_code_id.as_slice(),
                        &p.join_secret_hash.as_slice(),
                        &p.request_id.as_slice(),
                        &p.device_id.as_slice(),
                        &p.device_ed25519_pub.as_slice(),
                        &p.device_mldsa65_pub,
                        &p.actor_id.as_slice(),
                        &p.actor_ed25519_pub.as_slice(),
                        &p.display_name,
                    ],
                )
                .map_err(|e| map_genesis_pg_error(&e))?;
            Ok(InitialClaimCommitOutcome {
                request_id: row_fixed::<UUID_LEN>(&row, 0)?,
                tenant_id: row_fixed::<UUID_LEN>(&row, 1)?,
                status: row
                    .try_get(2)
                    .map_err(|_| ServerError::InvalidDatabaseValue)?,
                expires_at_us: row
                    .try_get(3)
                    .map_err(|_| ServerError::InvalidDatabaseValue)?,
            })
        })
    }

    fn lookup_request_status(
        &self,
        request_id: &[u8; UUID_LEN],
        ip_bucket_hash: &[u8; HASH32_LEN],
    ) -> Result<Option<RequestStatusLookupRow>, ServerError> {
        let rid = request_id.to_vec();
        let ip = ip_bucket_hash.to_vec();
        self.auth.run_lane_b_auth_tx(move |tx| {
            let row = tx
                .query_opt(
                    "SELECT uuid_send(tenant_id), device_ed25519_pub, status, \
                     uuid_send(issued_cert_id), reject_code, cert_cbor, owner_sig_ed25519, \
                     (EXTRACT(EPOCH FROM expires_at) * 1000000)::bigint \
                     FROM atago.enrollment_lookup_request_status(encode($1::bytea, 'hex')::uuid, $2)",
                    &[&rid, &ip],
                )
                .map_err(|e| map_genesis_pg_error(&e))?;
            let Some(row) = row else {
                return Ok(None);
            };
            Ok(Some(RequestStatusLookupRow {
                tenant_id: row_fixed::<UUID_LEN>(&row, 0)?,
                device_ed25519_pub: row_fixed::<ED25519_PUBKEY_LEN>(&row, 1)?,
                status: row.try_get(2).map_err(|_| ServerError::InvalidDatabaseValue)?,
                issued_cert_id: row_opt_fixed::<UUID_LEN>(&row, 3)?,
                reject_code: row.try_get(4).map_err(|_| ServerError::InvalidDatabaseValue)?,
                cert_cbor: row.try_get(5).map_err(|_| ServerError::InvalidDatabaseValue)?,
                owner_sig_ed25519: row_opt_fixed::<ED25519_SIG_LEN>(&row, 6)?,
                expires_at_us: row.try_get(7).map_err(|_| ServerError::InvalidDatabaseValue)?,
            }))
        })
    }

    fn load_renew_keys(
        &self,
        tenant_id: &[u8; UUID_LEN],
        device_id: &[u8; UUID_LEN],
        actor_id: &[u8; UUID_LEN],
        ip_bucket_hash: &[u8; HASH32_LEN],
    ) -> Result<Option<RenewKeysRow>, ServerError> {
        let tid = tenant_id.to_vec();
        let did = device_id.to_vec();
        let aid = actor_id.to_vec();
        let ip = ip_bucket_hash.to_vec();
        self.auth.run_lane_b_auth_tx(move |tx| {
            let row = tx
                .query_opt(
                    "SELECT device_ed25519_pub, device_mldsa65_pub, actor_ed25519_pub, role_name \
                     FROM atago.enrollment_load_renew_keys(\
                       encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, \
                       encode($3::bytea, 'hex')::uuid, $4)",
                    &[&tid, &did, &aid, &ip],
                )
                .map_err(|e| map_genesis_pg_error(&e))?;
            let Some(row) = row else {
                return Ok(None);
            };
            Ok(Some(RenewKeysRow {
                device_ed25519_pub: row_fixed::<ED25519_PUBKEY_LEN>(&row, 0)?,
                device_mldsa65_pub: row
                    .try_get(1)
                    .map_err(|_| ServerError::InvalidDatabaseValue)?,
                actor_ed25519_pub: row_fixed::<ED25519_PUBKEY_LEN>(&row, 2)?,
                role_name: row
                    .try_get(3)
                    .map_err(|_| ServerError::InvalidDatabaseValue)?,
            }))
        })
    }

    fn create_renew_request(
        &self,
        params: &RenewRequestCreateParams,
    ) -> Result<RenewRequestCreateOutcome, ServerError> {
        let p = params.clone();
        self.auth.run_lane_b_auth_tx(move |tx| {
            let row = tx
                .query_one(
                    "SELECT uuid_send(request_id), status, \
                     (EXTRACT(EPOCH FROM expires_at) * 1000000)::bigint \
                     FROM atago.enrollment_create_renew_request(\
                       encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, \
                       encode($3::bytea, 'hex')::uuid, $4, $5, \
                       encode($6::bytea, 'hex')::uuid, $7, $8, $9)",
                    &[
                        &p.request_id.as_slice(),
                        &p.tenant_id.as_slice(),
                        &p.device_id.as_slice(),
                        &p.device_ed25519_pub.as_slice(),
                        &p.device_mldsa65_pub,
                        &p.actor_id.as_slice(),
                        &p.actor_ed25519_pub.as_slice(),
                        &p.display_name,
                        &p.role_name,
                    ],
                )
                .map_err(|e| map_genesis_pg_error(&e))?;
            Ok(RenewRequestCreateOutcome {
                request_id: row_fixed::<UUID_LEN>(&row, 0)?,
                status: row
                    .try_get(1)
                    .map_err(|_| ServerError::InvalidDatabaseValue)?,
                expires_at_us: row
                    .try_get(2)
                    .map_err(|_| ServerError::InvalidDatabaseValue)?,
            })
        })
    }

    fn create_join_code(
        &self,
        session: &LaneBSession,
        join_code_id: &[u8; UUID_LEN],
        lookup_code: &str,
        join_secret_hash: &[u8; HASH32_LEN],
    ) -> Result<CreateJoinCodeOutcome, ServerError> {
        let jcid = join_code_id.to_vec();
        let lookup = lookup_code.to_owned();
        let hash = join_secret_hash.to_vec();
        let route_collision = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&route_collision);
        let res = self.auth.run_in_lane_b_session(session, move |tx| {
            let tid = tx.tenant_id().to_vec();
            let row = tx
                .transaction()
                .query_one(
                    "SELECT uuid_send(join_code_id), lookup_code, \
                     (EXTRACT(EPOCH FROM expires_at) * 1000000)::bigint \
                     FROM atago.enrollment_lane_b_create_join_code(\
                       encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, $4)",
                    &[&tid, &jcid, &lookup, &hash],
                )
                .map_err(|e| {
                    if is_pg_constraint_violation(&e, JOIN_ROUTE_PK_CONSTRAINT)
                        || is_pg_constraint_violation(&e, JOIN_LOOKUP_CONSTRAINT)
                    {
                        flag.store(true, Ordering::Relaxed);
                    }
                    map_genesis_pg_error(&e)
                })?;
            Ok(CreateJoinCodeOutcome {
                join_code_id: row_fixed::<UUID_LEN>(&row, 0)?,
                lookup_code: row
                    .try_get(1)
                    .map_err(|_| ServerError::InvalidDatabaseValue)?,
                expires_at_us: row
                    .try_get(2)
                    .map_err(|_| ServerError::InvalidDatabaseValue)?,
            })
        });
        match res {
            Ok(out) => Ok(out),
            Err(_) if route_collision.load(Ordering::Relaxed) => Err(ServerError::Conflict),
            Err(err) => Err(err),
        }
    }

    fn revoke_join_code(
        &self,
        session: &LaneBSession,
        join_code_id: &[u8; UUID_LEN],
    ) -> Result<RevokeJoinCodeOutcome, ServerError> {
        let jcid = join_code_id.to_vec();
        self.auth.run_in_lane_b_session(session, move |tx| {
            let tid = tx.tenant_id().to_vec();
            let row = tx
                .transaction()
                .query_one(
                    "SELECT uuid_send(join_code_id), status \
                     FROM atago.enrollment_lane_b_revoke_join_code(\
                       encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid)",
                    &[&tid, &jcid],
                )
                .map_err(|e| map_genesis_pg_error(&e))?;
            Ok(RevokeJoinCodeOutcome {
                join_code_id: row_fixed::<UUID_LEN>(&row, 0)?,
                status: row
                    .try_get(1)
                    .map_err(|_| ServerError::InvalidDatabaseValue)?,
            })
        })
    }

    fn list_requests(
        &self,
        session: &LaneBSession,
    ) -> Result<Vec<EnrollmentRequestSummary>, ServerError> {
        self.auth.run_in_lane_b_session(session, move |tx| {
            let tid = tx.tenant_id().to_vec();
            let rows = tx
                .transaction()
                .query(
                    "SELECT uuid_send(request_id), kind, uuid_send(device_id), \
                     uuid_send(actor_id), display_name, role_name, status, \
                     (EXTRACT(EPOCH FROM expires_at) * 1000000)::bigint, \
                     (EXTRACT(EPOCH FROM created_at) * 1000000)::bigint \
                     FROM atago.enrollment_lane_b_list_requests(encode($1::bytea, 'hex')::uuid)",
                    &[&tid],
                )
                .map_err(|e| map_genesis_pg_error(&e))?;
            let mut items = Vec::with_capacity(rows.len());
            for row in rows {
                items.push(EnrollmentRequestSummary {
                    request_id: row_fixed::<UUID_LEN>(&row, 0)?,
                    kind: row
                        .try_get(1)
                        .map_err(|_| ServerError::InvalidDatabaseValue)?,
                    device_id: row_fixed::<UUID_LEN>(&row, 2)?,
                    actor_id: row_fixed::<UUID_LEN>(&row, 3)?,
                    display_name: row
                        .try_get(4)
                        .map_err(|_| ServerError::InvalidDatabaseValue)?,
                    role_name: row
                        .try_get(5)
                        .map_err(|_| ServerError::InvalidDatabaseValue)?,
                    status: row
                        .try_get(6)
                        .map_err(|_| ServerError::InvalidDatabaseValue)?,
                    expires_at_us: row
                        .try_get(7)
                        .map_err(|_| ServerError::InvalidDatabaseValue)?,
                    created_at_us: row
                        .try_get(8)
                        .map_err(|_| ServerError::InvalidDatabaseValue)?,
                });
            }
            Ok(items)
        })
    }

    fn approve_request(
        &self,
        session: &LaneBSession,
        params: &ApproveRequestParams,
    ) -> Result<ApproveRequestOutcome, ServerError> {
        let p = params.clone();
        self.auth.run_in_lane_b_session(session, move |tx| {
            let tid = tx.tenant_id().to_vec();
            let row = tx
                .transaction()
                .query_one(
                    "SELECT uuid_send(request_id), status, uuid_send(issued_cert_id) \
                     FROM atago.enrollment_lane_b_approve_request(\
                       encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, \
                       encode($3::bytea, 'hex')::uuid, $4, $5, $6)",
                    &[
                        &tid,
                        &p.request_id.as_slice(),
                        &p.cert_id.as_slice(),
                        &p.cert_cbor,
                        &p.owner_sig_ed25519.as_slice(),
                        &p.role_name,
                    ],
                )
                .map_err(|e| map_genesis_pg_error(&e))?;
            Ok(ApproveRequestOutcome {
                request_id: row_fixed::<UUID_LEN>(&row, 0)?,
                status: row
                    .try_get(1)
                    .map_err(|_| ServerError::InvalidDatabaseValue)?,
                issued_cert_id: row_fixed::<UUID_LEN>(&row, 2)?,
            })
        })
    }

    fn reject_request(
        &self,
        session: &LaneBSession,
        request_id: &[u8; UUID_LEN],
        reject_code: &str,
    ) -> Result<RejectRequestOutcome, ServerError> {
        let rid = request_id.to_vec();
        let code = reject_code.to_owned();
        self.auth.run_in_lane_b_session(session, move |tx| {
            let tid = tx.tenant_id().to_vec();
            let row = tx
                .transaction()
                .query_one(
                    "SELECT uuid_send(request_id), status, reject_code \
                     FROM atago.enrollment_lane_b_reject_request(\
                       encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3)",
                    &[&tid, &rid, &code],
                )
                .map_err(|e| map_genesis_pg_error(&e))?;
            Ok(RejectRequestOutcome {
                request_id: row_fixed::<UUID_LEN>(&row, 0)?,
                status: row
                    .try_get(1)
                    .map_err(|_| ServerError::InvalidDatabaseValue)?,
                reject_code: row
                    .try_get(2)
                    .map_err(|_| ServerError::InvalidDatabaseValue)?,
            })
        })
    }
}
