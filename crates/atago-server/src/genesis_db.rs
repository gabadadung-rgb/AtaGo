//! PostgreSQL persistence port and adapter for pre-tenant genesis RPCs (`0057`, `ADR-0182`).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use atago_core::constants::{ED25519_PUBKEY_LEN, ED25519_SIG_LEN, UUID_LEN};
use postgres::Row;

use crate::api_error::{is_pg_constraint_violation, map_genesis_pg_error, ServerError};
use crate::genesis_constants::{HASH32_LEN, JOIN_CODE_GENERATION_MAX_RETRIES};
use crate::genesis_error::REPLAY_PENDING_NOTICE;
use crate::genesis_gate::{compute_claim_secret_hash, generate_human_code};
use crate::genesis_wire::{encode_pending_genesis_reply, PendingGenesisReply};
use crate::lane_b_session::AuthDbConnector;

pub(crate) const PENDING_LOOKUP_CONSTRAINT: &str = "uq_tenant_genesis_claims_pending_lookup";

/// Row returned by `atago.genesis_lookup_idempotency`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenesisIdempotencyRow {
    pub mode: String,
    pub request_digest: [u8; HASH32_LEN],
    pub tenant_id: Option<[u8; UUID_LEN]>,
    pub claim_id: Option<[u8; UUID_LEN]>,
    pub response_cbor: Vec<u8>,
    pub expires_at_us: i64,
}

/// Parameters for `atago.genesis_commit_direct`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectGenesisCommitParams {
    pub registration_id: [u8; UUID_LEN],
    pub request_digest: [u8; HASH32_LEN],
    pub challenge_id: [u8; UUID_LEN],
    pub challenge_expires_us: i64,
    pub ip_bucket_hash: [u8; HASH32_LEN],
    pub tenant_id: [u8; UUID_LEN],
    pub store_name: String,
    pub industry_preset_id: String,
    pub whatsapp_e164: String,
    pub email: Option<String>,
    pub owner_key_id: [u8; UUID_LEN],
    pub owner_ed25519_pub: [u8; ED25519_PUBKEY_LEN],
    pub owner_actor_id: [u8; UUID_LEN],
    pub device_id: [u8; UUID_LEN],
    pub device_ed25519_pub: [u8; ED25519_PUBKEY_LEN],
    pub device_mldsa65_pub: Vec<u8>,
    pub cert_id: [u8; UUID_LEN],
    pub cert_cbor: Vec<u8>,
    pub owner_sig_ed25519: [u8; ED25519_SIG_LEN],
    pub response_cbor: Vec<u8>,
}

/// Outcome of `atago.genesis_commit_direct`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectGenesisCommitOutcome {
    pub replayed: bool,
    pub tenant_id: [u8; UUID_LEN],
    pub response_cbor: Vec<u8>,
}

/// Parameters for `atago.genesis_create_pending` (claim code generated internally per retry).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingGenesisCreateParams {
    pub registration_id: [u8; UUID_LEN],
    pub request_digest: [u8; HASH32_LEN],
    pub challenge_id: [u8; UUID_LEN],
    pub challenge_expires_us: i64,
    pub ip_bucket_hash: [u8; HASH32_LEN],
    pub claim_id: [u8; UUID_LEN],
    pub reserved_tenant_id: [u8; UUID_LEN],
    pub store_name: String,
    pub industry_preset_id: String,
    pub whatsapp_e164: String,
    pub email: Option<String>,
    pub expires_at_us: i64,
}

/// Outcome of `atago.genesis_create_pending`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingGenesisCreateOutcome {
    pub replayed: bool,
    pub claim_id: [u8; UUID_LEN],
    pub tenant_id: [u8; UUID_LEN],
    pub expires_at_us: i64,
    pub response_cbor: Vec<u8>,
    pub issued_code: Option<(String, String)>,
}

/// Row returned by `atago.genesis_lookup_claim`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenesisClaimLookupRow {
    pub claim_id: [u8; UUID_LEN],
    pub claim_secret_hash: [u8; HASH32_LEN],
    pub reserved_tenant_id: [u8; UUID_LEN],
    pub store_name: String,
    pub industry_preset_id: String,
    pub failed_attempts: i16,
    pub expires_at_us: i64,
}

/// Outcome of `genesis_record_claim_failure` / `enrollment_record_join_code_failure`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeFailureOutcome {
    pub failed_attempts: i16,
    pub status: String,
}

/// Parameters for `atago.genesis_commit_claim`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimCommitParams {
    pub claim_id: [u8; UUID_LEN],
    pub claim_secret_hash: [u8; HASH32_LEN],
    pub ip_bucket_hash: [u8; HASH32_LEN],
    pub owner_key_id: [u8; UUID_LEN],
    pub owner_ed25519_pub: [u8; ED25519_PUBKEY_LEN],
    pub owner_actor_id: [u8; UUID_LEN],
    pub device_id: [u8; UUID_LEN],
    pub device_ed25519_pub: [u8; ED25519_PUBKEY_LEN],
    pub device_mldsa65_pub: Vec<u8>,
    pub cert_id: [u8; UUID_LEN],
    pub cert_cbor: Vec<u8>,
    pub owner_sig_ed25519: [u8; ED25519_SIG_LEN],
}

/// Outcome of `atago.genesis_commit_claim`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimCommitOutcome {
    pub tenant_id: [u8; UUID_LEN],
    pub store_name: String,
    pub industry_preset_id: String,
}

/// Hexagonal persistence port for pre-tenant genesis endpoints.
pub trait GenesisStore: Send + Sync + 'static {
    fn lookup_idempotency(
        &self,
        registration_id: &[u8; UUID_LEN],
    ) -> Result<Option<GenesisIdempotencyRow>, ServerError>;

    fn commit_direct(
        &self,
        params: &DirectGenesisCommitParams,
    ) -> Result<DirectGenesisCommitOutcome, ServerError>;

    fn create_pending(
        &self,
        params: &PendingGenesisCreateParams,
    ) -> Result<PendingGenesisCreateOutcome, ServerError>;

    fn lookup_claim(
        &self,
        lookup_code: &str,
        ip_bucket_hash: &[u8; HASH32_LEN],
    ) -> Result<Option<GenesisClaimLookupRow>, ServerError>;

    fn record_claim_failure(
        &self,
        claim_id: &[u8; UUID_LEN],
    ) -> Result<Option<CodeFailureOutcome>, ServerError>;

    fn commit_claim(&self, params: &ClaimCommitParams) -> Result<ClaimCommitOutcome, ServerError>;
}

/// PostgreSQL adapter implementing `GenesisStore` via `atago_auth_user`.
pub struct PgGenesisStore {
    auth: Arc<dyn AuthDbConnector>,
}

impl PgGenesisStore {
    /// Creates a new `PgGenesisStore` backed by `auth`.
    pub fn new(auth: Arc<dyn AuthDbConnector>) -> Self {
        Self { auth }
    }
}

pub(crate) fn row_fixed<const N: usize>(row: &Row, idx: usize) -> Result<[u8; N], ServerError> {
    let raw: Vec<u8> = row
        .try_get(idx)
        .map_err(|_| ServerError::InvalidDatabaseValue)?;
    <[u8; N]>::try_from(raw).map_err(|_| ServerError::InvalidDatabaseValue)
}

pub(crate) fn row_opt_fixed<const N: usize>(
    row: &Row,
    idx: usize,
) -> Result<Option<[u8; N]>, ServerError> {
    let raw: Option<Vec<u8>> = row
        .try_get(idx)
        .map_err(|_| ServerError::InvalidDatabaseValue)?;
    match raw {
        Some(bytes) => {
            let arr = <[u8; N]>::try_from(bytes).map_err(|_| ServerError::InvalidDatabaseValue)?;
            Ok(Some(arr))
        }
        None => Ok(None),
    }
}

fn redacted_pending_cbor(params: &PendingGenesisCreateParams) -> Result<Vec<u8>, ServerError> {
    encode_pending_genesis_reply(&PendingGenesisReply {
        claim_id: params.claim_id,
        tenant_id: params.reserved_tenant_id,
        claim_code: None,
        qr_payload: None,
        expires_at_us: params.expires_at_us,
        code_already_issued: true,
        notice: Some(REPLAY_PENDING_NOTICE.to_owned()),
    })
    .map_err(ServerError::Genesis)
}

impl GenesisStore for PgGenesisStore {
    fn lookup_idempotency(
        &self,
        registration_id: &[u8; UUID_LEN],
    ) -> Result<Option<GenesisIdempotencyRow>, ServerError> {
        let reg_bytes = registration_id.to_vec();
        self.auth.run_lane_b_auth_tx(move |tx| {
            let row = tx
                .query_opt(
                    "SELECT mode, request_digest, uuid_send(tenant_id), uuid_send(claim_id), \
                     response_cbor, (EXTRACT(EPOCH FROM expires_at) * 1000000)::bigint \
                     FROM atago.genesis_lookup_idempotency(encode($1::bytea, 'hex')::uuid)",
                    &[&reg_bytes],
                )
                .map_err(|e| map_genesis_pg_error(&e))?;
            let Some(row) = row else {
                return Ok(None);
            };
            Ok(Some(GenesisIdempotencyRow {
                mode: row
                    .try_get(0)
                    .map_err(|_| ServerError::InvalidDatabaseValue)?,
                request_digest: row_fixed::<HASH32_LEN>(&row, 1)?,
                tenant_id: row_opt_fixed::<UUID_LEN>(&row, 2)?,
                claim_id: row_opt_fixed::<UUID_LEN>(&row, 3)?,
                response_cbor: row
                    .try_get(4)
                    .map_err(|_| ServerError::InvalidDatabaseValue)?,
                expires_at_us: row
                    .try_get(5)
                    .map_err(|_| ServerError::InvalidDatabaseValue)?,
            }))
        })
    }

    fn commit_direct(
        &self,
        params: &DirectGenesisCommitParams,
    ) -> Result<DirectGenesisCommitOutcome, ServerError> {
        let p = params.clone();
        self.auth.run_lane_b_auth_tx(move |tx| {
            let row = tx
                .query_one(
                    "SELECT replayed, uuid_send(tenant_id), response_cbor \
                     FROM atago.genesis_commit_direct(\
                       encode($1::bytea, 'hex')::uuid, $2, encode($3::bytea, 'hex')::uuid, \
                       (TIMESTAMPTZ '1970-01-01 00:00:00+00' + ($4::bigint * INTERVAL '1 microsecond')), \
                       $5, encode($6::bytea, 'hex')::uuid, $7, $8, $9, $10, \
                       encode($11::bytea, 'hex')::uuid, $12, encode($13::bytea, 'hex')::uuid, \
                       encode($14::bytea, 'hex')::uuid, $15, $16, \
                       encode($17::bytea, 'hex')::uuid, $18, $19, $20)",
                    &[
                        &p.registration_id.as_slice(),
                        &p.request_digest.as_slice(),
                        &p.challenge_id.as_slice(),
                        &p.challenge_expires_us,
                        &p.ip_bucket_hash.as_slice(),
                        &p.tenant_id.as_slice(),
                        &p.store_name,
                        &p.industry_preset_id,
                        &p.whatsapp_e164,
                        &p.email,
                        &p.owner_key_id.as_slice(),
                        &p.owner_ed25519_pub.as_slice(),
                        &p.owner_actor_id.as_slice(),
                        &p.device_id.as_slice(),
                        &p.device_ed25519_pub.as_slice(),
                        &p.device_mldsa65_pub,
                        &p.cert_id.as_slice(),
                        &p.cert_cbor,
                        &p.owner_sig_ed25519.as_slice(),
                        &p.response_cbor,
                    ],
                )
                .map_err(|e| map_genesis_pg_error(&e))?;
            Ok(DirectGenesisCommitOutcome {
                replayed: row.try_get(0).map_err(|_| ServerError::InvalidDatabaseValue)?,
                tenant_id: row_fixed::<UUID_LEN>(&row, 1)?,
                response_cbor: row.try_get(2).map_err(|_| ServerError::InvalidDatabaseValue)?,
            })
        })
    }

    fn create_pending(
        &self,
        params: &PendingGenesisCreateParams,
    ) -> Result<PendingGenesisCreateOutcome, ServerError> {
        let redacted_cbor = redacted_pending_cbor(params)?;
        for _ in 0..JOIN_CODE_GENERATION_MAX_RETRIES {
            let (lookup, secret) = generate_human_code()?;
            let secret_hash = compute_claim_secret_hash(&lookup, &secret);
            let retry_flag = Arc::new(AtomicBool::new(false));
            let res = self.try_create_pending_once(
                params,
                &lookup,
                &secret_hash,
                &redacted_cbor,
                Arc::clone(&retry_flag),
            );
            match res {
                Ok(mut out) => {
                    if !out.replayed {
                        out.issued_code = Some((lookup, secret));
                    }
                    return Ok(out);
                }
                Err(_) if retry_flag.load(Ordering::Relaxed) => continue,
                Err(err) => return Err(err),
            }
        }
        Err(ServerError::Conflict)
    }

    fn lookup_claim(
        &self,
        lookup_code: &str,
        ip_bucket_hash: &[u8; HASH32_LEN],
    ) -> Result<Option<GenesisClaimLookupRow>, ServerError> {
        let lookup = lookup_code.to_owned();
        let ip = ip_bucket_hash.to_vec();
        self.auth.run_lane_b_auth_tx(move |tx| {
            let row = tx
                .query_opt(
                    "SELECT uuid_send(claim_id), claim_secret_hash, uuid_send(reserved_tenant_id), \
                     store_name, industry_preset_id, failed_attempts, \
                     (EXTRACT(EPOCH FROM expires_at) * 1000000)::bigint \
                     FROM atago.genesis_lookup_claim($1, $2)",
                    &[&lookup, &ip],
                )
                .map_err(|e| map_genesis_pg_error(&e))?;
            let Some(row) = row else {
                return Ok(None);
            };
            Ok(Some(GenesisClaimLookupRow {
                claim_id: row_fixed::<UUID_LEN>(&row, 0)?,
                claim_secret_hash: row_fixed::<HASH32_LEN>(&row, 1)?,
                reserved_tenant_id: row_fixed::<UUID_LEN>(&row, 2)?,
                store_name: row
                    .try_get(3)
                    .map_err(|_| ServerError::InvalidDatabaseValue)?,
                industry_preset_id: row
                    .try_get(4)
                    .map_err(|_| ServerError::InvalidDatabaseValue)?,
                failed_attempts: row
                    .try_get(5)
                    .map_err(|_| ServerError::InvalidDatabaseValue)?,
                expires_at_us: row
                    .try_get(6)
                    .map_err(|_| ServerError::InvalidDatabaseValue)?,
            }))
        })
    }

    fn record_claim_failure(
        &self,
        claim_id: &[u8; UUID_LEN],
    ) -> Result<Option<CodeFailureOutcome>, ServerError> {
        let cid = claim_id.to_vec();
        self.auth.run_lane_b_auth_tx(move |tx| {
            let row = tx
                .query_opt(
                    "SELECT failed_attempts, status \
                     FROM atago.genesis_record_claim_failure(encode($1::bytea, 'hex')::uuid)",
                    &[&cid],
                )
                .map_err(|e| map_genesis_pg_error(&e))?;
            let Some(row) = row else {
                return Ok(None);
            };
            Ok(Some(CodeFailureOutcome {
                failed_attempts: row
                    .try_get(0)
                    .map_err(|_| ServerError::InvalidDatabaseValue)?,
                status: row
                    .try_get(1)
                    .map_err(|_| ServerError::InvalidDatabaseValue)?,
            }))
        })
    }

    fn commit_claim(&self, params: &ClaimCommitParams) -> Result<ClaimCommitOutcome, ServerError> {
        let p = params.clone();
        self.auth.run_lane_b_auth_tx(move |tx| {
            let row = tx
                .query_one(
                    "SELECT uuid_send(tenant_id), store_name, industry_preset_id \
                     FROM atago.genesis_commit_claim(\
                       encode($1::bytea, 'hex')::uuid, $2, $3, \
                       encode($4::bytea, 'hex')::uuid, $5, encode($6::bytea, 'hex')::uuid, \
                       encode($7::bytea, 'hex')::uuid, $8, $9, \
                       encode($10::bytea, 'hex')::uuid, $11, $12)",
                    &[
                        &p.claim_id.as_slice(),
                        &p.claim_secret_hash.as_slice(),
                        &p.ip_bucket_hash.as_slice(),
                        &p.owner_key_id.as_slice(),
                        &p.owner_ed25519_pub.as_slice(),
                        &p.owner_actor_id.as_slice(),
                        &p.device_id.as_slice(),
                        &p.device_ed25519_pub.as_slice(),
                        &p.device_mldsa65_pub,
                        &p.cert_id.as_slice(),
                        &p.cert_cbor,
                        &p.owner_sig_ed25519.as_slice(),
                    ],
                )
                .map_err(|e| map_genesis_pg_error(&e))?;
            Ok(ClaimCommitOutcome {
                tenant_id: row_fixed::<UUID_LEN>(&row, 0)?,
                store_name: row
                    .try_get(1)
                    .map_err(|_| ServerError::InvalidDatabaseValue)?,
                industry_preset_id: row
                    .try_get(2)
                    .map_err(|_| ServerError::InvalidDatabaseValue)?,
            })
        })
    }
}

impl PgGenesisStore {
    fn try_create_pending_once(
        &self,
        params: &PendingGenesisCreateParams,
        lookup_code: &str,
        secret_hash: &[u8; HASH32_LEN],
        redacted_cbor: &[u8],
        retry_flag: Arc<AtomicBool>,
    ) -> Result<PendingGenesisCreateOutcome, ServerError> {
        let p = params.clone();
        let lookup = lookup_code.to_owned();
        let hash = secret_hash.to_vec();
        let resp_cbor = redacted_cbor.to_vec();
        self.auth.run_lane_b_auth_tx(move |tx| {
            let row = tx
                .query_one(
                    "SELECT replayed, uuid_send(claim_id), uuid_send(tenant_id), \
                     (EXTRACT(EPOCH FROM expires_at) * 1000000)::bigint, response_cbor \
                     FROM atago.genesis_create_pending(\
                       encode($1::bytea, 'hex')::uuid, $2, encode($3::bytea, 'hex')::uuid, \
                       (TIMESTAMPTZ '1970-01-01 00:00:00+00' + ($4::bigint * INTERVAL '1 microsecond')), \
                       $5, encode($6::bytea, 'hex')::uuid, $7, $8, \
                       encode($9::bytea, 'hex')::uuid, $10, $11, $12, $13, $14)",
                    &[
                        &p.registration_id.as_slice(),
                        &p.request_digest.as_slice(),
                        &p.challenge_id.as_slice(),
                        &p.challenge_expires_us,
                        &p.ip_bucket_hash.as_slice(),
                        &p.claim_id.as_slice(),
                        &lookup,
                        &hash,
                        &p.reserved_tenant_id.as_slice(),
                        &p.store_name,
                        &p.industry_preset_id,
                        &p.whatsapp_e164,
                        &p.email,
                        &resp_cbor,
                    ],
                )
                .map_err(|e| {
                    if is_pg_constraint_violation(&e, PENDING_LOOKUP_CONSTRAINT) {
                        retry_flag.store(true, Ordering::Relaxed);
                    }
                    map_genesis_pg_error(&e)
                })?;
            Ok(PendingGenesisCreateOutcome {
                replayed: row.try_get(0).map_err(|_| ServerError::InvalidDatabaseValue)?,
                claim_id: row_fixed::<UUID_LEN>(&row, 1)?,
                tenant_id: row_fixed::<UUID_LEN>(&row, 2)?,
                expires_at_us: row.try_get(3).map_err(|_| ServerError::InvalidDatabaseValue)?,
                response_cbor: row.try_get(4).map_err(|_| ServerError::InvalidDatabaseValue)?,
                issued_code: None,
            })
        })
    }
}
