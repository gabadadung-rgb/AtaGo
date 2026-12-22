//! End-to-end HTTP wiring tests for Irisan 2b (`ADR-0182`): all 13 genesis & enrollment
//! routes through the real Axum router, plus 1 ignored live PG18 E2E test.

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented,
    clippy::indexing_slicing,
    clippy::float_arithmetic
)]

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::constants::{
    CAP_CERT_SCHEMA_VERSION, CAP_CERT_SIGNATURE_PREFIX, ED25519_PUBKEY_LEN, ED25519_SIG_LEN,
    KEY_ACTIONS, KEY_ACTOR_ID, KEY_NOT_AFTER, KEY_NOT_BEFORE, KEY_SCHEMA, KEY_TENANT_ID, UUID_LEN,
};
use atago_core::ids::DeviceId;
use atago_core::ports::EntropyPort;
use atago_core::signer::{sign_mldsa65_with_seed_hedged, SoftwareMldsa65DeviceSigner};
use atago_server::api_error::ServerError;
use atago_server::enrollment_db::{
    ApproveRequestOutcome, ApproveRequestParams, CreateJoinCodeOutcome, EnrollmentStore,
    InitialClaimCommitOutcome, InitialClaimCommitParams, JoinCodeLookupRow, PgEnrollmentStore,
    RejectRequestOutcome, RenewKeysRow, RenewRequestCreateOutcome, RenewRequestCreateParams,
    RequestStatusLookupRow, RevokeJoinCodeOutcome,
};
use atago_server::genesis_constants::*;
use atago_server::genesis_crypto::{blake3_32, compute_enroll_mldsa_ctx};
use atago_server::genesis_db::{
    ClaimCommitOutcome, ClaimCommitParams, CodeFailureOutcome, DirectGenesisCommitOutcome,
    DirectGenesisCommitParams, GenesisClaimLookupRow, GenesisIdempotencyRow, GenesisStore,
    PendingGenesisCreateOutcome, PendingGenesisCreateParams, PgGenesisStore,
};
use atago_server::genesis_error::REPLAY_PENDING_NOTICE;
use atago_server::genesis_gate::{
    compute_claim_secret_hash, compute_join_secret_hash, compute_pow_hash, generate_human_code,
    hash_ip_bucket, leading_zero_bits, PowMacKeyRing, TrustedProxies,
};
use atago_server::genesis_http::PowOnlyRegistrationGate;
use atago_server::genesis_wire::EnrollmentRequestSummary;
use atago_server::http_transport::{
    build_jalur_a_router, ApiDbConnector, ServerAppState, HEADER_DEVICE_ID, HEADER_TENANT_ID,
    MEDIA_TYPE_CBOR, ROUTE_ENROLLMENT_CLAIM, ROUTE_ENROLLMENT_CLAIM_STATUS,
    ROUTE_ENROLLMENT_RENEW_REQUEST, ROUTE_GENESIS_CHALLENGE, ROUTE_GENESIS_CLAIM_COMMIT,
    ROUTE_GENESIS_CLAIM_PREPARE, ROUTE_GENESIS_DIRECT, ROUTE_GENESIS_PENDING,
    ROUTE_LANE_B_ENROLLMENT_JOIN_CODE_CREATE, ROUTE_LANE_B_ENROLLMENT_JOIN_CODE_REVOKE,
    ROUTE_LANE_B_ENROLLMENT_REQUESTS_APPROVE, ROUTE_LANE_B_ENROLLMENT_REQUESTS_LIST,
    ROUTE_LANE_B_ENROLLMENT_REQUESTS_REJECT, ROUTE_LANE_B_SESSION_CHALLENGE,
    ROUTE_LANE_B_SESSION_LOGIN,
};
use atago_server::lane_b_protocol::{build_lane_b_login_preimage, LANE_B_CHALLENGE_LEN};
use atago_server::lane_b_session::{
    begin_lane_b_tx, AuthDbConnector, LaneBSession, VerifiedLaneBTx,
};
use atago_server::owner_keys::OwnerPubResolver;
use atago_server::session::{ApiSession, VerifiedApiTx};
use atago_server::tls_server::PeerSocketAddr;
use atago_server::wire_cbor::WIRE_SCHEMA_V1;
use axum::body::Body;
use axum::http::header::{AUTHORIZATION, CONTENT_ENCODING, CONTENT_TYPE};
use axum::http::{Request, StatusCode};
use axum::Router;
use ed25519_dalek::{Signer, SigningKey};
use http_body_util::BodyExt;
use tower::ServiceExt;
use zeroize::Zeroizing;

type TestResult = Result<(), Box<dyn std::error::Error>>;
type DeviceKeyIndex = ([u8; UUID_LEN], [u8; UUID_LEN], [u8; UUID_LEN]);
type MldsaKeyPair = (Zeroizing<[u8; 32]>, Vec<u8>);

struct NoopApiConnector;

impl ApiDbConnector for NoopApiConnector {
    fn run_in_session<F, T>(&self, _session: &ApiSession, _op: F) -> Result<T, ServerError>
    where
        F: FnOnce(&mut VerifiedApiTx<'_>) -> Result<T, ServerError> + Send,
        T: Send,
    {
        Err(ServerError::InternalServerError)
    }
}

struct MapOwnerPubs(BTreeMap<[u8; UUID_LEN], [u8; ED25519_PUBKEY_LEN]>);

impl OwnerPubResolver for MapOwnerPubs {
    fn owner_pub(
        &self,
        tenant_id: &[u8; UUID_LEN],
    ) -> Result<Option<[u8; ED25519_PUBKEY_LEN]>, ServerError> {
        Ok(self.0.get(tenant_id).copied())
    }
}

#[derive(Default)]
struct InMemState {
    idempotency: BTreeMap<[u8; UUID_LEN], GenesisIdempotencyRow>,
    claims: BTreeMap<[u8; UUID_LEN], ClaimRecord>,
    claim_by_lookup: BTreeMap<String, [u8; UUID_LEN]>,
    owner_pubs: BTreeMap<[u8; UUID_LEN], [u8; ED25519_PUBKEY_LEN]>,
    join_codes: BTreeMap<[u8; UUID_LEN], JoinCodeRecord>,
    join_by_lookup: BTreeMap<String, [u8; UUID_LEN]>,
    requests: BTreeMap<[u8; UUID_LEN], RequestRecord>,
    device_keys: BTreeMap<DeviceKeyIndex, RenewKeysRow>,
}

#[derive(Clone)]
struct ClaimRecord {
    claim_id: [u8; UUID_LEN],
    claim_secret_hash: [u8; HASH32_LEN],
    reserved_tenant_id: [u8; UUID_LEN],
    store_name: String,
    industry_preset_id: String,
    failed_attempts: i16,
    status: String,
    expires_at_us: i64,
}

#[derive(Clone)]
struct JoinCodeRecord {
    join_code_id: [u8; UUID_LEN],
    tenant_id: [u8; UUID_LEN],
    lookup_code: String,
    join_secret_hash: [u8; HASH32_LEN],
    failed_attempts: i16,
    status: String,
    expires_at_us: i64,
}

#[derive(Clone)]
struct RequestRecord {
    summary: EnrollmentRequestSummary,
    tenant_id: [u8; UUID_LEN],
    device_ed25519_pub: [u8; ED25519_PUBKEY_LEN],
    device_mldsa65_pub: Vec<u8>,
    actor_ed25519_pub: [u8; ED25519_PUBKEY_LEN],
    issued_cert_id: Option<[u8; UUID_LEN]>,
    cert_cbor: Option<Vec<u8>>,
    owner_sig_ed25519: Option<[u8; ED25519_SIG_LEN]>,
    reject_code: Option<String>,
}

#[derive(Clone, Default)]
struct InMemStore(Arc<Mutex<InMemState>>);

impl GenesisStore for InMemStore {
    fn lookup_idempotency(
        &self,
        registration_id: &[u8; UUID_LEN],
    ) -> Result<Option<GenesisIdempotencyRow>, ServerError> {
        let g = self
            .0
            .lock()
            .map_err(|_| ServerError::InternalServerError)?;
        Ok(g.idempotency.get(registration_id).cloned())
    }

    fn commit_direct(
        &self,
        p: &DirectGenesisCommitParams,
    ) -> Result<DirectGenesisCommitOutcome, ServerError> {
        let mut g = self
            .0
            .lock()
            .map_err(|_| ServerError::InternalServerError)?;
        if let Some(ex) = g.idempotency.get(&p.registration_id) {
            if ex.request_digest == p.request_digest && ex.mode == GENESIS_MODE_DIRECT {
                let tid = ex.tenant_id.ok_or(ServerError::InvalidDatabaseValue)?;
                return Ok(DirectGenesisCommitOutcome {
                    replayed: true,
                    tenant_id: tid,
                    response_cbor: ex.response_cbor.clone(),
                });
            }
            return Err(ServerError::Genesis(
                atago_server::genesis_error::GenesisError::GenesisIdempotencyConflict,
            ));
        }
        g.owner_pubs.insert(p.tenant_id, p.owner_ed25519_pub);
        g.idempotency.insert(
            p.registration_id,
            GenesisIdempotencyRow {
                mode: GENESIS_MODE_DIRECT.to_owned(),
                request_digest: p.request_digest,
                tenant_id: Some(p.tenant_id),
                claim_id: None,
                response_cbor: p.response_cbor.clone(),
                expires_at_us: p.challenge_expires_us,
            },
        );
        Ok(DirectGenesisCommitOutcome {
            replayed: false,
            tenant_id: p.tenant_id,
            response_cbor: p.response_cbor.clone(),
        })
    }

    fn create_pending(
        &self,
        p: &PendingGenesisCreateParams,
    ) -> Result<PendingGenesisCreateOutcome, ServerError> {
        let mut g = self
            .0
            .lock()
            .map_err(|_| ServerError::InternalServerError)?;
        if let Some(ex) = g.idempotency.get(&p.registration_id) {
            if ex.request_digest == p.request_digest && ex.mode == GENESIS_MODE_PENDING {
                return Ok(PendingGenesisCreateOutcome {
                    replayed: true,
                    claim_id: ex.claim_id.ok_or(ServerError::InvalidDatabaseValue)?,
                    tenant_id: ex.tenant_id.ok_or(ServerError::InvalidDatabaseValue)?,
                    expires_at_us: ex.expires_at_us,
                    response_cbor: ex.response_cbor.clone(),
                    issued_code: None,
                });
            }
            return Err(ServerError::Genesis(
                atago_server::genesis_error::GenesisError::GenesisIdempotencyConflict,
            ));
        }
        let (lookup, secret) = generate_human_code()?;
        let secret_hash = compute_claim_secret_hash(&lookup, &secret);
        let redacted = atago_server::genesis_wire::encode_pending_genesis_reply(
            &atago_server::genesis_wire::PendingGenesisReply {
                claim_id: p.claim_id,
                tenant_id: p.reserved_tenant_id,
                claim_code: None,
                qr_payload: None,
                expires_at_us: p.expires_at_us,
                code_already_issued: true,
                notice: Some(REPLAY_PENDING_NOTICE.to_owned()),
            },
        )
        .map_err(ServerError::Genesis)?;
        g.claims.insert(
            p.claim_id,
            ClaimRecord {
                claim_id: p.claim_id,
                claim_secret_hash: secret_hash,
                reserved_tenant_id: p.reserved_tenant_id,
                store_name: p.store_name.clone(),
                industry_preset_id: p.industry_preset_id.clone(),
                failed_attempts: 0,
                status: "PENDING".to_owned(),
                expires_at_us: p.expires_at_us,
            },
        );
        g.claim_by_lookup.insert(lookup.clone(), p.claim_id);
        g.idempotency.insert(
            p.registration_id,
            GenesisIdempotencyRow {
                mode: GENESIS_MODE_PENDING.to_owned(),
                request_digest: p.request_digest,
                tenant_id: Some(p.reserved_tenant_id),
                claim_id: Some(p.claim_id),
                response_cbor: redacted.clone(),
                expires_at_us: p.expires_at_us,
            },
        );
        Ok(PendingGenesisCreateOutcome {
            replayed: false,
            claim_id: p.claim_id,
            tenant_id: p.reserved_tenant_id,
            expires_at_us: p.expires_at_us,
            response_cbor: redacted,
            issued_code: Some((lookup, secret)),
        })
    }

    fn lookup_claim(
        &self,
        lookup_code: &str,
        _ip_bucket_hash: &[u8; HASH32_LEN],
    ) -> Result<Option<GenesisClaimLookupRow>, ServerError> {
        let g = self
            .0
            .lock()
            .map_err(|_| ServerError::InternalServerError)?;
        let Some(cid) = g.claim_by_lookup.get(lookup_code) else {
            return Ok(None);
        };
        let Some(rec) = g.claims.get(cid) else {
            return Ok(None);
        };
        if rec.status != "PENDING" {
            return Ok(None);
        }
        Ok(Some(GenesisClaimLookupRow {
            claim_id: rec.claim_id,
            claim_secret_hash: rec.claim_secret_hash,
            reserved_tenant_id: rec.reserved_tenant_id,
            store_name: rec.store_name.clone(),
            industry_preset_id: rec.industry_preset_id.clone(),
            failed_attempts: rec.failed_attempts,
            expires_at_us: rec.expires_at_us,
        }))
    }

    fn record_claim_failure(
        &self,
        claim_id: &[u8; UUID_LEN],
    ) -> Result<Option<CodeFailureOutcome>, ServerError> {
        let mut g = self
            .0
            .lock()
            .map_err(|_| ServerError::InternalServerError)?;
        let Some(rec) = g.claims.get_mut(claim_id) else {
            return Ok(None);
        };
        if rec.status != "PENDING" {
            return Ok(None);
        }
        rec.failed_attempts = rec
            .failed_attempts
            .saturating_add(1)
            .min(CLAIM_CODE_MAX_ATTEMPTS);
        if rec.failed_attempts >= CLAIM_CODE_MAX_ATTEMPTS {
            rec.status = "EXPIRED".to_owned();
        }
        Ok(Some(CodeFailureOutcome {
            failed_attempts: rec.failed_attempts,
            status: rec.status.clone(),
        }))
    }

    fn commit_claim(&self, p: &ClaimCommitParams) -> Result<ClaimCommitOutcome, ServerError> {
        let mut g = self
            .0
            .lock()
            .map_err(|_| ServerError::InternalServerError)?;
        let rec = g.claims.get_mut(&p.claim_id).ok_or(ServerError::Genesis(
            atago_server::genesis_error::GenesisError::ClaimCodeInvalidOrExpired,
        ))?;
        rec.status = "CLAIMED".to_owned();
        let tid = rec.reserved_tenant_id;
        let store_name = rec.store_name.clone();
        let preset = rec.industry_preset_id.clone();
        g.owner_pubs.insert(tid, p.owner_ed25519_pub);
        Ok(ClaimCommitOutcome {
            tenant_id: tid,
            store_name,
            industry_preset_id: preset,
        })
    }
}

impl EnrollmentStore for InMemStore {
    fn lookup_join_code(
        &self,
        lookup_code: &str,
        _ip_bucket_hash: &[u8; HASH32_LEN],
    ) -> Result<Option<JoinCodeLookupRow>, ServerError> {
        let g = self
            .0
            .lock()
            .map_err(|_| ServerError::InternalServerError)?;
        let Some(id) = g.join_by_lookup.get(lookup_code) else {
            return Ok(None);
        };
        let Some(jc) = g.join_codes.get(id) else {
            return Ok(None);
        };
        if jc.status != "PENDING" {
            return Ok(None);
        }
        let owner_pub = g
            .owner_pubs
            .get(&jc.tenant_id)
            .copied()
            .ok_or(ServerError::OwnerKeyUnavailable)?;
        Ok(Some(JoinCodeLookupRow {
            join_code_id: jc.join_code_id,
            tenant_id: jc.tenant_id,
            join_secret_hash: jc.join_secret_hash,
            failed_attempts: jc.failed_attempts,
            expires_at_us: jc.expires_at_us,
            owner_ed25519_pub: owner_pub,
        }))
    }

    fn record_join_code_failure(
        &self,
        join_code_id: &[u8; UUID_LEN],
    ) -> Result<Option<CodeFailureOutcome>, ServerError> {
        let mut g = self
            .0
            .lock()
            .map_err(|_| ServerError::InternalServerError)?;
        let Some(jc) = g.join_codes.get_mut(join_code_id) else {
            return Ok(None);
        };
        if jc.status != "PENDING" {
            return Ok(None);
        }
        jc.failed_attempts = jc
            .failed_attempts
            .saturating_add(1)
            .min(JOIN_CODE_MAX_ATTEMPTS);
        let lookup = jc.lookup_code.clone();
        if jc.failed_attempts >= JOIN_CODE_MAX_ATTEMPTS {
            jc.status = "EXPIRED".to_owned();
            let out = CodeFailureOutcome {
                failed_attempts: jc.failed_attempts,
                status: jc.status.clone(),
            };
            g.join_by_lookup.remove(&lookup);
            return Ok(Some(out));
        }
        Ok(Some(CodeFailureOutcome {
            failed_attempts: jc.failed_attempts,
            status: jc.status.clone(),
        }))
    }

    fn commit_initial_claim(
        &self,
        p: &InitialClaimCommitParams,
    ) -> Result<InitialClaimCommitOutcome, ServerError> {
        let mut g = self
            .0
            .lock()
            .map_err(|_| ServerError::InternalServerError)?;
        let jc = g
            .join_codes
            .get_mut(&p.join_code_id)
            .ok_or(ServerError::ResourceNotFound)?;
        jc.status = "CONSUMED".to_owned();
        let tid = jc.tenant_id;
        let lookup = jc.lookup_code.clone();
        g.join_by_lookup.remove(&lookup);
        let now_us = now_us();
        let expires_at_us = now_us.saturating_add(ENROLLMENT_REQUEST_TTL_SECS * MICROS_PER_SEC);
        g.requests.insert(
            p.request_id,
            RequestRecord {
                summary: EnrollmentRequestSummary {
                    request_id: p.request_id,
                    kind: "INITIAL".to_owned(),
                    device_id: p.device_id,
                    actor_id: p.actor_id,
                    display_name: p.display_name.clone(),
                    role_name: ROLE_CASHIER.to_owned(),
                    status: "PENDING_OWNER_APPROVAL".to_owned(),
                    expires_at_us,
                    created_at_us: now_us,
                },
                tenant_id: tid,
                device_ed25519_pub: p.device_ed25519_pub,
                device_mldsa65_pub: p.device_mldsa65_pub.clone(),
                actor_ed25519_pub: p.actor_ed25519_pub,
                issued_cert_id: None,
                cert_cbor: None,
                owner_sig_ed25519: None,
                reject_code: None,
            },
        );
        Ok(InitialClaimCommitOutcome {
            request_id: p.request_id,
            tenant_id: tid,
            status: "PENDING_OWNER_APPROVAL".to_owned(),
            expires_at_us,
        })
    }

    fn lookup_request_status(
        &self,
        request_id: &[u8; UUID_LEN],
        _ip_bucket_hash: &[u8; HASH32_LEN],
    ) -> Result<Option<RequestStatusLookupRow>, ServerError> {
        let g = self
            .0
            .lock()
            .map_err(|_| ServerError::InternalServerError)?;
        let Some(rec) = g.requests.get(request_id) else {
            return Ok(None);
        };
        Ok(Some(RequestStatusLookupRow {
            tenant_id: rec.tenant_id,
            device_ed25519_pub: rec.device_ed25519_pub,
            status: rec.summary.status.clone(),
            issued_cert_id: rec.issued_cert_id,
            reject_code: rec.reject_code.clone(),
            cert_cbor: rec.cert_cbor.clone(),
            owner_sig_ed25519: rec.owner_sig_ed25519,
            expires_at_us: rec.summary.expires_at_us,
        }))
    }

    fn load_renew_keys(
        &self,
        tenant_id: &[u8; UUID_LEN],
        device_id: &[u8; UUID_LEN],
        actor_id: &[u8; UUID_LEN],
        _ip_bucket_hash: &[u8; HASH32_LEN],
    ) -> Result<Option<RenewKeysRow>, ServerError> {
        let g = self
            .0
            .lock()
            .map_err(|_| ServerError::InternalServerError)?;
        Ok(g.device_keys
            .get(&(*tenant_id, *device_id, *actor_id))
            .cloned())
    }

    fn create_renew_request(
        &self,
        p: &RenewRequestCreateParams,
    ) -> Result<RenewRequestCreateOutcome, ServerError> {
        let mut g = self
            .0
            .lock()
            .map_err(|_| ServerError::InternalServerError)?;
        let now_us = now_us();
        let expires_at_us = now_us.saturating_add(ENROLLMENT_REQUEST_TTL_SECS * MICROS_PER_SEC);
        g.requests.insert(
            p.request_id,
            RequestRecord {
                summary: EnrollmentRequestSummary {
                    request_id: p.request_id,
                    kind: "RENEWAL".to_owned(),
                    device_id: p.device_id,
                    actor_id: p.actor_id,
                    display_name: p.display_name.clone(),
                    role_name: p.role_name.clone(),
                    status: "PENDING_OWNER_APPROVAL".to_owned(),
                    expires_at_us,
                    created_at_us: now_us,
                },
                tenant_id: p.tenant_id,
                device_ed25519_pub: p.device_ed25519_pub,
                device_mldsa65_pub: p.device_mldsa65_pub.clone(),
                actor_ed25519_pub: p.actor_ed25519_pub,
                issued_cert_id: None,
                cert_cbor: None,
                owner_sig_ed25519: None,
                reject_code: None,
            },
        );
        Ok(RenewRequestCreateOutcome {
            request_id: p.request_id,
            status: "PENDING_OWNER_APPROVAL".to_owned(),
            expires_at_us,
        })
    }

    fn create_join_code(
        &self,
        session: &LaneBSession,
        join_code_id: &[u8; UUID_LEN],
        lookup_code: &str,
        join_secret_hash: &[u8; HASH32_LEN],
    ) -> Result<CreateJoinCodeOutcome, ServerError> {
        let mut g = self
            .0
            .lock()
            .map_err(|_| ServerError::InternalServerError)?;
        if g.join_by_lookup.contains_key(lookup_code) {
            return Err(ServerError::Conflict);
        }
        let expires_at_us = now_us().saturating_add(JOIN_CODE_TTL_SECS * MICROS_PER_SEC);
        g.join_codes.insert(
            *join_code_id,
            JoinCodeRecord {
                join_code_id: *join_code_id,
                tenant_id: session.tenant_id,
                lookup_code: lookup_code.to_owned(),
                join_secret_hash: *join_secret_hash,
                failed_attempts: 0,
                status: "PENDING".to_owned(),
                expires_at_us,
            },
        );
        g.join_by_lookup
            .insert(lookup_code.to_owned(), *join_code_id);
        Ok(CreateJoinCodeOutcome {
            join_code_id: *join_code_id,
            lookup_code: lookup_code.to_owned(),
            expires_at_us,
        })
    }

    fn revoke_join_code(
        &self,
        _session: &LaneBSession,
        join_code_id: &[u8; UUID_LEN],
    ) -> Result<RevokeJoinCodeOutcome, ServerError> {
        let mut g = self
            .0
            .lock()
            .map_err(|_| ServerError::InternalServerError)?;
        let jc = g
            .join_codes
            .get_mut(join_code_id)
            .ok_or(ServerError::ResourceNotFound)?;
        jc.status = "REVOKED".to_owned();
        let lookup = jc.lookup_code.clone();
        g.join_by_lookup.remove(&lookup);
        Ok(RevokeJoinCodeOutcome {
            join_code_id: *join_code_id,
            status: "REVOKED".to_owned(),
        })
    }

    fn list_requests(
        &self,
        session: &LaneBSession,
    ) -> Result<Vec<EnrollmentRequestSummary>, ServerError> {
        let g = self
            .0
            .lock()
            .map_err(|_| ServerError::InternalServerError)?;
        Ok(g.requests
            .values()
            .filter(|r| r.tenant_id == session.tenant_id)
            .map(|r| r.summary.clone())
            .collect())
    }

    fn approve_request(
        &self,
        _session: &LaneBSession,
        p: &ApproveRequestParams,
    ) -> Result<ApproveRequestOutcome, ServerError> {
        let mut g = self
            .0
            .lock()
            .map_err(|_| ServerError::InternalServerError)?;
        let rec = g
            .requests
            .get_mut(&p.request_id)
            .ok_or(ServerError::ResourceNotFound)?;
        rec.summary.status = "APPROVED".to_owned();
        rec.issued_cert_id = Some(p.cert_id);
        rec.cert_cbor = Some(p.cert_cbor.clone());
        rec.owner_sig_ed25519 = Some(p.owner_sig_ed25519);
        let tid = rec.tenant_id;
        let did = rec.summary.device_id;
        let aid = rec.summary.actor_id;
        let dk = RenewKeysRow {
            device_ed25519_pub: rec.device_ed25519_pub,
            device_mldsa65_pub: rec.device_mldsa65_pub.clone(),
            actor_ed25519_pub: rec.actor_ed25519_pub,
            role_name: p.role_name.clone(),
        };
        g.device_keys.insert((tid, did, aid), dk);
        Ok(ApproveRequestOutcome {
            request_id: p.request_id,
            status: "APPROVED".to_owned(),
            issued_cert_id: p.cert_id,
        })
    }

    fn reject_request(
        &self,
        _session: &LaneBSession,
        request_id: &[u8; UUID_LEN],
        reject_code: &str,
    ) -> Result<RejectRequestOutcome, ServerError> {
        let mut g = self
            .0
            .lock()
            .map_err(|_| ServerError::InternalServerError)?;
        let rec = g
            .requests
            .get_mut(request_id)
            .ok_or(ServerError::ResourceNotFound)?;
        rec.summary.status = "REJECTED".to_owned();
        rec.reject_code = Some(reject_code.to_owned());
        Ok(RejectRequestOutcome {
            request_id: *request_id,
            status: "REJECTED".to_owned(),
            reject_code: reject_code.to_owned(),
        })
    }
}

fn now_us() -> i64 {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    i64::try_from(dur.as_micros()).unwrap_or(0)
}

fn hex_uuid(b: &[u8; UUID_LEN]) -> String {
    let mut s = String::with_capacity(32);
    for byte in b {
        s.push_str(&format!("{byte:02x}"));
    }
    s
}

fn build_app(tls_enabled: bool, store: InMemStore, trusted: TrustedProxies) -> Router {
    let pow_keys = Arc::new(Mutex::new(PowMacKeyRing::from_keys(
        [0x42u8; POW_MAC_KEY_LEN],
        None,
        now_us() / MICROS_PER_SEC,
    )));
    let gate = Arc::new(PowOnlyRegistrationGate::new(
        Arc::clone(&pow_keys),
        POW_TARGET_BITS_MIN,
    ));
    let state = ServerAppState::new(Arc::new(NoopApiConnector))
        .with_tls_enabled(tls_enabled)
        .with_pow_keys(pow_keys)
        .with_genesis_gate(gate)
        .with_trusted_proxies(Arc::new(trusted))
        .with_min_pow_target_bits(POW_TARGET_BITS_MIN)
        .with_genesis_store(Arc::new(store.clone()))
        .with_enrollment_store(Arc::new(store));
    build_jalur_a_router(state)
}

fn build_owner_app(
    store: InMemStore,
    tenant_id: [u8; UUID_LEN],
    owner_pub: [u8; ED25519_PUBKEY_LEN],
) -> Router {
    let mut map = BTreeMap::new();
    map.insert(tenant_id, owner_pub);
    let pow_keys = Arc::new(Mutex::new(PowMacKeyRing::from_keys(
        [0x42u8; POW_MAC_KEY_LEN],
        None,
        now_us() / MICROS_PER_SEC,
    )));
    let gate = Arc::new(PowOnlyRegistrationGate::new(
        Arc::clone(&pow_keys),
        POW_TARGET_BITS_MIN,
    ));
    let state = ServerAppState::new(Arc::new(NoopApiConnector))
        .with_tls_enabled(true)
        .with_pow_keys(pow_keys)
        .with_genesis_gate(gate)
        .with_min_pow_target_bits(POW_TARGET_BITS_MIN)
        .with_owner_keys(Arc::new(MapOwnerPubs(map)))
        .with_genesis_store(Arc::new(store.clone()))
        .with_enrollment_store(Arc::new(store));
    build_jalur_a_router(state)
}

async fn send_cbor(
    app: &Router,
    uri: &str,
    body: Vec<u8>,
    peer_ip: IpAddr,
    session_hdrs: Option<(&[u8; UUID_LEN], &[u8; UUID_LEN], &[u8; UUID_LEN])>,
) -> Result<(StatusCode, Vec<u8>), Box<dyn std::error::Error>> {
    let mut builder = Request::builder()
        .method("POST")
        .uri(uri)
        .header(CONTENT_TYPE, MEDIA_TYPE_CBOR)
        .extension(PeerSocketAddr(SocketAddr::new(peer_ip, 44444)));
    if let Some((sid, tid, did)) = session_hdrs {
        builder = builder
            .header(AUTHORIZATION, format!("Bearer {}", hex_uuid(sid)))
            .header(HEADER_TENANT_ID, hex_uuid(tid))
            .header(HEADER_DEVICE_ID, hex_uuid(did));
    }
    let req = builder.body(Body::from(body))?;
    let resp = app.clone().oneshot(req).await?;
    let status = resp.status();
    let bytes = resp.into_body().collect().await?.to_bytes().to_vec();
    Ok((status, bytes))
}

fn solve_pow(
    ch_id: &[u8; UUID_LEN],
    nonce: &[u8; POW_NONCE_LEN],
    bits: u8,
    reserved_tid: &[u8; UUID_LEN],
) -> u64 {
    for sol in 0u64..10_000_000u64 {
        let h = compute_pow_hash(ch_id, nonce, bits, reserved_tid, sol);
        if leading_zero_bits(&h) >= u32::from(bits) {
            return sol;
        }
    }
    0
}

fn sign_cert(
    owner_sk: &SigningKey,
    tenant_id: &[u8; UUID_LEN],
    actor_id: &[u8; UUID_LEN],
    actions: &[&str],
) -> Result<(Vec<u8>, [u8; ED25519_SIG_LEN]), Box<dyn std::error::Error>> {
    let now = u64::try_from(now_us())?;
    let one_day = u64::try_from(SECS_PER_DAY * MICROS_PER_SEC)?;
    let cert_cbor = encode(&CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(CAP_CERT_SCHEMA_VERSION)),
        (KEY_TENANT_ID, CborValue::Bytes(tenant_id)),
        (KEY_ACTOR_ID, CborValue::Bytes(actor_id)),
        (KEY_ACTIONS, CborValue::TextList(actions.to_vec())),
        (KEY_NOT_BEFORE, CborValue::Uint(now.saturating_sub(one_day))),
        (
            KEY_NOT_AFTER,
            CborValue::Uint(now.saturating_add(one_day * 10)),
        ),
    ]))?;
    let mut msg = Vec::with_capacity(CAP_CERT_SIGNATURE_PREFIX.len() + cert_cbor.len());
    msg.extend_from_slice(CAP_CERT_SIGNATURE_PREFIX);
    msg.extend_from_slice(&cert_cbor);
    Ok((cert_cbor, owner_sk.sign(&msg).to_bytes()))
}

fn get_map_entry<'a>(root: &'a CborValue<'a>, key: &str) -> Option<&'a CborValue<'a>> {
    match root {
        CborValue::Map(items) => items.iter().find(|(k, _)| *k == key).map(|(_, v)| v),
        _ => None,
    }
}

fn fixed_from_cbor<const N: usize>(
    root: &CborValue<'_>,
    key: &str,
) -> Result<[u8; N], Box<dyn std::error::Error>> {
    match get_map_entry(root, key) {
        Some(CborValue::Bytes(b)) => Ok(<[u8; N]>::try_from(*b)?),
        _ => Err(format!("missing bytes key {key}").into()),
    }
}

fn err_code_from_cbor(bytes: &[u8]) -> Result<String, Box<dyn std::error::Error>> {
    let val = decode_deterministic(bytes)?;
    match get_map_entry(&val, "error_code") {
        Some(CborValue::Text(s)) => Ok((*s).to_owned()),
        _ => Err("missing error_code".into()),
    }
}

fn make_mldsa(seed: u8) -> Result<MldsaKeyPair, Box<dyn std::error::Error>> {
    let sk = Zeroizing::new([seed; 32]);
    let signer =
        SoftwareMldsa65DeviceSigner::new(DeviceId::from_bytes([seed; UUID_LEN]), sk.clone())?;
    Ok((sk, signer.public_key_bytes().to_vec()))
}

struct FixedEntropy(u8);

impl EntropyPort for FixedEntropy {
    fn fill(&mut self, dest: &mut [u8]) -> Result<(), atago_core::error::DomainError> {
        dest.fill(self.0);
        Ok(())
    }
}

fn sign_pop_ed(sk: &SigningKey, domain: &[u8], parts: &[&[u8]]) -> [u8; ED25519_SIG_LEN] {
    let mut msg = Vec::from(domain);
    for p in parts {
        msg.extend_from_slice(p);
    }
    sk.sign(&msg).to_bytes()
}

#[tokio::test]
async fn rejects_plaintext_oversized_and_bad_headers() -> TestResult {
    let peer = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
    let empty_req = encode(&CborValue::Map(vec![(
        "schema",
        CborValue::Uint(WIRE_SCHEMA_V1),
    )]))?;

    let plain_app = build_app(false, InMemStore::default(), TrustedProxies::empty());
    let (status, body) = send_cbor(
        &plain_app,
        ROUTE_GENESIS_CHALLENGE,
        empty_req.clone(),
        peer,
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(err_code_from_cbor(&body)?, "TLS_REQUIRED_FOR_LANE_B");

    let tls_app = build_app(true, InMemStore::default(), TrustedProxies::empty());
    let (big_status, _) = send_cbor(
        &tls_app,
        ROUTE_GENESIS_CHALLENGE,
        vec![0u8; GENESIS_MAX_BODY_BYTES + 1],
        peer,
        None,
    )
    .await?;
    assert_eq!(big_status, StatusCode::PAYLOAD_TOO_LARGE);

    let bad_ct = Request::builder()
        .method("POST")
        .uri(ROUTE_GENESIS_CHALLENGE)
        .header(CONTENT_TYPE, "application/json")
        .extension(PeerSocketAddr(SocketAddr::new(peer, 44444)))
        .body(Body::from(empty_req.clone()))?;
    let resp_ct = tls_app.clone().oneshot(bad_ct).await?;
    assert_eq!(resp_ct.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

    let bad_ce = Request::builder()
        .method("POST")
        .uri(ROUTE_GENESIS_CHALLENGE)
        .header(CONTENT_TYPE, MEDIA_TYPE_CBOR)
        .header(CONTENT_ENCODING, "zstd")
        .extension(PeerSocketAddr(SocketAddr::new(peer, 44444)))
        .body(Body::from(empty_req))?;
    let resp_ce = tls_app.oneshot(bad_ce).await?;
    assert_eq!(resp_ce.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    Ok(())
}

#[tokio::test]
async fn trusted_proxies_xff_resolution() -> TestResult {
    let proxies = TrustedProxies::parse_csv("10.0.0.0/8")?;
    let app = build_app(true, InMemStore::default(), proxies);
    let empty_req = encode(&CborValue::Map(vec![(
        "schema",
        CborValue::Uint(WIRE_SCHEMA_V1),
    )]))?;

    let untrusted_peer = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5));
    let req_untrusted = Request::builder()
        .method("POST")
        .uri(ROUTE_GENESIS_CHALLENGE)
        .header(CONTENT_TYPE, MEDIA_TYPE_CBOR)
        .header("x-forwarded-for", "198.51.100.7, 10.0.0.2")
        .extension(PeerSocketAddr(SocketAddr::new(untrusted_peer, 1234)))
        .body(Body::from(empty_req.clone()))?;
    let resp_untrusted = app.clone().oneshot(req_untrusted).await?;
    assert_eq!(resp_untrusted.status(), StatusCode::OK);
    let ch_u_bytes = resp_untrusted.into_body().collect().await?.to_bytes();
    let ch_u = decode_deterministic(&ch_u_bytes)?;
    let ring = PowMacKeyRing::from_keys([0x42u8; POW_MAC_KEY_LEN], None, now_us() / MICROS_PER_SEC);
    let proof_u = atago_server::genesis_gate::PowProof {
        challenge_id: fixed_from_cbor::<UUID_LEN>(&ch_u, "challenge_id")?,
        nonce: fixed_from_cbor::<POW_NONCE_LEN>(&ch_u, "nonce")?,
        target_bits: POW_TARGET_BITS_MIN,
        reserved_tenant_id: fixed_from_cbor::<UUID_LEN>(&ch_u, "reserved_tenant_id")?,
        expires_at_us: match get_map_entry(&ch_u, "expires_at_us") {
            Some(CborValue::Uint(v)) => i64::try_from(*v)?,
            _ => return Err("missing exp".into()),
        },
        challenge_token: fixed_from_cbor::<HASH32_LEN>(&ch_u, "challenge_token")?,
        solution_nonce: 0,
    };
    assert!(ring.verify_token(&proof_u, &hash_ip_bucket(untrusted_peer)));

    let trusted_peer = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    let req_trusted = Request::builder()
        .method("POST")
        .uri(ROUTE_GENESIS_CHALLENGE)
        .header(CONTENT_TYPE, MEDIA_TYPE_CBOR)
        .header("x-forwarded-for", "198.51.100.7, 10.0.0.2")
        .extension(PeerSocketAddr(SocketAddr::new(trusted_peer, 1234)))
        .body(Body::from(empty_req.clone()))?;
    let resp_trusted = app.clone().oneshot(req_trusted).await?;
    assert_eq!(resp_trusted.status(), StatusCode::OK);
    let ch_t_bytes = resp_trusted.into_body().collect().await?.to_bytes();
    let ch_t = decode_deterministic(&ch_t_bytes)?;
    let proof_t = atago_server::genesis_gate::PowProof {
        challenge_id: fixed_from_cbor::<UUID_LEN>(&ch_t, "challenge_id")?,
        nonce: fixed_from_cbor::<POW_NONCE_LEN>(&ch_t, "nonce")?,
        target_bits: POW_TARGET_BITS_MIN,
        reserved_tenant_id: fixed_from_cbor::<UUID_LEN>(&ch_t, "reserved_tenant_id")?,
        expires_at_us: match get_map_entry(&ch_t, "expires_at_us") {
            Some(CborValue::Uint(v)) => i64::try_from(*v)?,
            _ => return Err("missing exp".into()),
        },
        challenge_token: fixed_from_cbor::<HASH32_LEN>(&ch_t, "challenge_token")?,
        solution_nonce: 0,
    };
    assert!(ring.verify_token(
        &proof_t,
        &hash_ip_bucket(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)))
    ));

    let req_no_peer = Request::builder()
        .method("POST")
        .uri(ROUTE_GENESIS_CHALLENGE)
        .header(CONTENT_TYPE, MEDIA_TYPE_CBOR)
        .body(Body::from(empty_req))?;
    let resp_no_peer = app.oneshot(req_no_peer).await?;
    assert_eq!(resp_no_peer.status(), StatusCode::INTERNAL_SERVER_ERROR);
    Ok(())
}

#[tokio::test]
async fn claim_and_join_code_attempt_exhaustion_returns_429() -> TestResult {
    let peer = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 20));
    let store = InMemStore::default();
    let app = build_app(true, store.clone(), TrustedProxies::empty());

    let (lookup, _secret) = generate_human_code()?;
    let claim_id = [0xC1u8; UUID_LEN];
    let tenant_id = [0xA1u8; UUID_LEN];
    {
        let mut g = store.0.lock().map_err(|_| "lock")?;
        g.claims.insert(
            claim_id,
            ClaimRecord {
                claim_id,
                claim_secret_hash: compute_claim_secret_hash(&lookup, "22222222"),
                reserved_tenant_id: tenant_id,
                store_name: "Warung".to_owned(),
                industry_preset_id: PRESET_ID_SEMBAKO_GROSIR.to_owned(),
                failed_attempts: 0,
                status: "PENDING".to_owned(),
                expires_at_us: now_us() + 60_000_000,
            },
        );
        g.claim_by_lookup.insert(lookup.clone(), claim_id);
    }
    let bad_claim = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        (
            "claim_code",
            CborValue::Text(&format!("{lookup}-9999-9999")),
        ),
    ]))?;
    for attempt in 1..=5 {
        let (st, body) = send_cbor(
            &app,
            ROUTE_GENESIS_CLAIM_PREPARE,
            bad_claim.clone(),
            peer,
            None,
        )
        .await?;
        if attempt < 5 {
            assert_eq!(st, StatusCode::BAD_REQUEST);
            assert_eq!(err_code_from_cbor(&body)?, "CLAIM_CODE_INVALID_OR_EXPIRED");
        } else {
            assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);
            assert_eq!(err_code_from_cbor(&body)?, "CLAIM_CODE_ATTEMPTS_EXCEEDED");
        }
    }

    let (jlookup, _jsec) = generate_human_code()?;
    let jid = [0xD1u8; UUID_LEN];
    {
        let mut g = store.0.lock().map_err(|_| "lock")?;
        g.owner_pubs.insert(tenant_id, [0x11u8; ED25519_PUBKEY_LEN]);
        g.join_codes.insert(
            jid,
            JoinCodeRecord {
                join_code_id: jid,
                tenant_id,
                lookup_code: jlookup.clone(),
                join_secret_hash: compute_join_secret_hash(&jlookup, "22222222"),
                failed_attempts: 0,
                status: "PENDING".to_owned(),
                expires_at_us: now_us() + 60_000_000,
            },
        );
        g.join_by_lookup.insert(jlookup.clone(), jid);
    }
    let (_, mldsa_pub) = make_mldsa(0x55)?;
    let bad_join = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        (
            "join_code",
            CborValue::Text(&format!("{jlookup}-9999-9999")),
        ),
        ("request_id", CborValue::Bytes(&[0x01; 16])),
        ("device_id", CborValue::Bytes(&[0x02; 16])),
        ("device_ed25519_pub", CborValue::Bytes(&[0x03; 32])),
        ("device_mldsa65_pub", CborValue::Bytes(&mldsa_pub)),
        ("actor_id", CborValue::Bytes(&[0x04; 16])),
        ("actor_ed25519_pub", CborValue::Bytes(&[0x05; 32])),
        ("display_name", CborValue::Text("Kasir 2")),
        ("sig_device_pop", CborValue::Bytes(&[0x06; 64])),
        (
            "sig_device_mldsa65_pop",
            CborValue::Bytes(&vec![0x07; 3309]),
        ),
        ("sig_actor_pop", CborValue::Bytes(&[0x08; 64])),
    ]))?;
    for attempt in 1..=5 {
        let (st, body) =
            send_cbor(&app, ROUTE_ENROLLMENT_CLAIM, bad_join.clone(), peer, None).await?;
        if attempt < 5 {
            assert_eq!(st, StatusCode::BAD_REQUEST);
            assert_eq!(err_code_from_cbor(&body)?, "JOIN_CODE_INVALID_OR_EXPIRED");
        } else {
            assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);
            assert_eq!(err_code_from_cbor(&body)?, "JOIN_CODE_ATTEMPTS_EXCEEDED");
        }
    }
    Ok(())
}

#[tokio::test]
async fn full_13_route_round_trip_with_real_crypto() -> TestResult {
    let peer = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 30));
    let store = InMemStore::default();
    let app = build_app(true, store.clone(), TrustedProxies::empty());

    let ch_req = encode(&CborValue::Map(vec![(
        "schema",
        CborValue::Uint(WIRE_SCHEMA_V1),
    )]))?;
    let (st, ch_bytes) =
        send_cbor(&app, ROUTE_GENESIS_CHALLENGE, ch_req.clone(), peer, None).await?;
    assert_eq!(st, StatusCode::OK);
    let ch = decode_deterministic(&ch_bytes)?;
    let ch_id = fixed_from_cbor::<UUID_LEN>(&ch, "challenge_id")?;
    let nonce = fixed_from_cbor::<POW_NONCE_LEN>(&ch, "nonce")?;
    let tid = fixed_from_cbor::<UUID_LEN>(&ch, "reserved_tenant_id")?;
    let tok = fixed_from_cbor::<HASH32_LEN>(&ch, "challenge_token")?;
    let exp = match get_map_entry(&ch, "expires_at_us") {
        Some(CborValue::Uint(v)) => *v,
        _ => return Err("missing expires_at_us".into()),
    };
    let sol = solve_pow(&ch_id, &nonce, POW_TARGET_BITS_MIN, &tid);

    let owner_sk = SigningKey::from_bytes(&[0x11u8; 32]);
    let owner_pub = owner_sk.verifying_key().to_bytes();
    let dev_sk = SigningKey::from_bytes(&[0x22u8; 32]);
    let dev_pub = dev_sk.verifying_key().to_bytes();
    let (dev_pq_seed, dev_pq_pub) = make_mldsa(0x33)?;
    let owner_actor_id = [0xA0u8; UUID_LEN];
    let dev_id = [0xD0u8; UUID_LEN];
    let (cert_cbor, owner_sig) = sign_cert(&owner_sk, &tid, &owner_actor_id, &[ACTION_APPROVE])?;
    let cert_hash = blake3_32(&cert_cbor);
    let sig_owner_pop = sign_pop_ed(
        &owner_sk,
        DOMAIN_GENESIS_OWNER_POP,
        &[&tid, &owner_actor_id, &dev_id, &cert_hash],
    );
    let sig_dev_pop = sign_pop_ed(
        &dev_sk,
        DOMAIN_GENESIS_DEVICE_POP,
        &[&tid, &dev_id, &owner_pub, &cert_hash],
    );
    let mut pq_msg = Vec::from(DOMAIN_GENESIS_DEVICE_MLDSA_POP);
    pq_msg.extend_from_slice(&tid);
    pq_msg.extend_from_slice(&dev_id);
    pq_msg.extend_from_slice(&dev_pub);
    pq_msg.extend_from_slice(&cert_hash);
    let sig_pq = sign_mldsa65_with_seed_hedged(&dev_pq_seed, &pq_msg, &mut FixedEntropy(0x01))?;

    let direct_req = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("registration_id", CborValue::Bytes(&[0x91; 16])),
        ("challenge_id", CborValue::Bytes(&ch_id)),
        ("nonce", CborValue::Bytes(&nonce)),
        (
            "target_bits",
            CborValue::Uint(u64::from(POW_TARGET_BITS_MIN)),
        ),
        ("reserved_tenant_id", CborValue::Bytes(&tid)),
        ("expires_at_us", CborValue::Uint(exp)),
        ("challenge_token", CborValue::Bytes(&tok)),
        ("solution_nonce", CborValue::Uint(sol)),
        ("store_name", CborValue::Text("Warung Jaya")),
        (
            "industry_preset_id",
            CborValue::Text(PRESET_ID_SEMBAKO_GROSIR),
        ),
        ("whatsapp_e164", CborValue::Text("+6281234567890")),
        ("owner_key_id", CborValue::Bytes(&[0x01; 16])),
        ("owner_ed25519_pub", CborValue::Bytes(&owner_pub)),
        ("owner_actor_id", CborValue::Bytes(&owner_actor_id)),
        ("device_id", CborValue::Bytes(&dev_id)),
        ("device_ed25519_pub", CborValue::Bytes(&dev_pub)),
        ("device_mldsa65_pub", CborValue::Bytes(&dev_pq_pub)),
        ("cert_id", CborValue::Bytes(&[0x02; 16])),
        ("cert_cbor", CborValue::Bytes(&cert_cbor)),
        ("owner_sig_ed25519", CborValue::Bytes(&owner_sig)),
        ("sig_owner_pop", CborValue::Bytes(&sig_owner_pop)),
        ("sig_device_pop", CborValue::Bytes(&sig_dev_pop)),
        ("sig_device_mldsa65_pop", CborValue::Bytes(&sig_pq)),
    ]))?;
    let (st1, _) = send_cbor(&app, ROUTE_GENESIS_DIRECT, direct_req.clone(), peer, None).await?;
    assert_eq!(st1, StatusCode::OK);
    let (st2, rep_bytes) = send_cbor(&app, ROUTE_GENESIS_DIRECT, direct_req, peer, None).await?;
    assert_eq!(st2, StatusCode::OK);
    let rep = decode_deterministic(&rep_bytes)?;
    assert_eq!(get_map_entry(&rep, "replayed"), Some(&CborValue::Uint(1)));

    let conflict_req = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("registration_id", CborValue::Bytes(&[0x91; 16])),
        ("challenge_id", CborValue::Bytes(&ch_id)),
        ("nonce", CborValue::Bytes(&nonce)),
        (
            "target_bits",
            CborValue::Uint(u64::from(POW_TARGET_BITS_MIN)),
        ),
        ("reserved_tenant_id", CborValue::Bytes(&tid)),
        ("expires_at_us", CborValue::Uint(exp)),
        ("challenge_token", CborValue::Bytes(&tok)),
        ("solution_nonce", CborValue::Uint(sol)),
        ("store_name", CborValue::Text("Warung Beda")),
        (
            "industry_preset_id",
            CborValue::Text(PRESET_ID_SEMBAKO_GROSIR),
        ),
        ("whatsapp_e164", CborValue::Text("+6281234567890")),
        ("owner_key_id", CborValue::Bytes(&[0x01; 16])),
        ("owner_ed25519_pub", CborValue::Bytes(&owner_pub)),
        ("owner_actor_id", CborValue::Bytes(&owner_actor_id)),
        ("device_id", CborValue::Bytes(&dev_id)),
        ("device_ed25519_pub", CborValue::Bytes(&dev_pub)),
        ("device_mldsa65_pub", CborValue::Bytes(&dev_pq_pub)),
        ("cert_id", CborValue::Bytes(&[0x02; 16])),
        ("cert_cbor", CborValue::Bytes(&cert_cbor)),
        ("owner_sig_ed25519", CborValue::Bytes(&owner_sig)),
        ("sig_owner_pop", CborValue::Bytes(&sig_owner_pop)),
        ("sig_device_pop", CborValue::Bytes(&sig_dev_pop)),
        ("sig_device_mldsa65_pop", CborValue::Bytes(&sig_pq)),
    ]))?;
    let (st_conf, conf_body) =
        send_cbor(&app, ROUTE_GENESIS_DIRECT, conflict_req, peer, None).await?;
    assert_eq!(st_conf, StatusCode::CONFLICT);
    assert_eq!(
        err_code_from_cbor(&conf_body)?,
        "GENESIS_IDEMPOTENCY_CONFLICT"
    );

    // Pending -> replay redacted -> claim/prepare (0 PII) -> claim/commit
    let (_, ch2_b) = send_cbor(&app, ROUTE_GENESIS_CHALLENGE, ch_req, peer, None).await?;
    let ch2 = decode_deterministic(&ch2_b)?;
    let ch2_id = fixed_from_cbor::<UUID_LEN>(&ch2, "challenge_id")?;
    let n2 = fixed_from_cbor::<POW_NONCE_LEN>(&ch2, "nonce")?;
    let tid2 = fixed_from_cbor::<UUID_LEN>(&ch2, "reserved_tenant_id")?;
    let tok2 = fixed_from_cbor::<HASH32_LEN>(&ch2, "challenge_token")?;
    let exp2 = match get_map_entry(&ch2, "expires_at_us") {
        Some(CborValue::Uint(v)) => *v,
        _ => return Err("missing exp2".into()),
    };
    let sol2 = solve_pow(&ch2_id, &n2, POW_TARGET_BITS_MIN, &tid2);
    let pending_req = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("registration_id", CborValue::Bytes(&[0x92; 16])),
        ("challenge_id", CborValue::Bytes(&ch2_id)),
        ("nonce", CborValue::Bytes(&n2)),
        (
            "target_bits",
            CborValue::Uint(u64::from(POW_TARGET_BITS_MIN)),
        ),
        ("reserved_tenant_id", CborValue::Bytes(&tid2)),
        ("expires_at_us", CborValue::Uint(exp2)),
        ("challenge_token", CborValue::Bytes(&tok2)),
        ("solution_nonce", CborValue::Uint(sol2)),
        ("store_name", CborValue::Text("Warung Pending")),
        (
            "industry_preset_id",
            CborValue::Text(PRESET_ID_SEMBAKO_GROSIR),
        ),
        ("whatsapp_e164", CborValue::Text("+6281234567891")),
    ]))?;
    let (stp1, p1_bytes) =
        send_cbor(&app, ROUTE_GENESIS_PENDING, pending_req.clone(), peer, None).await?;
    assert_eq!(stp1, StatusCode::OK);
    let p1 = decode_deterministic(&p1_bytes)?;
    let claim_code = match get_map_entry(&p1, "claim_code") {
        Some(CborValue::Text(s)) => (*s).to_owned(),
        _ => return Err("missing claim_code".into()),
    };
    let (stp2, p2_bytes) = send_cbor(&app, ROUTE_GENESIS_PENDING, pending_req, peer, None).await?;
    assert_eq!(stp2, StatusCode::OK);
    let p2 = decode_deterministic(&p2_bytes)?;
    assert!(get_map_entry(&p2, "claim_code").is_none());
    assert_eq!(
        get_map_entry(&p2, "code_already_issued"),
        Some(&CborValue::Uint(1))
    );

    let prep_req = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("claim_code", CborValue::Text(&claim_code)),
    ]))?;
    let (st_pr, pr_bytes) =
        send_cbor(&app, ROUTE_GENESIS_CLAIM_PREPARE, prep_req, peer, None).await?;
    assert_eq!(st_pr, StatusCode::OK);
    let pr = decode_deterministic(&pr_bytes)?;
    assert!(get_map_entry(&pr, "whatsapp_e164").is_none());
    assert!(get_map_entry(&pr, "email").is_none());

    let (cert2, osig2) = sign_cert(&owner_sk, &tid2, &owner_actor_id, &[ACTION_APPROVE])?;
    let chash2 = blake3_32(&cert2);
    let opop2 = sign_pop_ed(
        &owner_sk,
        DOMAIN_GENESIS_OWNER_POP,
        &[&tid2, &owner_actor_id, &dev_id, &chash2],
    );
    let dpop2 = sign_pop_ed(
        &dev_sk,
        DOMAIN_GENESIS_DEVICE_POP,
        &[&tid2, &dev_id, &owner_pub, &chash2],
    );
    let mut pq_msg2 = Vec::from(DOMAIN_GENESIS_DEVICE_MLDSA_POP);
    pq_msg2.extend_from_slice(&tid2);
    pq_msg2.extend_from_slice(&dev_id);
    pq_msg2.extend_from_slice(&dev_pub);
    pq_msg2.extend_from_slice(&chash2);
    let spq2 = sign_mldsa65_with_seed_hedged(&dev_pq_seed, &pq_msg2, &mut FixedEntropy(0x02))?;
    let commit_req = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("claim_code", CborValue::Text(&claim_code)),
        ("owner_key_id", CborValue::Bytes(&[0x03; 16])),
        ("owner_ed25519_pub", CborValue::Bytes(&owner_pub)),
        ("owner_actor_id", CborValue::Bytes(&owner_actor_id)),
        ("device_id", CborValue::Bytes(&dev_id)),
        ("device_ed25519_pub", CborValue::Bytes(&dev_pub)),
        ("device_mldsa65_pub", CborValue::Bytes(&dev_pq_pub)),
        ("cert_id", CborValue::Bytes(&[0x04; 16])),
        ("cert_cbor", CborValue::Bytes(&cert2)),
        ("owner_sig_ed25519", CborValue::Bytes(&osig2)),
        ("sig_owner_pop", CborValue::Bytes(&opop2)),
        ("sig_device_pop", CborValue::Bytes(&dpop2)),
        ("sig_device_mldsa65_pop", CborValue::Bytes(&spq2)),
    ]))?;
    let (st_cc, _) = send_cbor(&app, ROUTE_GENESIS_CLAIM_COMMIT, commit_req, peer, None).await?;
    assert_eq!(st_cc, StatusCode::OK);

    // Owner Jalur B join code create/revoke + enrollment claim + status + list + approve + renew + reject
    let owner_app = build_owner_app(store, tid, owner_pub);
    let owner_sess = ([0x50u8; UUID_LEN], tid, dev_id);
    let empty = encode(&CborValue::Map(vec![(
        "schema",
        CborValue::Uint(WIRE_SCHEMA_V1),
    )]))?;

    let (st_jc, jc_bytes) = send_cbor(
        &owner_app,
        ROUTE_LANE_B_ENROLLMENT_JOIN_CODE_CREATE,
        empty.clone(),
        peer,
        Some((&owner_sess.0, &owner_sess.1, &owner_sess.2)),
    )
    .await?;
    assert_eq!(st_jc, StatusCode::OK);
    let jc = decode_deterministic(&jc_bytes)?;
    let join_code = match get_map_entry(&jc, "join_code") {
        Some(CborValue::Text(s)) => (*s).to_owned(),
        _ => return Err("missing join_code".into()),
    };
    let (st_jc_rev_src, jc_rev_b) = send_cbor(
        &owner_app,
        ROUTE_LANE_B_ENROLLMENT_JOIN_CODE_CREATE,
        empty.clone(),
        peer,
        Some((&owner_sess.0, &owner_sess.1, &owner_sess.2)),
    )
    .await?;
    assert_eq!(st_jc_rev_src, StatusCode::OK);
    let jcid_rev = fixed_from_cbor::<UUID_LEN>(&decode_deterministic(&jc_rev_b)?, "join_code_id")?;
    let rev_req = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("join_code_id", CborValue::Bytes(&jcid_rev)),
    ]))?;
    let (st_rev, _) = send_cbor(
        &owner_app,
        ROUTE_LANE_B_ENROLLMENT_JOIN_CODE_REVOKE,
        rev_req,
        peer,
        Some((&owner_sess.0, &owner_sess.1, &owner_sess.2)),
    )
    .await?;
    assert_eq!(st_rev, StatusCode::OK);

    let (jlook, jsec) = atago_server::genesis_gate::normalize_human_code(&join_code)?;
    let jhash = compute_join_secret_hash(&jlook, &jsec);
    let k_dev_sk = SigningKey::from_bytes(&[0x44u8; 32]);
    let k_dev_pub = k_dev_sk.verifying_key().to_bytes();
    let k_act_sk = SigningKey::from_bytes(&[0x55u8; 32]);
    let k_act_pub = k_act_sk.verifying_key().to_bytes();
    let (k_pq_seed, k_pq_pub) = make_mldsa(0x66)?;
    let req_id = [0xE1u8; UUID_LEN];
    let k_dev_id = [0xD2u8; UUID_LEN];
    let k_act_id = [0xA2u8; UUID_LEN];
    let ctx = compute_enroll_mldsa_ctx(&jhash, &k_act_id, &k_act_pub);
    let k_dpop = sign_pop_ed(
        &k_dev_sk,
        DOMAIN_GENESIS_DEVICE_POP,
        &[&tid, &k_dev_id, &owner_pub, &ctx],
    );
    let mut k_pq_msg = Vec::from(DOMAIN_GENESIS_DEVICE_MLDSA_POP);
    k_pq_msg.extend_from_slice(&tid);
    k_pq_msg.extend_from_slice(&k_dev_id);
    k_pq_msg.extend_from_slice(&k_dev_pub);
    k_pq_msg.extend_from_slice(&ctx);
    let k_spq = sign_mldsa65_with_seed_hedged(&k_pq_seed, &k_pq_msg, &mut FixedEntropy(0x03))?;
    let k_apop = sign_pop_ed(
        &k_act_sk,
        DOMAIN_ENROLL_ACTOR_POP,
        &[&jhash, &k_dev_id, &k_act_id],
    );

    let claim_req = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("join_code", CborValue::Text(&join_code)),
        ("request_id", CborValue::Bytes(&req_id)),
        ("device_id", CborValue::Bytes(&k_dev_id)),
        ("device_ed25519_pub", CborValue::Bytes(&k_dev_pub)),
        ("device_mldsa65_pub", CborValue::Bytes(&k_pq_pub)),
        ("actor_id", CborValue::Bytes(&k_act_id)),
        ("actor_ed25519_pub", CborValue::Bytes(&k_act_pub)),
        ("display_name", CborValue::Text("Kasir 2")),
        ("sig_device_pop", CborValue::Bytes(&k_dpop)),
        ("sig_device_mldsa65_pop", CborValue::Bytes(&k_spq)),
        ("sig_actor_pop", CborValue::Bytes(&k_apop)),
    ]))?;
    let (st_ec, _) = send_cbor(&owner_app, ROUTE_ENROLLMENT_CLAIM, claim_req, peer, None).await?;
    assert_eq!(st_ec, StatusCode::OK);

    let ts = now_us();
    let ts_be = ts.to_be_bytes();
    let stat_sig = sign_pop_ed(&k_dev_sk, DOMAIN_ENROLL_STATUS, &[&req_id, &ts_be]);
    let stat_req = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("request_id", CborValue::Bytes(&req_id)),
        ("ts_micros", CborValue::Uint(u64::try_from(ts)?)),
        ("sig_status_pop", CborValue::Bytes(&stat_sig)),
    ]))?;
    let (st_cs1, cs1_b) = send_cbor(
        &owner_app,
        ROUTE_ENROLLMENT_CLAIM_STATUS,
        stat_req.clone(),
        peer,
        None,
    )
    .await?;
    assert_eq!(st_cs1, StatusCode::OK);
    assert_eq!(
        get_map_entry(&decode_deterministic(&cs1_b)?, "status"),
        Some(&CborValue::Text("PENDING_OWNER_APPROVAL"))
    );

    let (st_list, _) = send_cbor(
        &owner_app,
        ROUTE_LANE_B_ENROLLMENT_REQUESTS_LIST,
        empty,
        peer,
        Some((&owner_sess.0, &owner_sess.1, &owner_sess.2)),
    )
    .await?;
    assert_eq!(st_list, StatusCode::OK);

    let (k_cert, k_osig) = sign_cert(&owner_sk, &tid, &k_act_id, &["sell"])?;
    let app_req = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("request_id", CborValue::Bytes(&req_id)),
        ("cert_id", CborValue::Bytes(&[0xC5; 16])),
        ("cert_cbor", CborValue::Bytes(&k_cert)),
        ("owner_sig_ed25519", CborValue::Bytes(&k_osig)),
        ("role_name", CborValue::Text(ROLE_CASHIER)),
    ]))?;
    let (st_app, _) = send_cbor(
        &owner_app,
        ROUTE_LANE_B_ENROLLMENT_REQUESTS_APPROVE,
        app_req,
        peer,
        Some((&owner_sess.0, &owner_sess.1, &owner_sess.2)),
    )
    .await?;
    assert_eq!(st_app, StatusCode::OK);

    let (st_cs2, cs2_b) = send_cbor(
        &owner_app,
        ROUTE_ENROLLMENT_CLAIM_STATUS,
        stat_req,
        peer,
        None,
    )
    .await?;
    assert_eq!(st_cs2, StatusCode::OK);
    assert_eq!(
        get_map_entry(&decode_deterministic(&cs2_b)?, "status"),
        Some(&CborValue::Text("APPROVED"))
    );

    let renew_id = [0xE2u8; UUID_LEN];
    let ts2 = now_us();
    let ts2_be = ts2.to_be_bytes();
    let mut rmsg = Vec::from(DOMAIN_ENROLL_RENEW_REQUEST);
    rmsg.extend_from_slice(&tid);
    rmsg.extend_from_slice(&k_dev_id);
    rmsg.extend_from_slice(&k_act_id);
    rmsg.extend_from_slice(&renew_id);
    rmsg.extend_from_slice(&ts2_be);
    let r_dev_sig = k_dev_sk.sign(&rmsg).to_bytes();
    let r_pq_sig = sign_mldsa65_with_seed_hedged(&k_pq_seed, &rmsg, &mut FixedEntropy(0x04))?;
    let r_act_sig = k_act_sk.sign(&rmsg).to_bytes();
    let renew_req = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("request_id", CborValue::Bytes(&renew_id)),
        ("tenant_id", CborValue::Bytes(&tid)),
        ("device_id", CborValue::Bytes(&k_dev_id)),
        ("actor_id", CborValue::Bytes(&k_act_id)),
        ("display_name", CborValue::Text("Kasir 2")),
        ("ts_micros", CborValue::Uint(u64::try_from(ts2)?)),
        ("sig_device_ed25519", CborValue::Bytes(&r_dev_sig)),
        ("sig_device_mldsa65", CborValue::Bytes(&r_pq_sig)),
        ("sig_actor_ed25519", CborValue::Bytes(&r_act_sig)),
    ]))?;
    let (st_rn, _) = send_cbor(
        &owner_app,
        ROUTE_ENROLLMENT_RENEW_REQUEST,
        renew_req,
        peer,
        None,
    )
    .await?;
    assert_eq!(st_rn, StatusCode::OK);

    let rej_req = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("request_id", CborValue::Bytes(&renew_id)),
        ("reject_code", CborValue::Text("OWNER_DECLINED")),
    ]))?;
    let (st_rj, _) = send_cbor(
        &owner_app,
        ROUTE_LANE_B_ENROLLMENT_REQUESTS_REJECT,
        rej_req,
        peer,
        Some((&owner_sess.0, &owner_sess.1, &owner_sess.2)),
    )
    .await?;
    assert_eq!(st_rj, StatusCode::OK);
    Ok(())
}

struct TestPgAuthConnector {
    config: postgres::Config,
}

impl TestPgAuthConnector {
    fn from_url(url: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let config: postgres::Config = url.parse()?;
        Ok(Self { config })
    }

    fn connect(&self) -> Result<postgres::Client, ServerError> {
        let mut client = self
            .config
            .connect(postgres::NoTls)
            .map_err(|_| ServerError::DatabaseUnavailable)?;
        client
            .batch_execute("SET ROLE atago_auth_user")
            .map_err(|_| ServerError::DatabasePermissionDenied)?;
        Ok(client)
    }
}

impl AuthDbConnector for TestPgAuthConnector {
    fn run_in_lane_b_session_dyn(
        &self,
        session: &LaneBSession,
        op: &mut (dyn FnMut(&mut VerifiedLaneBTx<'_>) -> Result<(), ServerError> + Send),
    ) -> Result<(), ServerError> {
        let mut client = self.connect()?;
        let mut tx = begin_lane_b_tx(&mut client, session)?;
        op(&mut tx)?;
        tx.commit()?;
        Ok(())
    }

    fn run_lane_b_auth_tx_dyn(
        &self,
        op: &mut (dyn FnMut(&mut postgres::Transaction<'_>) -> Result<(), ServerError> + Send),
    ) -> Result<(), ServerError> {
        let mut client = self.connect()?;
        let mut tx = client
            .transaction()
            .map_err(|_| ServerError::DatabaseUnavailable)?;
        op(&mut tx)?;
        tx.commit().map_err(|_| ServerError::DatabaseUnavailable)?;
        Ok(())
    }
}

fn fresh_test_uuid() -> Result<[u8; UUID_LEN], Box<dyn std::error::Error>> {
    let ms = u64::try_from(now_us().max(0))? / 1000;
    Ok(atago_server::genesis_crypto::generate_uuid_v7(ms)?)
}

fn replace_code_secret_with_wrong(code: &str) -> Result<String, Box<dyn std::error::Error>> {
    let (lookup, secret) = atago_server::genesis_gate::normalize_human_code(code)?;
    let wrong = if secret == "22222222" {
        "33333333"
    } else {
        "22222222"
    };
    Ok(atago_server::genesis_gate::format_display_code(
        &lookup, wrong,
    )?)
}

async fn pg18_issue_and_solve_pow(
    app: &Router,
    peer: IpAddr,
) -> Result<
    (
        [u8; UUID_LEN],
        [u8; POW_NONCE_LEN],
        [u8; UUID_LEN],
        u64,
        [u8; HASH32_LEN],
        u64,
    ),
    Box<dyn std::error::Error>,
> {
    let ch_req = encode(&CborValue::Map(vec![(
        "schema",
        CborValue::Uint(WIRE_SCHEMA_V1),
    )]))?;
    let (st, ch_bytes) = send_cbor(app, ROUTE_GENESIS_CHALLENGE, ch_req, peer, None).await?;
    assert_eq!(st, StatusCode::OK);
    let ch = decode_deterministic(&ch_bytes)?;
    let ch_id = fixed_from_cbor::<UUID_LEN>(&ch, "challenge_id")?;
    let nonce = fixed_from_cbor::<POW_NONCE_LEN>(&ch, "nonce")?;
    let tid = fixed_from_cbor::<UUID_LEN>(&ch, "reserved_tenant_id")?;
    let tok = fixed_from_cbor::<HASH32_LEN>(&ch, "challenge_token")?;
    let exp = match get_map_entry(&ch, "expires_at_us") {
        Some(CborValue::Uint(v)) => *v,
        _ => return Err("missing expires_at_us".into()),
    };
    let sol = solve_pow(&ch_id, &nonce, POW_TARGET_BITS_MIN, &tid);
    Ok((ch_id, nonce, tid, exp, tok, sol))
}

async fn pg18_login_owner_session(
    app: &Router,
    peer: IpAddr,
    tenant_id: &[u8; UUID_LEN],
    device_id: &[u8; UUID_LEN],
    actor_id: &[u8; UUID_LEN],
    dev_sk: &SigningKey,
    owner_sk: &SigningKey,
) -> Result<[u8; UUID_LEN], Box<dyn std::error::Error>> {
    let ch_req = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("tenant_id", CborValue::Bytes(tenant_id)),
        ("device_id", CborValue::Bytes(device_id)),
        ("actor_id", CborValue::Bytes(actor_id)),
    ]))?;
    let (st_ch, ch_bytes) =
        send_cbor(app, ROUTE_LANE_B_SESSION_CHALLENGE, ch_req, peer, None).await?;
    assert_eq!(st_ch, StatusCode::OK);
    let ch = decode_deterministic(&ch_bytes)?;
    let ch_id = fixed_from_cbor::<UUID_LEN>(&ch, "challenge_id")?;
    let challenge = fixed_from_cbor::<LANE_B_CHALLENGE_LEN>(&ch, "challenge")?;
    let preimage = build_lane_b_login_preimage(tenant_id, device_id, actor_id, &ch_id, &challenge);
    let sig_dev = dev_sk.sign(&preimage).to_bytes();
    let sig_act = owner_sk.sign(&preimage).to_bytes();
    let login_req = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("tenant_id", CborValue::Bytes(tenant_id)),
        ("device_id", CborValue::Bytes(device_id)),
        ("actor_id", CborValue::Bytes(actor_id)),
        ("challenge_id", CborValue::Bytes(&ch_id)),
        ("sig_device_ed25519", CborValue::Bytes(&sig_dev)),
        ("sig_actor_ed25519", CborValue::Bytes(&sig_act)),
    ]))?;
    let (st_lg, lg_bytes) =
        send_cbor(app, ROUTE_LANE_B_SESSION_LOGIN, login_req, peer, None).await?;
    assert_eq!(st_lg, StatusCode::OK);
    let lg = decode_deterministic(&lg_bytes)?;
    fixed_from_cbor::<UUID_LEN>(&lg, "session_id")
}

#[tokio::test]
#[ignore = "requires live PostgreSQL 18 via ATAGO_TEST_DATABASE_URL"]
async fn pg18_genesis_http_e2e_smoke() -> TestResult {
    let url = std::env::var("ATAGO_TEST_DATABASE_URL")?;
    let auth: Arc<dyn AuthDbConnector> = Arc::new(TestPgAuthConnector::from_url(&url)?);
    let pow_keys = Arc::new(Mutex::new(PowMacKeyRing::generate(
        now_us() / MICROS_PER_SEC,
    )?));
    let gate = Arc::new(PowOnlyRegistrationGate::new(
        Arc::clone(&pow_keys),
        POW_TARGET_BITS_MIN,
    ));
    let state = ServerAppState::new(Arc::new(NoopApiConnector))
        .with_tls_enabled(true)
        .with_auth_connector(Arc::clone(&auth))
        .with_pow_keys(pow_keys)
        .with_genesis_gate(gate)
        .with_min_pow_target_bits(POW_TARGET_BITS_MIN)
        .with_genesis_store(Arc::new(PgGenesisStore::new(Arc::clone(&auth))))
        .with_enrollment_store(Arc::new(PgEnrollmentStore::new(auth)));
    let app = build_jalur_a_router(state);
    let peer = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42));

    // 1. Direct genesis: new + idempotent replay + 409 conflict
    let (ch_id, nonce, tid, exp, tok, sol) = pg18_issue_and_solve_pow(&app, peer).await?;
    let reg_direct = fresh_test_uuid()?;
    let owner_sk = SigningKey::from_bytes(&[0x71u8; 32]);
    let owner_pub = owner_sk.verifying_key().to_bytes();
    let dev_sk = SigningKey::from_bytes(&[0x72u8; 32]);
    let dev_pub = dev_sk.verifying_key().to_bytes();
    let (dev_pq_seed, dev_pq_pub) = make_mldsa(0x73)?;
    let owner_key_id = fresh_test_uuid()?;
    let owner_actor_id = fresh_test_uuid()?;
    let dev_id = fresh_test_uuid()?;
    let cert_id = fresh_test_uuid()?;
    let (cert_cbor, owner_sig) = sign_cert(&owner_sk, &tid, &owner_actor_id, &[ACTION_APPROVE])?;
    let cert_hash = blake3_32(&cert_cbor);
    let sig_owner_pop = sign_pop_ed(
        &owner_sk,
        DOMAIN_GENESIS_OWNER_POP,
        &[&tid, &owner_actor_id, &dev_id, &cert_hash],
    );
    let sig_dev_pop = sign_pop_ed(
        &dev_sk,
        DOMAIN_GENESIS_DEVICE_POP,
        &[&tid, &dev_id, &owner_pub, &cert_hash],
    );
    let mut pq_msg = Vec::from(DOMAIN_GENESIS_DEVICE_MLDSA_POP);
    pq_msg.extend_from_slice(&tid);
    pq_msg.extend_from_slice(&dev_id);
    pq_msg.extend_from_slice(&dev_pub);
    pq_msg.extend_from_slice(&cert_hash);
    let sig_pq = sign_mldsa65_with_seed_hedged(&dev_pq_seed, &pq_msg, &mut FixedEntropy(0x11))?;

    let direct_req = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("registration_id", CborValue::Bytes(&reg_direct)),
        ("challenge_id", CborValue::Bytes(&ch_id)),
        ("nonce", CborValue::Bytes(&nonce)),
        (
            "target_bits",
            CborValue::Uint(u64::from(POW_TARGET_BITS_MIN)),
        ),
        ("reserved_tenant_id", CborValue::Bytes(&tid)),
        ("expires_at_us", CborValue::Uint(exp)),
        ("challenge_token", CborValue::Bytes(&tok)),
        ("solution_nonce", CborValue::Uint(sol)),
        ("store_name", CborValue::Text("Warung PG18 Direct")),
        (
            "industry_preset_id",
            CborValue::Text(PRESET_ID_SEMBAKO_GROSIR),
        ),
        ("whatsapp_e164", CborValue::Text("+6281234560001")),
        ("owner_key_id", CborValue::Bytes(&owner_key_id)),
        ("owner_ed25519_pub", CborValue::Bytes(&owner_pub)),
        ("owner_actor_id", CborValue::Bytes(&owner_actor_id)),
        ("device_id", CborValue::Bytes(&dev_id)),
        ("device_ed25519_pub", CborValue::Bytes(&dev_pub)),
        ("device_mldsa65_pub", CborValue::Bytes(&dev_pq_pub)),
        ("cert_id", CborValue::Bytes(&cert_id)),
        ("cert_cbor", CborValue::Bytes(&cert_cbor)),
        ("owner_sig_ed25519", CborValue::Bytes(&owner_sig)),
        ("sig_owner_pop", CborValue::Bytes(&sig_owner_pop)),
        ("sig_device_pop", CborValue::Bytes(&sig_dev_pop)),
        ("sig_device_mldsa65_pop", CborValue::Bytes(&sig_pq)),
    ]))?;
    let (st_d1, _) = send_cbor(&app, ROUTE_GENESIS_DIRECT, direct_req.clone(), peer, None).await?;
    assert_eq!(st_d1, StatusCode::OK);
    let (st_d2, d2_bytes) = send_cbor(&app, ROUTE_GENESIS_DIRECT, direct_req, peer, None).await?;
    assert_eq!(st_d2, StatusCode::OK);
    assert_eq!(
        get_map_entry(&decode_deterministic(&d2_bytes)?, "replayed"),
        Some(&CborValue::Uint(1))
    );

    let conflict_req = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("registration_id", CborValue::Bytes(&reg_direct)),
        ("challenge_id", CborValue::Bytes(&ch_id)),
        ("nonce", CborValue::Bytes(&nonce)),
        (
            "target_bits",
            CborValue::Uint(u64::from(POW_TARGET_BITS_MIN)),
        ),
        ("reserved_tenant_id", CborValue::Bytes(&tid)),
        ("expires_at_us", CborValue::Uint(exp)),
        ("challenge_token", CborValue::Bytes(&tok)),
        ("solution_nonce", CborValue::Uint(sol)),
        ("store_name", CborValue::Text("Warung PG18 Konflik")),
        (
            "industry_preset_id",
            CborValue::Text(PRESET_ID_SEMBAKO_GROSIR),
        ),
        ("whatsapp_e164", CborValue::Text("+6281234560001")),
        ("owner_key_id", CborValue::Bytes(&owner_key_id)),
        ("owner_ed25519_pub", CborValue::Bytes(&owner_pub)),
        ("owner_actor_id", CborValue::Bytes(&owner_actor_id)),
        ("device_id", CborValue::Bytes(&dev_id)),
        ("device_ed25519_pub", CborValue::Bytes(&dev_pub)),
        ("device_mldsa65_pub", CborValue::Bytes(&dev_pq_pub)),
        ("cert_id", CborValue::Bytes(&cert_id)),
        ("cert_cbor", CborValue::Bytes(&cert_cbor)),
        ("owner_sig_ed25519", CborValue::Bytes(&owner_sig)),
        ("sig_owner_pop", CborValue::Bytes(&sig_owner_pop)),
        ("sig_device_pop", CborValue::Bytes(&sig_dev_pop)),
        ("sig_device_mldsa65_pop", CborValue::Bytes(&sig_pq)),
    ]))?;
    let (st_cf, cf_b) = send_cbor(&app, ROUTE_GENESIS_DIRECT, conflict_req, peer, None).await?;
    assert_eq!(st_cf, StatusCode::CONFLICT);
    assert_eq!(err_code_from_cbor(&cf_b)?, "GENESIS_IDEMPOTENCY_CONFLICT");

    // 2. Pending genesis: new + redacted replay + prepare (wrong 1x + right, 0 PII) + commit
    let (ch2_id, n2, tid2, exp2, tok2, sol2) = pg18_issue_and_solve_pow(&app, peer).await?;
    let reg_pending = fresh_test_uuid()?;
    let pending_req = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("registration_id", CborValue::Bytes(&reg_pending)),
        ("challenge_id", CborValue::Bytes(&ch2_id)),
        ("nonce", CborValue::Bytes(&n2)),
        (
            "target_bits",
            CborValue::Uint(u64::from(POW_TARGET_BITS_MIN)),
        ),
        ("reserved_tenant_id", CborValue::Bytes(&tid2)),
        ("expires_at_us", CborValue::Uint(exp2)),
        ("challenge_token", CborValue::Bytes(&tok2)),
        ("solution_nonce", CborValue::Uint(sol2)),
        ("store_name", CborValue::Text("Warung PG18 Pending")),
        (
            "industry_preset_id",
            CborValue::Text(PRESET_ID_SEMBAKO_GROSIR),
        ),
        ("whatsapp_e164", CborValue::Text("+6281234560002")),
    ]))?;
    let (st_p1, p1_b) =
        send_cbor(&app, ROUTE_GENESIS_PENDING, pending_req.clone(), peer, None).await?;
    assert_eq!(st_p1, StatusCode::OK);
    let claim_code = match get_map_entry(&decode_deterministic(&p1_b)?, "claim_code") {
        Some(CborValue::Text(s)) => (*s).to_owned(),
        _ => return Err("missing claim_code".into()),
    };
    let (st_p2, p2_b) = send_cbor(&app, ROUTE_GENESIS_PENDING, pending_req, peer, None).await?;
    assert_eq!(st_p2, StatusCode::OK);
    let p2 = decode_deterministic(&p2_b)?;
    assert!(get_map_entry(&p2, "claim_code").is_none());
    assert_eq!(
        get_map_entry(&p2, "code_already_issued"),
        Some(&CborValue::Uint(1))
    );

    let wrong_claim = replace_code_secret_with_wrong(&claim_code)?;
    let prep_bad = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("claim_code", CborValue::Text(&wrong_claim)),
    ]))?;
    let (st_pb, pb_b) = send_cbor(&app, ROUTE_GENESIS_CLAIM_PREPARE, prep_bad, peer, None).await?;
    assert_eq!(st_pb, StatusCode::BAD_REQUEST);
    assert_eq!(err_code_from_cbor(&pb_b)?, "CLAIM_CODE_INVALID_OR_EXPIRED");

    let prep_ok = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("claim_code", CborValue::Text(&claim_code)),
    ]))?;
    let (st_po, po_b) = send_cbor(&app, ROUTE_GENESIS_CLAIM_PREPARE, prep_ok, peer, None).await?;
    assert_eq!(st_po, StatusCode::OK);
    let po = decode_deterministic(&po_b)?;
    assert!(get_map_entry(&po, "whatsapp_e164").is_none());
    assert!(get_map_entry(&po, "email").is_none());

    let p_owner_sk = SigningKey::from_bytes(&[0x81u8; 32]);
    let p_owner_pub = p_owner_sk.verifying_key().to_bytes();
    let p_dev_sk = SigningKey::from_bytes(&[0x82u8; 32]);
    let p_dev_pub = p_dev_sk.verifying_key().to_bytes();
    let (p_pq_seed, p_pq_pub) = make_mldsa(0x83)?;
    let p_owner_key_id = fresh_test_uuid()?;
    let p_owner_actor_id = fresh_test_uuid()?;
    let p_dev_id = fresh_test_uuid()?;
    let p_cert_id = fresh_test_uuid()?;
    let (p_cert, p_osig) = sign_cert(&p_owner_sk, &tid2, &p_owner_actor_id, &[ACTION_APPROVE])?;
    let p_chash = blake3_32(&p_cert);
    let p_opop = sign_pop_ed(
        &p_owner_sk,
        DOMAIN_GENESIS_OWNER_POP,
        &[&tid2, &p_owner_actor_id, &p_dev_id, &p_chash],
    );
    let p_dpop = sign_pop_ed(
        &p_dev_sk,
        DOMAIN_GENESIS_DEVICE_POP,
        &[&tid2, &p_dev_id, &p_owner_pub, &p_chash],
    );
    let mut p_pq_msg = Vec::from(DOMAIN_GENESIS_DEVICE_MLDSA_POP);
    p_pq_msg.extend_from_slice(&tid2);
    p_pq_msg.extend_from_slice(&p_dev_id);
    p_pq_msg.extend_from_slice(&p_dev_pub);
    p_pq_msg.extend_from_slice(&p_chash);
    let p_spq = sign_mldsa65_with_seed_hedged(&p_pq_seed, &p_pq_msg, &mut FixedEntropy(0x12))?;
    let commit_req = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("claim_code", CborValue::Text(&claim_code)),
        ("owner_key_id", CborValue::Bytes(&p_owner_key_id)),
        ("owner_ed25519_pub", CborValue::Bytes(&p_owner_pub)),
        ("owner_actor_id", CborValue::Bytes(&p_owner_actor_id)),
        ("device_id", CborValue::Bytes(&p_dev_id)),
        ("device_ed25519_pub", CborValue::Bytes(&p_dev_pub)),
        ("device_mldsa65_pub", CborValue::Bytes(&p_pq_pub)),
        ("cert_id", CborValue::Bytes(&p_cert_id)),
        ("cert_cbor", CborValue::Bytes(&p_cert)),
        ("owner_sig_ed25519", CborValue::Bytes(&p_osig)),
        ("sig_owner_pop", CborValue::Bytes(&p_opop)),
        ("sig_device_pop", CborValue::Bytes(&p_dpop)),
        ("sig_device_mldsa65_pop", CborValue::Bytes(&p_spq)),
    ]))?;
    let (st_cc, _) = send_cbor(&app, ROUTE_GENESIS_CLAIM_COMMIT, commit_req, peer, None).await?;
    assert_eq!(st_cc, StatusCode::OK);

    // 3. Real Jalur B OWNER login using the `direct` tenant/owner/device
    let session_id = pg18_login_owner_session(
        &app,
        peer,
        &tid,
        &dev_id,
        &owner_actor_id,
        &dev_sk,
        &owner_sk,
    )
    .await?;
    let owner_sess = (session_id, tid, dev_id);
    let empty = encode(&CborValue::Map(vec![(
        "schema",
        CborValue::Uint(WIRE_SCHEMA_V1),
    )]))?;

    // 4. Enrollment lifecycle against real PG18
    let (st_jc, jc_b) = send_cbor(
        &app,
        ROUTE_LANE_B_ENROLLMENT_JOIN_CODE_CREATE,
        empty.clone(),
        peer,
        Some((&owner_sess.0, &owner_sess.1, &owner_sess.2)),
    )
    .await?;
    assert_eq!(st_jc, StatusCode::OK);
    let join_code = match get_map_entry(&decode_deterministic(&jc_b)?, "join_code") {
        Some(CborValue::Text(s)) => (*s).to_owned(),
        _ => return Err("missing join_code".into()),
    };

    let k_dev_sk = SigningKey::from_bytes(&[0x91u8; 32]);
    let k_dev_pub = k_dev_sk.verifying_key().to_bytes();
    let k_act_sk = SigningKey::from_bytes(&[0x92u8; 32]);
    let k_act_pub = k_act_sk.verifying_key().to_bytes();
    let (k_pq_seed, k_pq_pub) = make_mldsa(0x93)?;
    let req_id = fresh_test_uuid()?;
    let k_dev_id = fresh_test_uuid()?;
    let k_act_id = fresh_test_uuid()?;

    let wrong_join = replace_code_secret_with_wrong(&join_code)?;
    let bad_claim = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("join_code", CborValue::Text(&wrong_join)),
        ("request_id", CborValue::Bytes(&req_id)),
        ("device_id", CborValue::Bytes(&k_dev_id)),
        ("device_ed25519_pub", CborValue::Bytes(&k_dev_pub)),
        ("device_mldsa65_pub", CborValue::Bytes(&k_pq_pub)),
        ("actor_id", CborValue::Bytes(&k_act_id)),
        ("actor_ed25519_pub", CborValue::Bytes(&k_act_pub)),
        ("display_name", CborValue::Text("Kasir PG18")),
        ("sig_device_pop", CborValue::Bytes(&[0x01; 64])),
        (
            "sig_device_mldsa65_pop",
            CborValue::Bytes(&vec![0x02; 3309]),
        ),
        ("sig_actor_pop", CborValue::Bytes(&[0x03; 64])),
    ]))?;
    let (st_jb, jb_b) = send_cbor(&app, ROUTE_ENROLLMENT_CLAIM, bad_claim, peer, None).await?;
    assert_eq!(st_jb, StatusCode::BAD_REQUEST);
    assert_eq!(err_code_from_cbor(&jb_b)?, "JOIN_CODE_INVALID_OR_EXPIRED");

    let (jlook, jsec) = atago_server::genesis_gate::normalize_human_code(&join_code)?;
    let jhash = compute_join_secret_hash(&jlook, &jsec);
    let ctx = compute_enroll_mldsa_ctx(&jhash, &k_act_id, &k_act_pub);
    let k_dpop = sign_pop_ed(
        &k_dev_sk,
        DOMAIN_GENESIS_DEVICE_POP,
        &[&tid, &k_dev_id, &owner_pub, &ctx],
    );
    let mut k_pq_msg = Vec::from(DOMAIN_GENESIS_DEVICE_MLDSA_POP);
    k_pq_msg.extend_from_slice(&tid);
    k_pq_msg.extend_from_slice(&k_dev_id);
    k_pq_msg.extend_from_slice(&k_dev_pub);
    k_pq_msg.extend_from_slice(&ctx);
    let k_spq = sign_mldsa65_with_seed_hedged(&k_pq_seed, &k_pq_msg, &mut FixedEntropy(0x13))?;
    let k_apop = sign_pop_ed(
        &k_act_sk,
        DOMAIN_ENROLL_ACTOR_POP,
        &[&jhash, &k_dev_id, &k_act_id],
    );
    let ok_claim = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("join_code", CborValue::Text(&join_code)),
        ("request_id", CborValue::Bytes(&req_id)),
        ("device_id", CborValue::Bytes(&k_dev_id)),
        ("device_ed25519_pub", CborValue::Bytes(&k_dev_pub)),
        ("device_mldsa65_pub", CborValue::Bytes(&k_pq_pub)),
        ("actor_id", CborValue::Bytes(&k_act_id)),
        ("actor_ed25519_pub", CborValue::Bytes(&k_act_pub)),
        ("display_name", CborValue::Text("Kasir PG18")),
        ("sig_device_pop", CborValue::Bytes(&k_dpop)),
        ("sig_device_mldsa65_pop", CborValue::Bytes(&k_spq)),
        ("sig_actor_pop", CborValue::Bytes(&k_apop)),
    ]))?;
    let (st_ec, _) = send_cbor(&app, ROUTE_ENROLLMENT_CLAIM, ok_claim, peer, None).await?;
    assert_eq!(st_ec, StatusCode::OK);

    let ts = now_us();
    let ts_be = ts.to_be_bytes();
    let stat_sig = sign_pop_ed(&k_dev_sk, DOMAIN_ENROLL_STATUS, &[&req_id, &ts_be]);
    let stat_req = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("request_id", CborValue::Bytes(&req_id)),
        ("ts_micros", CborValue::Uint(u64::try_from(ts)?)),
        ("sig_status_pop", CborValue::Bytes(&stat_sig)),
    ]))?;
    let (st_cs1, cs1_b) = send_cbor(
        &app,
        ROUTE_ENROLLMENT_CLAIM_STATUS,
        stat_req.clone(),
        peer,
        None,
    )
    .await?;
    assert_eq!(st_cs1, StatusCode::OK);
    assert_eq!(
        get_map_entry(&decode_deterministic(&cs1_b)?, "status"),
        Some(&CborValue::Text("PENDING_OWNER_APPROVAL"))
    );

    let (st_ls, _) = send_cbor(
        &app,
        ROUTE_LANE_B_ENROLLMENT_REQUESTS_LIST,
        empty,
        peer,
        Some((&owner_sess.0, &owner_sess.1, &owner_sess.2)),
    )
    .await?;
    assert_eq!(st_ls, StatusCode::OK);

    let (k_cert, k_osig) = sign_cert(&owner_sk, &tid, &k_act_id, &["sell"])?;
    let k_cert_id = fresh_test_uuid()?;
    let app_req = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("request_id", CborValue::Bytes(&req_id)),
        ("cert_id", CborValue::Bytes(&k_cert_id)),
        ("cert_cbor", CborValue::Bytes(&k_cert)),
        ("owner_sig_ed25519", CborValue::Bytes(&k_osig)),
        ("role_name", CborValue::Text(ROLE_CASHIER)),
    ]))?;
    let (st_ap, _) = send_cbor(
        &app,
        ROUTE_LANE_B_ENROLLMENT_REQUESTS_APPROVE,
        app_req,
        peer,
        Some((&owner_sess.0, &owner_sess.1, &owner_sess.2)),
    )
    .await?;
    assert_eq!(st_ap, StatusCode::OK);

    let (st_cs2, cs2_b) =
        send_cbor(&app, ROUTE_ENROLLMENT_CLAIM_STATUS, stat_req, peer, None).await?;
    assert_eq!(st_cs2, StatusCode::OK);
    let cs2 = decode_deterministic(&cs2_b)?;
    assert_eq!(
        get_map_entry(&cs2, "status"),
        Some(&CborValue::Text("APPROVED"))
    );
    assert_eq!(
        get_map_entry(&cs2, "cert_cbor"),
        Some(&CborValue::Bytes(&k_cert))
    );
    assert_eq!(
        get_map_entry(&cs2, "owner_sig_ed25519"),
        Some(&CborValue::Bytes(&k_osig))
    );

    let renew_id = fresh_test_uuid()?;
    let ts2 = now_us();
    let ts2_be = ts2.to_be_bytes();
    let mut rmsg = Vec::from(DOMAIN_ENROLL_RENEW_REQUEST);
    rmsg.extend_from_slice(&tid);
    rmsg.extend_from_slice(&k_dev_id);
    rmsg.extend_from_slice(&k_act_id);
    rmsg.extend_from_slice(&renew_id);
    rmsg.extend_from_slice(&ts2_be);
    let r_dev_sig = k_dev_sk.sign(&rmsg).to_bytes();
    let r_pq_sig = sign_mldsa65_with_seed_hedged(&k_pq_seed, &rmsg, &mut FixedEntropy(0x14))?;
    let r_act_sig = k_act_sk.sign(&rmsg).to_bytes();
    let renew_req = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("request_id", CborValue::Bytes(&renew_id)),
        ("tenant_id", CborValue::Bytes(&tid)),
        ("device_id", CborValue::Bytes(&k_dev_id)),
        ("actor_id", CborValue::Bytes(&k_act_id)),
        ("display_name", CborValue::Text("Kasir PG18")),
        ("ts_micros", CborValue::Uint(u64::try_from(ts2)?)),
        ("sig_device_ed25519", CborValue::Bytes(&r_dev_sig)),
        ("sig_device_mldsa65", CborValue::Bytes(&r_pq_sig)),
        ("sig_actor_ed25519", CborValue::Bytes(&r_act_sig)),
    ]))?;
    let (st_rn, _) = send_cbor(&app, ROUTE_ENROLLMENT_RENEW_REQUEST, renew_req, peer, None).await?;
    assert_eq!(st_rn, StatusCode::OK);

    let rej_req = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("request_id", CborValue::Bytes(&renew_id)),
        ("reject_code", CborValue::Text("OWNER_DECLINED")),
    ]))?;
    let (st_rj, _) = send_cbor(
        &app,
        ROUTE_LANE_B_ENROLLMENT_REQUESTS_REJECT,
        rej_req,
        peer,
        Some((&owner_sess.0, &owner_sess.1, &owner_sess.2)),
    )
    .await?;
    assert_eq!(st_rj, StatusCode::OK);
    Ok(())
}
