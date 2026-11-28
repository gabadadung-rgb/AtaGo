//! Read-only certificate lookup for `admit()` (SAD 4.7, SAD 5.5 item 4, SAD 14, ADR-0082, ADR-0117).
//!
//! Returns the raw certificate bytes, owner signature, and revocation state from
//! `capability_cert_revocations` (migration 0017). `admit()` verifies the revocation flag,
//! signature, tenant, validity and actions itself (checks #11 and #12); nothing is filtered out
//! in SQL, so a lookup never decides validity.
// TODO(spec): the latest certificate by `issued_at` (tie: larger `cert_id`) is a temporary rule
// (SAD 14). A newer certificate with fewer actions can permanently reject an event that an older
// certificate would have allowed (ADR-0082).

use atago_core::admit_stages_authorize::CertificateInput;
use atago_core::constants::ED25519_SIG_LEN;
use atago_core::ids::ActorId;

use crate::error::WorkerError;
use crate::pg_error::map_pg_error;
use crate::session::VerifiedTx;

/// Raw certificate material as stored. Owns the bytes so `admit()` can borrow them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertMaterial {
    pub cert_cbor: Vec<u8>,
    pub owner_sig: [u8; ED25519_SIG_LEN],
    pub revoked: bool,
}

impl CertMaterial {
    /// Borrowed view for `AuthorizeInput::actor_cert` or `ApproverMaterial::cert`.
    pub fn as_input(&self) -> CertificateInput<'_> {
        CertificateInput {
            bytes: &self.cert_cbor,
            owner_sig: &self.owner_sig,
            revoked: self.revoked,
        }
    }
}

/// Builds certificate material from raw column values. Pure. Empty bytes and a signature that is
/// not 64 bytes are corrupt values.
pub fn cert_from_columns(
    cert_cbor: Vec<u8>,
    owner_sig: &[u8],
    revoked: bool,
) -> Result<CertMaterial, WorkerError> {
    if cert_cbor.is_empty() {
        return Err(WorkerError::InvalidDatabaseValue);
    }
    let owner_sig = <[u8; ED25519_SIG_LEN]>::try_from(owner_sig)
        .map_err(|_| WorkerError::InvalidDatabaseValue)?;
    Ok(CertMaterial {
        cert_cbor,
        owner_sig,
        revoked,
    })
}

/// Reads the latest certificate of an actor in the verified tenant. Read-only.
pub fn read_latest_cert(
    tx: &mut VerifiedTx<'_>,
    actor_id: &ActorId,
) -> Result<Option<CertMaterial>, WorkerError> {
    let tenant_id = tx.tenant_id();
    let tenant_bytes: &[u8] = &tenant_id;
    let actor_bytes: &[u8] = actor_id.as_bytes();

    let row = tx
        .transaction()
        .query_opt(
            "SELECT c.cert_cbor, c.owner_sig_ed25519,                     EXISTS (                         SELECT 1 FROM atago.capability_cert_revocations r                         WHERE r.tenant_id = c.tenant_id                           AND r.cert_id = c.cert_id                     )              FROM atago.capability_certs c              WHERE c.tenant_id = encode($1::bytea, 'hex')::uuid                AND c.subject_actor_id = encode($2::bytea, 'hex')::uuid              ORDER BY c.issued_at DESC, c.cert_id DESC              LIMIT 1",
            &[&tenant_bytes, &actor_bytes],
        )
        .map_err(|error| map_pg_error(&error))?;

    let Some(row) = row else {
        return Ok(None);
    };

    let cert_cbor: Vec<u8> = row
        .try_get(0)
        .map_err(|_| WorkerError::InvalidDatabaseValue)?;
    let owner_sig: Vec<u8> = row
        .try_get(1)
        .map_err(|_| WorkerError::InvalidDatabaseValue)?;
    let revoked: bool = row
        .try_get(2)
        .map_err(|_| WorkerError::InvalidDatabaseValue)?;
    cert_from_columns(cert_cbor, &owner_sig, revoked).map(Some)
}

/// Reads all certificates of an actor in the verified tenant, newest first. Used when verifying
/// non-event commands such as `release_quarantine` (ADR-0111 A4.3).
pub fn read_all_certs(
    tx: &mut VerifiedTx<'_>,
    actor_id: &ActorId,
) -> Result<Vec<CertMaterial>, WorkerError> {
    let tenant_id = tx.tenant_id();
    let tenant_bytes: &[u8] = &tenant_id;
    let actor_bytes: &[u8] = actor_id.as_bytes();

    let rows = tx
        .transaction()
        .query(
            "SELECT c.cert_cbor, c.owner_sig_ed25519,                     EXISTS (                         SELECT 1 FROM atago.capability_cert_revocations r                         WHERE r.tenant_id = c.tenant_id                           AND r.cert_id = c.cert_id                     )              FROM atago.capability_certs c              WHERE c.tenant_id = encode($1::bytea, 'hex')::uuid                AND c.subject_actor_id = encode($2::bytea, 'hex')::uuid              ORDER BY c.issued_at DESC, c.cert_id DESC",
            &[&tenant_bytes, &actor_bytes],
        )
        .map_err(|error| map_pg_error(&error))?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let cert_cbor: Vec<u8> = row
            .try_get(0)
            .map_err(|_| WorkerError::InvalidDatabaseValue)?;
        let owner_sig: Vec<u8> = row
            .try_get(1)
            .map_err(|_| WorkerError::InvalidDatabaseValue)?;
        let revoked: bool = row
            .try_get(2)
            .map_err(|_| WorkerError::InvalidDatabaseValue)?;
        out.push(cert_from_columns(cert_cbor, &owner_sig, revoked)?);
    }
    Ok(out)
}
