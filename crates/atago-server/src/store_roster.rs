//! Signed store roster builder (Fase 12A B3-Server, ADR-0143).
//!
//! Produces the deterministic CBOR byte contract decoded by `atago-vault-sql::StoreRosterSnapshot`.
//! The roster body is read in one SQL call (`atago.issue_store_roster_snapshot`, migration 0029),
//! so a certificate never appears without its actor. Signing is delegated to `StoreRosterSigner`.

use std::collections::BTreeSet;

use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::constants::{
    ED25519_PUBKEY_LEN, ED25519_SIG_LEN, HASH_LEN, KEY_NOT_AFTER, MAX_CBOR_COLLECTION_ELEMENTS,
    MLDSA65_PUBKEY_LEN, UUID_LEN,
};
use postgres::types::FromSql;
use postgres::Row;

use crate::api_error::{map_pg_error, ServerError};
use crate::roster_signer::StoreRosterSigner;
use crate::session::VerifiedApiTx;

/// Canonical schema version of the store roster (`ADR-0143`).
pub const STORE_ROSTER_SCHEMA_V1: u64 = 1;
/// Domain-separated Ed25519 signature prefix for the store roster (`ADR-0143`).
pub const STORE_ROSTER_SIG_PREFIX: &[u8] = b"ATAGO_STORE_ROSTER_V1:";

const ROSTER_SEQ_MIN: u64 = 1;
const TIER_STANDARD: &str = "STANDARD";
const TIER_HIGH_VALUE: &str = "HIGH_VALUE";
/// Expired certificates older than this are dropped only when the roster exceeds the CBOR limit.
const CERT_RETENTION_DAYS: i64 = 90;
const SECONDS_PER_DAY: i64 = 86_400;
const MICROS_PER_SECOND: i64 = 1_000_000;
const CERT_RETENTION_MICROS: i64 = CERT_RETENTION_DAYS * SECONDS_PER_DAY * MICROS_PER_SECOND;

const KEY_SCHEMA: &str = "schema";
const KEY_TENANT_ID: &str = "tenant_id";
const KEY_ROSTER_SEQ: &str = "roster_seq";
const KEY_ISSUED_AT_MICROS: &str = "issued_at_micros";
const KEY_STORE_TIER: &str = "store_tier";
const KEY_OWNER_KEYS: &str = "owner_keys";
const KEY_DEVICES: &str = "devices";
const KEY_ACTORS: &str = "actors";
const KEY_CERTS: &str = "certs";
const KEY_REVOKED_CERT_IDS: &str = "revoked_cert_ids";
const KEY_SERVER_ROSTER_SIG: &str = "server_roster_sig";
const KEY_KEY_ID: &str = "key_id";
const KEY_ED25519_PUB: &str = "ed25519_pub";
const KEY_MLDSA65_PUB: &str = "mldsa65_pub";
const KEY_STATUS: &str = "status";
const KEY_DEVICE_ID: &str = "device_id";
const KEY_SERVER_DEVICE_HEAD_HASH: &str = "server_device_head_hash";
const KEY_ACTOR_ID: &str = "actor_id";
const KEY_CERT_ID: &str = "cert_id";
const KEY_SUBJECT_ACTOR_ID: &str = "subject_actor_id";
const KEY_CERT_CBOR: &str = "cert_cbor";
const KEY_OWNER_SIG_ED25519: &str = "owner_sig_ed25519";
const KEY_REVOKED: &str = "revoked";

/// Owner key row as stored in `atago.tenant_owner_keys`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawRosterOwnerKey {
    pub key_id: [u8; UUID_LEN],
    pub ed25519_pub: [u8; ED25519_PUBKEY_LEN],
    pub status: String,
}

/// Device row; `mldsa65_pub` stays a `Vec` so a wrong length is rejected by the builder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawRosterDevice {
    pub device_id: [u8; UUID_LEN],
    pub ed25519_pub: [u8; ED25519_PUBKEY_LEN],
    pub mldsa65_pub: Vec<u8>,
    pub status: String,
    pub server_device_head_hash: [u8; HASH_LEN],
}

/// Actor row as stored in `atago.actors`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawRosterActor {
    pub actor_id: [u8; UUID_LEN],
    pub ed25519_pub: [u8; ED25519_PUBKEY_LEN],
    pub status: String,
}

/// Capability certificate row with its revocation flag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawRosterCert {
    pub cert_id: [u8; UUID_LEN],
    pub subject_actor_id: [u8; UUID_LEN],
    pub cert_cbor: Vec<u8>,
    pub owner_sig_ed25519: [u8; ED25519_SIG_LEN],
    pub revoked: bool,
}

/// Everything needed to build one signed roster, as read from PostgreSQL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawStoreRosterData {
    pub tenant_id: [u8; UUID_LEN],
    pub roster_seq: u64,
    pub issued_at_micros: i64,
    pub store_tier: String,
    pub owner_keys: Vec<RawRosterOwnerKey>,
    pub devices: Vec<RawRosterDevice>,
    pub actors: Vec<RawRosterActor>,
    pub certs: Vec<RawRosterCert>,
}

type EntryList<'a> = Vec<Vec<(&'static str, CborValue<'a>)>>;

fn cert_not_after_micros(cert_cbor: &[u8]) -> Option<u64> {
    let root = decode_deterministic(cert_cbor).ok()?;
    let CborValue::Map(entries) = root else {
        return None;
    };
    entries.iter().find_map(|(key, value)| match value {
        CborValue::Uint(n) if *key == KEY_NOT_AFTER => Some(*n),
        _ => None,
    })
}

fn expired_before(cert: &RawRosterCert, cutoff_micros: i64) -> bool {
    cert_not_after_micros(&cert.cert_cbor)
        .and_then(|n| i64::try_from(n).ok())
        .is_some_and(|not_after| not_after < cutoff_micros)
}

/// Keeps every certificate, unless the CBOR collection limit is exceeded: then only long-expired
/// certificates are dropped. Still too many active/recent certificates fails closed.
fn select_certs(raw: &RawStoreRosterData) -> Result<Vec<&RawRosterCert>, ServerError> {
    if raw.certs.len() <= MAX_CBOR_COLLECTION_ELEMENTS {
        return Ok(raw.certs.iter().collect());
    }
    let cutoff = raw.issued_at_micros.saturating_sub(CERT_RETENTION_MICROS);
    let kept: Vec<&RawRosterCert> = raw
        .certs
        .iter()
        .filter(|cert| !expired_before(cert, cutoff))
        .collect();
    if kept.len() > MAX_CBOR_COLLECTION_ELEMENTS {
        return Err(ServerError::InternalServerError);
    }
    Ok(kept)
}

fn validate_raw(raw: &RawStoreRosterData, cert_count: usize) -> Result<(), ServerError> {
    let tier_ok = matches!(raw.store_tier.as_str(), TIER_STANDARD | TIER_HIGH_VALUE);
    let seq_ok = raw.roster_seq >= ROSTER_SEQ_MIN;
    let mldsa_ok = raw
        .devices
        .iter()
        .all(|d| d.mldsa65_pub.len() == MLDSA65_PUBKEY_LEN);
    if !(tier_ok && seq_ok && mldsa_ok) {
        return Err(ServerError::InvalidDatabaseValue);
    }
    let counts = [
        raw.owner_keys.len(),
        raw.devices.len(),
        raw.actors.len(),
        cert_count,
    ];
    if counts.iter().any(|&n| n > MAX_CBOR_COLLECTION_ELEMENTS) {
        return Err(ServerError::InternalServerError);
    }
    Ok(())
}

/// Revoked ids come from every stored certificate, including ones dropped by retention.
fn pack_revoked_ids(raw: &RawStoreRosterData) -> Vec<u8> {
    let ids: BTreeSet<[u8; UUID_LEN]> = raw
        .certs
        .iter()
        .filter(|cert| cert.revoked)
        .map(|cert| cert.cert_id)
        .collect();
    ids.iter().flatten().copied().collect()
}

fn encode_owner_keys(keys: &[RawRosterOwnerKey]) -> EntryList<'_> {
    keys.iter()
        .map(|k| {
            vec![
                (KEY_KEY_ID, CborValue::Bytes(&k.key_id)),
                (KEY_ED25519_PUB, CborValue::Bytes(&k.ed25519_pub)),
                (KEY_STATUS, CborValue::Text(&k.status)),
            ]
        })
        .collect()
}

fn encode_devices(devices: &[RawRosterDevice]) -> EntryList<'_> {
    devices
        .iter()
        .map(|d| {
            vec![
                (KEY_DEVICE_ID, CborValue::Bytes(&d.device_id)),
                (KEY_ED25519_PUB, CborValue::Bytes(&d.ed25519_pub)),
                (KEY_MLDSA65_PUB, CborValue::Bytes(&d.mldsa65_pub)),
                (KEY_STATUS, CborValue::Text(&d.status)),
                (
                    KEY_SERVER_DEVICE_HEAD_HASH,
                    CborValue::Bytes(&d.server_device_head_hash),
                ),
            ]
        })
        .collect()
}

fn encode_actors(actors: &[RawRosterActor]) -> EntryList<'_> {
    actors
        .iter()
        .map(|a| {
            vec![
                (KEY_ACTOR_ID, CborValue::Bytes(&a.actor_id)),
                (KEY_ED25519_PUB, CborValue::Bytes(&a.ed25519_pub)),
                (KEY_STATUS, CborValue::Text(&a.status)),
            ]
        })
        .collect()
}

fn encode_certs<'a>(certs: &[&'a RawRosterCert]) -> EntryList<'a> {
    certs
        .iter()
        .map(|c| {
            vec![
                (KEY_CERT_ID, CborValue::Bytes(&c.cert_id)),
                (KEY_SUBJECT_ACTOR_ID, CborValue::Bytes(&c.subject_actor_id)),
                (KEY_CERT_CBOR, CborValue::Bytes(&c.cert_cbor)),
                (
                    KEY_OWNER_SIG_ED25519,
                    CborValue::Bytes(&c.owner_sig_ed25519),
                ),
                (KEY_REVOKED, CborValue::Uint(u64::from(c.revoked))),
            ]
        })
        .collect()
}

fn encode_body(
    raw: &RawStoreRosterData,
    certs: &[&RawRosterCert],
    revoked_packed: &[u8],
    signature: Option<&[u8; ED25519_SIG_LEN]>,
) -> Result<Vec<u8>, ServerError> {
    let issued =
        u64::try_from(raw.issued_at_micros).map_err(|_| ServerError::InvalidDatabaseValue)?;
    let mut map = vec![
        (KEY_SCHEMA, CborValue::Uint(STORE_ROSTER_SCHEMA_V1)),
        (KEY_TENANT_ID, CborValue::Bytes(&raw.tenant_id)),
        (KEY_ROSTER_SEQ, CborValue::Uint(raw.roster_seq)),
        (KEY_ISSUED_AT_MICROS, CborValue::Uint(issued)),
        (KEY_STORE_TIER, CborValue::Text(&raw.store_tier)),
        (
            KEY_OWNER_KEYS,
            CborValue::MapList(encode_owner_keys(&raw.owner_keys)),
        ),
        (
            KEY_DEVICES,
            CborValue::MapList(encode_devices(&raw.devices)),
        ),
        (KEY_ACTORS, CborValue::MapList(encode_actors(&raw.actors))),
        (KEY_CERTS, CborValue::MapList(encode_certs(certs))),
        (KEY_REVOKED_CERT_IDS, CborValue::Bytes(revoked_packed)),
    ];
    if let Some(sig) = signature {
        map.push((KEY_SERVER_ROSTER_SIG, CborValue::Bytes(sig)));
    }
    encode(&CborValue::Map(map)).map_err(|_| ServerError::InternalServerError)
}

/// Validates `raw`, signs `PREFIX || unsigned body` through `signer`, and returns the final CBOR.
pub fn build_signed_store_roster(
    raw: &RawStoreRosterData,
    signer: &dyn StoreRosterSigner,
) -> Result<Vec<u8>, ServerError> {
    let certs = select_certs(raw)?;
    validate_raw(raw, certs.len())?;
    let revoked_packed = pack_revoked_ids(raw);
    let body = encode_body(raw, &certs, &revoked_packed, None)?;
    let mut preimage = Vec::with_capacity(STORE_ROSTER_SIG_PREFIX.len() + body.len());
    preimage.extend_from_slice(STORE_ROSTER_SIG_PREFIX);
    preimage.extend_from_slice(&body);
    let signature = signer.sign_roster(&preimage)?;
    encode_body(raw, &certs, &revoked_packed, Some(&signature))
}

fn col<'a, T: FromSql<'a>>(row: &'a Row, idx: usize) -> Result<T, ServerError> {
    row.try_get(idx)
        .map_err(|_| ServerError::InvalidDatabaseValue)
}

fn fixed<const N: usize>(raw: &[u8]) -> Result<[u8; N], ServerError> {
    <[u8; N]>::try_from(raw).map_err(|_| ServerError::InvalidDatabaseValue)
}

fn ensure_same_len(lens: &[usize]) -> Result<(), ServerError> {
    if lens.windows(2).all(|w| matches!(w, [a, b] if a == b)) {
        Ok(())
    } else {
        Err(ServerError::InvalidDatabaseValue)
    }
}

fn zip_owner_keys(
    ids: Vec<Vec<u8>>,
    pubs: Vec<Vec<u8>>,
    statuses: Vec<String>,
) -> Result<Vec<RawRosterOwnerKey>, ServerError> {
    ensure_same_len(&[ids.len(), pubs.len(), statuses.len()])?;
    ids.iter()
        .zip(&pubs)
        .zip(statuses)
        .map(|((id, key), status)| {
            Ok(RawRosterOwnerKey {
                key_id: fixed(id)?,
                ed25519_pub: fixed(key)?,
                status,
            })
        })
        .collect()
}

fn zip_devices(
    ids: Vec<Vec<u8>>,
    eds: Vec<Vec<u8>>,
    mldsas: Vec<Option<Vec<u8>>>,
    statuses: Vec<String>,
    heads: Vec<Vec<u8>>,
) -> Result<Vec<RawRosterDevice>, ServerError> {
    ensure_same_len(&[
        ids.len(),
        eds.len(),
        mldsas.len(),
        statuses.len(),
        heads.len(),
    ])?;
    ids.iter()
        .zip(&eds)
        .zip(mldsas)
        .zip(statuses)
        .zip(&heads)
        .map(|((((id, ed), mldsa), status), head)| {
            Ok(RawRosterDevice {
                device_id: fixed(id)?,
                ed25519_pub: fixed(ed)?,
                mldsa65_pub: mldsa.ok_or(ServerError::InvalidDatabaseValue)?,
                status,
                server_device_head_hash: fixed(head)?,
            })
        })
        .collect()
}

fn zip_actors(
    ids: Vec<Vec<u8>>,
    pubs: Vec<Vec<u8>>,
    statuses: Vec<String>,
) -> Result<Vec<RawRosterActor>, ServerError> {
    ensure_same_len(&[ids.len(), pubs.len(), statuses.len()])?;
    ids.iter()
        .zip(&pubs)
        .zip(statuses)
        .map(|((id, key), status)| {
            Ok(RawRosterActor {
                actor_id: fixed(id)?,
                ed25519_pub: fixed(key)?,
                status,
            })
        })
        .collect()
}

fn zip_certs(
    ids: Vec<Vec<u8>>,
    subjects: Vec<Vec<u8>>,
    cbors: Vec<Vec<u8>>,
    sigs: Vec<Vec<u8>>,
    revoked: Vec<bool>,
) -> Result<Vec<RawRosterCert>, ServerError> {
    ensure_same_len(&[
        ids.len(),
        subjects.len(),
        cbors.len(),
        sigs.len(),
        revoked.len(),
    ])?;
    ids.iter()
        .zip(&subjects)
        .zip(cbors)
        .zip(&sigs)
        .zip(revoked)
        .map(|((((id, subject), cert_cbor), sig), revoked)| {
            Ok(RawRosterCert {
                cert_id: fixed(id)?,
                subject_actor_id: fixed(subject)?,
                cert_cbor,
                owner_sig_ed25519: fixed(sig)?,
                revoked,
            })
        })
        .collect()
}

fn decode_roster_row(
    tenant_id: [u8; UUID_LEN],
    row: &Row,
) -> Result<RawStoreRosterData, ServerError> {
    let seq: i64 = col(row, 0)?;
    Ok(RawStoreRosterData {
        tenant_id,
        roster_seq: u64::try_from(seq).map_err(|_| ServerError::InvalidDatabaseValue)?,
        issued_at_micros: col(row, 1)?,
        store_tier: col(row, 2)?,
        owner_keys: zip_owner_keys(col(row, 3)?, col(row, 4)?, col(row, 5)?)?,
        devices: zip_devices(
            col(row, 6)?,
            col(row, 7)?,
            col(row, 8)?,
            col(row, 9)?,
            col(row, 10)?,
        )?,
        actors: zip_actors(col(row, 11)?, col(row, 12)?, col(row, 13)?)?,
        certs: zip_certs(
            col(row, 14)?,
            col(row, 15)?,
            col(row, 16)?,
            col(row, 17)?,
            col(row, 18)?,
        )?,
    })
}

fn fetch_raw_roster(tx: &mut VerifiedApiTx<'_>) -> Result<RawStoreRosterData, ServerError> {
    let tenant_id = tx.tenant_id();
    let device_id = tx.device_id();
    let tenant_bytes: &[u8] = &tenant_id;
    let device_bytes: &[u8] = &device_id;
    let row = tx
        .transaction()
        .query_one(
            "SELECT * FROM atago.issue_store_roster_snapshot(\
             encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid)",
            &[&tenant_bytes, &device_bytes],
        )
        .map_err(|e| map_pg_error(&e))?;
    decode_roster_row(tenant_id, &row)
}

/// Issues the next roster sequence for the session tenant and returns the signed roster CBOR.
/// Signing happens inside the transaction: if the KMS fails, the sequence number is not consumed.
pub fn issue_and_sign_store_roster(
    tx: &mut VerifiedApiTx<'_>,
    signer: &dyn StoreRosterSigner,
) -> Result<Vec<u8>, ServerError> {
    let raw = fetch_raw_roster(tx)?;
    build_signed_store_roster(&raw, signer)
}
