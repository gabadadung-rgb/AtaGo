//! PostgreSQL helpers for `H5-zeta` PII side-channel trust, `SyncNotSettled`, and RPCs.
//!
//! All trust and unsettled-payload reads go through least-privilege `SECURITY DEFINER` RPCs
//! from migration `0056`. Offline device inspection reads `atago.tenant_devices` directly via
//! `atago_auth_user`.

use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use atago_core::cbor::{decode_deterministic, CborValue};
use atago_core::constants::{ED25519_PUBKEY_LEN, ED25519_SIG_LEN, HASH_LEN, UUID_LEN};
use atago_core::pii_envelope::{
    PiiActor, PiiCert, PiiChannel, PiiDevice, PiiRejectCode, PiiServerKey, PiiTrust,
};
use atago_core::price_book_upsert::KEY_CUSTOMER_ID;
use postgres::{Row, Transaction};

use crate::api_error::{map_pg_error, ServerError};
use crate::owner_keys::OwnerPubResolver;

/// Default offline warning threshold for active/stale devices (24 hours).
pub const PII_OFFLINE_WARN_THRESHOLD_SECS: i64 = 24 * 60 * 60;
const MICROS_PER_SEC: i64 = 1_000_000;
/// Default offline warning threshold in microseconds.
pub const PII_OFFLINE_WARN_THRESHOLD_US: i64 = PII_OFFLINE_WARN_THRESHOLD_SECS * MICROS_PER_SEC;

const STATUS_ACTIVE: &str = "ACTIVE";
const ROLE_OWNER: &str = "OWNER";

/// Owned capability certificate row loaded from `atago.pii_api_load_certs`.
pub struct OwnedPiiCert {
    pub subject_actor_id: [u8; UUID_LEN],
    pub cert_cbor: Vec<u8>,
    pub owner_sig: [u8; ED25519_SIG_LEN],
    pub revoked: bool,
}

impl fmt::Debug for OwnedPiiCert {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OwnedPiiCert")
            .field("cert_len", &self.cert_cbor.len())
            .field("revoked", &self.revoked)
            .finish_non_exhaustive()
    }
}

/// Owned trust snapshot built from DB RPCs and `OwnerPubResolver`.
pub struct LoadedPiiTrust {
    pub devices: Vec<PiiDevice>,
    pub actors: Vec<PiiActor>,
    pub certs: Vec<OwnedPiiCert>,
    pub owner_pubs: Vec<[u8; ED25519_PUBKEY_LEN]>,
}

impl fmt::Debug for LoadedPiiTrust {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoadedPiiTrust")
            .field("devices", &self.devices.len())
            .field("actors", &self.actors.len())
            .field("certs", &self.certs.len())
            .field("owner_pubs", &self.owner_pubs.len())
            .finish()
    }
}

impl LoadedPiiTrust {
    /// Borrows a `PiiTrust` view backed by this snapshot and `server_keys`.
    pub fn as_trust<'a>(
        &'a self,
        tenant_id: [u8; UUID_LEN],
        channel: PiiChannel,
        cert_refs: &'a [PiiCert<'a>],
        server_keys: &'a [PiiServerKey],
    ) -> PiiTrust<'a> {
        PiiTrust {
            tenant_id,
            channel,
            devices: &self.devices,
            actors: &self.actors,
            certs: cert_refs,
            owner_pubs: &self.owner_pubs,
            server_keys,
        }
    }

    /// Builds borrowed `PiiCert` views referencing this snapshot.
    pub fn cert_refs(&self) -> Vec<PiiCert<'_>> {
        self.certs
            .iter()
            .map(|c| PiiCert {
                subject_actor_id: c.subject_actor_id,
                cert_cbor: &c.cert_cbor,
                owner_sig: &c.owner_sig,
                revoked: c.revoked,
            })
            .collect()
    }
}

/// Device older than `PII_OFFLINE_WARN_THRESHOLD_US`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OfflineDevice {
    pub device_id: [u8; UUID_LEN],
    pub last_seen_at_us: i64,
}

/// Result returned by `atago.pii_api_upsert`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PiiUpsertDbOutcome {
    Applied { sync_seq: i64 },
    Noop { sync_seq: i64 },
    StaleVersion { sync_seq: i64 },
    PartyRefErased { sync_seq: i64 },
}

/// Row returned by `atago.pii_api_pull`.
#[derive(Clone, PartialEq, Eq)]
pub struct PiiPullDbRow {
    pub party_ref: [u8; UUID_LEN],
    pub party_kind: i16,
    pub version_occurred_at_us: Option<i64>,
    pub version_hash: Option<[u8; HASH_LEN]>,
    pub envelope: Option<Vec<u8>>,
    pub erased_at_us: Option<i64>,
    pub tombstone: Option<Vec<u8>>,
    pub sync_seq: i64,
}

impl fmt::Debug for PiiPullDbRow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PiiPullDbRow")
            .field("sync_seq", &self.sync_seq)
            .field("is_erased", &self.erased_at_us.is_some())
            .field("envelope_len", &self.envelope.as_ref().map(Vec::len))
            .field("tombstone_len", &self.tombstone.as_ref().map(Vec::len))
            .finish_non_exhaustive()
    }
}

/// Result returned by `atago.pii_api_erase`.
#[derive(Clone, PartialEq, Eq)]
pub struct PiiEraseDbResult {
    pub is_noop: bool,
    pub sync_seq: i64,
    pub erased_at_us: i64,
    pub tombstone: Vec<u8>,
}

impl fmt::Debug for PiiEraseDbResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PiiEraseDbResult")
            .field("is_noop", &self.is_noop)
            .field("sync_seq", &self.sync_seq)
            .field("tombstone_len", &self.tombstone.len())
            .finish_non_exhaustive()
    }
}

/// Loads `PiiTrust` for `tenant_id` via migration `0056` RPCs and `OwnerPubResolver`.
pub fn load_pii_trust(
    tx: &mut Transaction<'_>,
    tenant_id: [u8; UUID_LEN],
    owner_keys: &dyn OwnerPubResolver,
) -> Result<LoadedPiiTrust, ServerError> {
    let devices = load_devices(tx, tenant_id)?;
    let actors = load_actors(tx, tenant_id)?;
    let certs = load_certs(tx, tenant_id)?;
    let owner_pubs = owner_keys.trusted_owner_pubs(&tenant_id)?;
    Ok(LoadedPiiTrust {
        devices,
        actors,
        certs,
        owner_pubs,
    })
}

fn load_devices(
    tx: &mut Transaction<'_>,
    tenant_id: [u8; UUID_LEN],
) -> Result<Vec<PiiDevice>, ServerError> {
    let t_bytes: &[u8] = &tenant_id;
    let rows = tx
        .query(
            "SELECT uuid_send(device_id), ed25519_pub, status \
             FROM atago.pii_api_load_devices(encode($1::bytea, 'hex')::uuid)",
            &[&t_bytes],
        )
        .map_err(|e| map_pii_pg_error(&e))?;
    rows.iter()
        .map(|r| {
            let status: String = r
                .try_get(2)
                .map_err(|_| ServerError::InvalidDatabaseValue)?;
            Ok(PiiDevice {
                device_id: fixed_col::<UUID_LEN>(r, 0)?,
                ed25519_pub: fixed_col::<ED25519_PUBKEY_LEN>(r, 1)?,
                active: status == STATUS_ACTIVE,
            })
        })
        .collect()
}

fn load_actors(
    tx: &mut Transaction<'_>,
    tenant_id: [u8; UUID_LEN],
) -> Result<Vec<PiiActor>, ServerError> {
    let t_bytes: &[u8] = &tenant_id;
    let rows = tx
        .query(
            "SELECT uuid_send(actor_id), ed25519_pub, role_name, status \
             FROM atago.pii_api_load_actors(encode($1::bytea, 'hex')::uuid)",
            &[&t_bytes],
        )
        .map_err(|e| map_pii_pg_error(&e))?;
    rows.iter()
        .map(|r| {
            let role: String = r
                .try_get(2)
                .map_err(|_| ServerError::InvalidDatabaseValue)?;
            let status: String = r
                .try_get(3)
                .map_err(|_| ServerError::InvalidDatabaseValue)?;
            Ok(PiiActor {
                actor_id: fixed_col::<UUID_LEN>(r, 0)?,
                ed25519_pub: fixed_col::<ED25519_PUBKEY_LEN>(r, 1)?,
                active: status == STATUS_ACTIVE,
                is_owner: role == ROLE_OWNER,
            })
        })
        .collect()
}

fn load_certs(
    tx: &mut Transaction<'_>,
    tenant_id: [u8; UUID_LEN],
) -> Result<Vec<OwnedPiiCert>, ServerError> {
    let t_bytes: &[u8] = &tenant_id;
    let rows = tx
        .query(
            "SELECT uuid_send(subject_actor_id), cert_cbor, owner_sig_ed25519, revoked \
             FROM atago.pii_api_load_certs(encode($1::bytea, 'hex')::uuid)",
            &[&t_bytes],
        )
        .map_err(|e| map_pii_pg_error(&e))?;
    rows.iter()
        .map(|r| {
            let cert_cbor: Vec<u8> = r
                .try_get(1)
                .map_err(|_| ServerError::InvalidDatabaseValue)?;
            let revoked: bool = r
                .try_get(3)
                .map_err(|_| ServerError::InvalidDatabaseValue)?;
            Ok(OwnedPiiCert {
                subject_actor_id: fixed_col::<UUID_LEN>(r, 0)?,
                cert_cbor,
                owner_sig: fixed_col::<ED25519_SIG_LEN>(r, 2)?,
                revoked,
            })
        })
        .collect()
}

/// Checks unsettled `pending_causal_events` and `quarantined_deltas` specifically for `party_ref`.
///
/// Fails closed if any unsettled row cannot be decoded as deterministic CBOR.
pub fn check_targeted_sync_not_settled(
    tx: &mut Transaction<'_>,
    tenant_id: [u8; UUID_LEN],
    party_ref: [u8; UUID_LEN],
) -> Result<(), ServerError> {
    let t_bytes: &[u8] = &tenant_id;
    let rows = tx
        .query(
            "SELECT payload FROM atago.pii_lane_b_list_unsettled_payloads(\
                 encode($1::bytea, 'hex')::uuid)",
            &[&t_bytes],
        )
        .map_err(|e| map_pii_pg_error(&e))?;
    for row in &rows {
        let payload: Vec<u8> = row
            .try_get(0)
            .map_err(|_| ServerError::InvalidDatabaseValue)?;
        if payload_references_party(&payload, &party_ref) {
            return Err(ServerError::PiiRejected(PiiRejectCode::SyncNotSettled));
        }
    }
    Ok(())
}

/// Returns `true` if `payload` fails deterministic CBOR decoding or references `party_ref`.
pub fn payload_references_party(payload: &[u8], party_ref: &[u8; UUID_LEN]) -> bool {
    let Ok(root) = decode_deterministic(payload) else {
        return true;
    };
    cbor_references_party(&root, party_ref)
}

fn cbor_references_party(val: &CborValue<'_>, party_ref: &[u8; UUID_LEN]) -> bool {
    match val {
        CborValue::Map(entries) => entries_reference_party(entries, party_ref),
        CborValue::MapList(items) => items
            .iter()
            .any(|entries| entries_reference_party(entries, party_ref)),
        _ => false,
    }
}

fn entries_reference_party(entries: &[(&str, CborValue<'_>)], party_ref: &[u8; UUID_LEN]) -> bool {
    for (key, value) in entries {
        if *key == KEY_CUSTOMER_ID && value_matches_party(value, party_ref) {
            return true;
        }
        if cbor_references_party(value, party_ref) {
            return true;
        }
    }
    false
}

fn value_matches_party(value: &CborValue<'_>, party_ref: &[u8; UUID_LEN]) -> bool {
    match value {
        CborValue::Bytes(raw) => raw == party_ref,
        CborValue::Text(text) => parse_uuid_text(text).as_ref() == Some(party_ref),
        _ => false,
    }
}

fn parse_uuid_text(text: &str) -> Option<[u8; UUID_LEN]> {
    let hex: String = text.chars().filter(|c| *c != '-').collect();
    if hex.len() != UUID_LEN * 2 {
        return None;
    }
    let mut out = [0u8; UUID_LEN];
    let (pairs, rest) = hex.as_bytes().as_chunks::<2>();
    if !rest.is_empty() {
        return None;
    }
    for (dst, &[hi_b, lo_b]) in out.iter_mut().zip(pairs) {
        let hi = char::from(hi_b).to_digit(16)?;
        let lo = char::from(lo_b).to_digit(16)?;
        *dst = u8::try_from((hi << 4) | lo).ok()?;
    }
    Some(out)
}

/// Lists active/stale devices whose `last_seen_at` is older than `now_us - stale_after_us`.
pub fn find_offline_devices(
    tx: &mut Transaction<'_>,
    tenant_id: [u8; UUID_LEN],
    now_us: i64,
    stale_after_us: i64,
) -> Result<Vec<OfflineDevice>, ServerError> {
    let cutoff_us = now_us.saturating_sub(stale_after_us).max(0);
    let cutoff_ts = UNIX_EPOCH
        .checked_add(Duration::from_micros(
            u64::try_from(cutoff_us).map_err(|_| ServerError::InvalidDatabaseValue)?,
        ))
        .ok_or(ServerError::InvalidDatabaseValue)?;
    let t_bytes: &[u8] = &tenant_id;
    let rows = tx
        .query(
            "SELECT uuid_send(device_id), last_seen_at \
             FROM atago.tenant_devices \
             WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
               AND status IN ('ACTIVE', 'STALE') \
               AND last_seen_at < $2 \
             ORDER BY device_id ASC",
            &[&t_bytes, &cutoff_ts],
        )
        .map_err(|e| map_pii_pg_error(&e))?;
    rows.iter()
        .map(|r| {
            Ok(OfflineDevice {
                device_id: fixed_col::<UUID_LEN>(r, 0)?,
                last_seen_at_us: micros_col(r, 1)?,
            })
        })
        .collect()
}

/// Arguments for `atago.pii_api_upsert`.
pub struct PiiUpsertArgs<'a> {
    pub tenant_id: [u8; UUID_LEN],
    pub party_ref: [u8; UUID_LEN],
    pub actor_id: [u8; UUID_LEN],
    pub device_id: [u8; UUID_LEN],
    pub occurred_at_us: i64,
    pub envelope_hash: [u8; HASH_LEN],
    pub envelope: &'a [u8],
}

/// Calls `atago.pii_api_upsert` inside an `atago_api_user` session transaction.
pub fn call_pii_api_upsert(
    tx: &mut Transaction<'_>,
    args: &PiiUpsertArgs<'_>,
) -> Result<PiiUpsertDbOutcome, ServerError> {
    let t_b: &[u8] = &args.tenant_id;
    let p_b: &[u8] = &args.party_ref;
    let a_b: &[u8] = &args.actor_id;
    let d_b: &[u8] = &args.device_id;
    let h_b: &[u8] = &args.envelope_hash;
    let row = tx
        .query_one(
            "SELECT outcome, sync_seq FROM atago.pii_api_upsert(\
                 encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, 1::smallint, \
                 encode($3::bytea, 'hex')::uuid, encode($4::bytea, 'hex')::uuid, \
                 $5, $6, $7)",
            &[
                &t_b,
                &p_b,
                &a_b,
                &d_b,
                &args.occurred_at_us,
                &h_b,
                &args.envelope,
            ],
        )
        .map_err(|e| map_pii_pg_error(&e))?;
    parse_upsert_outcome(&row)
}

fn parse_upsert_outcome(row: &Row) -> Result<PiiUpsertDbOutcome, ServerError> {
    let outcome: String = row
        .try_get(0)
        .map_err(|_| ServerError::InvalidDatabaseValue)?;
    let sync_seq: i64 = row
        .try_get(1)
        .map_err(|_| ServerError::InvalidDatabaseValue)?;
    match outcome.as_str() {
        "APPLIED" => Ok(PiiUpsertDbOutcome::Applied { sync_seq }),
        "NOOP" => Ok(PiiUpsertDbOutcome::Noop { sync_seq }),
        "STALE_VERSION" => Ok(PiiUpsertDbOutcome::StaleVersion { sync_seq }),
        "PARTY_REF_ERASED" => Ok(PiiUpsertDbOutcome::PartyRefErased { sync_seq }),
        _ => Err(ServerError::InvalidDatabaseValue),
    }
}

/// Calls `atago.pii_api_pull` inside an `atago_api_user` session transaction.
pub fn call_pii_api_pull(
    tx: &mut Transaction<'_>,
    tenant_id: [u8; UUID_LEN],
    after_seq: i64,
    limit: i32,
) -> Result<Vec<PiiPullDbRow>, ServerError> {
    let t_b: &[u8] = &tenant_id;
    let rows = tx
        .query(
            "SELECT uuid_send(party_ref), party_kind, version_occurred_at_us, \
                    version_hash, envelope, erased_at_us, tombstone, sync_seq \
             FROM atago.pii_api_pull(encode($1::bytea, 'hex')::uuid, $2, $3)",
            &[&t_b, &after_seq, &limit],
        )
        .map_err(|e| map_pii_pg_error(&e))?;
    rows.iter().map(parse_pull_row).collect()
}

fn parse_pull_row(r: &Row) -> Result<PiiPullDbRow, ServerError> {
    let hash_opt: Option<Vec<u8>> = r
        .try_get(3)
        .map_err(|_| ServerError::InvalidDatabaseValue)?;
    let version_hash = match hash_opt {
        Some(raw) => Some(
            <[u8; HASH_LEN]>::try_from(raw.as_slice())
                .map_err(|_| ServerError::InvalidDatabaseValue)?,
        ),
        None => None,
    };
    Ok(PiiPullDbRow {
        party_ref: fixed_col::<UUID_LEN>(r, 0)?,
        party_kind: r
            .try_get(1)
            .map_err(|_| ServerError::InvalidDatabaseValue)?,
        version_occurred_at_us: r
            .try_get(2)
            .map_err(|_| ServerError::InvalidDatabaseValue)?,
        version_hash,
        envelope: r
            .try_get(4)
            .map_err(|_| ServerError::InvalidDatabaseValue)?,
        erased_at_us: r
            .try_get(5)
            .map_err(|_| ServerError::InvalidDatabaseValue)?,
        tombstone: r
            .try_get(6)
            .map_err(|_| ServerError::InvalidDatabaseValue)?,
        sync_seq: r
            .try_get(7)
            .map_err(|_| ServerError::InvalidDatabaseValue)?,
    })
}

/// Arguments for `atago.pii_api_erase`.
pub struct PiiEraseArgs<'a> {
    pub tenant_id: [u8; UUID_LEN],
    pub party_ref: [u8; UUID_LEN],
    pub actor_id: [u8; UUID_LEN],
    pub device_id: [u8; UUID_LEN],
    pub occurred_at_us: i64,
    pub erase_envelope_hash: [u8; HASH_LEN],
    pub erased_at_us: i64,
    pub tombstone: &'a [u8],
}

/// Calls `atago.pii_api_erase` inside an `atago_auth_user` Jalur B `OWNER` transaction.
pub fn call_pii_api_erase(
    tx: &mut Transaction<'_>,
    args: &PiiEraseArgs<'_>,
) -> Result<PiiEraseDbResult, ServerError> {
    let t_b: &[u8] = &args.tenant_id;
    let p_b: &[u8] = &args.party_ref;
    let a_b: &[u8] = &args.actor_id;
    let d_b: &[u8] = &args.device_id;
    let h_b: &[u8] = &args.erase_envelope_hash;
    let row = tx
        .query_one(
            "SELECT outcome, sync_seq, erased_at_us, tombstone FROM atago.pii_api_erase(\
                 encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, \
                 encode($3::bytea, 'hex')::uuid, encode($4::bytea, 'hex')::uuid, \
                 $5, $6, $7, $8)",
            &[
                &t_b,
                &p_b,
                &a_b,
                &d_b,
                &args.occurred_at_us,
                &h_b,
                &args.erased_at_us,
                &args.tombstone,
            ],
        )
        .map_err(|e| map_pii_pg_error(&e))?;
    parse_erase_result(&row)
}

fn parse_erase_result(row: &Row) -> Result<PiiEraseDbResult, ServerError> {
    let outcome: String = row
        .try_get(0)
        .map_err(|_| ServerError::InvalidDatabaseValue)?;
    let sync_seq: i64 = row
        .try_get(1)
        .map_err(|_| ServerError::InvalidDatabaseValue)?;
    let erased_at_us: i64 = row
        .try_get(2)
        .map_err(|_| ServerError::InvalidDatabaseValue)?;
    let tombstone: Vec<u8> = row
        .try_get(3)
        .map_err(|_| ServerError::InvalidDatabaseValue)?;
    Ok(PiiEraseDbResult {
        is_noop: outcome == "NOOP",
        sync_seq,
        erased_at_us,
        tombstone,
    })
}

/// Maps `pii_api_*` PostgreSQL errors to sanitized `ServerError` variants (zero PII).
pub fn map_pii_pg_error(error: &postgres::Error) -> ServerError {
    let Some(db_err) = error.as_db_error() else {
        return map_pg_error(error);
    };
    let msg = db_err.message();
    match msg {
        "PII_ERASE_BLOCKED_ACTIVE_AR" => {
            ServerError::PiiRejected(PiiRejectCode::PiiEraseBlockedActiveAr)
        }
        "PII_ERASE_BLOCKED_ADVANCE_BALANCE" => {
            ServerError::PiiRejected(PiiRejectCode::PiiEraseBlockedAdvanceBalance)
        }
        "PII_ERASE_BLOCKED_ACTIVE_CONTAINER" => {
            ServerError::PiiRejected(PiiRejectCode::PiiEraseBlockedActiveContainer)
        }
        "SYNC_NOT_SETTLED" => ServerError::PiiRejected(PiiRejectCode::SyncNotSettled),
        "PII_OWNER_SESSION_REQUIRED" | "PII_TENANT_MISMATCH" => {
            ServerError::DatabasePermissionDenied
        }
        _ => map_pg_error(error),
    }
}

/// Reads PostgreSQL `clock_timestamp()` as Unix epoch microseconds.
pub fn read_db_now_us(tx: &mut Transaction<'_>) -> Result<i64, ServerError> {
    let row = tx
        .query_one("SELECT clock_timestamp()", &[])
        .map_err(|e| map_pii_pg_error(&e))?;
    micros_col(&row, 0)
}

fn fixed_col<const N: usize>(row: &Row, idx: usize) -> Result<[u8; N], ServerError> {
    let raw: Vec<u8> = row
        .try_get(idx)
        .map_err(|_| ServerError::InvalidDatabaseValue)?;
    <[u8; N]>::try_from(raw.as_slice()).map_err(|_| ServerError::InvalidDatabaseValue)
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
