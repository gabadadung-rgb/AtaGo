//! Offline store roster snapshot CBOR codec, Ed25519 signature preimage, and SQLCipher persistence
//! with strict anti-rollback and anti-rewind peer head tracking (ADR-0143).

use std::collections::BTreeSet;

use atago_core::actor_record::ActorStatus;
use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::constants::{
    ED25519_PUBKEY_LEN, ED25519_SIG_LEN, GENESIS_DEVICE_HEAD, HASH_LEN, MLDSA65_PUBKEY_LEN,
    UUID_LEN,
};
use atago_core::device_record::DeviceStatus;
use atago_core::error::DomainError;
use atago_core::ids::{ActorId, DeviceId, Hash32};
use atago_core::signature::verify_ed25519;
use rusqlite::{params, OptionalExtension, Transaction, TransactionBehavior};

use crate::{map_statement_error, LocalDb};

/// Current canonical schema version for `StoreRosterSnapshot`.
pub const STORE_ROSTER_SCHEMA_V1: u64 = 1;
/// Domain-separated Ed25519 signature prefix for store roster distribution (`ADR-0143`).
pub const STORE_ROSTER_SIG_PREFIX: &[u8] = b"ATAGO_STORE_ROSTER_V1:";
/// Lowest valid roster sequence number issued by the server (first roster is seq 1).
const ROSTER_SEQ_MIN: u64 = 1;

const TIER_STANDARD_LABEL: &str = "STANDARD";
const TIER_HIGH_VALUE_LABEL: &str = "HIGH_VALUE";
const OWNER_KEY_ACTIVE: &str = "ACTIVE";
const OWNER_KEY_GRACE: &str = "GRACE";
const OWNER_KEY_REVOKED: &str = "REVOKED";
const DEVICE_STATUS_ACTIVE: &str = "ACTIVE";
const DEVICE_STATUS_STALE: &str = "STALE";
const DEVICE_STATUS_REVOKED: &str = "REVOKED";
const ACTOR_STATUS_ACTIVE: &str = "ACTIVE";
const ACTOR_STATUS_SUSPENDED: &str = "SUSPENDED";
const ACTOR_STATUS_REVOKED: &str = "REVOKED";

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

/// Store risk classification determining LAN roster staleness policy (`ADR-0143`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreRiskTier {
    Standard,
    HighValue,
}

impl StoreRiskTier {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Standard => TIER_STANDARD_LABEL,
            Self::HighValue => TIER_HIGH_VALUE_LABEL,
        }
    }

    fn parse(raw: &str) -> Result<Self, DomainError> {
        match raw {
            TIER_STANDARD_LABEL => Ok(Self::Standard),
            TIER_HIGH_VALUE_LABEL => Ok(Self::HighValue),
            _ => Err(DomainError::MalformedCbor),
        }
    }
}

/// Lifecycle state of a tenant owner signing key in the distributed roster.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RosterOwnerKeyStatus {
    Active,
    Grace,
    Revoked,
}

impl RosterOwnerKeyStatus {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Active => OWNER_KEY_ACTIVE,
            Self::Grace => OWNER_KEY_GRACE,
            Self::Revoked => OWNER_KEY_REVOKED,
        }
    }

    fn parse(raw: &str) -> Result<Self, DomainError> {
        match raw {
            OWNER_KEY_ACTIVE => Ok(Self::Active),
            OWNER_KEY_GRACE => Ok(Self::Grace),
            OWNER_KEY_REVOKED => Ok(Self::Revoked),
            _ => Err(DomainError::MalformedCbor),
        }
    }
}

/// Tenant owner public key trusted (or revoked) by peers verifying capability certs offline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RosterOwnerKey {
    pub key_id: [u8; UUID_LEN],
    pub ed25519_pub: [u8; ED25519_PUBKEY_LEN],
    pub status: RosterOwnerKeyStatus,
}

/// Device public keys, current standing, and last server-acknowledged head hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RosterDeviceEntry {
    pub device_id: DeviceId,
    pub ed25519_pub: [u8; ED25519_PUBKEY_LEN],
    pub mldsa65_pub: [u8; MLDSA65_PUBKEY_LEN],
    pub status: DeviceStatus,
    pub server_device_head_hash: Hash32,
}

/// Registered actor public key and standing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RosterActorEntry {
    pub actor_id: ActorId,
    pub ed25519_pub: [u8; ED25519_PUBKEY_LEN],
    pub status: ActorStatus,
}

/// Signed capability certificate entry distributed in the store roster.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RosterCertEntry {
    pub cert_id: [u8; UUID_LEN],
    pub subject_actor_id: ActorId,
    pub cert_cbor: Vec<u8>,
    pub owner_sig_ed25519: [u8; ED25519_SIG_LEN],
    pub revoked: bool,
}

/// Authoritative server roster snapshot cached in local SQLCipher (`store_roster_cache`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreRosterSnapshot {
    pub schema: u64,
    pub tenant_id: [u8; UUID_LEN],
    pub roster_seq: u64,
    pub issued_at_micros: i64,
    pub store_tier: StoreRiskTier,
    pub owner_keys: Vec<RosterOwnerKey>,
    pub devices: Vec<RosterDeviceEntry>,
    pub actors: Vec<RosterActorEntry>,
    pub certs: Vec<RosterCertEntry>,
    pub revoked_cert_ids: BTreeSet<[u8; UUID_LEN]>,
    pub server_roster_sig: Option<[u8; ED25519_SIG_LEN]>,
}

/// Loaded roster snapshot paired with its local receipt timestamp.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredStoreRoster {
    pub snapshot: StoreRosterSnapshot,
    pub received_at_micros: i64,
}

/// Outcome of persisting a candidate store roster snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RosterSaveOutcome {
    Saved,
    RollbackRejected,
}

impl StoreRosterSnapshot {
    /// Builds the exact domain-separated signature preimage (`ATAGO_STORE_ROSTER_V1: || body_cbor`).
    pub fn signature_preimage(&self) -> Result<Vec<u8>, DomainError> {
        let body = encode_roster_cbor(self, false)?;
        let mut out = Vec::with_capacity(STORE_ROSTER_SIG_PREFIX.len() + body.len());
        out.extend_from_slice(STORE_ROSTER_SIG_PREFIX);
        out.extend_from_slice(&body);
        Ok(out)
    }

    /// Encodes the snapshot as deterministic CBOR, including `server_roster_sig` when present.
    pub fn to_wire_cbor(&self) -> Result<Vec<u8>, DomainError> {
        encode_roster_cbor(self, true)
    }

    /// Strictly decodes a roster received over the wire (known schema, `roster_seq >= 1`).
    pub fn from_wire_cbor(bytes: &[u8]) -> Result<Self, DomainError> {
        let snapshot = decode_roster_fields(bytes)?;
        if snapshot.roster_seq < ROSTER_SEQ_MIN {
            return Err(DomainError::MalformedCbor);
        }
        Ok(snapshot)
    }

    /// Verifies `server_roster_sig` against `trusted_server_roster_pub` in strict Ed25519 mode.
    pub fn verify_server_signature(
        &self,
        trusted_server_roster_pub: &[u8; ED25519_PUBKEY_LEN],
    ) -> Result<(), DomainError> {
        let sig = self
            .server_roster_sig
            .as_ref()
            .ok_or(DomainError::BadSignature)?;
        let preimage = self.signature_preimage()?;
        verify_ed25519(trusted_server_roster_pub, &preimage, sig)
    }
}

fn device_status_str(status: DeviceStatus) -> &'static str {
    match status {
        DeviceStatus::Active => DEVICE_STATUS_ACTIVE,
        DeviceStatus::Stale => DEVICE_STATUS_STALE,
        DeviceStatus::Revoked => DEVICE_STATUS_REVOKED,
    }
}

fn parse_device_status(raw: &str) -> Result<DeviceStatus, DomainError> {
    match raw {
        DEVICE_STATUS_ACTIVE => Ok(DeviceStatus::Active),
        DEVICE_STATUS_STALE => Ok(DeviceStatus::Stale),
        DEVICE_STATUS_REVOKED => Ok(DeviceStatus::Revoked),
        _ => Err(DomainError::MalformedCbor),
    }
}

fn actor_status_str(status: ActorStatus) -> &'static str {
    match status {
        ActorStatus::Active => ACTOR_STATUS_ACTIVE,
        ActorStatus::Suspended => ACTOR_STATUS_SUSPENDED,
        ActorStatus::Revoked => ACTOR_STATUS_REVOKED,
    }
}

fn parse_actor_status(raw: &str) -> Result<ActorStatus, DomainError> {
    match raw {
        ACTOR_STATUS_ACTIVE => Ok(ActorStatus::Active),
        ACTOR_STATUS_SUSPENDED => Ok(ActorStatus::Suspended),
        ACTOR_STATUS_REVOKED => Ok(ActorStatus::Revoked),
        _ => Err(DomainError::MalformedCbor),
    }
}

fn encode_owner_keys(keys: &[RosterOwnerKey]) -> Vec<Vec<(&'static str, CborValue<'_>)>> {
    keys.iter()
        .map(|k| {
            vec![
                (KEY_KEY_ID, CborValue::Bytes(&k.key_id)),
                (KEY_ED25519_PUB, CborValue::Bytes(&k.ed25519_pub)),
                (KEY_STATUS, CborValue::Text(k.status.as_str())),
            ]
        })
        .collect()
}

fn encode_devices(devices: &[RosterDeviceEntry]) -> Vec<Vec<(&'static str, CborValue<'_>)>> {
    devices
        .iter()
        .map(|d| {
            vec![
                (KEY_DEVICE_ID, CborValue::Bytes(d.device_id.as_bytes())),
                (KEY_ED25519_PUB, CborValue::Bytes(&d.ed25519_pub)),
                (KEY_MLDSA65_PUB, CborValue::Bytes(&d.mldsa65_pub)),
                (KEY_STATUS, CborValue::Text(device_status_str(d.status))),
                (
                    KEY_SERVER_DEVICE_HEAD_HASH,
                    CborValue::Bytes(d.server_device_head_hash.as_bytes()),
                ),
            ]
        })
        .collect()
}

fn encode_actors(actors: &[RosterActorEntry]) -> Vec<Vec<(&'static str, CborValue<'_>)>> {
    actors
        .iter()
        .map(|a| {
            vec![
                (KEY_ACTOR_ID, CborValue::Bytes(a.actor_id.as_bytes())),
                (KEY_ED25519_PUB, CborValue::Bytes(&a.ed25519_pub)),
                (KEY_STATUS, CborValue::Text(actor_status_str(a.status))),
            ]
        })
        .collect()
}

fn encode_certs(certs: &[RosterCertEntry]) -> Vec<Vec<(&'static str, CborValue<'_>)>> {
    certs
        .iter()
        .map(|c| {
            vec![
                (KEY_CERT_ID, CborValue::Bytes(&c.cert_id)),
                (
                    KEY_SUBJECT_ACTOR_ID,
                    CborValue::Bytes(c.subject_actor_id.as_bytes()),
                ),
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

fn pack_revoked_ids(ids: &BTreeSet<[u8; UUID_LEN]>) -> Vec<u8> {
    let mut out = Vec::with_capacity(ids.len() * UUID_LEN);
    for id in ids {
        out.extend_from_slice(id);
    }
    out
}

fn validate_snapshot_basics(snapshot: &StoreRosterSnapshot) -> Result<u64, DomainError> {
    if snapshot.schema != STORE_ROSTER_SCHEMA_V1 {
        return Err(DomainError::InvalidSchemaVersion);
    }
    if snapshot.roster_seq < 1 {
        return Err(DomainError::MalformedCbor);
    }
    u64::try_from(snapshot.issued_at_micros).map_err(|_| DomainError::InvalidTimestamp)
}

fn encode_roster_cbor(
    snapshot: &StoreRosterSnapshot,
    include_sig: bool,
) -> Result<Vec<u8>, DomainError> {
    let issued_u64 = validate_snapshot_basics(snapshot)?;
    let revoked_packed = pack_revoked_ids(&snapshot.revoked_cert_ids);
    let mut map = vec![
        (KEY_SCHEMA, CborValue::Uint(snapshot.schema)),
        (KEY_TENANT_ID, CborValue::Bytes(&snapshot.tenant_id)),
        (KEY_ROSTER_SEQ, CborValue::Uint(snapshot.roster_seq)),
        (KEY_ISSUED_AT_MICROS, CborValue::Uint(issued_u64)),
        (
            KEY_STORE_TIER,
            CborValue::Text(snapshot.store_tier.as_str()),
        ),
        (
            KEY_OWNER_KEYS,
            CborValue::MapList(encode_owner_keys(&snapshot.owner_keys)),
        ),
        (
            KEY_DEVICES,
            CborValue::MapList(encode_devices(&snapshot.devices)),
        ),
        (
            KEY_ACTORS,
            CborValue::MapList(encode_actors(&snapshot.actors)),
        ),
        (KEY_CERTS, CborValue::MapList(encode_certs(&snapshot.certs))),
        (KEY_REVOKED_CERT_IDS, CborValue::Bytes(&revoked_packed)),
    ];
    if include_sig {
        if let Some(sig) = snapshot.server_roster_sig.as_ref() {
            map.push((KEY_SERVER_ROSTER_SIG, CborValue::Bytes(sig)));
        }
    }
    encode(&CborValue::Map(map))
}

fn field<'a>(entries: &'a [(&'a str, CborValue<'a>)], key: &str) -> Option<&'a CborValue<'a>> {
    entries.iter().find(|(k, _)| *k == key).map(|(_, v)| v)
}

fn read_bytes_fixed<const N: usize>(
    entries: &[(&str, CborValue<'_>)],
    key: &str,
) -> Result<[u8; N], DomainError> {
    match field(entries, key) {
        Some(CborValue::Bytes(raw)) => {
            <[u8; N]>::try_from(*raw).map_err(|_| DomainError::MalformedCbor)
        }
        _ => Err(DomainError::MalformedCbor),
    }
}

fn read_text<'a>(
    entries: &'a [(&'a str, CborValue<'a>)],
    key: &str,
) -> Result<&'a str, DomainError> {
    match field(entries, key) {
        Some(CborValue::Text(text)) => Ok(*text),
        _ => Err(DomainError::MalformedCbor),
    }
}

fn read_uint(entries: &[(&str, CborValue<'_>)], key: &str) -> Result<u64, DomainError> {
    match field(entries, key) {
        Some(CborValue::Uint(v)) => Ok(*v),
        _ => Err(DomainError::MalformedCbor),
    }
}

fn read_map_list<'a>(
    entries: &'a [(&'a str, CborValue<'a>)],
    key: &str,
) -> Result<&'a [Vec<(&'a str, CborValue<'a>)>], DomainError> {
    match field(entries, key) {
        Some(CborValue::MapList(items)) => Ok(items.as_slice()),
        Some(CborValue::TextList(empty)) if empty.is_empty() => Ok(&[]),
        _ => Err(DomainError::MalformedCbor),
    }
}

fn decode_owner_keys(
    entries: &[(&str, CborValue<'_>)],
) -> Result<Vec<RosterOwnerKey>, DomainError> {
    let list = read_map_list(entries, KEY_OWNER_KEYS)?;
    let mut out = Vec::with_capacity(list.len());
    for item in list {
        out.push(RosterOwnerKey {
            key_id: read_bytes_fixed::<UUID_LEN>(item, KEY_KEY_ID)?,
            ed25519_pub: read_bytes_fixed::<ED25519_PUBKEY_LEN>(item, KEY_ED25519_PUB)?,
            status: RosterOwnerKeyStatus::parse(read_text(item, KEY_STATUS)?)?,
        });
    }
    Ok(out)
}

fn decode_devices(
    entries: &[(&str, CborValue<'_>)],
) -> Result<Vec<RosterDeviceEntry>, DomainError> {
    let list = read_map_list(entries, KEY_DEVICES)?;
    let mut out = Vec::with_capacity(list.len());
    for item in list {
        out.push(RosterDeviceEntry {
            device_id: DeviceId::from_bytes(read_bytes_fixed::<UUID_LEN>(item, KEY_DEVICE_ID)?),
            ed25519_pub: read_bytes_fixed::<ED25519_PUBKEY_LEN>(item, KEY_ED25519_PUB)?,
            mldsa65_pub: read_bytes_fixed::<MLDSA65_PUBKEY_LEN>(item, KEY_MLDSA65_PUB)?,
            status: parse_device_status(read_text(item, KEY_STATUS)?)?,
            server_device_head_hash: Hash32::from_bytes(read_bytes_fixed::<HASH_LEN>(
                item,
                KEY_SERVER_DEVICE_HEAD_HASH,
            )?),
        });
    }
    Ok(out)
}

fn decode_actors(entries: &[(&str, CborValue<'_>)]) -> Result<Vec<RosterActorEntry>, DomainError> {
    let list = read_map_list(entries, KEY_ACTORS)?;
    let mut out = Vec::with_capacity(list.len());
    for item in list {
        out.push(RosterActorEntry {
            actor_id: ActorId::from_bytes(read_bytes_fixed::<UUID_LEN>(item, KEY_ACTOR_ID)?),
            ed25519_pub: read_bytes_fixed::<ED25519_PUBKEY_LEN>(item, KEY_ED25519_PUB)?,
            status: parse_actor_status(read_text(item, KEY_STATUS)?)?,
        });
    }
    Ok(out)
}

fn decode_certs(entries: &[(&str, CborValue<'_>)]) -> Result<Vec<RosterCertEntry>, DomainError> {
    let list = read_map_list(entries, KEY_CERTS)?;
    let mut out = Vec::with_capacity(list.len());
    for item in list {
        let cert_cbor = match field(item, KEY_CERT_CBOR) {
            Some(CborValue::Bytes(raw)) => raw.to_vec(),
            _ => return Err(DomainError::MalformedCbor),
        };
        let revoked = match read_uint(item, KEY_REVOKED)? {
            0 => false,
            1 => true,
            _ => return Err(DomainError::MalformedCbor),
        };
        out.push(RosterCertEntry {
            cert_id: read_bytes_fixed::<UUID_LEN>(item, KEY_CERT_ID)?,
            subject_actor_id: ActorId::from_bytes(read_bytes_fixed::<UUID_LEN>(
                item,
                KEY_SUBJECT_ACTOR_ID,
            )?),
            cert_cbor,
            owner_sig_ed25519: read_bytes_fixed::<ED25519_SIG_LEN>(item, KEY_OWNER_SIG_ED25519)?,
            revoked,
        });
    }
    Ok(out)
}

fn decode_revoked_cert_ids(
    entries: &[(&str, CborValue<'_>)],
) -> Result<BTreeSet<[u8; UUID_LEN]>, DomainError> {
    let raw = match field(entries, KEY_REVOKED_CERT_IDS) {
        Some(CborValue::Bytes(bytes)) => *bytes,
        _ => return Err(DomainError::MalformedCbor),
    };
    if raw.len() % UUID_LEN != 0 {
        return Err(DomainError::MalformedCbor);
    }
    let mut out = BTreeSet::new();
    for chunk in raw.chunks_exact(UUID_LEN) {
        let id = <[u8; UUID_LEN]>::try_from(chunk).map_err(|_| DomainError::MalformedCbor)?;
        out.insert(id);
    }
    Ok(out)
}

fn decode_roster_fields(bytes: &[u8]) -> Result<StoreRosterSnapshot, DomainError> {
    let root = decode_deterministic(bytes).map_err(|_| DomainError::MalformedCbor)?;
    let CborValue::Map(ref entries) = root else {
        return Err(DomainError::MalformedCbor);
    };
    let schema = read_uint(entries, KEY_SCHEMA)?;
    if schema != STORE_ROSTER_SCHEMA_V1 {
        return Err(DomainError::InvalidSchemaVersion);
    }
    let issued_u64 = read_uint(entries, KEY_ISSUED_AT_MICROS)?;
    let issued_at_micros = i64::try_from(issued_u64).map_err(|_| DomainError::InvalidTimestamp)?;
    let server_roster_sig = match field(entries, KEY_SERVER_ROSTER_SIG) {
        Some(CborValue::Bytes(raw)) => {
            Some(<[u8; ED25519_SIG_LEN]>::try_from(*raw).map_err(|_| DomainError::MalformedCbor)?)
        }
        Some(_) => return Err(DomainError::MalformedCbor),
        None => None,
    };
    Ok(StoreRosterSnapshot {
        schema,
        tenant_id: read_bytes_fixed::<UUID_LEN>(entries, KEY_TENANT_ID)?,
        roster_seq: read_uint(entries, KEY_ROSTER_SEQ)?,
        issued_at_micros,
        store_tier: StoreRiskTier::parse(read_text(entries, KEY_STORE_TIER)?)
            .map_err(|_| DomainError::MalformedCbor)?,
        owner_keys: decode_owner_keys(entries)?,
        devices: decode_devices(entries)?,
        actors: decode_actors(entries)?,
        certs: decode_certs(entries)?,
        revoked_cert_ids: decode_revoked_cert_ids(entries)
            .map_err(|_| DomainError::MalformedCbor)?,
        server_roster_sig,
    })
}

/// Decodes the local SQLCipher copy; any defect is reported as database corruption.
fn decode_roster_cbor(bytes: &[u8]) -> Result<StoreRosterSnapshot, DomainError> {
    decode_roster_fields(bytes).map_err(|_| DomainError::DatabaseCorrupt)
}

fn update_peer_heads_from_roster(
    tx: &Transaction<'_>,
    roster_seq: i64,
    devices: &[RosterDeviceEntry],
) -> Result<(), DomainError> {
    for dev in devices {
        let dev_bytes = dev.device_id.as_bytes().as_slice();
        let srv_head = dev.server_device_head_hash.as_bytes().as_slice();
        tx.execute(
            "INSERT OR IGNORE INTO peer_known_chain_heads(device_id, head_hash) VALUES (?1, ?2)",
            params![dev_bytes, GENESIS_DEVICE_HEAD.as_slice()],
        )
        .map_err(map_statement_error)?;
        let known_before: i64 = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM peer_known_chain_heads \
                 WHERE device_id = ?1 AND head_hash = ?2)",
                params![dev_bytes, srv_head],
                |row| row.get(0),
            )
            .map_err(map_statement_error)?;
        let existing_cur: Option<Vec<u8>> = tx
            .query_row(
                "SELECT current_head FROM peer_device_heads WHERE device_id = ?1",
                params![dev_bytes],
                |row| row.get(0),
            )
            .optional()
            .map_err(map_statement_error)?;
        match (existing_cur, known_before != 0) {
            (Some(_), true) => {
                tx.execute(
                    "UPDATE peer_device_heads SET last_server_head = ?2, updated_at_seq = ?3 \
                     WHERE device_id = ?1",
                    params![dev_bytes, srv_head, roster_seq],
                )
                .map_err(map_statement_error)?;
            }
            _ => {
                tx.execute(
                    "INSERT INTO peer_device_heads(device_id, current_head, last_server_head, updated_at_seq) \
                     VALUES (?1, ?2, ?2, ?3) \
                     ON CONFLICT(device_id) DO UPDATE SET \
                       current_head = excluded.current_head, \
                       last_server_head = excluded.last_server_head, \
                       updated_at_seq = excluded.updated_at_seq",
                    params![dev_bytes, srv_head, roster_seq],
                )
                .map_err(map_statement_error)?;
                tx.execute(
                    "INSERT OR IGNORE INTO peer_known_chain_heads(device_id, head_hash) VALUES (?1, ?2)",
                    params![dev_bytes, srv_head],
                )
                .map_err(map_statement_error)?;
            }
        }
    }
    Ok(())
}

/// A roster is a rollback when its sequence is lower, or equal with an older issue time (ADR-0143).
const fn is_roster_rollback(seq: i64, issued: i64, prev_seq: i64, prev_issued: i64) -> bool {
    seq < prev_seq || (seq == prev_seq && issued < prev_issued)
}

pub(crate) fn save_store_roster(
    db: &LocalDb,
    snapshot: &StoreRosterSnapshot,
    received_at_micros: i64,
    trusted_server_roster_pub: Option<&[u8; ED25519_PUBKEY_LEN]>,
) -> Result<RosterSaveOutcome, DomainError> {
    if received_at_micros < 0 {
        return Err(DomainError::InvalidTimestamp);
    }
    let roster_cbor = encode_roster_cbor(snapshot, true)?;
    if let Some(server_pub) = trusted_server_roster_pub {
        snapshot.verify_server_signature(server_pub)?;
    }
    let seq_i64 =
        i64::try_from(snapshot.roster_seq).map_err(|_| DomainError::CborLengthOverflow)?;
    let tx = Transaction::new_unchecked(&db.conn, TransactionBehavior::Immediate)
        .map_err(map_statement_error)?;
    let existing: Option<(i64, i64)> = tx
        .query_row(
            "SELECT roster_seq, issued_at_micros FROM store_roster_cache WHERE tenant_id = ?1",
            params![snapshot.tenant_id.as_slice()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(map_statement_error)?;
    if let Some((prev_seq, prev_issued)) = existing {
        if is_roster_rollback(seq_i64, snapshot.issued_at_micros, prev_seq, prev_issued) {
            return Ok(RosterSaveOutcome::RollbackRejected);
        }
    }
    tx.execute(
        "INSERT INTO store_roster_cache(\
            tenant_id, roster_seq, issued_at_micros, received_at_micros, store_tier, roster_cbor\
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6) \
         ON CONFLICT(tenant_id) DO UPDATE SET \
            roster_seq = excluded.roster_seq, \
            issued_at_micros = excluded.issued_at_micros, \
            received_at_micros = excluded.received_at_micros, \
            store_tier = excluded.store_tier, \
            roster_cbor = excluded.roster_cbor",
        params![
            snapshot.tenant_id.as_slice(),
            seq_i64,
            snapshot.issued_at_micros,
            received_at_micros,
            snapshot.store_tier.as_str(),
            roster_cbor,
        ],
    )
    .map_err(map_statement_error)?;
    update_peer_heads_from_roster(&tx, seq_i64, &snapshot.devices)?;
    tx.commit().map_err(map_statement_error)?;
    Ok(RosterSaveOutcome::Saved)
}

pub(crate) fn load_store_roster(
    db: &LocalDb,
    tenant_id: &[u8; UUID_LEN],
) -> Result<Option<StoredStoreRoster>, DomainError> {
    let row: Option<(Vec<u8>, i64)> = db
        .conn
        .query_row(
            "SELECT roster_cbor, received_at_micros FROM store_roster_cache WHERE tenant_id = ?1",
            params![tenant_id.as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(map_statement_error)?;
    match row {
        None => Ok(None),
        Some((cbor, received_at_micros)) => {
            if received_at_micros < 0 {
                return Err(DomainError::DatabaseCorrupt);
            }
            let snapshot = decode_roster_cbor(&cbor)?;
            if snapshot.tenant_id != *tenant_id {
                return Err(DomainError::DatabaseCorrupt);
            }
            Ok(Some(StoredStoreRoster {
                snapshot,
                received_at_micros,
            }))
        }
    }
}

pub(crate) fn read_peer_device_head(
    db: &LocalDb,
    device_id: &DeviceId,
) -> Result<Option<Hash32>, DomainError> {
    let raw: Option<Vec<u8>> = db
        .conn
        .query_row(
            "SELECT current_head FROM peer_device_heads WHERE device_id = ?1",
            params![device_id.as_bytes().as_slice()],
            |r| r.get(0),
        )
        .optional()
        .map_err(map_statement_error)?;
    match raw {
        None => Ok(None),
        Some(bytes) => {
            let fixed = <[u8; HASH_LEN]>::try_from(bytes.as_slice())
                .map_err(|_| DomainError::DatabaseCorrupt)?;
            Ok(Some(Hash32::from_bytes(fixed)))
        }
    }
}
