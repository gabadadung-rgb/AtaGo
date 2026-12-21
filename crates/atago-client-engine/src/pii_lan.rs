//! LAN peer exchange for the PII side-channel (`LanPiiSyncBatch`)
//! (`RFC party-pii-sidechannel-v1` Addendum `H5-beta` `E-05`, `U-05`, `N-03`, `K-3`).
//!
//! Never compressed (`AGZ\x01` rejected fail-closed), canonical CBOR with closed keys,
//! bounded to `<= 64` entries per list, and manual redacted `Debug`.

use std::fmt;

use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::constants::{ED25519_PUBKEY_LEN, UUID_LEN};
use atago_core::idle_lock::MonotonicMicros;
use atago_core::pii_envelope::{
    decode_envelope, unframe_envelope, verify, verify_tombstone, MergeOutcome, PiiBody, PiiChannel,
    PiiOp, PiiRejectCode, PiiServerKey, PiiTrust, ServerKeyState,
};
use atago_core::signer::{ActorSignerPort, DeviceMldsaSignerPort};
use atago_core::vault_unlock::VaultSessionPort;
use atago_vault_sql::guarded::GuardedDb;
use atago_vault_sql::pii_store::PiiStoreError;
use atago_zstd_frame::FRAME_MAGIC;

use crate::pii_ram_index::PiiRamIndex;

/// Maximum frames/tombstones/verify keys carried in one `LanPiiSyncBatch`.
pub const MAX_LAN_PII_BATCH_ITEMS: usize = 64;
/// Maximum raw CBOR body size accepted for a `LanPiiSyncBatch`.
pub const MAX_LAN_PII_BATCH_BYTES: usize = 512 * 1024;
/// Maximum size of one tombstone CBOR blob in `LanPiiSyncBatch`.
pub const MAX_LAN_PII_TOMBSTONE_BYTES: usize = 8192;

const KEY_ACTIVE_FRAMES: &str = "active_frames";
const KEY_TOMBSTONES: &str = "tombstones";
const KEY_VERIFY_KEYS: &str = "verify_keys";
const KEY_FRAME: &str = "frame";
const KEY_TOMBSTONE: &str = "tombstone";
const KEY_KEY_ID: &str = "key_id";
const KEY_ED25519_PUB: &str = "ed25519_pub";
const KEY_STATE: &str = "state";

type CborEntry<'a> = (&'a str, CborValue<'a>);
type CborRow<'a> = Vec<CborEntry<'a>>;

/// Structured error returned by LAN PII codec and ingest operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LanPiiError {
    CompressionForbidden,
    MalformedBatch,
    TooManyItems,
    Reject(PiiRejectCode),
    Store(PiiStoreError),
}

impl From<PiiRejectCode> for LanPiiError {
    fn from(err: PiiRejectCode) -> Self {
        Self::Reject(err)
    }
}

impl From<PiiStoreError> for LanPiiError {
    fn from(err: PiiStoreError) -> Self {
        Self::Store(err)
    }
}

impl fmt::Display for LanPiiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CompressionForbidden => f.write_str("lan pii batch compression forbidden"),
            Self::MalformedBatch => f.write_str("lan pii batch malformed CBOR"),
            Self::TooManyItems => f.write_str("lan pii batch exceeds 64 items"),
            Self::Reject(code) => write!(f, "lan pii batch rejected: {code}"),
            Self::Store(err) => write!(f, "lan pii store error: {err}"),
        }
    }
}

impl std::error::Error for LanPiiError {}

/// Canonical uncompressed LAN PII sync batch (`<= 64` items per list).
pub struct LanPiiSyncBatch {
    pub active_frames: Vec<Vec<u8>>,
    pub tombstones: Vec<Vec<u8>>,
    pub verify_keys: Vec<PiiServerKey>,
}

impl fmt::Debug for LanPiiSyncBatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LanPiiSyncBatch")
            .field("active_frames", &self.active_frames.len())
            .field("tombstones", &self.tombstones.len())
            .field("verify_keys", &self.verify_keys.len())
            .finish()
    }
}

/// Summary report returned by [`apply_lan_pii_batch`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LanPiiApplyReport {
    pub verify_keys_updated: usize,
    pub tombstones_inserted: usize,
    pub upserts_applied: usize,
}

/// Parameters bundling trust & clock context for [`apply_lan_pii_batch`].
pub struct LanPiiApplyContext<'a> {
    pub trust: &'a PiiTrust<'a>,
    pub now_mono: MonotonicMicros,
    pub now_wall_us: i64,
}

/// Encodes [`LanPiiSyncBatch`] into canonical uncompressed CBOR.
pub fn encode_lan_pii_batch(batch: &LanPiiSyncBatch) -> Result<Vec<u8>, LanPiiError> {
    check_limits(batch)?;
    let frames: Vec<CborRow<'_>> = batch
        .active_frames
        .iter()
        .map(|f| vec![(KEY_FRAME, CborValue::Bytes(f.as_slice()))])
        .collect();
    let tombstones: Vec<CborRow<'_>> = batch
        .tombstones
        .iter()
        .map(|t| vec![(KEY_TOMBSTONE, CborValue::Bytes(t.as_slice()))])
        .collect();
    let keys: Vec<CborRow<'_>> = batch.verify_keys.iter().map(key_to_row).collect();
    let root = CborValue::Map(vec![
        (KEY_ACTIVE_FRAMES, CborValue::MapList(frames)),
        (KEY_TOMBSTONES, CborValue::MapList(tombstones)),
        (KEY_VERIFY_KEYS, CborValue::MapList(keys)),
    ]);
    let bytes = encode(&root).map_err(|_| LanPiiError::MalformedBatch)?;
    if bytes.len() > MAX_LAN_PII_BATCH_BYTES {
        return Err(LanPiiError::MalformedBatch);
    }
    Ok(bytes)
}

/// Decodes a canonical uncompressed CBOR [`LanPiiSyncBatch`], rejecting unknown keys and `AGZ\x01`.
pub fn decode_lan_pii_batch(bytes: &[u8]) -> Result<LanPiiSyncBatch, LanPiiError> {
    if bytes.starts_with(&FRAME_MAGIC) {
        return Err(LanPiiError::CompressionForbidden);
    }
    if bytes.is_empty() || bytes.len() > MAX_LAN_PII_BATCH_BYTES {
        return Err(LanPiiError::MalformedBatch);
    }
    let root = decode_deterministic(bytes).map_err(|_| LanPiiError::MalformedBatch)?;
    let canonical = encode(&root).map_err(|_| LanPiiError::MalformedBatch)?;
    if canonical != bytes {
        return Err(LanPiiError::MalformedBatch);
    }
    let CborValue::Map(entries) = root else {
        return Err(LanPiiError::MalformedBatch);
    };
    ensure_exact_keys(
        &entries,
        &[KEY_ACTIVE_FRAMES, KEY_TOMBSTONES, KEY_VERIFY_KEYS],
    )?;
    let active_frames = decode_bytes_list(read_rows(&entries, KEY_ACTIVE_FRAMES)?, KEY_FRAME)?;
    let tombstones = decode_bytes_list(read_rows(&entries, KEY_TOMBSTONES)?, KEY_TOMBSTONE)?;
    let verify_keys = decode_verify_keys(read_rows(&entries, KEY_VERIFY_KEYS)?)?;
    let batch = LanPiiSyncBatch {
        active_frames,
        tombstones,
        verify_keys,
    };
    check_limits(&batch)?;
    Ok(batch)
}

/// Applies an incoming peer [`LanPiiSyncBatch`] fail-closed:
/// 1. Append-only `verify_keys` (`VerifyKeyConflict` fails closed).
/// 2. Historical `verify_tombstone` (no live `ACTIVE` or `±15m` clock-drift checks) -> purge RAM.
/// 3. LAN `verify` on `active_frames` (`PiiOp::Erase` -> `EraseMustBeOnline`,
///    already-tombstoned `party_ref` -> `PartyRefErased` anti-resurrection).
pub fn apply_lan_pii_batch<A, M, V>(
    guard: &mut GuardedDb<A, M>,
    session: &mut V,
    ram_index: &mut PiiRamIndex,
    ctx: &LanPiiApplyContext<'_>,
    batch: &LanPiiSyncBatch,
) -> Result<LanPiiApplyReport, LanPiiError>
where
    A: ActorSignerPort,
    M: DeviceMldsaSignerPort,
    V: VaultSessionPort,
{
    check_limits(batch)?;
    let (g, s, r, t) = (guard, session, ram_index, ctx.trust);
    let verify_keys_updated =
        g.upsert_pii_verify_keys(s, ctx.now_mono, &t.tenant_id, &batch.verify_keys)?;
    let stored_keys = g.list_pii_verify_keys(&t.tenant_id)?;
    let merged_keys = merge_keys(&stored_keys, t.server_keys);
    let trust = PiiTrust {
        channel: PiiChannel::Lan,
        server_keys: &merged_keys,
        ..*t
    };
    let tombstones_inserted = apply_tombstones(g, s, r, &trust, ctx.now_mono, &batch.tombstones)?;
    let upserts_applied = apply_active_frames(
        g,
        s,
        r,
        &trust,
        ctx.now_mono,
        ctx.now_wall_us,
        &batch.active_frames,
    )?;
    Ok(LanPiiApplyReport {
        verify_keys_updated,
        tombstones_inserted,
        upserts_applied,
    })
}

fn check_limits(batch: &LanPiiSyncBatch) -> Result<(), LanPiiError> {
    if batch.active_frames.len() > MAX_LAN_PII_BATCH_ITEMS
        || batch.tombstones.len() > MAX_LAN_PII_BATCH_ITEMS
        || batch.verify_keys.len() > MAX_LAN_PII_BATCH_ITEMS
    {
        return Err(LanPiiError::TooManyItems);
    }
    if batch
        .tombstones
        .iter()
        .any(|t| t.is_empty() || t.len() > MAX_LAN_PII_TOMBSTONE_BYTES)
    {
        return Err(LanPiiError::MalformedBatch);
    }
    Ok(())
}

fn apply_tombstones<A, M, V>(
    guard: &mut GuardedDb<A, M>,
    session: &mut V,
    ram_index: &mut PiiRamIndex,
    trust: &PiiTrust<'_>,
    now_mono: MonotonicMicros,
    tombstones: &[Vec<u8>],
) -> Result<usize, LanPiiError>
where
    A: ActorSignerPort,
    M: DeviceMldsaSignerPort,
    V: VaultSessionPort,
{
    let mut inserted = 0usize;
    for raw in tombstones {
        let verified = verify_tombstone(raw, trust)?;
        if guard.apply_verified_pii_tombstone(session, now_mono, &verified, raw)? {
            inserted = inserted.saturating_add(1);
        }
        ram_index.remove_party(&verified.party_ref);
    }
    Ok(inserted)
}

fn apply_active_frames<A, M, V>(
    guard: &mut GuardedDb<A, M>,
    session: &mut V,
    ram_index: &mut PiiRamIndex,
    trust: &PiiTrust<'_>,
    now_mono: MonotonicMicros,
    now_wall_us: i64,
    frames: &[Vec<u8>],
) -> Result<usize, LanPiiError>
where
    A: ActorSignerPort,
    M: DeviceMldsaSignerPort,
    V: VaultSessionPort,
{
    let mut applied = 0usize;
    for frame in frames {
        if apply_one_active_frame(
            guard,
            session,
            ram_index,
            trust,
            now_mono,
            now_wall_us,
            frame,
        )? {
            applied = applied.saturating_add(1);
        }
    }
    Ok(applied)
}

fn apply_one_active_frame<A, M, V>(
    guard: &mut GuardedDb<A, M>,
    session: &mut V,
    ram_index: &mut PiiRamIndex,
    trust: &PiiTrust<'_>,
    now_mono: MonotonicMicros,
    now_wall_us: i64,
    frame: &[u8],
) -> Result<bool, LanPiiError>
where
    A: ActorSignerPort,
    M: DeviceMldsaSignerPort,
    V: VaultSessionPort,
{
    let cbor = unframe_envelope(frame)?;
    if decode_envelope(cbor)?.body.op() == PiiOp::Erase {
        return Err(LanPiiError::Reject(PiiRejectCode::EraseMustBeOnline));
    }
    let verified = verify(cbor, trust, now_wall_us)?;
    let outcome = guard.apply_verified_pii_upsert(session, now_mono, &verified, cbor)?;
    if !matches!(outcome, MergeOutcome::Apply(_)) {
        return Ok(false);
    }
    let PiiBody::Upsert {
        display_name,
        contact_phone,
    } = verified.body
    else {
        return Ok(false);
    };
    ram_index.apply_upsert(
        verified.party_ref,
        display_name,
        contact_phone,
        verified.occurred_at_us,
        verified.envelope_hash,
    );
    Ok(true)
}

fn merge_keys(base: &[PiiServerKey], incoming: &[PiiServerKey]) -> Vec<PiiServerKey> {
    let mut out = base.to_vec();
    for key in incoming {
        if let Some(slot) = out.iter_mut().find(|k| k.key_id == key.key_id) {
            if slot.ed25519_pub == key.ed25519_pub && key.state == ServerKeyState::VerifyOnly {
                slot.state = ServerKeyState::VerifyOnly;
            }
        } else {
            out.push(*key);
        }
    }
    out
}

fn key_to_row(key: &PiiServerKey) -> CborRow<'_> {
    let state = match key.state {
        ServerKeyState::Active => "ACTIVE",
        ServerKeyState::VerifyOnly => "VERIFY_ONLY",
    };
    let pub_bytes: &[u8; ED25519_PUBKEY_LEN] = &key.ed25519_pub;
    vec![
        (KEY_KEY_ID, CborValue::Bytes(key.key_id.as_slice())),
        (KEY_ED25519_PUB, CborValue::Bytes(pub_bytes.as_slice())),
        (KEY_STATE, CborValue::Text(state)),
    ]
}

fn decode_bytes_list(rows: &[CborRow<'_>], field: &str) -> Result<Vec<Vec<u8>>, LanPiiError> {
    if rows.len() > MAX_LAN_PII_BATCH_ITEMS {
        return Err(LanPiiError::TooManyItems);
    }
    rows.iter()
        .map(|row| {
            ensure_exact_keys(row, &[field])?;
            Ok(read_bytes(row, field)?.to_vec())
        })
        .collect()
}

fn decode_verify_keys(rows: &[CborRow<'_>]) -> Result<Vec<PiiServerKey>, LanPiiError> {
    if rows.len() > MAX_LAN_PII_BATCH_ITEMS {
        return Err(LanPiiError::TooManyItems);
    }
    rows.iter().map(decode_one_key).collect()
}

fn decode_one_key(row: &CborRow<'_>) -> Result<PiiServerKey, LanPiiError> {
    ensure_exact_keys(row, &[KEY_KEY_ID, KEY_ED25519_PUB, KEY_STATE])?;
    let key_id = <[u8; UUID_LEN]>::try_from(read_bytes(row, KEY_KEY_ID)?)
        .map_err(|_| LanPiiError::MalformedBatch)?;
    let ed25519_pub = <[u8; ED25519_PUBKEY_LEN]>::try_from(read_bytes(row, KEY_ED25519_PUB)?)
        .map_err(|_| LanPiiError::MalformedBatch)?;
    let state = match read_text(row, KEY_STATE)? {
        "ACTIVE" => ServerKeyState::Active,
        "VERIFY_ONLY" => ServerKeyState::VerifyOnly,
        _ => return Err(LanPiiError::MalformedBatch),
    };
    Ok(PiiServerKey {
        key_id,
        ed25519_pub,
        state,
    })
}

fn ensure_exact_keys(entries: &[CborEntry<'_>], allowed: &[&str]) -> Result<(), LanPiiError> {
    if entries.len() != allowed.len() {
        return Err(LanPiiError::MalformedBatch);
    }
    if entries.iter().any(|(k, _)| !allowed.contains(k)) {
        return Err(LanPiiError::MalformedBatch);
    }
    Ok(())
}

fn find_entry<'e, 'a>(entries: &'e [CborEntry<'a>], name: &str) -> Option<&'e CborValue<'a>> {
    entries.iter().find(|(k, _)| *k == name).map(|(_, v)| v)
}

fn read_rows<'e, 'a>(
    entries: &'e [CborEntry<'a>],
    name: &str,
) -> Result<&'e [CborRow<'a>], LanPiiError> {
    match find_entry(entries, name) {
        Some(CborValue::MapList(rows)) => Ok(rows.as_slice()),
        Some(CborValue::TextList(empty)) if empty.is_empty() => Ok(&[]),
        _ => Err(LanPiiError::MalformedBatch),
    }
}

fn read_bytes<'a>(entries: &[CborEntry<'a>], name: &str) -> Result<&'a [u8], LanPiiError> {
    match find_entry(entries, name) {
        Some(CborValue::Bytes(b)) => Ok(b),
        _ => Err(LanPiiError::MalformedBatch),
    }
}

fn read_text<'a>(entries: &[CborEntry<'a>], name: &str) -> Result<&'a str, LanPiiError> {
    match find_entry(entries, name) {
        Some(CborValue::Text(s)) => Ok(s),
        _ => Err(LanPiiError::MalformedBatch),
    }
}
