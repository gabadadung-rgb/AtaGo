//! Jalur A PII synchronization (`POST /v1/pii/sync`) and `RecoveryDrainOnly` `upload_only: true`
//! drain client (`RFC party-pii-sidechannel-v1` Addendum `H5-beta` `U-09`, `N-03`, `K-3`).
//!
//! Uses an abstract [`PiiSyncTransport`] trait so no new HTTP dependency is required.
//! Compression (`AGZ\x01` / zstd) is rejected fail-closed on every payload.

use std::fmt;

use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::constants::{ED25519_PUBKEY_LEN, HASH_LEN, UUID_LEN};
use atago_core::idle_lock::MonotonicMicros;
use atago_core::pii_envelope::{
    frame_envelope, unframe_envelope, verify, verify_tombstone, MergeOutcome, PiiBody, PiiChannel,
    PiiRejectCode, PiiServerKey, PiiTrust, ServerKeyState,
};
use atago_core::signer::{ActorSignerPort, DeviceMldsaSignerPort};
use atago_core::vault_unlock::VaultSessionPort;
use atago_vault_sql::guarded::GuardedDb;
use atago_vault_sql::pii_store::PiiStoreError;
use atago_vault_sql::vault_recovery_sql::RecoveryVaultDb;
use atago_zstd_frame::FRAME_MAGIC;

use crate::pii_ram_index::PiiRamIndex;

/// Maximum upload frames per `POST /v1/pii/sync` request (`H5-zeta`).
pub const MAX_PII_UPLOAD_FRAMES: usize = 64;
/// Minimum pull page limit.
pub const MIN_PII_PULL_LIMIT: u32 = 1;
/// Maximum pull page limit.
pub const MAX_PII_PULL_LIMIT: u32 = 64;
/// Maximum raw CBOR body size for `POST /v1/pii/sync`.
pub const MAX_PII_SYNC_BODY_BYTES: usize = 512 * 1024;

const KEY_UPLOAD_FRAMES: &str = "upload_frames";
const KEY_AFTER_SEQ: &str = "after_seq";
const KEY_LIMIT: &str = "limit";
const KEY_UPLOAD_ONLY: &str = "upload_only";
const KEY_FRAME: &str = "frame";
const KEY_UPLOADS: &str = "uploads";
const KEY_ITEMS: &str = "items";
const KEY_NEXT_SEQ: &str = "next_seq";
const KEY_HAS_MORE: &str = "has_more";
const KEY_SERVER_KEYS: &str = "server_verify_keys";
const KEY_OUTCOME: &str = "outcome";
const KEY_ENVELOPE_HASH: &str = "envelope_hash";
const KEY_REJECT_CODE: &str = "reject_code";
const KEY_SYNC_SEQ: &str = "sync_seq";
const KEY_KIND: &str = "kind";
const KEY_PARTY_REF: &str = "party_ref";
const KEY_ENVELOPE_FRAME: &str = "envelope_frame";
const KEY_ERASED_AT_US: &str = "erased_at_us";
const KEY_TOMBSTONE: &str = "tombstone";
const KEY_KEY_ID: &str = "key_id";
const KEY_ED25519_PUB: &str = "ed25519_pub";
const KEY_STATE: &str = "state";

type CborEntry<'a> = (&'a str, CborValue<'a>);
type CborRow<'a> = Vec<CborEntry<'a>>;

/// Structured error returned by PII sync wire and orchestration routines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PiiSyncError {
    CompressionForbidden,
    MalformedWire,
    InvalidLimit,
    TooManyFrames,
    TransportFailed,
    UnexpectedActiveItemInDrain,
    Reject(PiiRejectCode),
    Store(PiiStoreError),
}

impl From<PiiStoreError> for PiiSyncError {
    fn from(err: PiiStoreError) -> Self {
        Self::Store(err)
    }
}

impl From<PiiRejectCode> for PiiSyncError {
    fn from(err: PiiRejectCode) -> Self {
        Self::Reject(err)
    }
}

impl fmt::Display for PiiSyncError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CompressionForbidden => f.write_str("pii sync compression forbidden"),
            Self::MalformedWire => f.write_str("pii sync malformed CBOR payload"),
            Self::InvalidLimit => f.write_str("pii sync limit out of range"),
            Self::TooManyFrames => f.write_str("pii sync upload batch exceeds 64"),
            Self::TransportFailed => f.write_str("pii sync transport failed"),
            Self::UnexpectedActiveItemInDrain => {
                f.write_str("server returned Active PII item during upload_only drain")
            }
            Self::Reject(code) => write!(f, "pii sync rejected: {code}"),
            Self::Store(err) => write!(f, "pii sync store error: {err}"),
        }
    }
}

impl std::error::Error for PiiSyncError {}

/// Abstract transport for exchanging uncompressed canonical CBOR with `POST /v1/pii/sync`.
pub trait PiiSyncTransport {
    fn post_pii_sync(&mut self, request_cbor: &[u8]) -> Result<Vec<u8>, PiiSyncError>;
}

/// Canonical `POST /v1/pii/sync` request.
pub struct PiiSyncRequest {
    pub upload_frames: Vec<Vec<u8>>,
    pub after_seq: i64,
    pub limit: u32,
    pub upload_only: bool,
}

impl fmt::Debug for PiiSyncRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PiiSyncRequest")
            .field("upload_count", &self.upload_frames.len())
            .field("after_seq", &self.after_seq)
            .field("limit", &self.limit)
            .field("upload_only", &self.upload_only)
            .finish()
    }
}

/// Per-item upload acknowledgement returned by the server.
pub struct PiiUploadResult {
    pub envelope_hash: Option<[u8; HASH_LEN]>,
    pub outcome: String,
    pub reject_code: Option<String>,
    pub sync_seq: Option<i64>,
}

impl fmt::Debug for PiiUploadResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PiiUploadResult")
            .field("outcome", &self.outcome)
            .field("reject_code", &self.reject_code)
            .field("sync_seq", &self.sync_seq)
            .finish_non_exhaustive()
    }
}

/// Pull record returned in `POST /v1/pii/sync`.
pub enum PiiPullItem {
    Active {
        sync_seq: i64,
        party_ref: [u8; UUID_LEN],
        envelope_frame: Vec<u8>,
    },
    Tombstone {
        sync_seq: i64,
        party_ref: [u8; UUID_LEN],
        erased_at_us: i64,
        tombstone: Vec<u8>,
    },
}

impl fmt::Debug for PiiPullItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Active {
                sync_seq,
                envelope_frame,
                ..
            } => f
                .debug_struct("PiiPullItem::Active")
                .field("sync_seq", sync_seq)
                .field("frame_len", &envelope_frame.len())
                .finish_non_exhaustive(),
            Self::Tombstone {
                sync_seq,
                tombstone,
                ..
            } => f
                .debug_struct("PiiPullItem::Tombstone")
                .field("sync_seq", sync_seq)
                .field("tombstone_len", &tombstone.len())
                .finish_non_exhaustive(),
        }
    }
}

/// Decoded `POST /v1/pii/sync` response.
pub struct PiiSyncResponse {
    pub uploads: Vec<PiiUploadResult>,
    pub items: Vec<PiiPullItem>,
    pub next_seq: i64,
    pub has_more: bool,
    pub server_verify_keys: Vec<PiiServerKey>,
}

impl fmt::Debug for PiiSyncResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PiiSyncResponse")
            .field("uploads", &self.uploads.len())
            .field("items", &self.items.len())
            .field("next_seq", &self.next_seq)
            .field("has_more", &self.has_more)
            .field("server_keys", &self.server_verify_keys.len())
            .finish()
    }
}

/// Summary report of a single Jalur A PII sync round.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PiiSyncReport {
    pub uploaded_acked: usize,
    pub uploaded_rejected_permanent: usize,
    pub applied_upserts: usize,
    pub applied_tombstones: usize,
    pub verify_keys_updated: usize,
    pub next_seq: i64,
    pub has_more: bool,
}

/// Non-blocking outcome for `RecoveryDrainOnly` PII drain (`U-09`).
/// Errors here MUST NOT block ledger `sync_outbox` drain -> `ReEnrollRequired`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PiiDrainOutcome {
    Drained(PiiSyncReport),
    Failed(PiiSyncError),
}

/// Encodes a [`PiiSyncRequest`] into canonical uncompressed CBOR.
pub fn encode_pii_sync_request(req: &PiiSyncRequest) -> Result<Vec<u8>, PiiSyncError> {
    if req.upload_frames.len() > MAX_PII_UPLOAD_FRAMES {
        return Err(PiiSyncError::TooManyFrames);
    }
    if !(MIN_PII_PULL_LIMIT..=MAX_PII_PULL_LIMIT).contains(&req.limit) {
        return Err(PiiSyncError::InvalidLimit);
    }
    let after_seq = u64::try_from(req.after_seq).map_err(|_| PiiSyncError::MalformedWire)?;
    let frames: Vec<CborRow<'_>> = req
        .upload_frames
        .iter()
        .map(|f| vec![(KEY_FRAME, CborValue::Bytes(f.as_slice()))])
        .collect();
    let root = CborValue::Map(vec![
        (KEY_UPLOAD_FRAMES, CborValue::MapList(frames)),
        (KEY_AFTER_SEQ, CborValue::Uint(after_seq)),
        (KEY_LIMIT, CborValue::Uint(u64::from(req.limit))),
        (KEY_UPLOAD_ONLY, CborValue::Uint(u64::from(req.upload_only))),
    ]);
    let bytes = encode(&root).map_err(|_| PiiSyncError::MalformedWire)?;
    if bytes.len() > MAX_PII_SYNC_BODY_BYTES {
        return Err(PiiSyncError::MalformedWire);
    }
    Ok(bytes)
}

/// Decodes a canonical uncompressed CBOR [`PiiSyncResponse`], rejecting unknown keys and `AGZ\x01`.
pub fn decode_pii_sync_response(bytes: &[u8]) -> Result<PiiSyncResponse, PiiSyncError> {
    if bytes.starts_with(&FRAME_MAGIC) {
        return Err(PiiSyncError::CompressionForbidden);
    }
    if bytes.is_empty() || bytes.len() > MAX_PII_SYNC_BODY_BYTES {
        return Err(PiiSyncError::MalformedWire);
    }
    let root = decode_deterministic(bytes).map_err(|_| PiiSyncError::MalformedWire)?;
    let canonical = encode(&root).map_err(|_| PiiSyncError::MalformedWire)?;
    if canonical != bytes {
        return Err(PiiSyncError::MalformedWire);
    }
    let CborValue::Map(entries) = root else {
        return Err(PiiSyncError::MalformedWire);
    };
    ensure_exact_keys(
        &entries,
        &[
            KEY_UPLOADS,
            KEY_ITEMS,
            KEY_NEXT_SEQ,
            KEY_HAS_MORE,
            KEY_SERVER_KEYS,
        ],
    )?;
    Ok(PiiSyncResponse {
        uploads: decode_uploads(read_rows(&entries, KEY_UPLOADS)?)?,
        items: decode_pull_items(read_rows(&entries, KEY_ITEMS)?)?,
        next_seq: read_nonneg_i64(&entries, KEY_NEXT_SEQ)?,
        has_more: read_bool_uint(&entries, KEY_HAS_MORE)?,
        server_verify_keys: decode_server_keys(read_rows(&entries, KEY_SERVER_KEYS)?)?,
    })
}

/// Parameters bundling trust & clock context for [`sync_pii_jalur_a`].
pub struct PiiSyncContext<'a> {
    pub trust: &'a PiiTrust<'a>,
    pub now_mono: MonotonicMicros,
    pub now_wall_us: i64,
    pub limit: u32,
}

/// Executes one normal Jalur A PII sync round (`upload_only: false`).
pub fn sync_pii_jalur_a<A, M, V, T>(
    guard: &mut GuardedDb<A, M>,
    session: &mut V,
    ram_index: &mut PiiRamIndex,
    transport: &mut T,
    ctx: &PiiSyncContext<'_>,
) -> Result<PiiSyncReport, PiiSyncError>
where
    A: ActorSignerPort,
    M: DeviceMldsaSignerPort,
    V: VaultSessionPort,
    T: PiiSyncTransport,
{
    let after_seq = guard.read_pii_sync_seq()?;
    let pending = guard.list_pending_pii_outbox(
        &ctx.trust.tenant_id,
        usize::try_from(ctx.limit).unwrap_or(0),
    )?;
    let req_bytes = build_request_bytes(&pending, after_seq, ctx.limit, false)?;
    let resp = decode_pii_sync_response(&transport.post_pii_sync(&req_bytes)?)?;
    apply_sync_response_normal(guard, session, ram_index, ctx, &resp)
}

fn apply_sync_response_normal<A, M, V>(
    guard: &mut GuardedDb<A, M>,
    session: &mut V,
    ram_index: &mut PiiRamIndex,
    ctx: &PiiSyncContext<'_>,
    resp: &PiiSyncResponse,
) -> Result<PiiSyncReport, PiiSyncError>
where
    A: ActorSignerPort,
    M: DeviceMldsaSignerPort,
    V: VaultSessionPort,
{
    let (g, s, r, t) = (guard, session, ram_index, ctx.trust);
    let verify_keys_updated =
        g.upsert_pii_verify_keys(s, ctx.now_mono, &t.tenant_id, &resp.server_verify_keys)?;
    let stored_keys = g.list_pii_verify_keys(&t.tenant_id)?;
    let merged_keys = merge_keys(&stored_keys, t.server_keys);
    let key_trust = trust_with_keys(t, &merged_keys);
    let (uploaded_acked, uploaded_rejected_permanent) =
        apply_uploads_normal(g, s, ctx.now_mono, &resp.uploads)?;
    let pull_ctx = PiiSyncContext {
        trust: &key_trust,
        now_mono: ctx.now_mono,
        now_wall_us: ctx.now_wall_us,
        limit: ctx.limit,
    };
    let (applied_upserts, applied_tombstones) =
        apply_pull_items_normal(g, s, r, &pull_ctx, &resp.items)?;
    let next_seq = g.advance_pii_sync_seq(s, ctx.now_mono, resp.next_seq)?;
    let has_more = resp.has_more;
    Ok(PiiSyncReport {
        uploaded_acked,
        uploaded_rejected_permanent,
        applied_upserts,
        applied_tombstones,
        verify_keys_updated,
        next_seq,
        has_more,
    })
}

/// Executes one `RecoveryDrainOnly` PII sync round starting at `after_seq = 0` (`U-09`).
pub fn sync_pii_recovery_drain<T: PiiSyncTransport>(
    recovery_db: &mut RecoveryVaultDb,
    ram_index: &mut PiiRamIndex,
    transport: &mut T,
    trust: &PiiTrust<'_>,
    limit: u32,
) -> Result<PiiSyncReport, PiiSyncError> {
    sync_pii_recovery_drain_page(recovery_db, ram_index, transport, trust, 0, limit)
}

/// Executes one paginated `RecoveryDrainOnly` PII sync round (`upload_only: true`, `U-09`).
/// Fail-closed if `after_seq < 0` or the server returns any `Active` item.
pub fn sync_pii_recovery_drain_page<T: PiiSyncTransport>(
    recovery_db: &mut RecoveryVaultDb,
    ram_index: &mut PiiRamIndex,
    transport: &mut T,
    trust: &PiiTrust<'_>,
    after_seq: i64,
    limit: u32,
) -> Result<PiiSyncReport, PiiSyncError> {
    if after_seq < 0 {
        return Err(PiiSyncError::MalformedWire);
    }
    ram_index.clear_and_zeroize();
    let pending = recovery_db
        .list_pending_pii_outbox(&trust.tenant_id, usize::try_from(limit).unwrap_or(0))?;
    let req_bytes = build_request_bytes(&pending, after_seq, limit, true)?;
    let resp = decode_pii_sync_response(&transport.post_pii_sync(&req_bytes)?)?;
    if resp
        .items
        .iter()
        .any(|item| matches!(item, PiiPullItem::Active { .. }))
    {
        return Err(PiiSyncError::UnexpectedActiveItemInDrain);
    }
    let stored_keys = recovery_db.list_pii_verify_keys(&trust.tenant_id)?;
    let merged_keys = merge_keys(&stored_keys, &resp.server_verify_keys);
    let key_trust = trust_with_keys(trust, &merged_keys);
    let (acked, rejected) = apply_uploads_drain(recovery_db, &resp.uploads)?;
    let tombstones = apply_tombstones_drain(recovery_db, &key_trust, &resp.items)?;
    Ok(PiiSyncReport {
        uploaded_acked: acked,
        uploaded_rejected_permanent: rejected,
        applied_upserts: 0,
        applied_tombstones: tombstones,
        verify_keys_updated: 0,
        next_seq: resp.next_seq,
        has_more: resp.has_more,
    })
}

/// Non-blocking wrapper for `RecoveryDrainOnly`: returns errors separately so PII drain
/// failures never block ledger `sync_outbox` drain -> `ReEnrollRequired`.
pub fn drain_pii_outbox_non_blocking<T: PiiSyncTransport>(
    recovery_db: &mut RecoveryVaultDb,
    ram_index: &mut PiiRamIndex,
    transport: &mut T,
    trust: &PiiTrust<'_>,
    limit: u32,
) -> PiiDrainOutcome {
    drain_pii_outbox_page_non_blocking(recovery_db, ram_index, transport, trust, 0, limit)
}

/// Non-blocking paginated wrapper for `RecoveryDrainOnly` (`U-09`).
pub fn drain_pii_outbox_page_non_blocking<T: PiiSyncTransport>(
    recovery_db: &mut RecoveryVaultDb,
    ram_index: &mut PiiRamIndex,
    transport: &mut T,
    trust: &PiiTrust<'_>,
    after_seq: i64,
    limit: u32,
) -> PiiDrainOutcome {
    match sync_pii_recovery_drain_page(recovery_db, ram_index, transport, trust, after_seq, limit) {
        Ok(report) => PiiDrainOutcome::Drained(report),
        Err(err) => PiiDrainOutcome::Failed(err),
    }
}

fn build_request_bytes(
    pending: &[atago_vault_sql::pii_store::PendingPiiOutboxEntry],
    after_seq: i64,
    limit: u32,
    upload_only: bool,
) -> Result<Vec<u8>, PiiSyncError> {
    let mut upload_frames = Vec::with_capacity(pending.len());
    for entry in pending {
        upload_frames.push(frame_envelope(&entry.envelope)?);
    }
    encode_pii_sync_request(&PiiSyncRequest {
        upload_frames,
        after_seq,
        limit,
        upload_only,
    })
}

fn apply_uploads_normal<A, M, V>(
    guard: &mut GuardedDb<A, M>,
    session: &mut V,
    now_mono: MonotonicMicros,
    uploads: &[PiiUploadResult],
) -> Result<(usize, usize), PiiSyncError>
where
    A: ActorSignerPort,
    M: DeviceMldsaSignerPort,
    V: VaultSessionPort,
{
    let (mut acked, mut rejected) = (0usize, 0usize);
    for u in uploads {
        let Some(hash) = u.envelope_hash.as_ref() else {
            continue;
        };
        if is_ack_outcome(&u.outcome) {
            if guard.delete_acked_pii_outbox(session, now_mono, hash)? {
                acked = acked.saturating_add(1);
            }
        } else if let Some(code) = u.reject_code.as_deref().or(Some(u.outcome.as_str())) {
            if guard.mark_pii_outbox_permanent_rejected(session, now_mono, hash, code)? {
                rejected = rejected.saturating_add(1);
            }
        }
    }
    Ok((acked, rejected))
}

fn apply_uploads_drain(
    recovery_db: &mut RecoveryVaultDb,
    uploads: &[PiiUploadResult],
) -> Result<(usize, usize), PiiSyncError> {
    let (mut acked, mut rejected) = (0usize, 0usize);
    for u in uploads {
        let Some(hash) = u.envelope_hash.as_ref() else {
            continue;
        };
        if is_ack_outcome(&u.outcome) {
            if recovery_db.delete_acked_pii_outbox(hash)? {
                acked = acked.saturating_add(1);
            }
        } else if let Some(code) = u.reject_code.as_deref().or(Some(u.outcome.as_str())) {
            if recovery_db.mark_pii_outbox_permanent_rejected(hash, code)? {
                rejected = rejected.saturating_add(1);
            }
        }
    }
    Ok((acked, rejected))
}

fn apply_pull_items_normal<A, M, V>(
    guard: &mut GuardedDb<A, M>,
    session: &mut V,
    ram_index: &mut PiiRamIndex,
    ctx: &PiiSyncContext<'_>,
    items: &[PiiPullItem],
) -> Result<(usize, usize), PiiSyncError>
where
    A: ActorSignerPort,
    M: DeviceMldsaSignerPort,
    V: VaultSessionPort,
{
    let (mut upserts, mut tombstones) = (0usize, 0usize);
    for item in items {
        let (du, dt) = apply_one_pull_item(guard, session, ram_index, ctx, item)?;
        upserts = upserts.saturating_add(du);
        tombstones = tombstones.saturating_add(dt);
    }
    Ok((upserts, tombstones))
}

fn apply_one_pull_item<A, M, V>(
    guard: &mut GuardedDb<A, M>,
    session: &mut V,
    ram_index: &mut PiiRamIndex,
    ctx: &PiiSyncContext<'_>,
    item: &PiiPullItem,
) -> Result<(usize, usize), PiiSyncError>
where
    A: ActorSignerPort,
    M: DeviceMldsaSignerPort,
    V: VaultSessionPort,
{
    match item {
        PiiPullItem::Active {
            party_ref,
            envelope_frame,
            ..
        } => {
            let applied =
                apply_active_pull_item(guard, session, ram_index, ctx, party_ref, envelope_frame)?;
            Ok((usize::from(applied), 0))
        }
        PiiPullItem::Tombstone {
            party_ref,
            erased_at_us,
            tombstone,
            ..
        } => {
            let verified = verify_tombstone_bound(tombstone, ctx.trust, party_ref, *erased_at_us)?;
            let inserted =
                guard.apply_verified_pii_tombstone(session, ctx.now_mono, &verified, tombstone)?;
            ram_index.remove_party(&verified.party_ref);
            Ok((0, usize::from(inserted)))
        }
    }
}

fn verify_tombstone_bound(
    tombstone: &[u8],
    trust: &PiiTrust<'_>,
    outer_party_ref: &[u8; UUID_LEN],
    outer_erased_at_us: i64,
) -> Result<atago_core::pii_envelope::VerifiedTombstone, PiiSyncError> {
    let verified = verify_tombstone(tombstone, trust)?;
    if verified.party_ref != *outer_party_ref || verified.erased_at != outer_erased_at_us {
        return Err(PiiSyncError::MalformedWire);
    }
    Ok(verified)
}

fn apply_active_pull_item<A, M, V>(
    guard: &mut GuardedDb<A, M>,
    session: &mut V,
    ram_index: &mut PiiRamIndex,
    ctx: &PiiSyncContext<'_>,
    outer_party_ref: &[u8; UUID_LEN],
    envelope_frame: &[u8],
) -> Result<bool, PiiSyncError>
where
    A: ActorSignerPort,
    M: DeviceMldsaSignerPort,
    V: VaultSessionPort,
{
    let cbor = unframe_envelope(envelope_frame)?;
    let verified = verify(
        cbor,
        &trust_for_channel(ctx.trust, PiiChannel::JalurA),
        ctx.now_wall_us,
    )?;
    if verified.party_ref != *outer_party_ref {
        return Err(PiiSyncError::MalformedWire);
    }
    let outcome = match guard.apply_verified_pii_upsert(session, ctx.now_mono, &verified, cbor) {
        Ok(outcome) => outcome,
        Err(PiiStoreError::Rejected(
            PiiRejectCode::StaleVersion | PiiRejectCode::PartyRefErased,
        )) => return Ok(false),
        Err(err) => return Err(err.into()),
    };
    if !matches!(outcome, MergeOutcome::Apply(_)) {
        return Ok(false);
    }
    if let PiiBody::Upsert {
        display_name,
        contact_phone,
    } = verified.body
    {
        ram_index.apply_upsert(
            verified.party_ref,
            display_name,
            contact_phone,
            verified.occurred_at_us,
            verified.envelope_hash,
        );
        return Ok(true);
    }
    Ok(false)
}

fn apply_tombstones_drain(
    recovery_db: &mut RecoveryVaultDb,
    trust: &PiiTrust<'_>,
    items: &[PiiPullItem],
) -> Result<usize, PiiSyncError> {
    let mut tombstones = 0usize;
    for item in items {
        let PiiPullItem::Tombstone {
            party_ref,
            erased_at_us,
            tombstone,
            ..
        } = item
        else {
            return Err(PiiSyncError::UnexpectedActiveItemInDrain);
        };
        let verified = verify_tombstone_bound(tombstone, trust, party_ref, *erased_at_us)?;
        if recovery_db.apply_drain_tombstone(&verified, tombstone)? {
            tombstones = tombstones.saturating_add(1);
        }
    }
    Ok(tombstones)
}

fn is_ack_outcome(outcome: &str) -> bool {
    outcome == "APPLIED" || outcome == "NOOP"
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

fn trust_with_keys<'a>(trust: &PiiTrust<'a>, keys: &'a [PiiServerKey]) -> PiiTrust<'a> {
    PiiTrust {
        tenant_id: trust.tenant_id,
        channel: trust.channel,
        devices: trust.devices,
        actors: trust.actors,
        certs: trust.certs,
        owner_pubs: trust.owner_pubs,
        server_keys: keys,
    }
}

fn trust_for_channel<'a>(trust: &PiiTrust<'a>, channel: PiiChannel) -> PiiTrust<'a> {
    PiiTrust { channel, ..*trust }
}

fn decode_uploads(rows: &[CborRow<'_>]) -> Result<Vec<PiiUploadResult>, PiiSyncError> {
    rows.iter().map(decode_one_upload).collect()
}

fn decode_one_upload(row: &CborRow<'_>) -> Result<PiiUploadResult, PiiSyncError> {
    const ALLOWED: [&str; 4] = [
        KEY_OUTCOME,
        KEY_ENVELOPE_HASH,
        KEY_REJECT_CODE,
        KEY_SYNC_SEQ,
    ];
    if row.iter().any(|(k, _)| !ALLOWED.contains(k)) {
        return Err(PiiSyncError::MalformedWire);
    }
    let outcome = read_text(row, KEY_OUTCOME)?.to_owned();
    let envelope_hash = read_optional_bytes(row, KEY_ENVELOPE_HASH)?
        .map(|b| <[u8; HASH_LEN]>::try_from(b).map_err(|_| PiiSyncError::MalformedWire))
        .transpose()?;
    let reject_code = read_optional_text(row, KEY_REJECT_CODE)?.map(str::to_owned);
    let sync_seq = read_optional_nonneg_i64(row, KEY_SYNC_SEQ)?;
    Ok(PiiUploadResult {
        envelope_hash,
        outcome,
        reject_code,
        sync_seq,
    })
}

fn decode_pull_items(rows: &[CborRow<'_>]) -> Result<Vec<PiiPullItem>, PiiSyncError> {
    rows.iter().map(decode_one_pull_item).collect()
}

fn decode_one_pull_item(row: &CborRow<'_>) -> Result<PiiPullItem, PiiSyncError> {
    match read_text(row, KEY_KIND)? {
        "ACTIVE" => {
            ensure_exact_keys(
                row,
                &[KEY_KIND, KEY_SYNC_SEQ, KEY_PARTY_REF, KEY_ENVELOPE_FRAME],
            )?;
            let party_ref = <[u8; UUID_LEN]>::try_from(read_bytes(row, KEY_PARTY_REF)?)
                .map_err(|_| PiiSyncError::MalformedWire)?;
            Ok(PiiPullItem::Active {
                sync_seq: read_nonneg_i64(row, KEY_SYNC_SEQ)?,
                party_ref,
                envelope_frame: read_bytes(row, KEY_ENVELOPE_FRAME)?.to_vec(),
            })
        }
        "TOMBSTONE" => {
            ensure_exact_keys(
                row,
                &[
                    KEY_KIND,
                    KEY_SYNC_SEQ,
                    KEY_PARTY_REF,
                    KEY_ERASED_AT_US,
                    KEY_TOMBSTONE,
                ],
            )?;
            let party_ref = <[u8; UUID_LEN]>::try_from(read_bytes(row, KEY_PARTY_REF)?)
                .map_err(|_| PiiSyncError::MalformedWire)?;
            Ok(PiiPullItem::Tombstone {
                sync_seq: read_nonneg_i64(row, KEY_SYNC_SEQ)?,
                party_ref,
                erased_at_us: read_nonneg_i64(row, KEY_ERASED_AT_US)?,
                tombstone: read_bytes(row, KEY_TOMBSTONE)?.to_vec(),
            })
        }
        _ => Err(PiiSyncError::MalformedWire),
    }
}

fn decode_server_keys(rows: &[CborRow<'_>]) -> Result<Vec<PiiServerKey>, PiiSyncError> {
    rows.iter().map(decode_one_server_key).collect()
}

fn decode_one_server_key(row: &CborRow<'_>) -> Result<PiiServerKey, PiiSyncError> {
    ensure_exact_keys(row, &[KEY_KEY_ID, KEY_ED25519_PUB, KEY_STATE])?;
    let key_id = <[u8; UUID_LEN]>::try_from(read_bytes(row, KEY_KEY_ID)?)
        .map_err(|_| PiiSyncError::MalformedWire)?;
    let ed25519_pub = <[u8; ED25519_PUBKEY_LEN]>::try_from(read_bytes(row, KEY_ED25519_PUB)?)
        .map_err(|_| PiiSyncError::MalformedWire)?;
    let state = match read_text(row, KEY_STATE)? {
        "ACTIVE" => ServerKeyState::Active,
        "VERIFY_ONLY" => ServerKeyState::VerifyOnly,
        _ => return Err(PiiSyncError::MalformedWire),
    };
    Ok(PiiServerKey {
        key_id,
        ed25519_pub,
        state,
    })
}

fn ensure_exact_keys(entries: &[CborEntry<'_>], allowed: &[&str]) -> Result<(), PiiSyncError> {
    if entries.len() != allowed.len() {
        return Err(PiiSyncError::MalformedWire);
    }
    if entries.iter().any(|(k, _)| !allowed.contains(k)) {
        return Err(PiiSyncError::MalformedWire);
    }
    Ok(())
}

fn find_entry<'e, 'a>(entries: &'e [CborEntry<'a>], name: &str) -> Option<&'e CborValue<'a>> {
    entries.iter().find(|(k, _)| *k == name).map(|(_, v)| v)
}

fn read_rows<'e, 'a>(
    entries: &'e [CborEntry<'a>],
    name: &str,
) -> Result<&'e [CborRow<'a>], PiiSyncError> {
    match find_entry(entries, name) {
        Some(CborValue::MapList(rows)) => Ok(rows.as_slice()),
        Some(CborValue::TextList(empty)) if empty.is_empty() => Ok(&[]),
        _ => Err(PiiSyncError::MalformedWire),
    }
}

fn read_text<'a>(entries: &[CborEntry<'a>], name: &str) -> Result<&'a str, PiiSyncError> {
    match find_entry(entries, name) {
        Some(CborValue::Text(s)) => Ok(s),
        _ => Err(PiiSyncError::MalformedWire),
    }
}

fn read_optional_text<'a>(
    entries: &[CborEntry<'a>],
    name: &str,
) -> Result<Option<&'a str>, PiiSyncError> {
    match find_entry(entries, name) {
        None => Ok(None),
        Some(CborValue::Text(s)) => Ok(Some(s)),
        Some(_) => Err(PiiSyncError::MalformedWire),
    }
}

fn read_bytes<'a>(entries: &[CborEntry<'a>], name: &str) -> Result<&'a [u8], PiiSyncError> {
    match find_entry(entries, name) {
        Some(CborValue::Bytes(b)) => Ok(b),
        _ => Err(PiiSyncError::MalformedWire),
    }
}

fn read_optional_bytes<'a>(
    entries: &[CborEntry<'a>],
    name: &str,
) -> Result<Option<&'a [u8]>, PiiSyncError> {
    match find_entry(entries, name) {
        None => Ok(None),
        Some(CborValue::Bytes(b)) => Ok(Some(b)),
        Some(_) => Err(PiiSyncError::MalformedWire),
    }
}

fn read_nonneg_i64(entries: &[CborEntry<'_>], name: &str) -> Result<i64, PiiSyncError> {
    match find_entry(entries, name) {
        Some(CborValue::Uint(v)) => i64::try_from(*v).map_err(|_| PiiSyncError::MalformedWire),
        _ => Err(PiiSyncError::MalformedWire),
    }
}

fn read_optional_nonneg_i64(
    entries: &[CborEntry<'_>],
    name: &str,
) -> Result<Option<i64>, PiiSyncError> {
    match find_entry(entries, name) {
        None => Ok(None),
        Some(CborValue::Uint(v)) => i64::try_from(*v)
            .map(Some)
            .map_err(|_| PiiSyncError::MalformedWire),
        Some(_) => Err(PiiSyncError::MalformedWire),
    }
}

fn read_bool_uint(entries: &[CborEntry<'_>], name: &str) -> Result<bool, PiiSyncError> {
    match find_entry(entries, name) {
        Some(CborValue::Uint(0)) => Ok(false),
        Some(CborValue::Uint(1)) => Ok(true),
        _ => Err(PiiSyncError::MalformedWire),
    }
}
