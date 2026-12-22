//! LAN P2P canonical CBOR codecs & strict roster-verified apply helpers for:
//! - `LanFrameKind::LanFulfillmentRelease`: Owner-signed `ATAGO_FULFILLMENT_RELEASE_V1:` proofs
//!   plus deterministic G-Counter `print_copy_counts` merge (`ADR-0174` P4, `RFC 12B-5` P4).
//! - `LanFrameKind::LanOwnerAlert`: content-free `notify_owner_recommended` alert for
//!   `SYNC_OVERDUE >= 80%` (carry-over `H4` `D9`, `RFC vault-recovery-v1 §7.4`).
//!
//! Never compressed (`AGZ\x01` rejected fail-closed), canonical RFC 8949 deterministic CBOR
//! with closed key sets, bounded sizes, `verify_strict` against `ACTIVE`/`GRACE` Owner keys
//! from `StoreRosterSnapshot`, and content-free `Display`/`Debug` (zero HPP/PII/secrets).

use core::fmt;

use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::constants::{ED25519_PUBKEY_LEN, ED25519_SIG_LEN, UUID_LEN};
use atago_core::fulfillment::{
    verify_fulfillment_release, FulfillmentReleaseExpectation, FulfillmentReleaseProof,
    PrintCopyCounter,
};
use atago_core::idle_lock::MonotonicMicros;
use atago_core::signer::{ActorSignerPort, DeviceMldsaSignerPort};
use atago_core::vault_unlock::VaultSessionPort;
use atago_vault_sql::fulfillment_types::StoredFulfillmentTicket;
use atago_vault_sql::guarded::GuardedDb;
use atago_vault_sql::peer_roster::{RosterOwnerKeyStatus, StoreRosterSnapshot};
use atago_zstd_frame::FRAME_MAGIC;

use crate::diagnostics::{SyncOverdueSeverity, SyncOverdueStatus};

/// Schema version for `LanFulfillmentRelease` CBOR bodies.
pub const LAN_FULFILLMENT_SCHEMA_V1: u64 = 1;
/// Schema version for `LanOwnerAlert` CBOR bodies.
pub const LAN_OWNER_ALERT_SCHEMA_V1: u64 = 1;
/// Maximum raw CBOR body size accepted for `LanFulfillmentRelease`.
pub const MAX_LAN_FULFILLMENT_RELEASE_BYTES: usize = 4 * 1024;
/// Maximum raw CBOR body size accepted for `LanOwnerAlert`.
pub const MAX_LAN_OWNER_ALERT_BYTES: usize = 1024;

const NIL_ID: [u8; UUID_LEN] = [0u8; UUID_LEN];
const RELEASE_FIELD_COUNT: usize = 8;
const ALERT_BASE_FIELD_COUNT: usize = 6;

const KEY_SCHEMA: &str = "schema";
const KEY_TENANT_ID: &str = "tenant_id";
const KEY_TICKET_ID: &str = "ticket_id";
const KEY_SALE_ID: &str = "sale_id";
const KEY_APPROVED_AT_US: &str = "approved_at_us";
const KEY_OWNER_ACTOR_ID: &str = "owner_actor_id";
const KEY_SIG_ED25519: &str = "sig_ed25519";
const KEY_PRINT_COPY_COUNTS: &str = "print_copy_counts";
const KEY_DEVICE_ID: &str = "device_id";
const KEY_KIND: &str = "kind";
const KEY_NOTIFY_OWNER: &str = "notify_owner_recommended";
const KEY_OBSERVED_AT_US: &str = "observed_at_us";
const KEY_OLDEST_STRICT_LWW_AGE_US: &str = "oldest_strict_lww_age_us";
const KEY_OLDEST_OFFLINE_POS_AGE_US: &str = "oldest_offline_pos_age_us";

type Entry<'a> = (&'a str, CborValue<'a>);

/// Structured, content-free errors for LAN fulfillment release & Owner alert sync.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LanFulfillmentError {
    CompressionForbidden,
    BodyTooLarge,
    MalformedFrame,
    TenantMismatch,
    RosterOwnerKeyRejected,
    ReleaseVerificationFailed,
    StoreFailed,
}

impl fmt::Display for LanFulfillmentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Pesan rilis atau notifikasi LAN tidak memenuhi kontrak.")
    }
}

impl std::error::Error for LanFulfillmentError {}

/// Wire payload for `LanFrameKind::LanFulfillmentRelease` (Zero-HPP, zero PII).
#[derive(Clone, PartialEq, Eq)]
pub struct LanFulfillmentReleaseMessage {
    pub proof: FulfillmentReleaseProof,
    pub print_copy_counts: PrintCopyCounter,
}

impl fmt::Debug for LanFulfillmentReleaseMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LanFulfillmentReleaseMessage")
            .field("approved_at_us", &self.proof.approved_at_us)
            .field("total_copies", &self.print_copy_counts.total_copies())
            .finish()
    }
}

/// Closed set of content-free operational alerts forwarded over LAN (`H4` `D9`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u64)]
pub enum LanOwnerAlertKind {
    SyncOverdueUrgent = 1,
    SyncOverdueOverdue = 2,
}

impl LanOwnerAlertKind {
    fn from_wire(raw: u64) -> Result<Self, LanFulfillmentError> {
        match raw {
            1 => Ok(Self::SyncOverdueUrgent),
            2 => Ok(Self::SyncOverdueOverdue),
            _ => Err(LanFulfillmentError::MalformedFrame),
        }
    }
}

/// Content-free LAN wire notice forwarding `notify_owner_recommended` (`SYNC_OVERDUE >= 80%`).
///
/// Contains only structured operational metadata: zero free text, zero HPP, zero PII, zero secrets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LanOwnerAlertNotice {
    pub tenant_id: [u8; UUID_LEN],
    pub device_id: [u8; UUID_LEN],
    pub kind: LanOwnerAlertKind,
    pub notify_owner_recommended: bool,
    pub oldest_strict_lww_age_us: Option<u64>,
    pub oldest_offline_pos_age_us: Option<u64>,
    pub observed_at_us: i64,
}

/// Builds a content-free [`LanOwnerAlertNotice`] when `status.notify_owner_recommended` is true.
///
/// Returns `None` for non-escalated tiers such as `SyncOverdueSeverity::Warning` (`50%`).
pub fn owner_alert_from_sync_overdue(
    tenant_id: [u8; UUID_LEN],
    device_id: [u8; UUID_LEN],
    status: SyncOverdueStatus,
    observed_at_us: i64,
) -> Option<LanOwnerAlertNotice> {
    if !status.notify_owner_recommended || tenant_id == NIL_ID || device_id == NIL_ID {
        return None;
    }
    if observed_at_us < 0 {
        return None;
    }
    let kind = match status.severity {
        SyncOverdueSeverity::Urgent => LanOwnerAlertKind::SyncOverdueUrgent,
        SyncOverdueSeverity::Overdue => LanOwnerAlertKind::SyncOverdueOverdue,
        SyncOverdueSeverity::Warning => return None,
    };
    Some(LanOwnerAlertNotice {
        tenant_id,
        device_id,
        kind,
        notify_owner_recommended: true,
        oldest_strict_lww_age_us: status.oldest_strict_lww_age_us,
        oldest_offline_pos_age_us: status.oldest_offline_pos_age_us,
        observed_at_us,
    })
}

/// Encodes [`LanFulfillmentReleaseMessage`] into canonical uncompressed CBOR.
pub fn encode_lan_fulfillment_release(
    msg: &LanFulfillmentReleaseMessage,
) -> Result<Vec<u8>, LanFulfillmentError> {
    let approved_at =
        u64::try_from(msg.proof.approved_at_us).map_err(|_| LanFulfillmentError::MalformedFrame)?;
    let copy_bytes = msg.print_copy_counts.to_bytes();
    let encoded = encode(&CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(LAN_FULFILLMENT_SCHEMA_V1)),
        (
            KEY_TENANT_ID,
            CborValue::Bytes(msg.proof.tenant_id.as_slice()),
        ),
        (
            KEY_TICKET_ID,
            CborValue::Bytes(msg.proof.ticket_id.as_slice()),
        ),
        (KEY_SALE_ID, CborValue::Bytes(msg.proof.sale_id.as_slice())),
        (KEY_APPROVED_AT_US, CborValue::Uint(approved_at)),
        (
            KEY_OWNER_ACTOR_ID,
            CborValue::Bytes(msg.proof.owner_actor_id.as_slice()),
        ),
        (
            KEY_SIG_ED25519,
            CborValue::Bytes(msg.proof.sig_ed25519.as_slice()),
        ),
        (
            KEY_PRINT_COPY_COUNTS,
            CborValue::Bytes(copy_bytes.as_slice()),
        ),
    ]))
    .map_err(|_| LanFulfillmentError::MalformedFrame)?;
    if encoded.len() > MAX_LAN_FULFILLMENT_RELEASE_BYTES {
        return Err(LanFulfillmentError::BodyTooLarge);
    }
    Ok(encoded)
}

/// Decodes canonical uncompressed CBOR [`LanFulfillmentReleaseMessage`], rejecting `AGZ\x01`,
/// trailing bytes, wrong key order, unknown keys, nil IDs, and oversized bodies fail-closed.
pub fn decode_lan_fulfillment_release(
    bytes: &[u8],
) -> Result<LanFulfillmentReleaseMessage, LanFulfillmentError> {
    let entries = parse_uncompressed_canonical(bytes, MAX_LAN_FULFILLMENT_RELEASE_BYTES)?;
    if entries.len() != RELEASE_FIELD_COUNT {
        return Err(LanFulfillmentError::MalformedFrame);
    }
    check_schema(&entries, LAN_FULFILLMENT_SCHEMA_V1)?;
    let tenant_id = fixed_bytes::<UUID_LEN>(&entries, KEY_TENANT_ID)?;
    let ticket_id = fixed_bytes::<UUID_LEN>(&entries, KEY_TICKET_ID)?;
    let sale_id = fixed_bytes::<UUID_LEN>(&entries, KEY_SALE_ID)?;
    let owner_actor_id = fixed_bytes::<UUID_LEN>(&entries, KEY_OWNER_ACTOR_ID)?;
    if tenant_id == NIL_ID || ticket_id == NIL_ID || sale_id == NIL_ID || owner_actor_id == NIL_ID {
        return Err(LanFulfillmentError::MalformedFrame);
    }
    let approved_at_us = i64::try_from(uint_field(&entries, KEY_APPROVED_AT_US)?)
        .map_err(|_| LanFulfillmentError::MalformedFrame)?;
    let sig_ed25519 = fixed_bytes::<ED25519_SIG_LEN>(&entries, KEY_SIG_ED25519)?;
    let copy_raw = bytes_field(&entries, KEY_PRINT_COPY_COUNTS)?;
    let print_copy_counts =
        PrintCopyCounter::from_bytes(copy_raw).map_err(|_| LanFulfillmentError::MalformedFrame)?;
    Ok(LanFulfillmentReleaseMessage {
        proof: FulfillmentReleaseProof {
            tenant_id,
            ticket_id,
            sale_id,
            approved_at_us,
            owner_actor_id,
            sig_ed25519,
        },
        print_copy_counts,
    })
}

/// Encodes [`LanOwnerAlertNotice`] into canonical uncompressed content-free CBOR.
pub fn encode_lan_owner_alert(
    notice: &LanOwnerAlertNotice,
) -> Result<Vec<u8>, LanFulfillmentError> {
    if !notice.notify_owner_recommended || notice.tenant_id == NIL_ID || notice.device_id == NIL_ID
    {
        return Err(LanFulfillmentError::MalformedFrame);
    }
    let observed_at =
        u64::try_from(notice.observed_at_us).map_err(|_| LanFulfillmentError::MalformedFrame)?;
    let mut fields = vec![
        (KEY_SCHEMA, CborValue::Uint(LAN_OWNER_ALERT_SCHEMA_V1)),
        (KEY_TENANT_ID, CborValue::Bytes(notice.tenant_id.as_slice())),
        (KEY_DEVICE_ID, CborValue::Bytes(notice.device_id.as_slice())),
        (KEY_KIND, CborValue::Uint(notice.kind as u64)),
        (KEY_NOTIFY_OWNER, CborValue::Uint(1)),
        (KEY_OBSERVED_AT_US, CborValue::Uint(observed_at)),
    ];
    if let Some(age) = notice.oldest_strict_lww_age_us {
        fields.push((KEY_OLDEST_STRICT_LWW_AGE_US, CborValue::Uint(age)));
    }
    if let Some(age) = notice.oldest_offline_pos_age_us {
        fields.push((KEY_OLDEST_OFFLINE_POS_AGE_US, CborValue::Uint(age)));
    }
    let encoded =
        encode(&CborValue::Map(fields)).map_err(|_| LanFulfillmentError::MalformedFrame)?;
    if encoded.len() > MAX_LAN_OWNER_ALERT_BYTES {
        return Err(LanFulfillmentError::BodyTooLarge);
    }
    Ok(encoded)
}

/// Decodes canonical uncompressed CBOR [`LanOwnerAlertNotice`], rejecting `AGZ\x01`,
/// unknown keys, trailing bytes, non-recommended notices, nil IDs, and oversized bodies.
pub fn decode_lan_owner_alert(bytes: &[u8]) -> Result<LanOwnerAlertNotice, LanFulfillmentError> {
    let entries = parse_uncompressed_canonical(bytes, MAX_LAN_OWNER_ALERT_BYTES)?;
    let has_lww = find(&entries, KEY_OLDEST_STRICT_LWW_AGE_US).is_some();
    let has_pos = find(&entries, KEY_OLDEST_OFFLINE_POS_AGE_US).is_some();
    let expected_len = ALERT_BASE_FIELD_COUNT + usize::from(has_lww) + usize::from(has_pos);
    if entries.len() != expected_len {
        return Err(LanFulfillmentError::MalformedFrame);
    }
    check_schema(&entries, LAN_OWNER_ALERT_SCHEMA_V1)?;
    let tenant_id = fixed_bytes::<UUID_LEN>(&entries, KEY_TENANT_ID)?;
    let device_id = fixed_bytes::<UUID_LEN>(&entries, KEY_DEVICE_ID)?;
    if tenant_id == NIL_ID || device_id == NIL_ID {
        return Err(LanFulfillmentError::MalformedFrame);
    }
    let kind = LanOwnerAlertKind::from_wire(uint_field(&entries, KEY_KIND)?)?;
    if uint_field(&entries, KEY_NOTIFY_OWNER)? != 1 {
        return Err(LanFulfillmentError::MalformedFrame);
    }
    let observed_at_us = i64::try_from(uint_field(&entries, KEY_OBSERVED_AT_US)?)
        .map_err(|_| LanFulfillmentError::MalformedFrame)?;
    let oldest_strict_lww_age_us = if has_lww {
        Some(uint_field(&entries, KEY_OLDEST_STRICT_LWW_AGE_US)?)
    } else {
        None
    };
    let oldest_offline_pos_age_us = if has_pos {
        Some(uint_field(&entries, KEY_OLDEST_OFFLINE_POS_AGE_US)?)
    } else {
        None
    };
    Ok(LanOwnerAlertNotice {
        tenant_id,
        device_id,
        kind,
        notify_owner_recommended: true,
        oldest_strict_lww_age_us,
        oldest_offline_pos_age_us,
        observed_at_us,
    })
}

/// Verifies `proof` strictly (`verify_strict`) against `ACTIVE`/`GRACE` Owner keys in `roster`.
///
/// Rejects tenant mismatch, `REVOKED` Owner keys, Cashier keys, and corrupted signatures.
pub fn verify_owner_release_against_roster(
    proof: &FulfillmentReleaseProof,
    roster: &StoreRosterSnapshot,
    expected_tenant_id: &[u8; UUID_LEN],
) -> Result<[u8; ED25519_PUBKEY_LEN], LanFulfillmentError> {
    if roster.tenant_id != *expected_tenant_id || proof.tenant_id != *expected_tenant_id {
        return Err(LanFulfillmentError::TenantMismatch);
    }
    for owner_key in &roster.owner_keys {
        if !matches!(
            owner_key.status,
            RosterOwnerKeyStatus::Active | RosterOwnerKeyStatus::Grace
        ) {
            continue;
        }
        let expected = FulfillmentReleaseExpectation {
            tenant_id: expected_tenant_id,
            ticket_id: &proof.ticket_id,
            sale_id: &proof.sale_id,
            owner_pubkey: &owner_key.ed25519_pub,
        };
        if verify_fulfillment_release(proof, &expected).is_ok() {
            return Ok(owner_key.ed25519_pub);
        }
    }
    Err(LanFulfillmentError::RosterOwnerKeyRejected)
}

/// Applies an incoming peer [`LanFulfillmentReleaseMessage`] fail-closed:
/// 1. Verifies tenant match and strict Ed25519 signature against `ACTIVE`/`GRACE` Owner key.
/// 2. Transitions `AwaitingPaymentCheck -> PendingPickup` inside `BEGIN IMMEDIATE`.
/// 3. Merges `print_copy_counts` deterministically (`max` per device).
pub fn apply_lan_fulfillment_release<A, M, V>(
    guard: &mut GuardedDb<A, M>,
    session: &mut V,
    now: MonotonicMicros,
    expected_tenant_id: &[u8; UUID_LEN],
    roster: &StoreRosterSnapshot,
    msg: &LanFulfillmentReleaseMessage,
) -> Result<StoredFulfillmentTicket, LanFulfillmentError>
where
    A: ActorSignerPort,
    M: DeviceMldsaSignerPort,
    V: VaultSessionPort,
{
    let owner_pubkey = verify_owner_release_against_roster(&msg.proof, roster, expected_tenant_id)?;
    guard
        .release_fulfillment_ticket(session, now, &msg.proof, &owner_pubkey)
        .map_err(|_| LanFulfillmentError::ReleaseVerificationFailed)?;
    guard
        .merge_print_copy_counts(
            session,
            now,
            expected_tenant_id,
            &msg.proof.ticket_id,
            &msg.print_copy_counts,
            msg.proof.approved_at_us,
        )
        .map_err(|_| LanFulfillmentError::StoreFailed)?;
    guard
        .load_fulfillment_ticket(expected_tenant_id, &msg.proof.ticket_id)
        .map_err(|_| LanFulfillmentError::StoreFailed)?
        .ok_or(LanFulfillmentError::StoreFailed)
}

fn parse_uncompressed_canonical(
    bytes: &[u8],
    max_len: usize,
) -> Result<Vec<Entry<'_>>, LanFulfillmentError> {
    if bytes.starts_with(&FRAME_MAGIC) {
        return Err(LanFulfillmentError::CompressionForbidden);
    }
    if bytes.len() > max_len {
        return Err(LanFulfillmentError::BodyTooLarge);
    }
    let decoded = decode_deterministic(bytes).map_err(|_| LanFulfillmentError::MalformedFrame)?;
    let canonical = encode(&decoded).map_err(|_| LanFulfillmentError::MalformedFrame)?;
    if canonical != bytes {
        return Err(LanFulfillmentError::MalformedFrame);
    }
    match decoded {
        CborValue::Map(entries) => Ok(entries),
        _ => Err(LanFulfillmentError::MalformedFrame),
    }
}

fn find<'e, 'a>(entries: &'e [Entry<'a>], key: &str) -> Option<&'e CborValue<'a>> {
    entries
        .iter()
        .find(|(candidate, _)| *candidate == key)
        .map(|(_, value)| value)
}

fn check_schema(entries: &[Entry<'_>], expected: u64) -> Result<(), LanFulfillmentError> {
    if uint_field(entries, KEY_SCHEMA)? == expected {
        Ok(())
    } else {
        Err(LanFulfillmentError::MalformedFrame)
    }
}

fn uint_field(entries: &[Entry<'_>], key: &str) -> Result<u64, LanFulfillmentError> {
    match find(entries, key) {
        Some(CborValue::Uint(v)) => Ok(*v),
        _ => Err(LanFulfillmentError::MalformedFrame),
    }
}

fn bytes_field<'a>(entries: &[Entry<'a>], key: &str) -> Result<&'a [u8], LanFulfillmentError> {
    match find(entries, key) {
        Some(CborValue::Bytes(raw)) => Ok(raw),
        _ => Err(LanFulfillmentError::MalformedFrame),
    }
}

fn fixed_bytes<const N: usize>(
    entries: &[Entry<'_>],
    key: &str,
) -> Result<[u8; N], LanFulfillmentError> {
    bytes_field(entries, key)?
        .try_into()
        .map_err(|_| LanFulfillmentError::MalformedFrame)
}
