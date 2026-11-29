//! Jalur A request/reply types and fixed-field boundary validators (SAD 7.1, ADR-0112).

use atago_core::constants::{ED25519_SIG_LEN, HASH_LEN, MLDSA65_SIG_LEN, UUID_LEN};
use atago_core::decision::RejectCode;

use crate::api_error::ServerError;

/// Maximum events accepted or queried in a single Jalur A call (SAD 7.1).
pub const MAX_SYNC_BATCH_LEN: usize = 250;

/// Unvalidated byte slices from an incoming Jalur A event payload.
#[derive(Debug, Clone, Copy)]
pub struct RawInboxEventSubmission<'a> {
    pub event_id: &'a [u8],
    pub device_id: &'a [u8],
    pub device_prev_hash: &'a [u8],
    pub occurred_at_us: i64,
    pub payload: &'a [u8],
    pub sig_ed25519: &'a [u8],
    pub sig_mldsa65: &'a [u8],
    pub sig_actor_ed25519: &'a [u8],
    pub approver_actor_id: Option<&'a [u8]>,
    pub sig_approver_ed25519: Option<&'a [u8]>,
}

/// Validated event submission ready for `atago.sync_inbox` insertion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboxEventSubmission {
    pub event_id: [u8; UUID_LEN],
    pub device_id: [u8; UUID_LEN],
    pub device_prev_hash: [u8; HASH_LEN],
    pub occurred_at_us: i64,
    pub payload: Vec<u8>,
    pub sig_ed25519: [u8; ED25519_SIG_LEN],
    pub sig_mldsa65: Vec<u8>,
    pub sig_actor_ed25519: [u8; ED25519_SIG_LEN],
    pub approver_actor_id: Option<[u8; UUID_LEN]>,
    pub sig_approver_ed25519: Option<[u8; ED25519_SIG_LEN]>,
}

/// Authoritative server-side chain head and timestamp high-water mark for one device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceHorizon {
    pub device_head_hash: [u8; HASH_LEN],
    pub last_accepted_occurred_at: Option<i64>,
}

/// Per-event server state reported to the device on Jalur A recovery queries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerEventStatus {
    Acked,
    Rejected(RejectCode),
    Pending,
    Missing,
}

/// Status of one queried `event_id`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EventStatusEntry {
    pub event_id: [u8; UUID_LEN],
    pub status: ServerEventStatus,
}

/// Result of querying device horizon and event statuses together (SAD 7.1, ADR-0112).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncStatusReply {
    pub horizon: DeviceHorizon,
    pub statuses: Vec<EventStatusEntry>,
    pub server_now_micros: i64,
}

impl SyncStatusReply {
    pub fn acked_ids(&self) -> Vec<[u8; UUID_LEN]> {
        self.statuses
            .iter()
            .filter(|e| matches!(e.status, ServerEventStatus::Acked))
            .map(|e| e.event_id)
            .collect()
    }

    pub fn rejected_entries(&self) -> Vec<([u8; UUID_LEN], RejectCode)> {
        self.statuses
            .iter()
            .filter_map(|e| match e.status {
                ServerEventStatus::Rejected(code) => Some((e.event_id, code)),
                _ => None,
            })
            .collect()
    }

    pub fn pending_ids(&self) -> Vec<[u8; UUID_LEN]> {
        self.statuses
            .iter()
            .filter(|e| matches!(e.status, ServerEventStatus::Pending))
            .map(|e| e.event_id)
            .collect()
    }

    pub fn missing_ids(&self) -> Vec<[u8; UUID_LEN]> {
        self.statuses
            .iter()
            .filter(|e| matches!(e.status, ServerEventStatus::Missing))
            .map(|e| e.event_id)
            .collect()
    }
}

fn fixed_slice<const N: usize>(bytes: &[u8], field: &'static str) -> Result<[u8; N], ServerError> {
    <[u8; N]>::try_from(bytes).map_err(|_| ServerError::InvalidFieldLength { field })
}

/// Validates fixed lengths on raw Jalur A slices without decoding payload semantics (`admit()`'s job).
pub fn validate_raw_submission(
    raw: &RawInboxEventSubmission<'_>,
) -> Result<InboxEventSubmission, ServerError> {
    if raw.payload.is_empty() {
        return Err(ServerError::InvalidFieldLength { field: "payload" });
    }
    if raw.sig_mldsa65.len() != MLDSA65_SIG_LEN {
        return Err(ServerError::InvalidFieldLength {
            field: "sig_mldsa65",
        });
    }
    let (approver_actor_id, sig_approver_ed25519) =
        match (raw.approver_actor_id, raw.sig_approver_ed25519) {
            (Some(actor), Some(sig)) => (
                Some(fixed_slice::<UUID_LEN>(actor, "approver_actor_id")?),
                Some(fixed_slice::<ED25519_SIG_LEN>(sig, "sig_approver_ed25519")?),
            ),
            (None, None) => (None, None),
            _ => return Err(ServerError::UnpairedApproverFields),
        };
    Ok(InboxEventSubmission {
        event_id: fixed_slice::<UUID_LEN>(raw.event_id, "event_id")?,
        device_id: fixed_slice::<UUID_LEN>(raw.device_id, "device_id")?,
        device_prev_hash: fixed_slice::<HASH_LEN>(raw.device_prev_hash, "device_prev_hash")?,
        occurred_at_us: raw.occurred_at_us,
        payload: raw.payload.to_vec(),
        sig_ed25519: fixed_slice::<ED25519_SIG_LEN>(raw.sig_ed25519, "sig_ed25519")?,
        sig_mldsa65: raw.sig_mldsa65.to_vec(),
        sig_actor_ed25519: fixed_slice::<ED25519_SIG_LEN>(
            raw.sig_actor_ed25519,
            "sig_actor_ed25519",
        )?,
        approver_actor_id,
        sig_approver_ed25519,
    })
}

/// Validates structural lengths on an already-typed `InboxEventSubmission`.
pub fn validate_submission(item: &InboxEventSubmission) -> Result<(), ServerError> {
    if item.payload.is_empty() {
        return Err(ServerError::InvalidFieldLength { field: "payload" });
    }
    if item.sig_mldsa65.len() != MLDSA65_SIG_LEN {
        return Err(ServerError::InvalidFieldLength {
            field: "sig_mldsa65",
        });
    }
    if item.approver_actor_id.is_some() != item.sig_approver_ed25519.is_some() {
        return Err(ServerError::UnpairedApproverFields);
    }
    Ok(())
}
