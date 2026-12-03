//! Post-`REJECT` device chain reconciliation and recovery (ADR-0112).
//!
//! `local_events` stays strictly append-only. Reconciling a `REJECT` rewinds
//! `local_meta.device_head` and `local_meta.last_local_occurred_at` to the server's
//! authoritative horizon after verifying an anti-rollback proof on the active chain, marks
//! downstream outbox entries as `NEEDS_RECOVERY`, and blocks new writes until each
//! affected entry is re-signed onto the recovered chain or explicitly abandoned.

use std::collections::{BTreeMap, BTreeSet};

use atago_core::cbor::{decode_deterministic, CborValue};
use atago_core::clock_drift_check::{resolve_local_occurred_at, CertValidityWindow};
use atago_core::constants::{
    GENESIS_DEVICE_HEAD, HASH_LEN, KEY_APPROVER_ACTOR_ID, KEY_DEVICE_ID, KEY_DEVICE_PREV_HASH,
    KEY_EVENT_ID, KEY_OCCURRED_AT, KEY_PAYLOAD, UUID_LEN,
};
use atago_core::decision::RejectCode;
use atago_core::device_head::next_device_head;
use atago_core::error::DomainError;
use atago_core::ids::{ActorId, DeviceId, EventId, Hash32};
use atago_core::payload_shape::decode_payload;
use atago_core::ports::EntropyPort;
use atago_core::preimage::device_preimage;
use atago_core::reversal_check::extract_reversal_parent;
use atago_core::signer::{ActorSignerPort, DeviceMldsaSignerPort, DeviceSignerPort};
use rusqlite::{params, OptionalExtension, Transaction, TransactionBehavior};

use crate::record::{
    commit_records, encode_envelope, encode_hex_lower, read_last_local_occurred_at,
    read_stored_head, sign_all, upsert_meta, validate_step_up_actor, verify_tx_device_id,
    StepUpApproval, META_KEY_DEVICE_HEAD, META_KEY_LAST_LOCAL_OCCURRED_AT, OUTBOX_STATUS_ACKED,
    OUTBOX_STATUS_NEEDS_RECOVERY, OUTBOX_STATUS_PENDING, OUTBOX_STATUS_REJECTED,
    OUTBOX_STATUS_SENT, OUTBOX_STATUS_SUPERSEDED,
};
use crate::{map_statement_error, LocalDb};

/// Lifecycle state of a local `sync_outbox` row (SAD 6, ADR-0112).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i64)]
pub enum OutboxStatus {
    Pending = OUTBOX_STATUS_PENDING,
    Sent = OUTBOX_STATUS_SENT,
    Acked = OUTBOX_STATUS_ACKED,
    Rejected = OUTBOX_STATUS_REJECTED,
    Superseded = OUTBOX_STATUS_SUPERSEDED,
    NeedsRecovery = OUTBOX_STATUS_NEEDS_RECOVERY,
}

impl OutboxStatus {
    pub fn from_i64(value: i64) -> Result<Self, DomainError> {
        match value {
            OUTBOX_STATUS_PENDING => Ok(Self::Pending),
            OUTBOX_STATUS_SENT => Ok(Self::Sent),
            OUTBOX_STATUS_ACKED => Ok(Self::Acked),
            OUTBOX_STATUS_REJECTED => Ok(Self::Rejected),
            OUTBOX_STATUS_SUPERSEDED => Ok(Self::Superseded),
            OUTBOX_STATUS_NEEDS_RECOVERY => Ok(Self::NeedsRecovery),
            _ => Err(DomainError::DatabaseCorrupt),
        }
    }

    pub fn as_i64(self) -> i64 {
        self as i64
    }
}

/// Server-reported status for one event on Jalur A recovery polling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncEventStatus {
    Acked,
    Rejected(RejectCode),
    Pending,
    Missing,
}

/// One event entry in a `SyncStatusReply`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyncStatusEntry {
    pub event_id: EventId,
    pub status: SyncEventStatus,
}

/// Authoritative server chain horizon for the local device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceHorizon {
    pub device_head_hash: Hash32,
    pub last_accepted_occurred_at: Option<i64>,
}

/// Jalur A recovery snapshot reconciled into SQLCipher.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncStatusReply {
    pub horizon: DeviceHorizon,
    pub statuses: Vec<SyncStatusEntry>,
    pub server_now_micros: i64,
}

/// Stored `local_events` envelope paired with its `sync_outbox` state and timestamp.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredOutboxEnvelope {
    pub event_id: EventId,
    pub outbox: OutboxEntry,
    pub occurred_at_micros: i64,
    pub envelope_cbor: Vec<u8>,
}

/// Stored row in `sync_outbox`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboxEntry {
    pub event_id: EventId,
    pub status: OutboxStatus,
    pub retry_count: i64,
    pub reject_code: Option<RejectCode>,
    pub superseded_by: Option<EventId>,
}

/// Summary returned by [`reconcile_sync_status`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReconcileReport {
    pub acked_count: usize,
    pub rejected_count: usize,
    pub marked_needs_recovery_count: usize,
    pub chain_rebased: bool,
}

/// Parameters for re-signing a recoverable downstream event onto the repaired chain.
pub struct ResignInput<'a> {
    pub original_event_id: EventId,
    pub new_event_id: EventId,
    pub occurred_at_micros: i64,
    pub cert_validity: CertValidityWindow,
    pub step_up: Option<StepUpApproval<'a>>,
}

struct StoredEventNode {
    event_id: EventId,
    prev_hash: Hash32,
    next_head: Hash32,
    status: OutboxStatus,
    reject_code: Option<RejectCode>,
}

struct ParsedEnvelope {
    device_id: DeviceId,
    prev_hash: Hash32,
    occurred_at: i64,
    payload: Vec<u8>,
    approver_actor_id: Option<ActorId>,
}

const SQL_SELECT_CHAIN_ROWS: &str = "
    SELECT le.event_id, le.cbor, so.status, so.reject_code
    FROM local_events le
    LEFT JOIN sync_outbox so ON so.event_id = le.event_id
    ORDER BY le.rowid ASC
";

const SQL_UPDATE_OUTBOX_STATUS: &str = "
    UPDATE sync_outbox
    SET status = ?1, reject_code = ?2
    WHERE event_id = ?3
";

const SQL_MARK_SUPERSEDED: &str = "
    UPDATE sync_outbox
    SET status = ?1, superseded_by = ?2
    WHERE event_id = ?3
";

fn decode_uuid(bytes: &[u8]) -> Result<EventId, DomainError> {
    let raw = <[u8; UUID_LEN]>::try_from(bytes).map_err(|_| DomainError::DatabaseCorrupt)?;
    Ok(EventId::from_bytes(raw))
}

fn decode_hash(bytes: &[u8]) -> Result<Hash32, DomainError> {
    let raw = <[u8; HASH_LEN]>::try_from(bytes).map_err(|_| DomainError::DatabaseCorrupt)?;
    Ok(Hash32::from_bytes(raw))
}

fn find_entry<'a>(entries: &'a [(&'a str, CborValue<'a>)], key: &str) -> Option<&'a CborValue<'a>> {
    entries.iter().find(|(k, _)| *k == key).map(|(_, v)| v)
}

fn find_bytes_field<'a>(
    entries: &'a [(&'a str, CborValue<'a>)],
    key: &str,
) -> Result<&'a [u8], DomainError> {
    match find_entry(entries, key) {
        Some(CborValue::Bytes(bytes)) => Ok(*bytes),
        _ => Err(DomainError::DatabaseCorrupt),
    }
}

fn find_u64_field(entries: &[(&str, CborValue<'_>)], key: &str) -> Result<u64, DomainError> {
    match find_entry(entries, key) {
        Some(CborValue::Uint(val)) => Ok(*val),
        _ => Err(DomainError::DatabaseCorrupt),
    }
}

fn parse_stored_envelope(
    raw_cbor: &[u8],
    expected_id: &EventId,
) -> Result<ParsedEnvelope, DomainError> {
    let root = decode_deterministic(raw_cbor).map_err(|_| DomainError::DatabaseCorrupt)?;
    let CborValue::Map(entries) = root else {
        return Err(DomainError::DatabaseCorrupt);
    };
    let env_id = decode_uuid(find_bytes_field(&entries, KEY_EVENT_ID)?)?;
    if &env_id != expected_id {
        return Err(DomainError::DatabaseCorrupt);
    }
    let dev_raw = <[u8; UUID_LEN]>::try_from(find_bytes_field(&entries, KEY_DEVICE_ID)?)
        .map_err(|_| DomainError::DatabaseCorrupt)?;
    let prev_hash = decode_hash(find_bytes_field(&entries, KEY_DEVICE_PREV_HASH)?)?;
    let occurred_u64 = find_u64_field(&entries, KEY_OCCURRED_AT)?;
    let occurred_at = i64::try_from(occurred_u64).map_err(|_| DomainError::DatabaseCorrupt)?;
    let payload = find_bytes_field(&entries, KEY_PAYLOAD)?.to_vec();
    let approver_actor_id = match find_entry(&entries, KEY_APPROVER_ACTOR_ID) {
        Some(CborValue::Bytes(raw)) => {
            let actor = ActorId::try_from_slice(raw).map_err(|_| DomainError::DatabaseCorrupt)?;
            Some(actor)
        }
        Some(_) => return Err(DomainError::DatabaseCorrupt),
        None => None,
    };
    Ok(ParsedEnvelope {
        device_id: DeviceId::from_bytes(dev_raw),
        prev_hash,
        occurred_at,
        payload,
        approver_actor_id,
    })
}

fn parse_reject_code_opt(raw: Option<String>) -> Result<Option<RejectCode>, DomainError> {
    match raw {
        None => Ok(None),
        Some(name) => RejectCode::from_name(&name)
            .map(Some)
            .ok_or(DomainError::DatabaseCorrupt),
    }
}

fn load_all_nodes(
    tx: &Transaction<'_>,
    expected_device: &DeviceId,
) -> Result<Vec<StoredEventNode>, DomainError> {
    let mut stmt = tx
        .prepare(SQL_SELECT_CHAIN_ROWS)
        .map_err(map_statement_error)?;
    let rows = stmt
        .query_map([], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, Option<i64>>(2)?,
                row.get::<_, Option<String>>(3)?,
            ))
        })
        .map_err(map_statement_error)?;

    let mut nodes = Vec::new();
    for item in rows {
        let (id_bytes, cbor, status_opt, code_opt) = item.map_err(map_statement_error)?;
        let event_id = decode_uuid(&id_bytes)?;
        let raw_status = status_opt.ok_or(DomainError::DatabaseCorrupt)?;
        let status = OutboxStatus::from_i64(raw_status)?;
        let reject_code = parse_reject_code_opt(code_opt)?;
        let parsed = parse_stored_envelope(&cbor, &event_id)?;
        if &parsed.device_id != expected_device {
            return Err(DomainError::DatabaseCorrupt);
        }
        let preimage = device_preimage(
            expected_device,
            &event_id,
            &parsed.prev_hash,
            parsed.occurred_at,
            &parsed.payload,
        );
        let next_head = next_device_head(&preimage)?;
        nodes.push(StoredEventNode {
            event_id,
            prev_hash: parsed.prev_hash,
            next_head,
            status,
            reject_code,
        });
    }
    Ok(nodes)
}

fn apply_server_status(
    node: &mut StoredEventNode,
    incoming: SyncEventStatus,
    acked_count: &mut usize,
    rejected_count: &mut usize,
) -> Result<bool, DomainError> {
    match node.status {
        OutboxStatus::Superseded => Ok(false),
        OutboxStatus::Acked => match incoming {
            SyncEventStatus::Acked => Ok(false),
            _ => Err(DomainError::LocalChainRecoveryMismatch),
        },
        OutboxStatus::Rejected => match (node.reject_code, incoming) {
            (Some(existing), SyncEventStatus::Rejected(got)) if existing == got => Ok(false),
            _ => Err(DomainError::LocalChainRecoveryMismatch),
        },
        OutboxStatus::Pending | OutboxStatus::Sent | OutboxStatus::NeedsRecovery => {
            match incoming {
                SyncEventStatus::Acked => {
                    node.status = OutboxStatus::Acked;
                    node.reject_code = None;
                    *acked_count = acked_count.saturating_add(1);
                    Ok(true)
                }
                SyncEventStatus::Rejected(code) => {
                    node.status = OutboxStatus::Rejected;
                    node.reject_code = Some(code);
                    *rejected_count = rejected_count.saturating_add(1);
                    Ok(true)
                }
                SyncEventStatus::Pending | SyncEventStatus::Missing => Ok(false),
            }
        }
    }
}

fn build_active_chain(
    nodes: &[StoredEventNode],
    stored_head: &Hash32,
) -> Result<Vec<usize>, DomainError> {
    if stored_head.as_bytes() == &GENESIS_DEVICE_HEAD {
        return Ok(Vec::new());
    }
    let mut by_next: BTreeMap<[u8; HASH_LEN], usize> = BTreeMap::new();
    for (idx, node) in nodes.iter().enumerate() {
        if by_next.insert(*node.next_head.as_bytes(), idx).is_some() {
            return Err(DomainError::DatabaseCorrupt);
        }
    }
    let mut reversed = Vec::new();
    let mut cursor = *stored_head;
    let mut guard = 0usize;
    while cursor.as_bytes() != &GENESIS_DEVICE_HEAD {
        guard = guard.saturating_add(1);
        if guard > nodes.len() {
            return Err(DomainError::DatabaseCorrupt);
        }
        let &idx = by_next
            .get(cursor.as_bytes())
            .ok_or(DomainError::DatabaseCorrupt)?;
        let node = nodes.get(idx).ok_or(DomainError::DatabaseCorrupt)?;
        reversed.push(idx);
        cursor = node.prev_hash;
    }
    reversed.reverse();
    Ok(reversed)
}

fn find_horizon_split(
    nodes: &[StoredEventNode],
    active_indices: &[usize],
    horizon: &Hash32,
) -> Option<usize> {
    if horizon.as_bytes() == &GENESIS_DEVICE_HEAD {
        return Some(0);
    }
    for (pos, &node_idx) in active_indices.iter().enumerate() {
        if let Some(node) = nodes.get(node_idx) {
            if &node.next_head == horizon {
                return Some(pos + 1);
            }
        }
    }
    None
}

fn persist_status_updates(
    tx: &Transaction<'_>,
    nodes: &[StoredEventNode],
    changed_indices: &BTreeSet<usize>,
) -> Result<(), DomainError> {
    for &idx in changed_indices {
        let node = nodes.get(idx).ok_or(DomainError::DatabaseCorrupt)?;
        let code_str = node.reject_code.map(RejectCode::name);
        tx.execute(
            SQL_UPDATE_OUTBOX_STATUS,
            params![
                node.status.as_i64(),
                code_str,
                node.event_id.as_bytes().as_slice()
            ],
        )
        .map_err(map_statement_error)?;
    }
    Ok(())
}

fn update_recovery_meta(
    tx: &Transaction<'_>,
    horizon: &DeviceHorizon,
    server_now_micros: i64,
) -> Result<(), DomainError> {
    if server_now_micros < 0 {
        return Err(DomainError::InvalidTimestamp);
    }
    let head_hex = encode_hex_lower(horizon.device_head_hash.as_bytes());
    upsert_meta(tx, META_KEY_DEVICE_HEAD, &head_hex)?;
    match horizon.last_accepted_occurred_at {
        Some(ts) => {
            if ts < 0 {
                return Err(DomainError::InvalidTimestamp);
            }
            let effective_hwm = ts.max(server_now_micros);
            upsert_meta(
                tx,
                META_KEY_LAST_LOCAL_OCCURRED_AT,
                &effective_hwm.to_string(),
            )?;
        }
        None => {
            let current_hwm = read_last_local_occurred_at(tx)?;
            if server_now_micros > 0 {
                let next_hwm = current_hwm.unwrap_or(0).max(server_now_micros);
                upsert_meta(tx, META_KEY_LAST_LOCAL_OCCURRED_AT, &next_hwm.to_string())?;
            } else if current_hwm.is_none() {
                tx.execute(
                    "DELETE FROM local_meta WHERE key = ?1",
                    params![META_KEY_LAST_LOCAL_OCCURRED_AT],
                )
                .map_err(map_statement_error)?;
            }
        }
    }
    Ok(())
}

/// Reconciles a Jalur A `SyncStatusReply` into the local SQLCipher database inside one
/// `BEGIN IMMEDIATE` transaction (ADR-0112 B5).
pub(crate) fn reconcile_sync_status(
    db: &LocalDb,
    device_id: &DeviceId,
    reply: &SyncStatusReply,
) -> Result<ReconcileReport, DomainError> {
    if reply.server_now_micros < 0
        || matches!(reply.horizon.last_accepted_occurred_at, Some(ts) if ts < 0)
    {
        return Err(DomainError::InvalidTimestamp);
    }
    let tx = Transaction::new_unchecked(&db.conn, TransactionBehavior::Immediate)
        .map_err(map_statement_error)?;
    verify_tx_device_id(&tx, device_id)?;

    let stored_head = read_stored_head(&tx)?;
    let mut nodes = load_all_nodes(&tx, device_id)?;
    let mut index_by_id: BTreeMap<[u8; UUID_LEN], usize> = BTreeMap::new();
    for (idx, node) in nodes.iter().enumerate() {
        index_by_id.insert(*node.event_id.as_bytes(), idx);
    }

    let mut acked_count = 0usize;
    let mut rejected_count = 0usize;
    let mut changed_indices = BTreeSet::new();
    for entry in &reply.statuses {
        let Some(&idx) = index_by_id.get(entry.event_id.as_bytes()) else {
            continue;
        };
        let node = nodes.get_mut(idx).ok_or(DomainError::DatabaseCorrupt)?;
        if apply_server_status(node, entry.status, &mut acked_count, &mut rejected_count)? {
            changed_indices.insert(idx);
        }
    }

    let active_indices = build_active_chain(&nodes, &stored_head)?;
    let split = find_horizon_split(&nodes, &active_indices, &reply.horizon.device_head_hash)
        .ok_or(DomainError::LocalChainRecoveryMismatch)?;

    let tail_indices = active_indices
        .get(split..)
        .ok_or(DomainError::DatabaseCorrupt)?;
    for &idx in tail_indices {
        let node = nodes.get(idx).ok_or(DomainError::DatabaseCorrupt)?;
        if node.status == OutboxStatus::Acked {
            return Err(DomainError::LocalChainRecoveryMismatch);
        }
    }

    let tail_has_rejected = tail_indices.iter().any(|&idx| {
        nodes
            .get(idx)
            .is_some_and(|n| n.status == OutboxStatus::Rejected)
    });

    let mut marked_needs_recovery_count = 0usize;
    let chain_rebased = !tail_indices.is_empty() && tail_has_rejected;
    if chain_rebased {
        for &idx in tail_indices {
            let node = nodes.get_mut(idx).ok_or(DomainError::DatabaseCorrupt)?;
            if matches!(node.status, OutboxStatus::Pending | OutboxStatus::Sent) {
                node.status = OutboxStatus::NeedsRecovery;
                marked_needs_recovery_count = marked_needs_recovery_count.saturating_add(1);
                changed_indices.insert(idx);
            }
        }
        update_recovery_meta(&tx, &reply.horizon, reply.server_now_micros)?;
    } else if reply.server_now_micros > 0 {
        let current_hwm = read_last_local_occurred_at(&tx)?.unwrap_or(0);
        let next_hwm = current_hwm.max(reply.server_now_micros);
        if next_hwm > current_hwm {
            upsert_meta(&tx, META_KEY_LAST_LOCAL_OCCURRED_AT, &next_hwm.to_string())?;
        }
    }

    persist_status_updates(&tx, &nodes, &changed_indices)?;
    tx.commit().map_err(map_statement_error)?;
    Ok(ReconcileReport {
        acked_count,
        rejected_count,
        marked_needs_recovery_count,
        chain_rebased,
    })
}

fn is_recoverable_status(status: OutboxStatus, reject_code: Option<RejectCode>) -> bool {
    matches!(status, OutboxStatus::NeedsRecovery)
        || (status == OutboxStatus::Rejected && reject_code == Some(RejectCode::DeviceChainGap))
}

fn check_reversal_target_not_dead(
    tx: &Transaction<'_>,
    target_id: &EventId,
) -> Result<(), DomainError> {
    let status_opt: Option<i64> = tx
        .query_row(
            "SELECT status FROM sync_outbox WHERE event_id = ?1",
            params![target_id.as_bytes().as_slice()],
            |row| row.get(0),
        )
        .optional()
        .map_err(map_statement_error)?;
    if let Some(raw) = status_opt {
        let st = OutboxStatus::from_i64(raw)?;
        if matches!(st, OutboxStatus::Rejected | OutboxStatus::Superseded) {
            return Err(DomainError::RecoveryReversalTargetRejected);
        }
    }
    Ok(())
}

fn check_step_up_match(
    orig_approver: Option<ActorId>,
    actor_id: &ActorId,
    step_up: Option<&StepUpApproval<'_>>,
) -> Result<(), DomainError> {
    validate_step_up_actor(actor_id, step_up)?;
    match (orig_approver, step_up) {
        (Some(expected), Some(provided)) => {
            if provided.approver_signer.actor_id() != expected {
                return Err(DomainError::ActorKeyUnavailable);
            }
            Ok(())
        }
        (Some(_), None) => Err(DomainError::ActorKeyUnavailable),
        (None, Some(_)) => Err(DomainError::RecoverySourceNotRecoverable),
        (None, None) => Ok(()),
    }
}

/// Re-signs a single `NEEDS_RECOVERY` or `REJECTED(DEVICE_CHAIN_GAP)` event onto the
/// repaired local device chain with a fresh `new_event_id`, leaving `local_events`
/// append-only and marking the old `sync_outbox` row `SUPERSEDED` (ADR-0112 B5).
pub(crate) fn resign_after_reject<
    D: DeviceSignerPort,
    M: DeviceMldsaSignerPort,
    A: ActorSignerPort,
>(
    db: &LocalDb,
    device_signer: &D,
    mldsa_signer: &M,
    actor_signer: &A,
    entropy: &mut dyn EntropyPort,
    input: &ResignInput<'_>,
) -> Result<i64, DomainError> {
    if input.occurred_at_micros < 0 {
        return Err(DomainError::InvalidTimestamp);
    }
    if input.new_event_id == input.original_event_id {
        return Err(DomainError::RecoverySourceNotRecoverable);
    }
    let device_id = device_signer.device_id();
    if mldsa_signer.device_id() != device_id {
        return Err(DomainError::LocalDeviceIdMismatch);
    }

    let tx = Transaction::new_unchecked(&db.conn, TransactionBehavior::Immediate)
        .map_err(map_statement_error)?;
    verify_tx_device_id(&tx, &device_id)?;

    let row: Option<(Vec<u8>, Option<i64>, Option<String>)> = tx
        .query_row(
            "SELECT le.cbor, so.status, so.reject_code              FROM local_events le              LEFT JOIN sync_outbox so ON so.event_id = le.event_id              WHERE le.event_id = ?1",
            params![input.original_event_id.as_bytes().as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(map_statement_error)?;

    let Some((orig_cbor, raw_status_opt, raw_code_opt)) = row else {
        return Err(DomainError::RecoverySourceNotRecoverable);
    };
    let status = OutboxStatus::from_i64(raw_status_opt.ok_or(DomainError::DatabaseCorrupt)?)?;
    let reject_code = parse_reject_code_opt(raw_code_opt)?;
    if !is_recoverable_status(status, reject_code) {
        return Err(DomainError::RecoverySourceNotRecoverable);
    }

    let parsed = parse_stored_envelope(&orig_cbor, &input.original_event_id)?;
    if parsed.device_id != device_id {
        return Err(DomainError::DatabaseCorrupt);
    }
    let (payload_root, view) =
        decode_payload(&parsed.payload).map_err(|_| DomainError::DatabaseCorrupt)?;
    let current_actor = actor_signer.actor_id();
    if view.actor_id != current_actor {
        return Err(DomainError::ActorKeyUnavailable);
    }
    check_step_up_match(
        parsed.approver_actor_id,
        &current_actor,
        input.step_up.as_ref(),
    )?;

    if let Some(target_id) =
        extract_reversal_parent(&payload_root).map_err(|_| DomainError::DatabaseCorrupt)?
    {
        check_reversal_target_not_dead(&tx, &target_id)?;
    }

    let prev_head = read_stored_head(&tx)?;
    let last_local = read_last_local_occurred_at(&tx)?;
    let effective =
        resolve_local_occurred_at(input.occurred_at_micros, last_local, input.cert_validity)?;
    let occurred_u64 = u64::try_from(effective).map_err(|_| DomainError::InvalidTimestamp)?;
    let preimage = device_preimage(
        &device_id,
        &input.new_event_id,
        &prev_head,
        effective,
        &parsed.payload,
    );
    let next_head_hex = encode_hex_lower(next_device_head(&preimage)?.as_bytes());
    let sigs = sign_all(
        device_signer,
        mldsa_signer,
        actor_signer,
        entropy,
        input.step_up.as_ref(),
        &preimage,
    )?;
    let envelope_cbor = encode_envelope(
        &input.new_event_id,
        &device_id,
        &prev_head,
        occurred_u64,
        &parsed.payload,
        &sigs,
    )?;
    commit_records(
        &tx,
        &input.new_event_id,
        &envelope_cbor,
        effective,
        &next_head_hex,
    )?;
    tx.execute(
        SQL_MARK_SUPERSEDED,
        params![
            OUTBOX_STATUS_SUPERSEDED,
            input.new_event_id.as_bytes().as_slice(),
            input.original_event_id.as_bytes().as_slice(),
        ],
    )
    .map_err(map_statement_error)?;

    tx.commit().map_err(map_statement_error)?;
    Ok(effective)
}

/// Marks a `NEEDS_RECOVERY` or `REJECTED(DEVICE_CHAIN_GAP)` outbox row as `SUPERSEDED`
/// without creating a replacement event (ADR-0112 B5).
pub(crate) fn abandon_recovery_event(
    db: &LocalDb,
    device_id: &DeviceId,
    event_id: &EventId,
) -> Result<(), DomainError> {
    let tx = Transaction::new_unchecked(&db.conn, TransactionBehavior::Immediate)
        .map_err(map_statement_error)?;
    verify_tx_device_id(&tx, device_id)?;

    let row: Option<(i64, Option<String>)> = tx
        .query_row(
            "SELECT status, reject_code FROM sync_outbox WHERE event_id = ?1",
            params![event_id.as_bytes().as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(map_statement_error)?;
    let Some((raw_status, raw_code)) = row else {
        return Err(DomainError::RecoverySourceNotRecoverable);
    };
    let status = OutboxStatus::from_i64(raw_status)?;
    let reject_code = parse_reject_code_opt(raw_code)?;
    if !is_recoverable_status(status, reject_code) {
        return Err(DomainError::RecoverySourceNotRecoverable);
    }

    tx.execute(
        SQL_MARK_SUPERSEDED,
        params![
            OUTBOX_STATUS_SUPERSEDED,
            Option::<Vec<u8>>::None,
            event_id.as_bytes().as_slice(),
        ],
    )
    .map_err(map_statement_error)?;
    tx.commit().map_err(map_statement_error)
}

/// Reads one `sync_outbox` entry if present.
pub(crate) fn read_outbox_entry(
    db: &LocalDb,
    event_id: &EventId,
) -> Result<Option<OutboxEntry>, DomainError> {
    type RawOutboxRow = (Vec<u8>, i64, i64, Option<String>, Option<Vec<u8>>);
    let row: Option<RawOutboxRow> = db
        .conn
        .query_row(
            "SELECT event_id, status, retry_count, reject_code, superseded_by              FROM sync_outbox WHERE event_id = ?1",
            params![event_id.as_bytes().as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()
        .map_err(map_statement_error)?;

    match row {
        None => Ok(None),
        Some((eid, raw_status, retry_count, raw_code, raw_sup)) => Ok(Some(OutboxEntry {
            event_id: decode_uuid(&eid)?,
            status: OutboxStatus::from_i64(raw_status)?,
            retry_count,
            reject_code: parse_reject_code_opt(raw_code)?,
            superseded_by: raw_sup.as_deref().map(decode_uuid).transpose()?,
        })),
    }
}

fn decode_outbox_row_fields(
    id_bytes: &[u8],
    raw_status: i64,
    retry_count: i64,
    reject_raw: Option<String>,
    superseded_raw: Option<Vec<u8>>,
) -> Result<OutboxEntry, DomainError> {
    let event_id = decode_uuid(id_bytes)?;
    let status = OutboxStatus::from_i64(raw_status)?;
    let reject_code = parse_reject_code_opt(reject_raw)?;
    let superseded_by = match superseded_raw {
        None => None,
        Some(raw) => Some(decode_uuid(&raw)?),
    };
    Ok(OutboxEntry {
        event_id,
        status,
        retry_count,
        reject_code,
        superseded_by,
    })
}

pub(crate) fn list_outbox_entries(db: &LocalDb) -> Result<Vec<OutboxEntry>, DomainError> {
    let mut stmt = db
        .conn
        .prepare(
            "SELECT so.event_id, so.status, so.retry_count, so.reject_code, so.superseded_by
             FROM sync_outbox so
             LEFT JOIN local_events le ON le.event_id = so.event_id
             ORDER BY COALESCE(le.rowid, so.rowid) ASC",
        )
        .map_err(map_statement_error)?;
    let rows = stmt
        .query_map([], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, Option<String>>(3)?,
                row.get::<_, Option<Vec<u8>>>(4)?,
            ))
        })
        .map_err(map_statement_error)?;

    let mut out = Vec::new();
    for item in rows {
        let (id_bytes, raw_status, retry_count, reject_raw, superseded_raw) =
            item.map_err(map_statement_error)?;
        out.push(decode_outbox_row_fields(
            &id_bytes,
            raw_status,
            retry_count,
            reject_raw,
            superseded_raw,
        )?);
    }
    Ok(out)
}

pub(crate) fn list_pending_envelopes(
    db: &LocalDb,
    limit: usize,
) -> Result<Vec<StoredOutboxEnvelope>, DomainError> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
    let mut stmt = db
        .conn
        .prepare(
            "SELECT so.event_id, so.status, so.retry_count, so.reject_code, so.superseded_by, le.cbor
             FROM sync_outbox so
             INNER JOIN local_events le ON le.event_id = so.event_id
             WHERE so.status = ?1
             ORDER BY le.rowid ASC
             LIMIT ?2",
        )
        .map_err(map_statement_error)?;
    let rows = stmt
        .query_map(params![OUTBOX_STATUS_PENDING, limit_i64], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, Option<String>>(3)?,
                row.get::<_, Option<Vec<u8>>>(4)?,
                row.get::<_, Vec<u8>>(5)?,
            ))
        })
        .map_err(map_statement_error)?;

    let mut out = Vec::new();
    for item in rows {
        let (id_bytes, raw_status, retry_count, reject_raw, superseded_raw, cbor) =
            item.map_err(map_statement_error)?;
        let outbox = decode_outbox_row_fields(
            &id_bytes,
            raw_status,
            retry_count,
            reject_raw,
            superseded_raw,
        )?;
        let parsed = parse_stored_envelope(&cbor, &outbox.event_id)?;
        out.push(StoredOutboxEnvelope {
            event_id: outbox.event_id,
            outbox,
            occurred_at_micros: parsed.occurred_at,
            envelope_cbor: cbor,
        });
    }
    Ok(out)
}

pub(crate) fn read_outbox_envelopes(
    db: &LocalDb,
    event_ids: &[EventId],
) -> Result<Vec<StoredOutboxEnvelope>, DomainError> {
    let mut out = Vec::with_capacity(event_ids.len());
    let mut stmt = db
        .conn
        .prepare(
            "SELECT so.event_id, so.status, so.retry_count, so.reject_code, so.superseded_by, le.cbor
             FROM sync_outbox so
             INNER JOIN local_events le ON le.event_id = so.event_id
             WHERE so.event_id = ?1",
        )
        .map_err(map_statement_error)?;
    for event_id in event_ids {
        let row = stmt
            .query_row(params![event_id.as_bytes().as_slice()], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, Option<Vec<u8>>>(4)?,
                    r.get::<_, Vec<u8>>(5)?,
                ))
            })
            .optional()
            .map_err(map_statement_error)?;
        if let Some((id_bytes, raw_status, retry_count, reject_raw, superseded_raw, cbor)) = row {
            let outbox = decode_outbox_row_fields(
                &id_bytes,
                raw_status,
                retry_count,
                reject_raw,
                superseded_raw,
            )?;
            let parsed = parse_stored_envelope(&cbor, &outbox.event_id)?;
            out.push(StoredOutboxEnvelope {
                event_id: outbox.event_id,
                outbox,
                occurred_at_micros: parsed.occurred_at,
                envelope_cbor: cbor,
            });
        }
    }
    Ok(out)
}

pub(crate) fn mark_outbox_sent_and_advance_hwm(
    db: &LocalDb,
    device_id: &DeviceId,
    sent_event_ids: &[EventId],
    server_now_micros: i64,
) -> Result<usize, DomainError> {
    if server_now_micros < 0 {
        return Err(DomainError::InvalidTimestamp);
    }
    let tx = Transaction::new_unchecked(&db.conn, TransactionBehavior::Immediate)
        .map_err(map_statement_error)?;
    verify_tx_device_id(&tx, device_id)?;

    let mut updated = 0usize;
    for event_id in sent_event_ids {
        let count = tx
            .execute(
                "UPDATE sync_outbox SET status = ?1 WHERE event_id = ?2 AND status = ?3",
                params![
                    OUTBOX_STATUS_SENT,
                    event_id.as_bytes().as_slice(),
                    OUTBOX_STATUS_PENDING,
                ],
            )
            .map_err(map_statement_error)?;
        updated = updated.saturating_add(count);
    }

    if server_now_micros > 0 {
        let current_hwm = read_last_local_occurred_at(&tx)?.unwrap_or(0);
        let next_hwm = current_hwm.max(server_now_micros);
        if next_hwm > current_hwm {
            upsert_meta(&tx, META_KEY_LAST_LOCAL_OCCURRED_AT, &next_hwm.to_string())?;
        }
    }

    tx.commit().map_err(map_statement_error)?;
    Ok(updated)
}
