//! Owner-only encrypted Deferred VLM Inbox stored exclusively in `neuro_owner.db` (ADR-0173).
//!
//! `CashierMemoryStore` never creates or accesses this table.

use std::fmt;

use atago_neuro_core::constants::{HASH_BYTES, UUID_BYTES};
use atago_neuro_core::SessionEpochToken;
use rusqlite::{params, OptionalExtension};
use zeroize::Zeroize;

use crate::error::NeuroMemoryError;
use crate::sqlcipher_store::OwnerMemoryStore;

/// Maximum queued offline VLM receipts retained per tenant in `owner_deferred_vlm_inbox`.
pub const MAX_DEFERRED_VLM_ITEMS_PER_TENANT: i64 = 64;

/// Maximum sealed payload byte length per queued offline VLM entry (2 MiB).
pub const MAX_DEFERRED_VLM_PAYLOAD_BYTES: usize = 2_097_152;

/// Maximum serialized result draft blob length per entry (256 KiB).
pub const MAX_DEFERRED_VLM_RESULT_BYTES: usize = 262_144;

/// Lifecycle state of a deferred encrypted VLM queue entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeferredVlmStatus {
    Queued,
    ReadyForReview,
    Failed,
}

impl DeferredVlmStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "QUEUED",
            Self::ReadyForReview => "READY_FOR_REVIEW",
            Self::Failed => "FAILED",
        }
    }

    fn parse(raw: &str) -> Result<Self, NeuroMemoryError> {
        match raw {
            "QUEUED" => Ok(Self::Queued),
            "READY_FOR_REVIEW" => Ok(Self::ReadyForReview),
            "FAILED" => Ok(Self::Failed),
            _ => Err(NeuroMemoryError::DatabaseQueryFailed),
        }
    }
}

/// Encrypted deferred VLM queue item owned exclusively by `OwnerMemoryStore`.
#[derive(Clone, PartialEq, Eq)]
pub struct DeferredVlmEntry {
    pub queue_id: [u8; UUID_BYTES],
    pub epoch_session_gen: u64,
    pub created_at_us: i64,
    pub request_blake3: [u8; HASH_BYTES],
    pub preview_digest: [u8; HASH_BYTES],
    pub status: DeferredVlmStatus,
    pub sealed_payload: Vec<u8>,
    pub result_blob: Option<Vec<u8>>,
}

impl Zeroize for DeferredVlmEntry {
    fn zeroize(&mut self) {
        self.sealed_payload.zeroize();
        if let Some(ref mut blob) = self.result_blob {
            blob.zeroize();
        }
        self.result_blob = None;
    }
}

impl Drop for DeferredVlmEntry {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for DeferredVlmEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeferredVlmEntry")
            .field("queue_id", &self.queue_id)
            .field("epoch_session_gen", &self.epoch_session_gen)
            .field("created_at_us", &self.created_at_us)
            .field("status", &self.status)
            .field("sealed_payload_len", &self.sealed_payload.len())
            .field("has_result", &self.result_blob.is_some())
            .finish()
    }
}

/// Compact non-sensitive summary for rendering the Owner deferred VLM inbox list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeferredVlmSummary {
    pub queue_id: [u8; UUID_BYTES],
    pub epoch_session_gen: u64,
    pub created_at_us: i64,
    pub request_blake3: [u8; HASH_BYTES],
    pub preview_digest: [u8; HASH_BYTES],
    pub status: DeferredVlmStatus,
    pub payload_len: usize,
    pub has_result: bool,
}

fn validate_entry(entry: &DeferredVlmEntry) -> Result<i64, NeuroMemoryError> {
    if entry.queue_id.iter().all(|&b| b == 0)
        || entry.epoch_session_gen == 0
        || entry.created_at_us < 0
    {
        return Err(NeuroMemoryError::InvalidDeferredEntry);
    }
    if entry.sealed_payload.is_empty()
        || entry.sealed_payload.len() > MAX_DEFERRED_VLM_PAYLOAD_BYTES
    {
        return Err(NeuroMemoryError::InvalidDeferredEntry);
    }
    if let Some(ref res) = entry.result_blob {
        if res.is_empty() || res.len() > MAX_DEFERRED_VLM_RESULT_BYTES {
            return Err(NeuroMemoryError::InvalidDeferredEntry);
        }
    }
    i64::try_from(entry.epoch_session_gen).map_err(|_| NeuroMemoryError::InvalidDeferredEntry)
}

fn slice_to_fixed<const N: usize>(bytes: &[u8]) -> Result<[u8; N], NeuroMemoryError> {
    if bytes.len() != N {
        return Err(NeuroMemoryError::DatabaseQueryFailed);
    }
    let mut out = [0u8; N];
    out.copy_from_slice(bytes);
    Ok(out)
}

fn map_summary_row(row: &rusqlite::Row<'_>) -> Result<DeferredVlmSummary, NeuroMemoryError> {
    let q_bytes: Vec<u8> = row
        .get(0)
        .map_err(|_| NeuroMemoryError::DatabaseQueryFailed)?;
    let epoch_i64: i64 = row
        .get(1)
        .map_err(|_| NeuroMemoryError::DatabaseQueryFailed)?;
    let created_at_us: i64 = row
        .get(2)
        .map_err(|_| NeuroMemoryError::DatabaseQueryFailed)?;
    let req_bytes: Vec<u8> = row
        .get(3)
        .map_err(|_| NeuroMemoryError::DatabaseQueryFailed)?;
    let prev_bytes: Vec<u8> = row
        .get(4)
        .map_err(|_| NeuroMemoryError::DatabaseQueryFailed)?;
    let status_raw: String = row
        .get(5)
        .map_err(|_| NeuroMemoryError::DatabaseQueryFailed)?;
    let payload_len_i64: i64 = row
        .get(6)
        .map_err(|_| NeuroMemoryError::DatabaseQueryFailed)?;
    let has_result_i64: i64 = row
        .get(7)
        .map_err(|_| NeuroMemoryError::DatabaseQueryFailed)?;
    Ok(DeferredVlmSummary {
        queue_id: slice_to_fixed::<UUID_BYTES>(&q_bytes)?,
        epoch_session_gen: u64::try_from(epoch_i64)
            .map_err(|_| NeuroMemoryError::DatabaseQueryFailed)?,
        created_at_us,
        request_blake3: slice_to_fixed::<HASH_BYTES>(&req_bytes)?,
        preview_digest: slice_to_fixed::<HASH_BYTES>(&prev_bytes)?,
        status: DeferredVlmStatus::parse(&status_raw)?,
        payload_len: usize::try_from(payload_len_i64)
            .map_err(|_| NeuroMemoryError::DatabaseQueryFailed)?,
        has_result: has_result_i64 != 0,
    })
}

fn map_full_entry_row(row: &rusqlite::Row<'_>) -> Result<DeferredVlmEntry, NeuroMemoryError> {
    let q_bytes: Vec<u8> = row
        .get(0)
        .map_err(|_| NeuroMemoryError::DatabaseQueryFailed)?;
    let epoch_i64: i64 = row
        .get(1)
        .map_err(|_| NeuroMemoryError::DatabaseQueryFailed)?;
    let created_at_us: i64 = row
        .get(2)
        .map_err(|_| NeuroMemoryError::DatabaseQueryFailed)?;
    let req_bytes: Vec<u8> = row
        .get(3)
        .map_err(|_| NeuroMemoryError::DatabaseQueryFailed)?;
    let prev_bytes: Vec<u8> = row
        .get(4)
        .map_err(|_| NeuroMemoryError::DatabaseQueryFailed)?;
    let status_raw: String = row
        .get(5)
        .map_err(|_| NeuroMemoryError::DatabaseQueryFailed)?;
    let sealed_payload: Vec<u8> = row
        .get(6)
        .map_err(|_| NeuroMemoryError::DatabaseQueryFailed)?;
    let result_blob: Option<Vec<u8>> = row
        .get(7)
        .map_err(|_| NeuroMemoryError::DatabaseQueryFailed)?;
    Ok(DeferredVlmEntry {
        queue_id: slice_to_fixed::<UUID_BYTES>(&q_bytes)?,
        epoch_session_gen: u64::try_from(epoch_i64)
            .map_err(|_| NeuroMemoryError::DatabaseQueryFailed)?,
        created_at_us,
        request_blake3: slice_to_fixed::<HASH_BYTES>(&req_bytes)?,
        preview_digest: slice_to_fixed::<HASH_BYTES>(&prev_bytes)?,
        status: DeferredVlmStatus::parse(&status_raw)?,
        sealed_payload,
        result_blob,
    })
}

impl OwnerMemoryStore {
    /// Enqueues or updates an encrypted offline VLM entry for the active Owner tenant.
    pub fn enqueue_deferred_vlm(
        &self,
        token: &SessionEpochToken,
        entry: &DeferredVlmEntry,
    ) -> Result<(), NeuroMemoryError> {
        let conn = self.conn_for(token)?;
        let epoch_i64 = validate_entry(entry)?;
        let exists: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM owner_deferred_vlm_inbox WHERE tenant_id = ?1 AND queue_id = ?2;",
                params![token.tenant_id().as_slice(), entry.queue_id.as_slice()],
                |row| row.get(0),
            )
            .map_err(|_| NeuroMemoryError::DatabaseQueryFailed)?;
        if exists == 0 {
            let count: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM owner_deferred_vlm_inbox WHERE tenant_id = ?1;",
                    params![token.tenant_id().as_slice()],
                    |row| row.get(0),
                )
                .map_err(|_| NeuroMemoryError::DatabaseQueryFailed)?;
            if count >= MAX_DEFERRED_VLM_ITEMS_PER_TENANT {
                return Err(NeuroMemoryError::CapacityExceeded);
            }
        }
        conn.execute(
            "INSERT INTO owner_deferred_vlm_inbox
                (tenant_id, queue_id, epoch_session_gen, created_at_us, request_blake3,
                 preview_digest, status, sealed_payload, result_blob)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(tenant_id, queue_id) DO UPDATE SET
                epoch_session_gen = excluded.epoch_session_gen,
                created_at_us = excluded.created_at_us,
                request_blake3 = excluded.request_blake3,
                preview_digest = excluded.preview_digest,
                status = excluded.status,
                sealed_payload = excluded.sealed_payload,
                result_blob = excluded.result_blob;",
            params![
                token.tenant_id().as_slice(),
                entry.queue_id.as_slice(),
                epoch_i64,
                entry.created_at_us,
                entry.request_blake3.as_slice(),
                entry.preview_digest.as_slice(),
                entry.status.as_str(),
                entry.sealed_payload.as_slice(),
                entry.result_blob.as_deref(),
            ],
        )
        .map_err(|_| NeuroMemoryError::DatabaseQueryFailed)?;
        Ok(())
    }

    /// Lists non-sensitive summaries of deferred VLM entries ordered oldest-first.
    pub fn list_deferred_vlm_summaries(
        &self,
        token: &SessionEpochToken,
        limit: usize,
    ) -> Result<Vec<DeferredVlmSummary>, NeuroMemoryError> {
        let conn = self.conn_for(token)?;
        let capped = i64::try_from(limit)
            .unwrap_or(MAX_DEFERRED_VLM_ITEMS_PER_TENANT)
            .clamp(0, MAX_DEFERRED_VLM_ITEMS_PER_TENANT);
        let mut stmt = conn
            .prepare(
                "SELECT queue_id, epoch_session_gen, created_at_us, request_blake3,
                        preview_digest, status, length(sealed_payload),
                        CASE WHEN result_blob IS NOT NULL THEN 1 ELSE 0 END
                 FROM owner_deferred_vlm_inbox
                 WHERE tenant_id = ?1
                 ORDER BY created_at_us ASC, queue_id ASC
                 LIMIT ?2;",
            )
            .map_err(|_| NeuroMemoryError::DatabaseQueryFailed)?;
        let rows = stmt
            .query_map(params![token.tenant_id().as_slice(), capped], |row| {
                Ok(map_summary_row(row))
            })
            .map_err(|_| NeuroMemoryError::DatabaseQueryFailed)?;
        let mut out = Vec::new();
        for item in rows {
            let parsed = item.map_err(|_| NeuroMemoryError::DatabaseQueryFailed)??;
            out.push(parsed);
        }
        Ok(out)
    }

    /// Loads one full encrypted deferred VLM entry by `queue_id` for Owner escalation/unsealing.
    pub fn get_deferred_vlm_entry(
        &self,
        token: &SessionEpochToken,
        queue_id: &[u8; UUID_BYTES],
    ) -> Result<Option<DeferredVlmEntry>, NeuroMemoryError> {
        let conn = self.conn_for(token)?;
        let mut stmt = conn
            .prepare(
                "SELECT queue_id, epoch_session_gen, created_at_us, request_blake3,
                        preview_digest, status, sealed_payload, result_blob
                 FROM owner_deferred_vlm_inbox
                 WHERE tenant_id = ?1 AND queue_id = ?2;",
            )
            .map_err(|_| NeuroMemoryError::DatabaseQueryFailed)?;
        let row_opt = stmt
            .query_row(
                params![token.tenant_id().as_slice(), queue_id.as_slice()],
                |row| Ok(map_full_entry_row(row)),
            )
            .optional()
            .map_err(|_| NeuroMemoryError::DatabaseQueryFailed)?;
        match row_opt {
            Some(res) => res.map(Some),
            None => Ok(None),
        }
    }

    /// Updates status and optional encrypted/serialized draft result for a queued entry.
    pub fn mark_deferred_vlm_status(
        &self,
        token: &SessionEpochToken,
        queue_id: &[u8; UUID_BYTES],
        status: DeferredVlmStatus,
        result_blob: Option<&[u8]>,
    ) -> Result<bool, NeuroMemoryError> {
        let conn = self.conn_for(token)?;
        if let Some(blob) = result_blob {
            if blob.is_empty() || blob.len() > MAX_DEFERRED_VLM_RESULT_BYTES {
                return Err(NeuroMemoryError::InvalidDeferredEntry);
            }
        }
        let changed = conn
            .execute(
                "UPDATE owner_deferred_vlm_inbox
                 SET status = ?1, result_blob = ?2
                 WHERE tenant_id = ?3 AND queue_id = ?4;",
                params![
                    status.as_str(),
                    result_blob,
                    token.tenant_id().as_slice(),
                    queue_id.as_slice(),
                ],
            )
            .map_err(|_| NeuroMemoryError::DatabaseQueryFailed)?;
        Ok(changed > 0)
    }

    /// Removes one deferred VLM entry after confirmation or dismissal.
    pub fn remove_deferred_vlm(
        &self,
        token: &SessionEpochToken,
        queue_id: &[u8; UUID_BYTES],
    ) -> Result<bool, NeuroMemoryError> {
        let conn = self.conn_for(token)?;
        let deleted = conn
            .execute(
                "DELETE FROM owner_deferred_vlm_inbox WHERE tenant_id = ?1 AND queue_id = ?2;",
                params![token.tenant_id().as_slice(), queue_id.as_slice()],
            )
            .map_err(|_| NeuroMemoryError::DatabaseQueryFailed)?;
        Ok(deleted > 0)
    }

    /// Purges all deferred VLM entries for the active Owner tenant.
    pub fn purge_all_deferred_vlm(
        &self,
        token: &SessionEpochToken,
    ) -> Result<usize, NeuroMemoryError> {
        let conn = self.conn_for(token)?;
        conn.execute(
            "DELETE FROM owner_deferred_vlm_inbox WHERE tenant_id = ?1;",
            params![token.tenant_id().as_slice()],
        )
        .map_err(|_| NeuroMemoryError::DatabaseQueryFailed)
    }
}
