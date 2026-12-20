//! Owner-only PII Redaction Preview and XChaCha20-Poly1305 encrypted Deferred VLM Inbox flows
//! (`neuro_owner.db`, ADR-0173). Strictly rejected on `Session<Cashier>`.

use atago_core::idle_lock::MonotonicMicros;
use atago_core::ports::{DeviceSecretPort, DeviceSecurityPort, EntropyPort};
use atago_core::signer::DeviceSignerPort;
use atago_neuro_memory::{DeferredVlmEntry, DeferredVlmStatus};
use atago_neuro_runtime::{
    build_allowlist_redaction_preview, confirm_vlm_payload, ConfirmedCloudVlmPayload,
    ReceiptZoneInput,
};

use crate::engine_core::neuro_host::{
    build_deferred_vlm_aad, seal_deferred_vlm_payload, unseal_deferred_vlm_payload,
    PendingVlmPreview,
};
use crate::engine_core::{ActiveSession, ClientEngineCore};
use crate::error::ClientEngineError;
use crate::neuro_types::{
    DeferredVlmSummaryView, EnqueueDeferredVlmRequest, NeuroRedactionPreviewView,
};
use crate::types::TimeSource;

impl<S, P, D, E, T> ClientEngineCore<S, P, D, E, T>
where
    S: DeviceSecretPort,
    P: DeviceSecurityPort,
    D: DeviceSignerPort,
    E: EntropyPort,
    T: TimeSource,
{
    fn require_owner_unlocked(&mut self) -> Result<(MonotonicMicros, u64), ClientEngineError> {
        let now = MonotonicMicros(self.time_source.now_monotonic_micros());
        self.require_unlocked_guard(now)?;
        if !matches!(self.active_session, Some(ActiveSession::Owner(_))) {
            return Err(ClientEngineError::OwnerRoleRequired);
        }
        Ok((now, self.neuro_host.current_epoch()))
    }

    /// Builds an Owner-only Structural Allowlist PII Redaction Preview awaiting human approval.
    pub fn preview_vlm_redaction(
        &mut self,
        preview_id: [u8; 16],
        input: &ReceiptZoneInput,
    ) -> Result<NeuroRedactionPreviewView, ClientEngineError> {
        let (now, active_epoch) = self.require_owner_unlocked()?;
        if preview_id.iter().all(|&b| b == 0) {
            return Err(ClientEngineError::NeuroDraftNotFound);
        }
        let preview = build_allowlist_redaction_preview(input)?;
        let view = NeuroRedactionPreviewView {
            preview_id,
            epoch_session_gen: active_epoch,
            line_count: preview.lines.len(),
            crop_count: preview.crops.len(),
            pruned_row_count: preview.pruned_row_count,
            redaction_count: preview.redaction_count,
            request_blake3: preview.request_blake3,
            preview_digest: preview.preview_digest,
        };
        self.neuro_host.insert_pending_preview(
            preview_id,
            PendingVlmPreview {
                epoch_session_gen: active_epoch,
                preview,
            },
        );
        self.touch_unlocked(now)?;
        Ok(view)
    }

    /// Enforces opt-in + human `preview_digest` confirmation, seals the payload with
    /// `XChaCha20-Poly1305` (DEK-derived key + CSPRNG 24-byte nonce + 72-byte AAD), and stores
    /// it inside `neuro_owner.db`.
    pub fn enqueue_deferred_vlm_confirmed(
        &mut self,
        req: EnqueueDeferredVlmRequest,
    ) -> Result<DeferredVlmSummaryView, ClientEngineError> {
        let (now, active_epoch) = self.require_owner_unlocked()?;
        if req.expected_epoch != active_epoch {
            return Err(ClientEngineError::NeuroDraftEpochMismatch);
        }
        let pending = self
            .neuro_host
            .take_pending_preview(&req.preview_id)
            .ok_or(ClientEngineError::NeuroDraftNotFound)?;
        if pending.epoch_session_gen != active_epoch {
            return Err(ClientEngineError::NeuroDraftEpochMismatch);
        }
        let confirmed = confirm_vlm_payload(
            pending.preview,
            req.cloud_opt_in_enabled,
            req.confirmed_by_human,
            req.confirmed_preview_digest,
        )?;
        let aead_key = self.derive_owner_deferred_vlm_aead_key()?;
        let aad = build_deferred_vlm_aad(
            &self.config.tenant_id,
            &req.queue_id,
            active_epoch,
            confirmed.request_blake3(),
        );
        let sealed_payload = seal_deferred_vlm_payload(&aead_key, &aad, &confirmed)?;
        let created_at_us = i64::try_from(now.0).unwrap_or(i64::MAX);
        let entry = DeferredVlmEntry {
            queue_id: req.queue_id,
            epoch_session_gen: active_epoch,
            created_at_us,
            request_blake3: *confirmed.request_blake3(),
            preview_digest: *confirmed.preview_digest(),
            status: DeferredVlmStatus::Queued,
            sealed_payload,
            result_blob: None,
        };
        let snapshot_hash = self.current_neuro_catalog_snapshot_hash()?;
        let token = self.active_neuro_epoch_token(snapshot_hash)?;
        let paths = self.canonical_neuro_paths()?;
        let master_key = self.derive_owner_neuro_store_master_key()?;
        let store =
            self.neuro_host
                .owner_store_or_open(&paths, &master_key, self.config.tenant_id)?;
        store.enqueue_deferred_vlm(&token, &entry)?;
        let summary = DeferredVlmSummaryView {
            queue_id: entry.queue_id,
            epoch_session_gen: entry.epoch_session_gen,
            created_at_us: entry.created_at_us,
            request_blake3: entry.request_blake3,
            preview_digest: entry.preview_digest,
            status: entry.status,
            payload_len: entry.sealed_payload.len(),
            has_result: false,
        };
        self.touch_unlocked(now)?;
        Ok(summary)
    }

    /// Lists non-sensitive summaries from the Owner encrypted Deferred VLM Inbox.
    pub fn list_deferred_vlm_inbox(
        &mut self,
        limit: usize,
    ) -> Result<Vec<DeferredVlmSummaryView>, ClientEngineError> {
        let (now, _) = self.require_owner_unlocked()?;
        let snapshot_hash = self.current_neuro_catalog_snapshot_hash()?;
        let token = self.active_neuro_epoch_token(snapshot_hash)?;
        let paths = self.canonical_neuro_paths()?;
        let master_key = self.derive_owner_neuro_store_master_key()?;
        let store =
            self.neuro_host
                .owner_store_or_open(&paths, &master_key, self.config.tenant_id)?;
        let rows = store.list_deferred_vlm_summaries(&token, limit)?;
        let out = rows
            .into_iter()
            .map(|r| DeferredVlmSummaryView {
                queue_id: r.queue_id,
                epoch_session_gen: r.epoch_session_gen,
                created_at_us: r.created_at_us,
                request_blake3: r.request_blake3,
                preview_digest: r.preview_digest,
                status: r.status,
                payload_len: r.payload_len,
                has_result: r.has_result,
            })
            .collect();
        self.touch_unlocked(now)?;
        Ok(out)
    }

    /// Decrypts and verifies one Owner deferred VLM payload using the locked DEK-derived key & AAD.
    pub fn open_deferred_vlm_payload(
        &mut self,
        queue_id: [u8; 16],
    ) -> Result<ConfirmedCloudVlmPayload, ClientEngineError> {
        let (now, _) = self.require_owner_unlocked()?;
        let snapshot_hash = self.current_neuro_catalog_snapshot_hash()?;
        let token = self.active_neuro_epoch_token(snapshot_hash)?;
        let paths = self.canonical_neuro_paths()?;
        let master_key = self.derive_owner_neuro_store_master_key()?;
        let aead_key = self.derive_owner_deferred_vlm_aead_key()?;
        let store =
            self.neuro_host
                .owner_store_or_open(&paths, &master_key, self.config.tenant_id)?;
        let entry = store
            .get_deferred_vlm_entry(&token, &queue_id)?
            .ok_or(ClientEngineError::NeuroDraftNotFound)?;
        let aad = build_deferred_vlm_aad(
            &self.config.tenant_id,
            &entry.queue_id,
            entry.epoch_session_gen,
            &entry.request_blake3,
        );
        let opened = unseal_deferred_vlm_payload(&aead_key, &aad, &entry.sealed_payload)?;
        if *opened.preview_digest() != entry.preview_digest {
            return Err(ClientEngineError::NeuroCryptoFailed);
        }
        self.touch_unlocked(now)?;
        Ok(opened)
    }

    /// Deletes one entry from the Owner encrypted Deferred VLM Inbox.
    pub fn remove_deferred_vlm_item(
        &mut self,
        queue_id: [u8; 16],
    ) -> Result<bool, ClientEngineError> {
        let (now, _) = self.require_owner_unlocked()?;
        let snapshot_hash = self.current_neuro_catalog_snapshot_hash()?;
        let token = self.active_neuro_epoch_token(snapshot_hash)?;
        let paths = self.canonical_neuro_paths()?;
        let master_key = self.derive_owner_neuro_store_master_key()?;
        let store =
            self.neuro_host
                .owner_store_or_open(&paths, &master_key, self.config.tenant_id)?;
        let removed = store.remove_deferred_vlm(&token, &queue_id)?;
        self.touch_unlocked(now)?;
        Ok(removed)
    }
}
