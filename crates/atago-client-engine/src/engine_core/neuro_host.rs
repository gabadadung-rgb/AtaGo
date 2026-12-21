//! Role-isolated neuro host state, canonical SQLCipher store lifecycle, and XChaCha20-Poly1305
//! sealing for the Owner Deferred VLM Inbox (ADR-0173).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use atago_core::ports::{DeviceSecretPort, DeviceSecurityPort, EntropyPort};
use atago_core::signer::DeviceSignerPort;
use atago_neuro_core::{DraftTicket, NeuroRoleKind, SessionEpochToken};
use atago_neuro_memory::{
    purge_neuro_store_files_safely, AppNeuroPaths, CashierMemoryStore, OwnerMemoryStore,
    NEURO_MASTER_KEY_LEN,
};
use atago_neuro_runtime::{
    BoundedNeuroFsm, ConfirmedCloudVlmPayload, NeuroOperatingMode, RedactionPreview,
    RuntimeCancelToken,
};
use chacha20poly1305::{AeadInOut, Key, KeyInit, Tag, XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

use crate::engine_core::{ActiveSession, ClientEngineCore};
use crate::error::ClientEngineError;
use crate::neuro_types::{DraftApplyOutcome, NeuroRuntimeStatusView};
use crate::types::{SessionLockReason, TimeSource};

const OWNER_NEURO_DB_KEY_DOMAIN: &str = "ATAGO_NEURO_OWNER_DB_V1:";
const OWNER_DEFERRED_VLM_KEY_DOMAIN: &str = "ATAGO_DEFERRED_VLM_OWNER_V1:";
const CASHIER_NEURO_DB_KEY_DOMAIN: &str = "ATAGO_NEURO_CASHIER_DB_V1:";
const DEFERRED_SEAL_MAGIC: [u8; 4] = *b"AGDV";
const DEFERRED_SEAL_VERSION: u8 = 1;
const DEFERRED_NONCE_LEN: usize = 24;
const DEFERRED_TAG_LEN: usize = 16;
const DEFERRED_HEADER_LEN: usize = 4 + 1 + DEFERRED_NONCE_LEN;
const MAX_STAGED_DRAFTS: usize = 32;
const MAX_CONFIRMED_DRAFTS: usize = 64;
const MAX_PENDING_PREVIEWS: usize = 16;
const DEFAULT_FALLBACK_LOCATION: [u8; 16] = [0x01; 16];

pub(crate) struct StagedNeuroDraft {
    pub(crate) draft_id: [u8; 16],
    pub(crate) epoch_session_gen: u64,
    pub(crate) ticket: DraftTicket,
    pub(crate) resolved_hole_ids: Vec<u32>,
}

pub(crate) struct PendingVlmPreview {
    pub(crate) epoch_session_gen: u64,
    pub(crate) preview: RedactionPreview,
}

/// Runtime container inside `ClientEngineCore` enforcing strict role isolation and RAM hygiene.
pub(crate) struct NeuroHostState {
    fsm: BoundedNeuroFsm,
    active_cancel: RuntimeCancelToken,
    cashier_store: Option<CashierMemoryStore>,
    owner_store: Option<OwnerMemoryStore>,
    staged_drafts: BTreeMap<[u8; 16], StagedNeuroDraft>,
    confirmed_drafts: BTreeMap<[u8; 16], DraftApplyOutcome>,
    pending_vlm_previews: BTreeMap<[u8; 16], PendingVlmPreview>,
}

impl Default for NeuroHostState {
    fn default() -> Self {
        let fsm = BoundedNeuroFsm::new_epoch_one();
        let active_cancel = fsm.cancel_token();
        Self {
            fsm,
            active_cancel,
            cashier_store: None,
            owner_store: None,
            staged_drafts: BTreeMap::new(),
            confirmed_drafts: BTreeMap::new(),
            pending_vlm_previews: BTreeMap::new(),
        }
    }
}

impl NeuroHostState {
    pub(crate) const fn current_epoch(&self) -> u64 {
        self.fsm.epoch_session_gen()
    }

    pub(crate) fn status(&self) -> NeuroRuntimeStatusView {
        NeuroRuntimeStatusView {
            fsm_state: self.fsm.state(),
            operating_mode: self.fsm.operating_mode(),
            epoch_session_gen: self.fsm.epoch_session_gen(),
            consecutive_crashes: self.fsm.consecutive_crashes(),
            degraded_to_manual: self.fsm.is_degraded_to_manual(),
        }
    }

    pub(crate) fn evict_active(&mut self) -> bool {
        self.active_cancel.cancel();
        self.fsm.evict_or_cancel()
    }

    pub(crate) fn record_crash(&mut self) -> NeuroOperatingMode {
        self.active_cancel.cancel();
        self.fsm.record_worker_crash()
    }

    pub(crate) fn on_unlock_sync(&mut self, engine_session_epoch: u64) {
        if engine_session_epoch > self.fsm.epoch_session_gen() {
            self.active_cancel.cancel();
            let _ = self
                .fsm
                .on_session_locked_or_epoch_change(engine_session_epoch);
            self.active_cancel = self.fsm.cancel_token();
        }
    }

    fn advance_monotonic_epoch(&mut self, floor_epoch: u64) {
        let next = floor_epoch.max(self.fsm.epoch_session_gen().saturating_add(1));
        self.active_cancel.cancel();
        let _ = self.fsm.on_session_locked_or_epoch_change(next);
        self.active_cancel = self.fsm.cancel_token();
    }

    pub(crate) fn on_session_locked_or_wipe(
        &mut self,
        reason: SessionLockReason,
        engine_session_epoch: u64,
        neuro_dir: &Path,
    ) {
        self.active_cancel.cancel();
        self.staged_drafts.clear();
        self.confirmed_drafts.clear();
        self.pending_vlm_previews.clear();
        if let Some(store) = self.cashier_store.as_ref() {
            let _ = store.checkpoint_truncate();
        }
        if let Some(store) = self.owner_store.as_ref() {
            let _ = store.checkpoint_truncate();
        }
        self.cashier_store = None;
        self.owner_store = None;
        self.advance_monotonic_epoch(engine_session_epoch);
        if reason == SessionLockReason::PinWipe {
            purge_neuro_store_files_safely(neuro_dir);
        }
    }

    pub(crate) fn on_downgrade_to_cashier(&mut self) {
        self.active_cancel.cancel();
        if let Some(store) = self.owner_store.as_ref() {
            let _ = store.checkpoint_truncate();
        }
        self.owner_store = None;
        self.pending_vlm_previews.clear();
        self.staged_drafts
            .retain(|_, draft| !draft.ticket.requires_owner_role());
        self.confirmed_drafts.clear();
        self.advance_monotonic_epoch(0);
    }

    pub(crate) fn insert_staged_draft(&mut self, draft: StagedNeuroDraft) {
        if self.staged_drafts.len() >= MAX_STAGED_DRAFTS {
            if let Some(oldest_key) = self.staged_drafts.keys().next().copied() {
                self.staged_drafts.remove(&oldest_key);
            }
        }
        self.staged_drafts.insert(draft.draft_id, draft);
    }

    pub(crate) fn get_staged_draft(&self, draft_id: &[u8; 16]) -> Option<&StagedNeuroDraft> {
        self.staged_drafts.get(draft_id)
    }

    pub(crate) fn get_staged_draft_mut(
        &mut self,
        draft_id: &[u8; 16],
    ) -> Option<&mut StagedNeuroDraft> {
        self.staged_drafts.get_mut(draft_id)
    }

    pub(crate) fn latest_staged_draft(&self) -> Option<&StagedNeuroDraft> {
        self.staged_drafts.values().last()
    }

    pub(crate) fn get_confirmed_outcome(&self, draft_id: &[u8; 16]) -> Option<&DraftApplyOutcome> {
        self.confirmed_drafts.get(draft_id)
    }

    pub(crate) fn record_confirmed_outcome(
        &mut self,
        draft_id: [u8; 16],
        outcome: DraftApplyOutcome,
    ) {
        if self.confirmed_drafts.len() >= MAX_CONFIRMED_DRAFTS {
            if let Some(oldest_key) = self.confirmed_drafts.keys().next().copied() {
                self.confirmed_drafts.remove(&oldest_key);
            }
        }
        self.confirmed_drafts.insert(draft_id, outcome);
    }

    pub(crate) fn insert_pending_preview(&mut self, preview_id: [u8; 16], item: PendingVlmPreview) {
        if self.pending_vlm_previews.len() >= MAX_PENDING_PREVIEWS {
            if let Some(oldest_key) = self.pending_vlm_previews.keys().next().copied() {
                self.pending_vlm_previews.remove(&oldest_key);
            }
        }
        self.pending_vlm_previews.insert(preview_id, item);
    }

    pub(crate) fn take_pending_preview(
        &mut self,
        preview_id: &[u8; 16],
    ) -> Option<PendingVlmPreview> {
        self.pending_vlm_previews.remove(preview_id)
    }

    pub(crate) fn cashier_store_or_open(
        &mut self,
        paths: &AppNeuroPaths,
        master_key: &[u8; NEURO_MASTER_KEY_LEN],
        tenant_id: [u8; 16],
    ) -> Result<&CashierMemoryStore, ClientEngineError> {
        if self.cashier_store.is_none() {
            let store = CashierMemoryStore::open_in_app_dir(paths, master_key, tenant_id)?;
            self.cashier_store = Some(store);
        }
        self.cashier_store
            .as_ref()
            .ok_or(ClientEngineError::VaultLocked)
    }

    pub(crate) fn owner_store_or_open(
        &mut self,
        paths: &AppNeuroPaths,
        master_key: &[u8; NEURO_MASTER_KEY_LEN],
        tenant_id: [u8; 16],
    ) -> Result<&OwnerMemoryStore, ClientEngineError> {
        if self.owner_store.is_none() {
            let store = OwnerMemoryStore::open_in_app_dir(paths, master_key, tenant_id)?;
            self.owner_store = Some(store);
        }
        self.owner_store
            .as_ref()
            .ok_or(ClientEngineError::VaultLocked)
    }
}

pub(crate) fn build_deferred_vlm_aad(
    tenant_id: &[u8; 16],
    queue_id: &[u8; 16],
    epoch_session_gen: u64,
    request_blake3: &[u8; 32],
) -> [u8; 72] {
    let mut aad = [0u8; 72];
    let mut offset = 0usize;
    for chunk in [
        tenant_id.as_slice(),
        queue_id.as_slice(),
        &epoch_session_gen.to_le_bytes(),
        request_blake3.as_slice(),
    ] {
        let end = offset.saturating_add(chunk.len());
        if let Some(slot) = aad.get_mut(offset..end) {
            slot.copy_from_slice(chunk);
        }
        offset = end;
    }
    aad
}

pub(crate) fn seal_deferred_vlm_payload(
    key: &[u8; 32],
    aad: &[u8; 72],
    payload: &ConfirmedCloudVlmPayload,
) -> Result<Vec<u8>, ClientEngineError> {
    let mut nonce = [0u8; DEFERRED_NONCE_LEN];
    openssl::rand::rand_bytes(&mut nonce).map_err(|_| ClientEngineError::NeuroCryptoFailed)?;
    let mut buf = payload.encode_wire()?;
    let cipher = XChaCha20Poly1305::new(&Key::from(*key));
    let tag = cipher
        .encrypt_inout_detached(&XNonce::from(nonce), aad, buf.as_mut_slice().into())
        .map_err(|_| ClientEngineError::NeuroCryptoFailed)?;
    let total = DEFERRED_HEADER_LEN
        .checked_add(buf.len())
        .and_then(|v| v.checked_add(DEFERRED_TAG_LEN))
        .ok_or(ClientEngineError::PayloadTooLarge)?;
    let mut sealed = Vec::with_capacity(total);
    sealed.extend_from_slice(&DEFERRED_SEAL_MAGIC);
    sealed.push(DEFERRED_SEAL_VERSION);
    sealed.extend_from_slice(&nonce);
    sealed.extend_from_slice(&buf);
    sealed.extend_from_slice(tag.as_slice());
    Ok(sealed)
}

pub(crate) fn unseal_deferred_vlm_payload(
    key: &[u8; 32],
    aad: &[u8; 72],
    sealed: &[u8],
) -> Result<ConfirmedCloudVlmPayload, ClientEngineError> {
    let min_len = DEFERRED_HEADER_LEN + DEFERRED_TAG_LEN + 1;
    if sealed.len() < min_len {
        return Err(ClientEngineError::NeuroCryptoFailed);
    }
    let magic = sealed
        .get(0..4)
        .ok_or(ClientEngineError::NeuroCryptoFailed)?;
    let version = sealed.get(4).ok_or(ClientEngineError::NeuroCryptoFailed)?;
    if magic != DEFERRED_SEAL_MAGIC || *version != DEFERRED_SEAL_VERSION {
        return Err(ClientEngineError::NeuroCryptoFailed);
    }
    let nonce_slice = sealed
        .get(5..DEFERRED_HEADER_LEN)
        .ok_or(ClientEngineError::NeuroCryptoFailed)?;
    let mut nonce = [0u8; DEFERRED_NONCE_LEN];
    nonce.copy_from_slice(nonce_slice);
    let tag_start = sealed
        .len()
        .checked_sub(DEFERRED_TAG_LEN)
        .ok_or(ClientEngineError::NeuroCryptoFailed)?;
    let ct_slice = sealed
        .get(DEFERRED_HEADER_LEN..tag_start)
        .ok_or(ClientEngineError::NeuroCryptoFailed)?;
    let tag_slice = sealed
        .get(tag_start..)
        .ok_or(ClientEngineError::NeuroCryptoFailed)?;
    let mut tag_bytes = [0u8; DEFERRED_TAG_LEN];
    tag_bytes.copy_from_slice(tag_slice);

    let mut plain = Zeroizing::new(ct_slice.to_vec());
    let cipher = XChaCha20Poly1305::new(&Key::from(*key));
    cipher
        .decrypt_inout_detached(
            &XNonce::from(nonce),
            aad,
            plain.as_mut_slice().into(),
            &Tag::from(tag_bytes),
        )
        .map_err(|_| ClientEngineError::NeuroCryptoFailed)?;
    Ok(ConfirmedCloudVlmPayload::decode_wire(&plain)?)
}

impl<S, P, D, E, T> ClientEngineCore<S, P, D, E, T>
where
    S: DeviceSecretPort,
    P: DeviceSecurityPort,
    D: DeviceSignerPort,
    E: EntropyPort,
    T: TimeSource,
{
    pub(crate) fn resolve_neuro_dir(&self) -> PathBuf {
        if let Some(ref custom) = self.config.neuro_dir {
            return custom.clone();
        }
        match self.config.db_path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
            _ => PathBuf::from("."),
        }
    }

    pub(crate) fn canonical_neuro_paths(&self) -> Result<AppNeuroPaths, ClientEngineError> {
        let dir = self.resolve_neuro_dir();
        Ok(AppNeuroPaths::from_canonical_app_dir(&dir)?)
    }

    fn derive_domain_key_48(
        dek: &[u8; 32],
        device_id: &[u8; 16],
        domain: &str,
    ) -> Zeroizing<[u8; 32]> {
        let mut input = Zeroizing::new([0u8; 48]);
        let (dek_slot, dev_slot) = input.split_at_mut(32);
        dek_slot.copy_from_slice(dek);
        dev_slot.copy_from_slice(device_id);
        Zeroizing::new(blake3::derive_key(domain, &*input))
    }

    pub(crate) fn derive_cashier_neuro_store_master_key(
        &self,
    ) -> Result<Zeroizing<[u8; NEURO_MASTER_KEY_LEN]>, ClientEngineError> {
        let page = self
            .key_page
            .as_ref()
            .ok_or(ClientEngineError::VaultLocked)?;
        let device_id = self.config.device_id.as_bytes();
        page.with_dek(|dek| Self::derive_domain_key_48(dek, device_id, CASHIER_NEURO_DB_KEY_DOMAIN))
            .map_err(ClientEngineError::Domain)
    }

    pub(crate) fn derive_owner_neuro_store_master_key(
        &self,
    ) -> Result<Zeroizing<[u8; NEURO_MASTER_KEY_LEN]>, ClientEngineError> {
        match self.active_session.as_ref() {
            Some(ActiveSession::Owner(_)) => {}
            Some(ActiveSession::Cashier(_)) => return Err(ClientEngineError::OwnerRoleRequired),
            None => return Err(ClientEngineError::VaultLocked),
        }
        let owner_page = self
            .owner_dek_page
            .as_ref()
            .ok_or(ClientEngineError::VaultLocked)?;
        let device_id = self.config.device_id.as_bytes();
        owner_page
            .with_dek(|dek| Self::derive_domain_key_48(dek, device_id, OWNER_NEURO_DB_KEY_DOMAIN))
            .map_err(ClientEngineError::Domain)
    }

    pub(crate) fn derive_owner_deferred_vlm_aead_key(
        &self,
    ) -> Result<Zeroizing<[u8; 32]>, ClientEngineError> {
        match self.active_session.as_ref() {
            Some(ActiveSession::Owner(_)) => {}
            Some(ActiveSession::Cashier(_)) => return Err(ClientEngineError::OwnerRoleRequired),
            None => return Err(ClientEngineError::VaultLocked),
        }
        let owner_page = self
            .owner_dek_page
            .as_ref()
            .ok_or(ClientEngineError::VaultLocked)?;
        let device_id = self.config.device_id.as_bytes();
        owner_page
            .with_dek(|dek| {
                Self::derive_domain_key_48(dek, device_id, OWNER_DEFERRED_VLM_KEY_DOMAIN)
            })
            .map_err(ClientEngineError::Domain)
    }

    pub(crate) fn active_neuro_epoch_token(
        &self,
        snapshot_hash: [u8; 32],
    ) -> Result<SessionEpochToken, ClientEngineError> {
        let session = self
            .active_session
            .as_ref()
            .ok_or(ClientEngineError::VaultLocked)?;
        let role = match session {
            ActiveSession::Cashier(_) => NeuroRoleKind::Cashier,
            ActiveSession::Owner(_) => NeuroRoleKind::Owner,
        };
        let location = self.config.location_id.unwrap_or(DEFAULT_FALLBACK_LOCATION);
        Ok(SessionEpochToken::new(
            self.config.tenant_id,
            *session.actor_id().as_bytes(),
            location,
            role,
            self.neuro_host.current_epoch(),
            snapshot_hash,
        )?)
    }

    /// Returns the monotonic neuro session epoch generation (`>= 1`).
    pub const fn active_neuro_epoch(&self) -> u64 {
        self.neuro_host.current_epoch()
    }

    /// Returns the current bounded FSM and crash-loop degradation status.
    pub fn neuro_runtime_status(&self) -> NeuroRuntimeStatusView {
        self.neuro_host.status()
    }

    /// Immediately cancels and evicts any in-flight neuro job (`0 ms` cashier fail-open).
    pub fn evict_neuro_job(&mut self) -> bool {
        self.neuro_host.evict_active()
    }

    /// Records a `:neuro` worker crash/OOM; `2x` consecutive crashes degrade to Manual/Tier-0.
    pub fn record_neuro_worker_crash(&mut self) -> NeuroOperatingMode {
        self.neuro_host.record_crash()
    }
}
