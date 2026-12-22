//! Multi-actor `vault_v2` engine lifecycle flows (`ADR-0176` Rev. 3, D3a + D3b).
//!
//! Parallel to V1 so all existing V1 tests remain untouched. Unlock and session
//! finalization live in `vault_v2_unlock.rs`; shared adapters live in `vault_v2_session.rs`.

use std::path::PathBuf;
use std::sync::Arc;

use atago_core::argon2id::KdfParams;
use atago_core::constants::VAULT_DEK_LEN;
use atago_core::ports::{DeviceSecretPort, DeviceSecurityPort, EntropyPort};
use atago_core::signer::DeviceSignerPort;
use atago_core::vault_blob::VaultContext;
use atago_core::vault_policy::VaultTierPolicy;
use atago_core::vault_v2::error::VaultV2Error;
use atago_core::vault_v2::generation::KeyringGeneration;
use atago_core::vault_v2::keyring_ops::{
    change_owner_pin, enroll_cashier, enroll_owner, revoke_cashier_slot,
};
use atago_core::vault_v2::pin_policy::resolve_policy;
use atago_core::vault_v2::ports::{DeviceSecretDestroyPort, MonotonicClockPort};
use atago_core::vault_v2::types::{DeviceId as V2DeviceId, TenantId as V2TenantId};
use atago_vault_store::vault_meta::VaultProtectionMeta;
use atago_vault_store::vault_recovery_store::FileRecoveryStore;
use atago_vault_store::vault_v2_store::{FileKeyringV2Store, FilePinStateStoreV2};
use zeroize::Zeroizing;

use super::vault_v2_session::{
    check_v2_dir_generation, current_assessment, load_v2_gate, load_verified_meta,
    persist_meta_atomic, vault_dir_from_dek_path, DynClockRef, DynDestroyRef, RamServerAnchor,
};
use super::ClientEngineCore;
use crate::error::ClientEngineError;
use crate::types::TimeSource;
use crate::vault_v2_types::{
    ChangeOwnerPinV2Request, EnrollCashierV2Request, EnrollOwnerV2Request,
    RevokeCashierSlotV2Request,
};

impl<S, P, D, E, T> ClientEngineCore<S, P, D, E, T>
where
    S: DeviceSecretPort,
    P: DeviceSecurityPort,
    D: DeviceSignerPort,
    E: EntropyPort,
    T: TimeSource,
{
    /// Injects a suspend-aware `MonotonicClockPort` for `vault_v2` PIN backoff/throttle.
    pub fn with_monotonic_clock(mut self, clock: Arc<dyn MonotonicClockPort>) -> Self {
        self.mono_clock = clock;
        self
    }

    /// Injects a `DeviceSecretDestroyPort` used during `HighValue` wipe reconciliation.
    pub fn with_device_secret_destroyer(
        mut self,
        destroyer: Box<dyn DeviceSecretDestroyPort>,
    ) -> Self {
        self.destroy_port = destroyer;
        self
    }

    /// Sets the expected KDF profile for `vault_v2` (e.g. deterministic low-cost test profiles).
    pub fn with_vault_v2_expected_kdf(mut self, kdf: KdfParams) -> Self {
        self.vault_v2_expected_kdf = Some(kdf);
        self
    }

    /// Sets a pre-resolved `PinFailurePolicy` (validated via `resolve_policy`).
    pub fn with_vault_v2_policy(
        mut self,
        policy: atago_core::vault_v2::pin_policy::PinFailurePolicy,
    ) -> Self {
        self.vault_v2_policy = Some(policy);
        self
    }

    /// Records an authentic TLS 1.3 `server_now_micros` sample in RAM only (monotonically advancing).
    pub fn note_anchored_server_time_micros(&mut self, server_now_us: i64) {
        self.last_anchored_server_us = Some(match self.last_anchored_server_us {
            Some(prev) => prev.max(server_now_us),
            None => server_now_us,
        });
    }

    /// Clears the RAM-only TLS 1.3 server time anchor (also invoked by `clear_ram_session`).
    pub fn clear_ram_anchored_server_time(&mut self) {
        self.last_anchored_server_us = None;
    }

    /// Reads whether a separate `owner_dek_page` is active without exposing `DEK_owner`.
    pub fn has_owner_dek_page(&self) -> bool {
        self.owner_dek_page.is_some()
    }

    /// Injects a pre-sealed 73-byte `MldsaSeedBlob` loaded from external staging (`ADR-0182`).
    pub fn with_presealed_mldsa_blob(
        mut self,
        blob: atago_core::mldsa_blob::MldsaSeedBlob,
    ) -> Self {
        self.presealed_mldsa_blob = Some(blob);
        self
    }

    /// Reads the persisted local HLC high-water mark (falling back to the last seen in RAM while locked).
    pub fn last_local_occurred_at_micros(&mut self) -> Result<Option<i64>, ClientEngineError> {
        if let Some(guard) = self.guard.as_ref() {
            if let Some(ts) = guard.last_local_occurred_at()? {
                self.last_seen_occurred_at_micros = Some(match self.last_seen_occurred_at_micros {
                    Some(prev) => prev.max(ts),
                    None => ts,
                });
            }
        }
        Ok(self.last_seen_occurred_at_micros)
    }

    /// Returns trusted owner Ed25519 public keys from the configured anchor and local roster cache.
    pub fn trusted_owner_pub_keys(&self) -> Result<Vec<[u8; 32]>, ClientEngineError> {
        let mut keys = Vec::new();
        if let Some(anchor) = self.config.trusted_owner_pub {
            keys.push(anchor);
        }
        if let Some(guard) = self.guard.as_ref() {
            if let Some(roster) = guard.load_store_roster(&self.config.tenant_id)? {
                for entry in &roster.snapshot.owner_keys {
                    if !keys.contains(&entry.ed25519_pub) {
                        keys.push(entry.ed25519_pub);
                    }
                }
            }
        }
        Ok(keys)
    }

    pub(super) fn vault_v2_dir(&self) -> PathBuf {
        vault_dir_from_dek_path(&self.config.dek_blob_path)
    }

    pub(super) fn handle_enroll_owner_v2(
        &mut self,
        req: EnrollOwnerV2Request,
    ) -> Result<(), ClientEngineError> {
        let dir = self.vault_v2_dir();
        if check_v2_dir_generation(&dir)? == KeyringGeneration::V1 {
            return Err(ClientEngineError::VaultV2(VaultV2Error::MixedGenerations));
        }
        let rec_store = FileRecoveryStore::new(&dir);
        let policy = resolve_policy(req.tier_policy, req.requested_policy, &rec_store)?;
        let ctx = VaultContext {
            device_id: self.config.device_id.as_bytes(),
            tenant_id: &self.config.tenant_id,
        };
        let meta = self.build_owner_enroll_meta(req.tier_policy);
        let (mut kr, mut ps) = (
            FileKeyringV2Store::new(&dir),
            FilePinStateStoreV2::new(&dir),
        );
        enroll_owner(
            V2TenantId(self.config.tenant_id),
            V2DeviceId(*self.config.device_id.as_bytes()),
            req.owner_actor_id,
            &req.owner_pin,
            &req.owner_ed25519_seed,
            req.kdf_params,
            req.tier_policy,
            &self.secret_port,
            &mut self.entropy,
            &mut kr,
            &mut ps,
        )?;
        persist_meta_atomic(&dir, &meta, &ctx)?;
        self.vault_v2_policy = Some(policy);
        self.vault_v2_expected_kdf = Some(req.kdf_params);
        self.last_lock_reason = None;
        Ok(())
    }

    fn build_owner_enroll_meta(&self, tier_policy: VaultTierPolicy) -> VaultProtectionMeta {
        let assessment = current_assessment(&self.security_port, tier_policy);
        VaultProtectionMeta {
            platform: assessment.platform,
            level: assessment.level,
            passcode: assessment.passcode,
            tier_policy,
            windows_fallback_reason: assessment.windows_fallback_reason,
            linux_fallback_reason: assessment.linux_fallback_reason,
        }
    }

    pub(super) fn handle_enroll_cashier_v2(
        &mut self,
        req: EnrollCashierV2Request,
    ) -> Result<(), ClientEngineError> {
        let dir = self.vault_v2_dir();
        let _ = check_v2_dir_generation(&dir)?;
        let ctx = VaultContext {
            device_id: self.config.device_id.as_bytes(),
            tenant_id: &self.config.tenant_id,
        };
        let meta = load_verified_meta(&dir, &ctx)?;
        let dek_main = self.extract_active_dek_main()?;
        let mut kr_store = FileKeyringV2Store::new(&dir);
        enroll_cashier(
            V2TenantId(self.config.tenant_id),
            V2DeviceId(*self.config.device_id.as_bytes()),
            req.cashier_actor_id,
            &req.cashier_pin,
            &req.cashier_ed25519_seed,
            &dek_main,
            req.kdf_params,
            meta.tier_policy,
            &self.secret_port,
            &mut self.entropy,
            &mut kr_store,
        )?;
        Ok(())
    }

    fn extract_active_dek_main(&self) -> Result<Zeroizing<[u8; VAULT_DEK_LEN]>, ClientEngineError> {
        let page = self
            .key_page
            .as_ref()
            .ok_or(ClientEngineError::VaultLocked)?;
        let mut out = Zeroizing::new([0u8; VAULT_DEK_LEN]);
        page.with_dek(|dek| out.copy_from_slice(dek))?;
        Ok(out)
    }

    pub(super) fn handle_revoke_cashier_slot_v2(
        &mut self,
        req: RevokeCashierSlotV2Request,
    ) -> Result<(), ClientEngineError> {
        let dir = self.vault_v2_dir();
        let _ = check_v2_dir_generation(&dir)?;
        let (mut kr, mut ps) = (
            FileKeyringV2Store::new(&dir),
            FilePinStateStoreV2::new(&dir),
        );
        revoke_cashier_slot(
            V2TenantId(self.config.tenant_id),
            V2DeviceId(*self.config.device_id.as_bytes()),
            req.cashier_actor_id,
            &self.secret_port,
            &mut kr,
            &mut ps,
        )?;
        Ok(())
    }

    pub(super) fn handle_change_owner_pin_v2(
        &mut self,
        req: ChangeOwnerPinV2Request,
    ) -> Result<(), ClientEngineError> {
        let dir = self.vault_v2_dir();
        let _ = check_v2_dir_generation(&dir)?;
        let ctx = VaultContext {
            device_id: self.config.device_id.as_bytes(),
            tenant_id: &self.config.tenant_id,
        };
        let (gate, _) = load_v2_gate(&dir, &ctx, self.vault_v2_policy, self.vault_v2_expected_kdf)?;
        let (mut kr, mut ps) = (
            FileKeyringV2Store::new(&dir),
            FilePinStateStoreV2::new(&dir),
        );
        let clock = DynClockRef(self.mono_clock.as_ref());
        let server_time = RamServerAnchor(self.last_anchored_server_us);
        let mut destroyer = DynDestroyRef(self.destroy_port.as_mut());
        change_owner_pin(
            req.owner_actor_id,
            &req.old_pin,
            &req.new_pin,
            &gate,
            &self.secret_port,
            &mut self.entropy,
            &clock,
            &server_time,
            &mut kr,
            &mut ps,
            &mut destroyer,
        )?;
        Ok(())
    }
}
