//! Engine wiring for Sandbox Training Mode (`RFC 12B-5 P5`).
//!
//! Enforces fail-closed blocking of all external/monetary side effects while sandbox is active
//! and guarantees 3-path cleanup (normal exit, startup crash recovery, `PinWipe`/`RecoveryWipe`).

use std::path::PathBuf;

use atago_core::constants::VAULT_DEK_LEN;
use atago_core::idle_lock::MonotonicMicros;
use atago_core::ids::ItemId;
use atago_core::ports::{DeviceSecretPort, DeviceSecurityPort, EntropyPort};
use atago_core::signer::DeviceSignerPort;
use zeroize::Zeroizing;

use super::ClientEngineCore;
use crate::error::ClientEngineError;
use crate::picking_slip::{PickingSlipInput, ZonePickingSlipView};
use crate::receipt::ReceiptViewState;
use crate::sandbox::{
    cleanup_sandbox_dir_safely, SandboxBlockedSideEffect, SandboxCatalogItem, SandboxSessionState,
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
    pub(super) fn sandbox_base_dir(&self) -> PathBuf {
        match self.config.db_path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
            _ => PathBuf::from("."),
        }
    }

    /// Returns `true` when Sandbox Training Mode is currently active.
    pub fn sandbox_active(&self) -> bool {
        self.sandbox.is_some()
    }

    /// Returns `(catalog_items_loaded, training_tx_count)` when sandbox is active.
    pub fn sandbox_status(&self) -> Option<(usize, usize)> {
        self.sandbox
            .as_ref()
            .map(|s| (s.catalog_len(), s.training_tx_count()))
    }

    /// Fails closed when Sandbox Training Mode is active for any external/monetary side effect.
    pub fn guard_no_sandbox_side_effect(
        &self,
        effect: SandboxBlockedSideEffect,
    ) -> Result<(), ClientEngineError> {
        if self.sandbox_active() {
            return Err(ClientEngineError::SandboxSideEffectBlocked(effect));
        }
        Ok(())
    }

    /// Enters isolated Sandbox Training Mode using a read-only Zero-HPP copy of the active
    /// catalog and a freshly generated ephemeral SQLCipher DEK.
    pub fn enter_sandbox_mode(&mut self) -> Result<usize, ClientEngineError> {
        let now = MonotonicMicros(self.time_source.now_monotonic_micros());
        self.require_unlocked_guard(now)?;
        let guard = self.guard.as_ref().ok_or(ClientEngineError::VaultLocked)?;
        let rows = guard.active_cashier_catalog_cache()?;
        let items: Vec<SandboxCatalogItem> = rows
            .into_iter()
            .filter_map(|row| {
                Some(SandboxCatalogItem {
                    item_id: row.item_id,
                    sku: row.sku,
                    item_name: row.item_name?,
                    selling_price_minor: row.selling_price_minor?,
                })
            })
            .collect();
        let mut dek = Zeroizing::new([0u8; VAULT_DEK_LEN]);
        self.entropy.fill(&mut *dek)?;
        let base_dir = self.sandbox_base_dir();
        let state = SandboxSessionState::open(&base_dir, dek, items)?;
        let loaded = state.catalog_len();
        self.sandbox = Some(state);
        self.touch_unlocked(now)?;
        Ok(loaded)
    }

    /// Exits Sandbox Training Mode normally and deletes all sandbox SQLCipher files & sidecars.
    pub fn exit_sandbox_mode(&mut self) -> Result<bool, ClientEngineError> {
        let had_active = self.sandbox.take().is_some();
        let base_dir = self.sandbox_base_dir();
        let removed = cleanup_sandbox_dir_safely(&base_dir)?;
        Ok(had_active || removed)
    }

    /// Records a training-only sale inside the active sandbox, returning a watermarked receipt.
    /// Zero rows are written to production `vault.db`, `owner_vault.db`, or `sync_outbox`.
    pub fn sandbox_record_training_sale(
        &mut self,
        requested: &[(ItemId, u64)],
        cash_received_minor: i64,
    ) -> Result<ReceiptViewState, ClientEngineError> {
        let actor_id = self
            .active_session
            .as_ref()
            .ok_or(ClientEngineError::VaultLocked)?
            .actor_id();
        let occurred_at = self.require_non_negative_unix_micros()?;
        let store_name = self.config.store_name.clone();
        let sandbox = self
            .sandbox
            .as_mut()
            .ok_or(ClientEngineError::SandboxNotActive)?;
        sandbox.record_training_sale(
            store_name,
            actor_id,
            occurred_at,
            requested,
            cash_received_minor,
        )
    }

    /// Renders zone-split picking slips stamped with mandatory `[LATIHAN — BUKAN STRUK RESMI]`.
    pub fn sandbox_build_picking_slips(
        &self,
        input: PickingSlipInput<'_>,
    ) -> Result<Vec<ZonePickingSlipView>, ClientEngineError> {
        let sandbox = self
            .sandbox
            .as_ref()
            .ok_or(ClientEngineError::SandboxNotActive)?;
        sandbox.build_picking_slips(input)
    }
}
