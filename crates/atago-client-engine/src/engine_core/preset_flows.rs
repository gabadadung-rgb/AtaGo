//! Persisted industry preset state, effective capability projection, Option B PPOB visibility,
//! and Owner-only preset mutators (`RFC 12B-5 P1`, `ADR-0174`).

use atago_core::error::DomainError;
use atago_core::idle_lock::MonotonicMicros;
use atago_core::ids::ActorId;
use atago_core::ports::{DeviceSecretPort, DeviceSecurityPort, EntropyPort};
use atago_core::signer::DeviceSignerPort;
use atago_vault_sql::preset_state::{StoredCapabilityFlags, TenantPresetState};

use crate::engine_core::{ActiveSession, ClientEngineCore};
use crate::error::ClientEngineError;
use crate::industry_preset::{
    is_valid_cash_rounding_step, preset_spec, IndustryPresetId, DEFAULT_CASH_ROUNDING_STEP_MINOR,
};
use crate::types::{EnabledCapabilities, TimeSource, VaultUiStatus};

const CUSTOM_PRESET_ID: &str = "CUSTOM";

pub(crate) const fn capabilities_to_stored(cap: EnabledCapabilities) -> StoredCapabilityFlags {
    StoredCapabilityFlags {
        uom_packaging: cap.uom_packaging,
        fractional_scale_qty: cap.fractional_scale_qty,
        wholesale_price_tiers: cap.wholesale_price_tiers,
        split_and_credit_payments: cap.split_and_credit_payments,
        returnable_containers: cap.returnable_containers,
        ppob_enabled: cap.ppob_enabled,
        fulfillment_picking_slip: cap.fulfillment_picking_slip,
        quick_sku_enabled: cap.quick_sku_enabled,
    }
}

pub(crate) const fn stored_to_capabilities(flags: StoredCapabilityFlags) -> EnabledCapabilities {
    EnabledCapabilities {
        uom_packaging: flags.uom_packaging,
        fractional_scale_qty: flags.fractional_scale_qty,
        wholesale_price_tiers: flags.wholesale_price_tiers,
        split_and_credit_payments: flags.split_and_credit_payments,
        returnable_containers: flags.returnable_containers,
        ppob_enabled: flags.ppob_enabled,
        fulfillment_picking_slip: flags.fulfillment_picking_slip,
        quick_sku_enabled: flags.quick_sku_enabled,
    }
}

impl<S, P, D, E, T> ClientEngineCore<S, P, D, E, T>
where
    S: DeviceSecretPort,
    P: DeviceSecurityPort,
    D: DeviceSignerPort,
    E: EntropyPort,
    T: TimeSource,
{
    pub(crate) fn require_owner_actor_unlocked(
        &mut self,
    ) -> Result<(MonotonicMicros, ActorId), ClientEngineError> {
        let now = MonotonicMicros(self.time_source.now_monotonic_micros());
        self.require_unlocked_guard(now)?;
        match self.active_session.as_ref() {
            Some(ActiveSession::Owner(owner)) => Ok((now, owner.actor_id())),
            Some(ActiveSession::Cashier(_)) => Err(ClientEngineError::OwnerRoleRequired),
            None => Err(ClientEngineError::VaultLocked),
        }
    }

    pub(crate) fn require_non_negative_unix_micros(&self) -> Result<i64, ClientEngineError> {
        let unix = self.time_source.now_unix_micros();
        if unix < 0 {
            return Err(ClientEngineError::Domain(DomainError::InvalidPosPayload));
        }
        Ok(unix)
    }

    fn load_preset_state_if_unlocked(&self) -> Option<TenantPresetState> {
        if self.current_vault_ui_status() != VaultUiStatus::Unlocked {
            return None;
        }
        self.guard
            .as_ref()?
            .load_tenant_preset_state(&self.config.tenant_id)
            .ok()
            .flatten()
    }

    fn base_preset_state_for_mutation(
        &self,
        now_unix: i64,
    ) -> Result<TenantPresetState, ClientEngineError> {
        let guard = self.guard.as_ref().ok_or(ClientEngineError::VaultLocked)?;
        if let Some(existing) = guard.load_tenant_preset_state(&self.config.tenant_id)? {
            return Ok(existing);
        }
        Ok(TenantPresetState {
            preset_id: CUSTOM_PRESET_ID.to_owned(),
            flags: capabilities_to_stored(self.config.capabilities),
            ppob_profile_configured: false,
            cash_rounding_step_minor: DEFAULT_CASH_ROUNDING_STEP_MINOR,
            updated_at_micros: now_unix,
        })
    }

    fn persist_preset_state(
        &mut self,
        now: MonotonicMicros,
        state: &TenantPresetState,
    ) -> Result<(), ClientEngineError> {
        let guard = self.guard.as_mut().ok_or(ClientEngineError::VaultLocked)?;
        let mut session = super::vault_v2_session::make_active_vault_session(
            &mut self.v2_idle_tracker,
            &self.key_page,
            &mut self.vault,
        );
        guard.save_tenant_preset_state(&mut session, now, &self.config.tenant_id, state)?;
        self.touch_unlocked(now)
    }

    /// Returns the effective 8 capability flags: persisted `tenant_preset_state` while unlocked,
    /// falling back to `EngineRuntimeConfig::capabilities` when locked or uninitialized.
    pub fn effective_capabilities(&self) -> EnabledCapabilities {
        self.load_preset_state_if_unlocked()
            .map_or(self.config.capabilities, |row| {
                stored_to_capabilities(row.flags)
            })
    }

    /// Option B PPOB visibility gate: strictly `false` when locked or until Owner enables PPOB
    /// and marks the non-custodial PPOB profile as configured.
    pub fn show_ppob_tab(&self) -> bool {
        self.load_preset_state_if_unlocked()
            .is_some_and(|row| row.flags.ppob_enabled && row.ppob_profile_configured)
    }

    /// Active industry preset id if unlocked and persisted with a recognized preset id.
    pub fn active_preset_id(&self) -> Option<IndustryPresetId> {
        self.load_preset_state_if_unlocked()
            .and_then(|row| IndustryPresetId::from_id_str(&row.preset_id))
    }

    /// Effective cash rounding step (`100` or `500` minor units), defaulting to `100`.
    pub fn effective_cash_rounding_step_minor(&self) -> i64 {
        self.load_preset_state_if_unlocked()
            .map_or(DEFAULT_CASH_ROUNDING_STEP_MINOR, |row| {
                row.cash_rounding_step_minor
            })
    }

    /// Reads the persisted `TenantPresetState` row for the active tenant while unlocked.
    pub fn persisted_preset_state(&self) -> Result<Option<TenantPresetState>, ClientEngineError> {
        if self.current_vault_ui_status() != VaultUiStatus::Unlocked {
            return Err(ClientEngineError::VaultLocked);
        }
        let guard = self.guard.as_ref().ok_or(ClientEngineError::VaultLocked)?;
        Ok(guard.load_tenant_preset_state(&self.config.tenant_id)?)
    }

    /// Applies an industry preset's defaults to `tenant_preset_state` (`Session<Owner>` only).
    pub fn owner_apply_industry_preset(
        &mut self,
        preset: IndustryPresetId,
    ) -> Result<TenantPresetState, ClientEngineError> {
        let (now, _) = self.require_owner_actor_unlocked()?;
        let now_unix = self.require_non_negative_unix_micros()?;
        let prev_ppob_configured = self
            .guard
            .as_ref()
            .ok_or(ClientEngineError::VaultLocked)?
            .load_tenant_preset_state(&self.config.tenant_id)?
            .is_some_and(|row| row.ppob_profile_configured);
        let spec = preset_spec(preset);
        let state = TenantPresetState {
            preset_id: preset.as_str().to_owned(),
            flags: capabilities_to_stored(spec.capabilities),
            ppob_profile_configured: prev_ppob_configured,
            cash_rounding_step_minor: spec.cash_rounding_step_minor,
            updated_at_micros: now_unix,
        };
        self.persist_preset_state(now, &state)?;
        Ok(state)
    }

    /// Updates Option B PPOB enablement and profile-configured flags (`Session<Owner>` only).
    pub fn owner_set_ppob_flags(
        &mut self,
        ppob_enabled: bool,
        ppob_profile_configured: bool,
    ) -> Result<TenantPresetState, ClientEngineError> {
        let (now, _) = self.require_owner_actor_unlocked()?;
        let now_unix = self.require_non_negative_unix_micros()?;
        let mut state = self.base_preset_state_for_mutation(now_unix)?;
        state.flags.ppob_enabled = ppob_enabled;
        state.ppob_profile_configured = ppob_profile_configured;
        state.updated_at_micros = now_unix;
        self.persist_preset_state(now, &state)?;
        Ok(state)
    }

    /// Overrides the 8 capability flags without altering the active `preset_id` (`Session<Owner>`).
    pub fn owner_set_capability_flags(
        &mut self,
        flags: EnabledCapabilities,
    ) -> Result<TenantPresetState, ClientEngineError> {
        let (now, _) = self.require_owner_actor_unlocked()?;
        let now_unix = self.require_non_negative_unix_micros()?;
        let mut state = self.base_preset_state_for_mutation(now_unix)?;
        state.flags = capabilities_to_stored(flags);
        state.updated_at_micros = now_unix;
        self.persist_preset_state(now, &state)?;
        Ok(state)
    }

    /// Sets the cash rounding step (`100` or `500` minor units only; `Session<Owner>` only).
    pub fn owner_set_cash_rounding_step(
        &mut self,
        step_minor: i64,
    ) -> Result<TenantPresetState, ClientEngineError> {
        let (now, _) = self.require_owner_actor_unlocked()?;
        if !is_valid_cash_rounding_step(step_minor) {
            return Err(ClientEngineError::InvalidCashRoundingStep);
        }
        let now_unix = self.require_non_negative_unix_micros()?;
        let mut state = self.base_preset_state_for_mutation(now_unix)?;
        state.cash_rounding_step_minor = step_minor;
        state.updated_at_micros = now_unix;
        self.persist_preset_state(now, &state)?;
        Ok(state)
    }
}
