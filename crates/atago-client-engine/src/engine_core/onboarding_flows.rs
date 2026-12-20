//! Owner-only staged opening-balance onboarding progress (`Sell First, Reconcile Later`, `RFC 12B-5 P2`).

use atago_core::constants::UUID_LEN;
use atago_core::ports::{DeviceSecretPort, DeviceSecurityPort, EntropyPort};
use atago_core::signer::DeviceSignerPort;
use atago_vault_sql::onboarding_steps::{
    OnboardingStepInput, OnboardingStepKind, OnboardingStepStatus, StoredOnboardingStep,
};

use super::ClientEngineCore;
use crate::error::ClientEngineError;
use crate::review_inbox::{OnboardingProgress, OnboardingStepProgress};
use crate::types::TimeSource;

const NIL_ID: [u8; UUID_LEN] = [0u8; UUID_LEN];

fn build_onboarding_progress(stored: &[StoredOnboardingStep]) -> OnboardingProgress {
    let mut steps = Vec::with_capacity(OnboardingStepKind::ALL.len());
    let mut completed_count = 0usize;
    for kind in OnboardingStepKind::ALL {
        let found = stored.iter().find(|row| row.step == kind);
        let status = found.map_or(OnboardingStepStatus::Pending, |row| row.status);
        if status == OnboardingStepStatus::Done {
            completed_count = completed_count.saturating_add(1);
        }
        steps.push(OnboardingStepProgress {
            step: kind,
            status,
            draft_id: found.and_then(|row| row.draft_id),
            updated_at_micros: found.map(|row| row.updated_at_micros),
        });
    }
    OnboardingProgress {
        steps,
        completed_count,
        total_steps: OnboardingStepKind::ALL.len(),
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
    /// Reads all four staged opening-balance migration steps in deterministic migration order.
    pub fn owner_onboarding_progress(&mut self) -> Result<OnboardingProgress, ClientEngineError> {
        let (now, _owner_actor) = self.require_owner_actor_unlocked()?;
        let guard = self.guard.as_ref().ok_or(ClientEngineError::VaultLocked)?;
        let stored = guard.list_onboarding_steps(&self.config.tenant_id)?;
        self.touch_unlocked(now)?;
        Ok(build_onboarding_progress(&stored))
    }

    /// Advances one opening-balance stage; `Done` is final and idempotent (`RFC 12B-5 P2`).
    pub fn owner_advance_onboarding(
        &mut self,
        step: OnboardingStepKind,
        status: OnboardingStepStatus,
        draft_id: Option<[u8; UUID_LEN]>,
    ) -> Result<OnboardingProgress, ClientEngineError> {
        let (now, _owner_actor) = self.require_owner_actor_unlocked()?;
        let unix_micros = self.require_non_negative_unix_micros()?;
        if draft_id == Some(NIL_ID) {
            return Err(ClientEngineError::InvalidOnboardingDraft);
        }
        let guard = self.guard.as_mut().ok_or(ClientEngineError::VaultLocked)?;
        let mut session = super::vault_v2_session::make_active_vault_session(
            &mut self.v2_idle_tracker,
            &self.key_page,
            &mut self.vault,
        );
        let _ = guard.upsert_onboarding_step(
            &mut session,
            now,
            &OnboardingStepInput {
                tenant_id: &self.config.tenant_id,
                step,
                status,
                draft_id,
                updated_at_micros: unix_micros,
            },
        )?;
        let stored = guard.list_onboarding_steps(&self.config.tenant_id)?;
        self.touch_unlocked(now)?;
        Ok(build_onboarding_progress(&stored))
    }
}
