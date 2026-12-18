//! `GuardedDb` accessors for the Fase 12B-5 alpha local tables (`RFC 12B-5 P1/P2`).
//!
//! Writes require a live `VaultSessionPort`; reads follow the existing parked-cart pattern. This
//! crate cannot name `Session<Owner>`, so the caller must enforce the Owner role on `owner_*` data.

use atago_core::constants::UUID_LEN;
use atago_core::error::DomainError;
use atago_core::idle_lock::MonotonicMicros;
use atago_core::ids::ActorId;
use atago_core::signer::{ActorSignerPort, DeviceMldsaSignerPort};
use atago_core::vault_unlock::VaultSessionPort;

use super::GuardedDb;
use crate::onboarding_steps::{OnboardingMarkOutcome, OnboardingStepInput, StoredOnboardingStep};
use crate::preset_state::TenantPresetState;
use crate::provisional_sku::{
    NewProvisionalSku, ProvisionalInsertOutcome, ProvisionalQuotaUsage, ResolveProvisionalInput,
    ResolveProvisionalOutcome, StoredProvisionalSku,
};
use crate::review_resolutions::{NewReviewResolution, ReviewQueueKind, StoredReviewResolution};

impl<A: ActorSignerPort, M: DeviceMldsaSignerPort> GuardedDb<A, M> {
    /// Persists the effective preset state of `tenant_id`.
    pub fn save_tenant_preset_state<V: VaultSessionPort>(
        &mut self,
        session: &mut V,
        now: MonotonicMicros,
        tenant_id: &[u8; UUID_LEN],
        state: &TenantPresetState,
    ) -> Result<(), DomainError> {
        let db = self.ensure_unlocked_db_mut(session, now)?;
        crate::preset_state::save_tenant_preset_state(db, tenant_id, state)
    }

    /// Loads the persisted preset state of `tenant_id`, if any.
    pub fn load_tenant_preset_state(
        &self,
        tenant_id: &[u8; UUID_LEN],
    ) -> Result<Option<TenantPresetState>, DomainError> {
        let db = self.db.as_ref().ok_or(DomainError::VaultLocked)?;
        crate::preset_state::load_tenant_preset_state(db, tenant_id)
    }

    /// Registers a provisional SKU under the per-actor UTC-day quota.
    pub fn insert_provisional_sku<V: VaultSessionPort>(
        &mut self,
        session: &mut V,
        now: MonotonicMicros,
        input: &NewProvisionalSku<'_>,
    ) -> Result<ProvisionalInsertOutcome, DomainError> {
        let db = self.ensure_unlocked_db_mut(session, now)?;
        crate::provisional_sku::insert_provisional_sku(db, input)
    }

    /// Reports the actor's quota consumption in the effective UTC day bucket.
    pub fn provisional_usage_today(
        &self,
        tenant_id: &[u8; UUID_LEN],
        actor_id: &ActorId,
        now_unix_micros: i64,
    ) -> Result<ProvisionalQuotaUsage, DomainError> {
        let db = self.db.as_ref().ok_or(DomainError::VaultLocked)?;
        crate::provisional_sku::provisional_usage_today(db, tenant_id, actor_id, now_unix_micros)
    }

    /// Lists pending provisional SKUs, oldest first.
    pub fn list_pending_provisional_skus(
        &self,
        tenant_id: &[u8; UUID_LEN],
    ) -> Result<Vec<StoredProvisionalSku>, DomainError> {
        let db = self.db.as_ref().ok_or(DomainError::VaultLocked)?;
        crate::provisional_sku::list_pending_provisional_skus(db, tenant_id)
    }

    /// Loads one provisional SKU row, if present.
    pub fn load_provisional_sku(
        &self,
        tenant_id: &[u8; UUID_LEN],
        item_id: &[u8; UUID_LEN],
    ) -> Result<Option<StoredProvisionalSku>, DomainError> {
        let db = self.db.as_ref().ok_or(DomainError::VaultLocked)?;
        crate::provisional_sku::load_provisional_sku(db, tenant_id, item_id)
    }

    /// Resolves one pending provisional SKU forwards (merge or dismiss).
    pub fn resolve_provisional_sku<V: VaultSessionPort>(
        &mut self,
        session: &mut V,
        now: MonotonicMicros,
        input: &ResolveProvisionalInput<'_>,
    ) -> Result<ResolveProvisionalOutcome, DomainError> {
        let db = self.ensure_unlocked_db_mut(session, now)?;
        crate::provisional_sku::resolve_provisional_sku(db, input)
    }

    /// Records progress of one opening-balance stage (a `DONE` stage is final).
    pub fn upsert_onboarding_step<V: VaultSessionPort>(
        &mut self,
        session: &mut V,
        now: MonotonicMicros,
        input: &OnboardingStepInput<'_>,
    ) -> Result<OnboardingMarkOutcome, DomainError> {
        let db = self.ensure_unlocked_db_mut(session, now)?;
        crate::onboarding_steps::upsert_onboarding_step(db, input)
    }

    /// Lists recorded opening-balance stages in migration order.
    pub fn list_onboarding_steps(
        &self,
        tenant_id: &[u8; UUID_LEN],
    ) -> Result<Vec<StoredOnboardingStep>, DomainError> {
        let db = self.db.as_ref().ok_or(DomainError::VaultLocked)?;
        crate::onboarding_steps::list_onboarding_steps(db, tenant_id)
    }

    /// Appends one Owner review decision (append-only).
    pub fn append_review_resolution<V: VaultSessionPort>(
        &mut self,
        session: &mut V,
        now: MonotonicMicros,
        input: &NewReviewResolution<'_>,
    ) -> Result<(), DomainError> {
        let db = self.ensure_unlocked_db_mut(session, now)?;
        crate::review_resolutions::append_review_resolution(db, input)
    }

    /// Lists Owner review decisions of one queue, oldest first.
    pub fn list_review_resolutions(
        &self,
        tenant_id: &[u8; UUID_LEN],
        queue: ReviewQueueKind,
    ) -> Result<Vec<StoredReviewResolution>, DomainError> {
        let db = self.db.as_ref().ok_or(DomainError::VaultLocked)?;
        crate::review_resolutions::list_review_resolutions(db, tenant_id, queue)
    }
}
