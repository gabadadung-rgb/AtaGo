//! `GuardedDb` accessors for the Fase 12B-5 alpha local tables (`RFC 12B-5 P1/P2`).
//!
//! Writes require a live `VaultSessionPort`; reads follow the existing parked-cart pattern. This
//! crate cannot name `Session<Owner>`, so the caller must enforce the Owner role on `owner_*` data.

use atago_core::constants::UUID_LEN;
use atago_core::error::DomainError;
use atago_core::idle_lock::MonotonicMicros;
use atago_core::ids::ActorId;
use atago_core::ports::EntropyPort;
use atago_core::signer::{ActorSignerPort, DeviceMldsaSignerPort, DeviceSignerPort};
use atago_core::vault_unlock::VaultSessionPort;
use rusqlite::{Transaction, TransactionBehavior};

use super::GuardedDb;
use crate::map_statement_error;
use crate::onboarding_steps::{OnboardingMarkOutcome, OnboardingStepInput, StoredOnboardingStep};
use crate::preset_state::TenantPresetState;
use crate::provisional_sku::{
    insert_provisional_sku_in_conn, resolve_provisional_sku_in_conn, NewProvisionalSku,
    ProvisionalInsertOutcome, ProvisionalQuotaUsage, ResolveProvisionalInput,
    ResolveProvisionalOutcome, StoredProvisionalSku,
};
use crate::record::{prepare_signed_record_payload, record_signed_in_tx, SignedRecordInput};
use crate::review_inbox_triggers::{
    delete_review_inbox_trigger_in_conn, upsert_review_inbox_trigger_in_conn, NewReviewInboxTrigger,
};
use crate::review_resolutions::ReviewQueueKind;

/// Combined inputs for recording a Quick SKU event and its local quota row atomically.
pub struct AtomicQuickSkuCreateInput<'a> {
    pub signed: &'a SignedRecordInput<'a>,
    pub provisional: &'a NewProvisionalSku<'a>,
}

/// Combined inputs for Step 1 (`vault.db`) of a Quick SKU merge: resolve `provisional_skus`,
/// sign deactivation `catalog_item_upsert`, and delete its `QUICK_SKU` trigger atomically.
pub struct AtomicQuickSkuMergeInput<'a> {
    pub signed: &'a SignedRecordInput<'a>,
    pub resolve: &'a ResolveProvisionalInput<'a>,
}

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

    /// Lists resolved (non-pending) provisional SKUs, oldest first.
    pub fn list_resolved_provisional_skus(
        &self,
        tenant_id: &[u8; UUID_LEN],
    ) -> Result<Vec<StoredProvisionalSku>, DomainError> {
        let db = self.db.as_ref().ok_or(DomainError::VaultLocked)?;
        crate::provisional_sku::list_resolved_provisional_skus(db, tenant_id)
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

    /// Resolves one pending provisional SKU forwards (merge or dismiss) and deletes its
    /// `QUICK_SKU` row in `review_inbox_triggers` atomically.
    pub fn resolve_provisional_sku<V: VaultSessionPort>(
        &mut self,
        session: &mut V,
        now: MonotonicMicros,
        input: &ResolveProvisionalInput<'_>,
    ) -> Result<ResolveProvisionalOutcome, DomainError> {
        let db = self.ensure_unlocked_db_mut(session, now)?;
        let tx = Transaction::new_unchecked(&db.conn, TransactionBehavior::Immediate)
            .map_err(map_statement_error)?;
        let outcome = resolve_provisional_sku_in_conn(&tx, input)?;
        if outcome == ResolveProvisionalOutcome::Resolved {
            delete_review_inbox_trigger_in_conn(
                &tx,
                input.tenant_id,
                ReviewQueueKind::QuickSku,
                &input.item_id,
            )?;
            tx.commit().map_err(map_statement_error)?;
        }
        Ok(outcome)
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

    /// Atomically enforces quota, inserts `provisional_skus`, signs `catalog_item_upsert`,
    /// and inserts its `QUICK_SKU` row in `review_inbox_triggers` in one `BEGIN IMMEDIATE` tx.
    pub fn record_provisional_sku_atomic<V: VaultSessionPort, D: DeviceSignerPort>(
        &mut self,
        session: &mut V,
        device_signer: &D,
        entropy: &mut dyn EntropyPort,
        now: MonotonicMicros,
        input: &AtomicQuickSkuCreateInput<'_>,
    ) -> Result<ProvisionalInsertOutcome, DomainError> {
        self.require_live_session(session, now)?;
        let outcome = {
            let (db, actor, mldsa) = self.require_signing_handles(device_signer)?;
            let payload_cbor = prepare_signed_record_payload(actor, input.signed)?;
            let tx = Transaction::new_unchecked(&db.conn, TransactionBehavior::Immediate)
                .map_err(map_statement_error)?;
            let outcome = insert_provisional_sku_in_conn(&tx, input.provisional)?;
            if matches!(outcome, ProvisionalInsertOutcome::Inserted { .. }) {
                let _ = record_signed_in_tx(
                    &tx,
                    device_signer,
                    mldsa,
                    actor,
                    entropy,
                    input.signed,
                    &payload_cbor,
                )?;
                upsert_review_inbox_trigger_in_conn(
                    &tx,
                    &NewReviewInboxTrigger {
                        tenant_id: input.provisional.tenant_id,
                        queue: ReviewQueueKind::QuickSku,
                        item_key: &input.provisional.item_id,
                        source_event_id: input.signed.event_id.as_bytes(),
                        trigger_at_micros: input.provisional.now_unix_micros,
                    },
                )?;
                tx.commit().map_err(map_statement_error)?;
            }
            outcome
        };
        if session.touch(now).is_err() {
            self.purge_secrets();
        }
        Ok(outcome)
    }

    /// Step 1 (`vault.db`): atomically resolves `provisional_skus`, signs deactivation
    /// `catalog_item_upsert`, and deletes the `QUICK_SKU` trigger in one `BEGIN IMMEDIATE` tx.
    pub fn record_merge_quick_sku_atomic<V: VaultSessionPort, D: DeviceSignerPort>(
        &mut self,
        session: &mut V,
        device_signer: &D,
        entropy: &mut dyn EntropyPort,
        now: MonotonicMicros,
        input: &AtomicQuickSkuMergeInput<'_>,
    ) -> Result<ResolveProvisionalOutcome, DomainError> {
        self.require_live_session(session, now)?;
        let outcome = {
            let (db, actor, mldsa) = self.require_signing_handles(device_signer)?;
            let payload_cbor = prepare_signed_record_payload(actor, input.signed)?;
            let tx = Transaction::new_unchecked(&db.conn, TransactionBehavior::Immediate)
                .map_err(map_statement_error)?;
            let outcome = resolve_provisional_sku_in_conn(&tx, input.resolve)?;
            if outcome == ResolveProvisionalOutcome::Resolved {
                let _ = record_signed_in_tx(
                    &tx,
                    device_signer,
                    mldsa,
                    actor,
                    entropy,
                    input.signed,
                    &payload_cbor,
                )?;
                delete_review_inbox_trigger_in_conn(
                    &tx,
                    input.resolve.tenant_id,
                    ReviewQueueKind::QuickSku,
                    &input.resolve.item_id,
                )?;
                tx.commit().map_err(map_statement_error)?;
            }
            outcome
        };
        if session.touch(now).is_err() {
            self.purge_secrets();
        }
        Ok(outcome)
    }

    fn require_signing_handles<D: DeviceSignerPort>(
        &self,
        device_signer: &D,
    ) -> Result<(&crate::LocalDb, &A, &M), DomainError> {
        if device_signer.device_id() != self.device_id {
            return Err(DomainError::LocalDeviceIdMismatch);
        }
        let db = self.db.as_ref().ok_or(DomainError::VaultLocked)?;
        let actor = self
            .actor
            .as_ref()
            .ok_or(DomainError::ActorKeyUnavailable)?;
        let mldsa = self
            .mldsa
            .as_ref()
            .ok_or(DomainError::DeviceMldsaKeyUnavailable)?;
        if mldsa.device_id() != self.device_id {
            return Err(DomainError::LocalDeviceIdMismatch);
        }
        Ok((db, actor, mldsa))
    }
}
