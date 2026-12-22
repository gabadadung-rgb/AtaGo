//! Owner-only `ClientEngineCore` wiring for `12B-5β S3` (supplier price-creep/missing-bonus
//! guard + 365-day history prune) and `S5` (daily 5-item rolling audit queue + `SPEC-12B5-003`).
//!
//! Strictly gated behind `Session<Owner>` and physically isolated in `owner_vault.db` and
//! `owner_neuro_memory.db` (`OwnerMemoryStore` v3). Zero HPP rows ever touch `vault.db`.

use std::collections::BTreeMap;
use std::fmt;

use atago_core::constants::UUID_LEN;
use atago_core::error::DomainError;
use atago_core::ids::ItemId;
use atago_core::ports::{DeviceSecretPort, DeviceSecurityPort, EntropyPort};
use atago_core::signer::DeviceSignerPort;
use atago_neuro_memory::{
    SupplierComparisonSnapshot, SupplierPriceObservation, SupplierReceiptBinding,
};
use atago_vault_sql::owner_audit_queue::{
    OwnerAuditStatusUpdate, StoredAuditPriorityTier, StoredAuditStatus, StoredAuditUomMode,
    StoredOwnerAuditQueueItem,
};

use super::vault_v2_session::V2OwnerVaultSession;
use super::{ActiveSession, ClientEngineCore};
use crate::error::ClientEngineError;
use crate::grosir::{
    build_daily_rolling_audit_queue, build_rolling_audit_variance_draft,
    build_stock_adjustment_draft, classify_uom_mode, compute_receipt_blake3,
    evaluate_supplier_price_and_bonus, normalize_cost_per_base_unit, AuditPriorityTier,
    DailyRollingAuditPlan, DualModeUnitGuidance, RollingAuditCandidate, StockAdjustmentDraft,
    SupplierGuardEvaluation, SupplierGuardInput,
};
use crate::types::TimeSource;

const NIL_ID: [u8; UUID_LEN] = [0u8; UUID_LEN];

/// Request payload for evaluating and persisting one incoming supplier invoice line (`S3`).
#[derive(Clone, Copy)]
pub struct SupplierReceiptEvalRequest<'a> {
    pub stock_in_event_id: [u8; UUID_LEN],
    pub item_id: ItemId,
    pub supplier_id: [u8; UUID_LEN],
    pub line_total_minor: i64,
    pub base_qty_scaled: i64,
    pub bonus_qty_scaled: i64,
    pub receipt_artifact: Option<&'a [u8]>,
}

/// Owner-only result of evaluating a supplier receipt line (`S3`).
/// `Debug` redacts `receipt_blake3` and delegates cost redaction to [`SupplierGuardEvaluation`].
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SupplierReceiptEvalOutcome {
    pub evaluation: SupplierGuardEvaluation,
    pub receipt_blake3: Option<[u8; 32]>,
    pub memory_persisted: bool,
}

impl fmt::Debug for SupplierReceiptEvalOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SupplierReceiptEvalOutcome")
            .field("evaluation", &self.evaluation)
            .field("receipt_blake3", &self.receipt_blake3.map(|_| "[REDACTED]"))
            .field("memory_persisted", &self.memory_persisted)
            .finish()
    }
}

/// Input candidate for the daily 30-second rolling audit queue (`S5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwnerRollingAuditInput {
    pub item_id: ItemId,
    pub oversell_flag: bool,
    pub primary_qty_scaled: i64,
    pub last_audited_at_us: Option<i64>,
    pub is_factory_sealed_no_waste: bool,
}

/// Request payload for recording one physical rolling-audit count (`S5`, `SPEC-12B5-003`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordRollingAuditCountRequest {
    pub utc_day_bucket: i64,
    pub item_id: ItemId,
    pub system_qty_scaled: i64,
    pub counted_qty_scaled: i64,
    pub mark_skipped: bool,
}

/// Result of recording a rolling-audit count (`S5`, `SPEC-12B5-003`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RollingAuditCountOutcome {
    pub status_updated: bool,
    pub variance_draft: Option<StockAdjustmentDraft>,
}

const fn map_tier(tier: AuditPriorityTier) -> StoredAuditPriorityTier {
    match tier {
        AuditPriorityTier::Oversell => StoredAuditPriorityTier::Oversell,
        AuditPriorityTier::LowWater => StoredAuditPriorityTier::LowWater,
        AuditPriorityTier::HighValueStale => StoredAuditPriorityTier::StaleHighValue,
    }
}

const fn map_uom_mode(mode: DualModeUnitGuidance) -> StoredAuditUomMode {
    match mode {
        DualModeUnitGuidance::AutoUnpackFromParent => StoredAuditUomMode::AutoUnpack,
        DualModeUnitGuidance::StockAssemblyWithWaste => StoredAuditUomMode::StockAssemblyWaste,
    }
}

fn stock_value_minor(qty_scaled: i64, mac_cost_minor: i64) -> i64 {
    if qty_scaled <= 0 || mac_cost_minor <= 0 {
        return 0;
    }
    let qty_u128 = u128::try_from(qty_scaled).unwrap_or(0);
    let cost_u128 = u128::try_from(mac_cost_minor).unwrap_or(0);
    let scale = u128::from(atago_core::pos_m1::QTY_SCALE);
    let val = qty_u128.saturating_mul(cost_u128).saturating_add(scale / 2) / scale;
    i64::try_from(val).unwrap_or(i64::MAX)
}

impl<S, P, D, E, T> ClientEngineCore<S, P, D, E, T>
where
    S: DeviceSecretPort,
    P: DeviceSecurityPort,
    D: DeviceSignerPort,
    E: EntropyPort,
    T: TimeSource,
{
    /// Evaluates price-creep & missing-bonus against `OwnerMemoryStore` v3 and records the
    /// write-once `BLAKE3` receipt hash + normalized price observation (`S3`).
    pub fn owner_evaluate_and_record_supplier_receipt(
        &mut self,
        req: SupplierReceiptEvalRequest<'_>,
    ) -> Result<SupplierReceiptEvalOutcome, ClientEngineError> {
        let now = self.require_owner_unlocked_for_grosir()?;
        let observed_at_us = self.require_non_negative_unix_micros()?;
        if req.stock_in_event_id == NIL_ID {
            return Err(ClientEngineError::Domain(DomainError::InvalidPosPayload));
        }
        let cost_per_base_minor =
            normalize_cost_per_base_unit(req.line_total_minor, req.base_qty_scaled)?;
        let receipt_blake3 = req
            .receipt_artifact
            .map(compute_receipt_blake3)
            .transpose()?;
        let (cmp, memory_persisted) = self.query_and_persist_supplier_memory(
            &req,
            cost_per_base_minor,
            receipt_blake3,
            observed_at_us,
        )?;
        let input = SupplierGuardInput {
            item_id: req.item_id,
            supplier_id: req.supplier_id,
            line_total_minor: req.line_total_minor,
            base_qty_scaled: req.base_qty_scaled,
            bonus_qty_scaled: req.bonus_qty_scaled,
            last_same_supplier_cost_minor: cmp.last_same_supplier_cost_minor,
            cheapest_30d_any_supplier_minor: cmp.cheapest_30d_any_supplier_minor,
            had_prior_bonus_from_supplier: cmp.had_prior_bonus_from_supplier,
            promo_dismissed_at_us: cmp.promo_dismissed_at_us,
        };
        let evaluation = match self.active_session.as_ref() {
            Some(ActiveSession::Owner(owner)) => evaluate_supplier_price_and_bonus(owner, &input)?,
            Some(ActiveSession::Cashier(_)) => return Err(ClientEngineError::OwnerRoleRequired),
            None => return Err(ClientEngineError::VaultLocked),
        };
        self.touch_unlocked(now)?;
        Ok(SupplierReceiptEvalOutcome {
            evaluation,
            receipt_blake3,
            memory_persisted,
        })
    }

    fn query_and_persist_supplier_memory(
        &mut self,
        req: &SupplierReceiptEvalRequest<'_>,
        cost_per_base_minor: i64,
        receipt_blake3: Option<[u8; 32]>,
        observed_at_us: i64,
    ) -> Result<(SupplierComparisonSnapshot, bool), ClientEngineError> {
        let empty = SupplierComparisonSnapshot {
            last_same_supplier_cost_minor: None,
            last_same_supplier_at_us: None,
            cheapest_30d_any_supplier_minor: None,
            cheapest_30d_supplier_id: None,
            had_prior_bonus_from_supplier: false,
            promo_dismissed_at_us: None,
        };
        let Ok(paths) = self.canonical_neuro_paths() else {
            return Ok((empty, false));
        };
        let Ok(master_key) = self.derive_owner_neuro_store_master_key() else {
            return Ok((empty, false));
        };
        let Ok(token) = self.active_neuro_epoch_token([0u8; 32]) else {
            return Ok((empty, false));
        };
        let tenant_id = self.config.tenant_id;
        let Ok(store) = self
            .neuro_host
            .owner_store_or_open(&paths, &master_key, tenant_id)
        else {
            return Ok((empty, false));
        };
        let cmp = store
            .query_supplier_comparison(
                &token,
                &req.supplier_id,
                req.item_id.as_bytes(),
                observed_at_us,
                Some(&req.stock_in_event_id),
            )
            .unwrap_or(empty);
        if let Some(hash) = receipt_blake3 {
            let binding = SupplierReceiptBinding {
                stock_in_event_id: req.stock_in_event_id,
                supplier_id: req.supplier_id,
                receipt_blake3: hash,
                recorded_at_us: observed_at_us,
            };
            // Write-once conflict MUST fail closed rather than silently swallowing tampering.
            store.bind_supplier_receipt(&token, &binding)?;
        }
        let obs = SupplierPriceObservation {
            stock_in_event_id: req.stock_in_event_id,
            item_id: *req.item_id.as_bytes(),
            supplier_id: req.supplier_id,
            cost_per_base_minor,
            bonus_qty_scaled: req.bonus_qty_scaled,
            observed_at_us,
        };
        let persisted = store
            .record_supplier_price_observation(&token, &obs)
            .is_ok();
        Ok((cmp, persisted))
    }

    /// Dismisses the missing-bonus alert for `(supplier_id, item_id)` (`S3`).
    pub fn owner_dismiss_supplier_bonus_guard(
        &mut self,
        supplier_id: [u8; UUID_LEN],
        item_id: ItemId,
    ) -> Result<(), ClientEngineError> {
        let now = self.require_owner_unlocked_for_grosir()?;
        let dismissed_at_us = self.require_non_negative_unix_micros()?;
        let paths = self.canonical_neuro_paths()?;
        let master_key = self.derive_owner_neuro_store_master_key()?;
        let token = self.active_neuro_epoch_token([0u8; 32])?;
        let store =
            self.neuro_host
                .owner_store_or_open(&paths, &master_key, self.config.tenant_id)?;
        store.dismiss_supplier_bonus_guard(
            &token,
            &supplier_id,
            item_id.as_bytes(),
            dismissed_at_us,
        )?;
        self.touch_unlocked(now)
    }

    /// Prunes supplier price-history observations older than 365 days (`S3`).
    /// Never removes `owner_supplier_receipts` AP dispute evidence.
    pub fn owner_prune_supplier_price_history(&mut self) -> Result<usize, ClientEngineError> {
        let now = self.require_owner_unlocked_for_grosir()?;
        let now_us = self.require_non_negative_unix_micros()?;
        let paths = self.canonical_neuro_paths()?;
        let master_key = self.derive_owner_neuro_store_master_key()?;
        let token = self.active_neuro_epoch_token([0u8; 32])?;
        let store =
            self.neuro_host
                .owner_store_or_open(&paths, &master_key, self.config.tenant_id)?;
        let deleted = store.prune_expired_supplier_price_history(&token, now_us)?;
        self.touch_unlocked(now)?;
        Ok(deleted)
    }

    /// Builds and atomically stores the daily 5-item rolling audit queue in `owner_vault.db` (`S5`).
    pub fn owner_build_and_save_daily_rolling_audit(
        &mut self,
        utc_day_bucket: i64,
        inputs: &[OwnerRollingAuditInput],
    ) -> Result<DailyRollingAuditPlan, ClientEngineError> {
        let now = self.require_owner_unlocked_for_grosir()?;
        let now_us = self.require_non_negative_unix_micros()?;
        let mac_map = self.read_owner_mac_map()?;
        let mut uom_modes = BTreeMap::new();
        let mut candidates = Vec::with_capacity(inputs.len());
        for input in inputs {
            let mac = mac_map.get(&input.item_id).copied().unwrap_or(0);
            uom_modes.insert(
                input.item_id,
                classify_uom_mode(input.is_factory_sealed_no_waste),
            );
            candidates.push(RollingAuditCandidate {
                item_id: input.item_id,
                oversell_flag: input.oversell_flag,
                primary_qty_scaled: input.primary_qty_scaled,
                stock_value_minor: stock_value_minor(input.primary_qty_scaled, mac),
                last_audited_at_us: input.last_audited_at_us,
            });
        }
        let plan = match self.active_session.as_ref() {
            Some(ActiveSession::Owner(owner)) => {
                build_daily_rolling_audit_queue(owner, utc_day_bucket, now_us, &candidates)?
            }
            Some(ActiveSession::Cashier(_)) => return Err(ClientEngineError::OwnerRoleRequired),
            None => return Err(ClientEngineError::VaultLocked),
        };
        let rows: Vec<StoredOwnerAuditQueueItem> = plan
            .items
            .iter()
            .enumerate()
            .map(|(idx, item)| StoredOwnerAuditQueueItem {
                utc_day_bucket,
                item_id: *item.item_id.as_bytes(),
                rank_order: u8::try_from(idx).unwrap_or(0),
                priority_tier: map_tier(item.priority),
                uom_mode: map_uom_mode(
                    uom_modes
                        .get(&item.item_id)
                        .copied()
                        .unwrap_or(DualModeUnitGuidance::AutoUnpackFromParent),
                ),
                stock_qty_scaled: item.primary_qty_scaled,
                stock_value_minor: item.stock_value_minor,
                last_audited_at_micros: item.last_audited_at_us,
                status: StoredAuditStatus::Pending,
                created_at_micros: now_us,
                updated_at_micros: now_us,
            })
            .collect();
        let tenant_id = self.config.tenant_id;
        let owner_guard = self
            .owner_guard
            .as_mut()
            .ok_or(ClientEngineError::VaultLocked)?;
        let tracker = self
            .v2_idle_tracker
            .as_mut()
            .ok_or(ClientEngineError::VaultLocked)?;
        let owner_page = self
            .owner_dek_page
            .as_ref()
            .ok_or(ClientEngineError::VaultLocked)?;
        let mut owner_session = V2OwnerVaultSession {
            tracker,
            owner_page,
        };
        owner_guard.replace_owner_audit_queue(
            &mut owner_session,
            now,
            &tenant_id,
            utc_day_bucket,
            &rows,
        )?;
        self.touch_unlocked(now)?;
        Ok(plan)
    }

    /// Lists the persisted daily rolling audit queue from `owner_vault.db` (`S5`).
    pub fn owner_list_daily_rolling_audit(
        &mut self,
        utc_day_bucket: i64,
    ) -> Result<Vec<StoredOwnerAuditQueueItem>, ClientEngineError> {
        let now = self.require_owner_unlocked_for_grosir()?;
        let items = self
            .owner_guard
            .as_ref()
            .ok_or(ClientEngineError::VaultLocked)?
            .list_owner_audit_queue(&self.config.tenant_id, utc_day_bucket)?;
        self.touch_unlocked(now)?;
        Ok(items)
    }

    /// Records a physical count result in `owner_audit_queue` and returns a deterministic
    /// Zero-HPP variance draft (`S5`, `SPEC-12B5-003`).
    pub fn owner_record_rolling_audit_count(
        &mut self,
        req: RecordRollingAuditCountRequest,
    ) -> Result<RollingAuditCountOutcome, ClientEngineError> {
        let now = self.require_owner_unlocked_for_grosir()?;
        let now_us = self.require_non_negative_unix_micros()?;
        let variance_draft = if req.mark_skipped {
            None
        } else {
            match self.active_session.as_ref() {
                Some(ActiveSession::Owner(owner)) => build_rolling_audit_variance_draft(
                    owner,
                    req.item_id,
                    req.system_qty_scaled,
                    req.counted_qty_scaled,
                )?,
                Some(ActiveSession::Cashier(_)) => {
                    return Err(ClientEngineError::OwnerRoleRequired);
                }
                None => return Err(ClientEngineError::VaultLocked),
            }
        };
        let status = if req.mark_skipped {
            StoredAuditStatus::Skipped
        } else {
            StoredAuditStatus::Done
        };
        let update = OwnerAuditStatusUpdate {
            utc_day_bucket: req.utc_day_bucket,
            item_id: *req.item_id.as_bytes(),
            status,
            updated_at_micros: now_us,
        };
        let tenant_id = self.config.tenant_id;
        let owner_guard = self
            .owner_guard
            .as_mut()
            .ok_or(ClientEngineError::VaultLocked)?;
        let tracker = self
            .v2_idle_tracker
            .as_mut()
            .ok_or(ClientEngineError::VaultLocked)?;
        let owner_page = self
            .owner_dek_page
            .as_ref()
            .ok_or(ClientEngineError::VaultLocked)?;
        let mut owner_session = V2OwnerVaultSession {
            tracker,
            owner_page,
        };
        let status_updated = owner_guard.update_owner_audit_item_status(
            &mut owner_session,
            now,
            &tenant_id,
            &update,
        )?;
        self.touch_unlocked(now)?;
        Ok(RollingAuditCountOutcome {
            status_updated,
            variance_draft,
        })
    }

    /// Builds a deterministic non-zero `StockAdjustmentDraft` for a merged provisional SKU
    /// carrying leftover stock (`SPEC-12B5-003`). Returns `Ok(None)` when balance is zero.
    pub fn owner_quick_sku_variance_draft(
        &mut self,
        provisional_item_id: ItemId,
        provisional_stock_qty_scaled: i64,
    ) -> Result<Option<StockAdjustmentDraft>, ClientEngineError> {
        let now = self.require_owner_unlocked_for_grosir()?;
        let draft = if provisional_stock_qty_scaled == 0 {
            None
        } else {
            match self.active_session.as_ref() {
                Some(ActiveSession::Owner(owner)) => Some(build_stock_adjustment_draft(
                    owner,
                    provisional_item_id,
                    provisional_stock_qty_scaled,
                )?),
                Some(ActiveSession::Cashier(_)) => {
                    return Err(ClientEngineError::OwnerRoleRequired);
                }
                None => return Err(ClientEngineError::VaultLocked),
            }
        };
        self.touch_unlocked(now)?;
        Ok(draft)
    }
}
