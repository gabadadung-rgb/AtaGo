//! Proof-carrying `DraftTicket` staging, idempotent 1-tap human confirmation, and
//! 1-tap Interactive Crop-Assist with `Episodic Alias Graph` + `Crystallizer` (ADR-0173).

use atago_core::idle_lock::MonotonicMicros;
use atago_core::ids::ItemId;
use atago_core::ports::{DeviceSecretPort, DeviceSecurityPort, EntropyPort};
use atago_core::signer::DeviceSignerPort;
use atago_neuro_core::{
    CashierCatalogEntry, CashierContextView, CashierScope, CriticConfig, DraftTicket, MatchedSku,
    NeuroError, OwnerContextView, OwnerCostEntry, OwnerScope, RoleScopedNeuroBridge,
};
use atago_neuro_memory::{crystallize_cashier_rule, crystallize_owner_rule};

use crate::engine_core::neuro_host::StagedNeuroDraft;
use crate::engine_core::{ActiveSession, ClientEngineCore};
use crate::error::ClientEngineError;
use crate::neuro_types::{
    draft_ticket_to_view, CropAssistCorrectionRequest, CropAssistOutcome, DraftApplyOutcome,
    NeuroDraftView,
};
use crate::types::TimeSource;

const CATALOG_HASH_DOMAIN: &[u8] = b"ATAGO_NEURO_CATALOG_SNAPSHOT_V1:";
const DEFAULT_BASE_UOM: &str = "pcs";

impl<S, P, D, E, T> ClientEngineCore<S, P, D, E, T>
where
    S: DeviceSecretPort,
    P: DeviceSecurityPort,
    D: DeviceSignerPort,
    E: EntropyPort,
    T: TimeSource,
{
    /// Computes a deterministic BLAKE3 anchor hash of the active cashier catalog cache.
    pub fn current_neuro_catalog_snapshot_hash(&self) -> Result<[u8; 32], ClientEngineError> {
        let guard = self.guard.as_ref().ok_or(ClientEngineError::VaultLocked)?;
        let mut rows = guard.active_cashier_catalog_cache().unwrap_or_default();
        rows.sort_by_key(|r| *r.item_id.as_bytes());
        let mut hasher = blake3::Hasher::new();
        hasher.update(CATALOG_HASH_DOMAIN);
        hasher.update(&(rows.len() as u64).to_le_bytes());
        for row in &rows {
            hasher.update(row.item_id.as_bytes());
            hasher.update(&[u8::from(row.is_active)]);
            if let Some(price) = row.selling_price_minor {
                hasher.update(&price.to_le_bytes());
            }
        }
        Ok(*hasher.finalize().as_bytes())
    }

    pub(crate) fn build_cashier_catalog_entries(
        &self,
    ) -> Result<Vec<CashierCatalogEntry>, ClientEngineError> {
        let guard = self.guard.as_ref().ok_or(ClientEngineError::VaultLocked)?;
        let rows = guard.active_cashier_catalog_cache().unwrap_or_default();
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(CashierCatalogEntry {
                item_id: *row.item_id.as_bytes(),
                base_uom_code: DEFAULT_BASE_UOM.to_owned(),
                sku: row.sku,
                item_name: row.item_name,
                selling_price_minor: row.selling_price_minor,
                stock_qty_scaled: row.stock_qty_scaled,
                oversell_flag: row.oversell_flag,
                is_active: row.is_active,
            });
        }
        Ok(out)
    }

    /// Stages a validated `DraftTicket` in RAM bound strictly to the active session epoch & role.
    pub fn stage_neuro_draft_ticket(
        &mut self,
        draft_id: [u8; 16],
        ticket: DraftTicket,
    ) -> Result<NeuroDraftView, ClientEngineError> {
        let now = MonotonicMicros(self.time_source.now_monotonic_micros());
        self.require_unlocked_guard(now)?;
        if draft_id.iter().all(|&b| b == 0) {
            return Err(ClientEngineError::NeuroCore(NeuroError::InvalidDraftTicket));
        }
        let active_epoch = self.neuro_host.current_epoch();
        if ticket.ticket_proof().epoch_session_gen() != active_epoch {
            return Err(ClientEngineError::NeuroDraftEpochMismatch);
        }
        if ticket.requires_owner_role()
            && !matches!(self.active_session, Some(ActiveSession::Owner(_)))
        {
            return Err(ClientEngineError::OwnerRoleRequired);
        }
        ticket.validate()?;
        let view = draft_ticket_to_view(draft_id, &ticket, false);
        self.neuro_host.insert_staged_draft(StagedNeuroDraft {
            draft_id,
            epoch_session_gen: active_epoch,
            ticket,
            resolved_hole_ids: Vec::new(),
        });
        self.touch_unlocked(now)?;
        Ok(view)
    }

    /// Returns the most recently staged Zero-HPP draft preview for the unlocked session.
    pub fn active_neuro_draft(&self) -> Option<NeuroDraftView> {
        let draft = self.neuro_host.latest_staged_draft()?;
        let confirmed = self
            .neuro_host
            .get_confirmed_outcome(&draft.draft_id)
            .is_some();
        Some(draft_ticket_to_view(
            draft.draft_id,
            &draft.ticket,
            confirmed,
        ))
    }

    /// Confirms a staged `DraftTicket` after explicit 1-tap human approval (strictly idempotent).
    ///
    /// Never writes directly to `append_only_ledger` or calls `admit()`.
    pub fn confirm_draft_ticket(
        &mut self,
        draft_id: [u8; 16],
        expected_epoch: u64,
        confirmed_by_user: bool,
    ) -> Result<DraftApplyOutcome, ClientEngineError> {
        if !confirmed_by_user {
            return Err(ClientEngineError::NeuroDraftConfirmationRequired);
        }
        let now = MonotonicMicros(self.time_source.now_monotonic_micros());
        self.require_unlocked_guard(now)?;
        let active_epoch = self.neuro_host.current_epoch();
        if expected_epoch != active_epoch {
            return Err(ClientEngineError::NeuroDraftEpochMismatch);
        }
        if let Some(prev) = self.neuro_host.get_confirmed_outcome(&draft_id) {
            return Ok(mark_outcome_idempotent_replay(prev));
        }
        let staged = self
            .neuro_host
            .get_staged_draft(&draft_id)
            .ok_or(ClientEngineError::NeuroDraftNotFound)?;
        if staged.epoch_session_gen != active_epoch {
            return Err(ClientEngineError::NeuroDraftEpochMismatch);
        }
        let ticket = staged.ticket.clone();
        if ticket.requires_owner_role()
            && !matches!(self.active_session, Some(ActiveSession::Owner(_)))
        {
            return Err(ClientEngineError::OwnerRoleRequired);
        }
        let outcome = self.apply_confirmed_ticket(draft_id, ticket)?;
        self.neuro_host
            .record_confirmed_outcome(draft_id, outcome.clone());
        Ok(outcome)
    }

    fn apply_confirmed_ticket(
        &mut self,
        draft_id: [u8; 16],
        ticket: DraftTicket,
    ) -> Result<DraftApplyOutcome, ClientEngineError> {
        match ticket {
            DraftTicket::SaleCart { lines, totals, .. } => {
                let mut resolved_items = Vec::with_capacity(lines.len());
                for line in &lines {
                    let MatchedSku::CatalogItem(raw_id) = line.sku() else {
                        return Err(ClientEngineError::NeuroDraftClarificationPending);
                    };
                    resolved_items.push((ItemId::from_bytes(*raw_id), line.qty_scaled()));
                }
                for (item_id, qty_scaled) in &resolved_items {
                    self.handle_add_cart_item(*item_id, *qty_scaled)?;
                }
                Ok(DraftApplyOutcome::SaleCartStaged {
                    draft_id,
                    added_lines: resolved_items.len(),
                    grand_total_minor: totals.grand_total_minor(),
                    idempotent_replay: false,
                })
            }
            DraftTicket::StockIn {
                supplier_label,
                lines,
                totals,
                ..
            } => Ok(DraftApplyOutcome::OwnerStockInHandoff {
                draft_id,
                supplier_label,
                line_count: lines.len(),
                grand_total_minor: totals.grand_total_minor(),
                idempotent_replay: false,
            }),
            DraftTicket::BootstrapAndStockIn {
                supplier_label,
                items,
                totals,
                ..
            } => Ok(DraftApplyOutcome::OwnerBootstrapHandoff {
                draft_id,
                supplier_label,
                item_count: items.len(),
                grand_total_minor: totals.grand_total_minor(),
                idempotent_replay: false,
            }),
            DraftTicket::ClarificationRequired { .. } => {
                Err(ClientEngineError::NeuroDraftClarificationPending)
            }
        }
    }

    /// Applies a 1-tap Crop-Assist correction: verifies epoch & active SKU, persists alias
    /// into the role-isolated SQLCipher store, and optionally crystallizes a Bounded DAG rule.
    pub fn apply_crop_assist_correction(
        &mut self,
        req: CropAssistCorrectionRequest,
    ) -> Result<CropAssistOutcome, ClientEngineError> {
        let now = MonotonicMicros(self.time_source.now_monotonic_micros());
        self.require_unlocked_guard(now)?;
        let active_epoch = self.neuro_host.current_epoch();
        if req.expected_epoch != active_epoch {
            return Err(ClientEngineError::NeuroDraftEpochMismatch);
        }
        if req.corrected_text.trim().is_empty() {
            return Err(ClientEngineError::NeuroCore(NeuroError::InvalidTextField));
        }
        if let Some(raw_item_id) = req.matched_item_id {
            let item_id = ItemId::from_bytes(raw_item_id);
            let _ = self.load_sellable_item(now, &item_id)?;
        }
        let (hole_exists, remaining_holes) =
            self.mark_draft_hole_resolved(&req.draft_id, req.hole_id, active_epoch)?;
        if !hole_exists {
            return Err(ClientEngineError::NeuroDraftNotFound);
        }
        let (alias_persisted, dag_crystallized) = self.persist_crop_assist_learning(&req)?;
        self.touch_unlocked(now)?;
        Ok(CropAssistOutcome {
            draft_id: req.draft_id,
            hole_id: req.hole_id,
            alias_persisted,
            dag_crystallized,
            remaining_holes,
        })
    }

    fn mark_draft_hole_resolved(
        &mut self,
        draft_id: &[u8; 16],
        hole_id: u32,
        active_epoch: u64,
    ) -> Result<(bool, usize), ClientEngineError> {
        let staged = self
            .neuro_host
            .get_staged_draft_mut(draft_id)
            .ok_or(ClientEngineError::NeuroDraftNotFound)?;
        if staged.epoch_session_gen != active_epoch {
            return Err(ClientEngineError::NeuroDraftEpochMismatch);
        }
        let DraftTicket::ClarificationRequired { holes, .. } = &staged.ticket else {
            return Ok((false, 0));
        };
        if !holes.iter().any(|h| h.hole_id() == hole_id) {
            return Ok((false, holes.len()));
        }
        if !staged.resolved_hole_ids.contains(&hole_id) {
            staged.resolved_hole_ids.push(hole_id);
        }
        let remaining = holes.len().saturating_sub(staged.resolved_hole_ids.len());
        Ok((true, remaining))
    }

    fn persist_crop_assist_learning(
        &mut self,
        req: &CropAssistCorrectionRequest,
    ) -> Result<(bool, bool), ClientEngineError> {
        let snapshot_hash = self.current_neuro_catalog_snapshot_hash()?;
        let token = self.active_neuro_epoch_token(snapshot_hash)?;
        let paths = self.canonical_neuro_paths()?;
        let catalog = self.build_cashier_catalog_entries()?;
        let is_owner = matches!(self.active_session, Some(ActiveSession::Owner(_)));

        let mut alias_persisted = false;
        let mut dag_crystallized = false;

        if is_owner {
            let master_key = self.derive_owner_neuro_store_master_key()?;
            let cost_entries = self.collect_owner_cost_entries()?;
            let store =
                self.neuro_host
                    .owner_store_or_open(&paths, &master_key, self.config.tenant_id)?;
            if let Some(item_id) = req.matched_item_id {
                store.upsert_alias(&token, &req.corrected_text, item_id, req.alias_weight_bps)?;
                alias_persisted = true;
            }
            if let Some(ref crys) = req.crystallize {
                let cashier_ctx = CashierContextView::new(token, catalog, 0)?;
                let owner_ctx = OwnerContextView::new(cashier_ctx, cost_entries)?;
                let bridge = RoleScopedNeuroBridge::<OwnerScope>::open(owner_ctx, 0)?;
                crystallize_owner_rule(
                    store,
                    &bridge,
                    &crys.rule,
                    &crys.positive_samples,
                    &crys.negative_samples,
                    &CriticConfig::default(),
                )?;
                dag_crystallized = true;
            }
        } else {
            let master_key = self.derive_cashier_neuro_store_master_key()?;
            let store = self.neuro_host.cashier_store_or_open(
                &paths,
                &master_key,
                self.config.tenant_id,
            )?;
            if let Some(item_id) = req.matched_item_id {
                store.upsert_alias(&token, &req.corrected_text, item_id, req.alias_weight_bps)?;
                alias_persisted = true;
            }
            if let Some(ref crys) = req.crystallize {
                let cashier_ctx = CashierContextView::new(token, catalog, 0)?;
                let bridge = RoleScopedNeuroBridge::<CashierScope>::open(cashier_ctx, 0)?;
                crystallize_cashier_rule(
                    store,
                    &bridge,
                    &crys.rule,
                    &crys.positive_samples,
                    &crys.negative_samples,
                    &CriticConfig::default(),
                )?;
                dag_crystallized = true;
            }
        }
        Ok((alias_persisted, dag_crystallized))
    }

    fn collect_owner_cost_entries(&self) -> Result<Vec<OwnerCostEntry>, ClientEngineError> {
        let Some(ActiveSession::Owner(owner)) = self.active_session.as_ref() else {
            return Err(ClientEngineError::OwnerRoleRequired);
        };
        let mut out = Vec::new();
        for item in owner.iter_cost_items() {
            out.push(OwnerCostEntry::new(
                *item.item_id.as_bytes(),
                item.cost_price_minor,
                item.selling_price_minor,
                item.margin_minor,
                item.payout_minor,
                item.cost_hlc_us,
            )?);
        }
        Ok(out)
    }
}

fn mark_outcome_idempotent_replay(prev: &DraftApplyOutcome) -> DraftApplyOutcome {
    match prev.clone() {
        DraftApplyOutcome::SaleCartStaged {
            draft_id,
            added_lines,
            grand_total_minor,
            ..
        } => DraftApplyOutcome::SaleCartStaged {
            draft_id,
            added_lines,
            grand_total_minor,
            idempotent_replay: true,
        },
        DraftApplyOutcome::OwnerStockInHandoff {
            draft_id,
            supplier_label,
            line_count,
            grand_total_minor,
            ..
        } => DraftApplyOutcome::OwnerStockInHandoff {
            draft_id,
            supplier_label,
            line_count,
            grand_total_minor,
            idempotent_replay: true,
        },
        DraftApplyOutcome::OwnerBootstrapHandoff {
            draft_id,
            supplier_label,
            item_count,
            grand_total_minor,
            ..
        } => DraftApplyOutcome::OwnerBootstrapHandoff {
            draft_id,
            supplier_label,
            item_count,
            grand_total_minor,
            idempotent_replay: true,
        },
    }
}
