//! Duplicate SKU suggestion, guarded Quick/Provisional SKU creation, and WhatsApp draft staging
//! to `parked_carts` (`RFC 12B-5 P2`, `ADR-0174`). Zero changes to `atago_core::admit()`.

use std::collections::BTreeMap;

use atago_core::constants::{MAX_AMOUNT_MINOR, UUID_LEN};
use atago_core::error::DomainError;
use atago_core::idle_lock::MonotonicMicros;
use atago_core::ids::{ActorId, ItemId};
use atago_core::ports::{DeviceSecretPort, DeviceSecurityPort, EntropyPort};
use atago_core::pos_m1::SaleItemLine;
use atago_core::quick_sku_create::{
    encode_quick_sku_create_body, format_quick_sku_code, QuickSkuCreateSpec,
    EVENT_TYPE_QUICK_SKU_CREATE, QUICK_SKU_CREATE_SCHEMA_VERSION,
};
use atago_core::signer::DeviceSignerPort;
use atago_neuro_core::{
    AliasHint, CashierCatalogEntry, CatalogMatcher, DraftLine, DraftTicket, MatchedSku,
    SkuMatchCandidate, SkuMatchOutcome,
};
use atago_vault_sql::guarded::AtomicQuickSkuCreateInput;
use atago_vault_sql::parked_carts::{
    ManualParkedCartInput, ParkedCartLine, AUTO_IDLE_CART_ID, MAX_MANUAL_PARKED_CARTS,
    MAX_PARKED_CART_LABEL_BYTES,
};
use atago_vault_sql::provisional_sku::{NewProvisionalSku, ProvisionalInsertOutcome};
use atago_vault_sql::record::SignedRecordInput;

use crate::constants::MAX_CART_LINES;
use crate::engine_core::{ActiveSession, ClientEngineCore};
use crate::error::ClientEngineError;
use crate::industry_preset::{preset_spec, QUICK_SKU_DAILY_QUOTA_PER_ACTOR};
use crate::provisional_sku_types::{
    DuplicateSuggestion, QuickSkuOutcome, QuickSkuRequest, StagedOrderOutcome,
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
    fn load_duplicate_aliases_best_effort(&mut self) -> Vec<AliasHint> {
        let Ok(snapshot_hash) = self.current_neuro_catalog_snapshot_hash() else {
            return Vec::new();
        };
        let Ok(token) = self.active_neuro_epoch_token(snapshot_hash) else {
            return Vec::new();
        };
        let Ok(paths) = self.canonical_neuro_paths() else {
            return Vec::new();
        };
        let tenant_id = self.config.tenant_id;
        match self.active_session.as_ref() {
            Some(ActiveSession::Owner(_)) => {
                let Ok(master_key) = self.derive_owner_neuro_store_master_key() else {
                    return Vec::new();
                };
                self.neuro_host
                    .owner_store_or_open(&paths, &master_key, tenant_id)
                    .ok()
                    .and_then(|store| store.list_aliases(&token).ok())
                    .unwrap_or_default()
            }
            Some(ActiveSession::Cashier(_)) => {
                let Ok(master_key) = self.derive_cashier_neuro_store_master_key() else {
                    return Vec::new();
                };
                self.neuro_host
                    .cashier_store_or_open(&paths, &master_key, tenant_id)
                    .ok()
                    .and_then(|store| store.list_aliases(&token).ok())
                    .unwrap_or_default()
            }
            None => Vec::new(),
        }
    }

    /// Runs offline `CatalogMatcher` over active catalog entries and role-scoped neuro aliases
    /// to warn about existing SKUs before creating a Quick/Provisional SKU (Zero-HPP).
    pub fn suggest_duplicate_skus(
        &mut self,
        query: &str,
    ) -> Result<Vec<DuplicateSuggestion>, ClientEngineError> {
        let now = MonotonicMicros(self.time_source.now_monotonic_micros());
        self.require_unlocked_guard(now)?;
        let trimmed = query.trim();
        if trimmed.is_empty() {
            self.touch_unlocked(now)?;
            return Ok(Vec::new());
        }
        let entries = self.build_cashier_catalog_entries()?;
        let aliases = self.load_duplicate_aliases_best_effort();
        let matcher = CatalogMatcher::build(&entries, &aliases)?;
        let candidates = extract_match_candidates(matcher.match_query(trimmed));
        let suggestions = enrich_suggestions(&entries, candidates);
        self.touch_unlocked(now)?;
        Ok(suggestions)
    }

    /// Runs interactive top-N `CatalogMatcher::search_ranked` over active catalog entries
    /// and role-scoped neuro aliases (Zero-HPP, typo & voice-transcription friendly).
    pub fn search_catalog_ranked(
        &mut self,
        query: &str,
        max_results: usize,
    ) -> Result<Vec<DuplicateSuggestion>, ClientEngineError> {
        let now = MonotonicMicros(self.time_source.now_monotonic_micros());
        self.require_unlocked_guard(now)?;
        let trimmed = query.trim();
        if trimmed.is_empty() {
            self.touch_unlocked(now)?;
            return Ok(Vec::new());
        }
        let entries = self.build_cashier_catalog_entries()?;
        let aliases = self.load_duplicate_aliases_best_effort();
        let matcher = CatalogMatcher::build(&entries, &aliases)?;
        let candidates = matcher.search_ranked(trimmed, max_results);
        let suggestions = enrich_suggestions(&entries, candidates);
        self.touch_unlocked(now)?;
        Ok(suggestions)
    }

    fn effective_quick_sku_daily_quota(&self) -> u32 {
        self.active_preset_id()
            .map_or(QUICK_SKU_DAILY_QUOTA_PER_ACTOR, |id| {
                preset_spec(id).quick_sku_daily_quota_per_actor
            })
    }

    /// Creates a guarded Quick/Provisional SKU atomically in one `BEGIN IMMEDIATE` transaction:
    /// enforces `quick_sku_enabled`, duplicate acknowledgement, and anti-clock-rewind daily quota.
    pub fn create_quick_sku(
        &mut self,
        req: QuickSkuRequest,
    ) -> Result<QuickSkuOutcome, ClientEngineError> {
        let (now, occurred_at, actor_id, cert_validity) = self.prepare_signed_write()?;
        if !self.effective_capabilities().quick_sku_enabled {
            return Err(ClientEngineError::QuickSkuDisabled);
        }
        if !req.duplicate_check_acknowledged {
            return Err(ClientEngineError::QuickSkuDuplicateCheckRequired);
        }
        let clean_name =
            validate_quick_sku_fields(req.sku, req.item_name, req.selling_price_minor)?;
        let now_unix = self.require_non_negative_unix_micros()?;
        let daily_quota = self.effective_quick_sku_daily_quota();
        let item_id = ItemId::from_bytes(self.fresh_uuid_bytes()?);
        let sku_code = format_quick_sku_code(&item_id);
        let body_cbor = encode_quick_sku_create_body(&QuickSkuCreateSpec {
            actor_id,
            item_id,
            sku: sku_code,
            item_name: clean_name,
            selling_price_minor: req.selling_price_minor,
        })?;
        let event_id = self.fresh_event_id(occurred_at)?;
        let signed = SignedRecordInput {
            event_id,
            schema: QUICK_SKU_CREATE_SCHEMA_VERSION,
            event_type: EVENT_TYPE_QUICK_SKU_CREATE,
            body_cbor: &body_cbor,
            occurred_at_micros: occurred_at,
            cert_validity,
            step_up: None,
        };
        let provisional = NewProvisionalSku {
            tenant_id: &self.config.tenant_id,
            item_id: *item_id.as_bytes(),
            actor_id: &actor_id,
            now_unix_micros: now_unix,
            daily_quota,
        };
        let guard = self.guard.as_mut().ok_or(ClientEngineError::VaultLocked)?;
        let mut session = super::vault_v2_session::make_active_vault_session(
            &mut self.v2_idle_tracker,
            &self.key_page,
            &mut self.vault,
        );
        let outcome = guard.record_provisional_sku_atomic(
            &mut session,
            &self.device_signer,
            &mut self.entropy,
            now,
            &AtomicQuickSkuCreateInput {
                signed: &signed,
                provisional: &provisional,
            },
        )?;
        match outcome {
            ProvisionalInsertOutcome::Inserted {
                utc_day_bucket,
                used_today,
            } => {
                self.rebuild_active_projection(now)?;
                self.touch_unlocked(now)?;
                Ok(QuickSkuOutcome {
                    item_id,
                    utc_day_bucket,
                    used_today,
                    daily_quota,
                })
            }
            ProvisionalInsertOutcome::QuotaExceeded { quota, .. } => {
                Err(ClientEngineError::QuickSkuQuotaExceeded { used: quota, quota })
            }
            ProvisionalInsertOutcome::AlreadyExists => Err(ClientEngineError::IdempotencyConflict),
        }
    }

    fn collect_staged_sale_lines(
        &mut self,
        now: MonotonicMicros,
        lines: &[DraftLine],
    ) -> Result<Vec<ParkedCartLine>, ClientEngineError> {
        if lines.is_empty() {
            return Err(ClientEngineError::EmptyCart);
        }
        let mut merged: BTreeMap<ItemId, u64> = BTreeMap::new();
        for line in lines {
            let MatchedSku::CatalogItem(raw_id) = line.sku() else {
                return Err(ClientEngineError::NeuroDraftClarificationPending);
            };
            let item_id = ItemId::from_bytes(*raw_id);
            let _ = self.load_sellable_item(now, &item_id)?;
            let next_qty = merged
                .get(&item_id)
                .copied()
                .unwrap_or(0)
                .checked_add(line.qty_scaled())
                .ok_or(ClientEngineError::InvalidQuantity)?;
            merged.insert(item_id, next_qty);
        }
        if merged.len() > MAX_CART_LINES {
            return Err(ClientEngineError::CartTooLarge);
        }
        Ok(merged
            .into_iter()
            .map(|(item_id, qty_scaled)| ParkedCartLine {
                item_id,
                qty_scaled,
            })
            .collect())
    }

    fn compute_staged_cart_total(
        &self,
        lines: &[ParkedCartLine],
    ) -> Result<i64, ClientEngineError> {
        let guard = self.guard.as_ref().ok_or(ClientEngineError::VaultLocked)?;
        let mut price_by_item = BTreeMap::new();
        for row in guard.active_cashier_catalog_cache()? {
            if let Some(price) = row.selling_price_minor {
                price_by_item.insert(row.item_id, price);
            }
        }
        let mut total: i64 = 0;
        for line in lines {
            let price = price_by_item
                .get(&line.item_id)
                .copied()
                .ok_or(ClientEngineError::ItemPriceMissing)?;
            let price_u64 =
                u64::try_from(price).map_err(|_| ClientEngineError::ItemPriceMissing)?;
            let sale_line =
                SaleItemLine::from_qty_and_price(line.item_id, line.qty_scaled, price_u64)?;
            let sub = i64::try_from(sale_line.subtotal_minor)
                .map_err(|_| ClientEngineError::InvalidQuantity)?;
            total = total
                .checked_add(sub)
                .ok_or(ClientEngineError::InvalidQuantity)?;
        }
        Ok(total)
    }

    fn allocate_parked_cart_id(&mut self) -> Result<[u8; UUID_LEN], ClientEngineError> {
        let mut cart_id = self.fresh_uuid_bytes()?;
        if cart_id == AUTO_IDLE_CART_ID {
            cart_id = self.fresh_uuid_bytes()?;
        }
        Ok(cart_id)
    }

    fn load_staged_sale_lines(
        &self,
        draft_id: &[u8; UUID_LEN],
        expected_epoch: u64,
    ) -> Result<Vec<DraftLine>, ClientEngineError> {
        let staged = self
            .neuro_host
            .get_staged_draft(draft_id)
            .ok_or(ClientEngineError::NeuroDraftNotFound)?;
        if staged.epoch_session_gen != expected_epoch {
            return Err(ClientEngineError::NeuroDraftEpochMismatch);
        }
        match &staged.ticket {
            DraftTicket::SaleCart { lines, .. } => Ok(lines.clone()),
            DraftTicket::ClarificationRequired { .. } => {
                Err(ClientEngineError::NeuroDraftClarificationPending)
            }
            DraftTicket::StockIn { .. } | DraftTicket::BootstrapAndStockIn { .. } => {
                Err(ClientEngineError::InvalidOnboardingDraft)
            }
        }
    }

    fn save_staged_parked_cart(
        &mut self,
        now: MonotonicMicros,
        actor_id: &ActorId,
        clean_label: &str,
        parked_lines: &[ParkedCartLine],
    ) -> Result<[u8; UUID_LEN], ClientEngineError> {
        let existing_count = self
            .guard
            .as_ref()
            .ok_or(ClientEngineError::VaultLocked)?
            .list_manual_parked_carts(&self.config.tenant_id, actor_id)?
            .len();
        if existing_count >= MAX_MANUAL_PARKED_CARTS {
            return Err(ClientEngineError::ParkedCartLimitReached);
        }
        let parked_cart_id = self.allocate_parked_cart_id()?;
        let updated_at_micros = self.require_non_negative_unix_micros()?;
        let guard = self.guard.as_mut().ok_or(ClientEngineError::VaultLocked)?;
        let mut session = super::vault_v2_session::make_active_vault_session(
            &mut self.v2_idle_tracker,
            &self.key_page,
            &mut self.vault,
        );
        guard.save_manual_parked_cart(
            &mut session,
            now,
            &ManualParkedCartInput {
                tenant_id: &self.config.tenant_id,
                actor_id,
                cart_id: parked_cart_id,
                label: clean_label,
                lines: parked_lines,
                updated_at_micros,
            },
        )?;
        Ok(parked_cart_id)
    }

    /// Stages a validated `DraftTicket::SaleCart` (e.g. WhatsApp text/photo order) directly into
    /// local `parked_carts`. Writes **0 events** to `local_events` / `sync_outbox`.
    pub fn stage_order_draft_to_parked_cart(
        &mut self,
        draft_id: [u8; UUID_LEN],
        expected_epoch: u64,
        label: &str,
    ) -> Result<StagedOrderOutcome, ClientEngineError> {
        let now = MonotonicMicros(self.time_source.now_monotonic_micros());
        self.require_unlocked_guard(now)?;
        if expected_epoch != self.neuro_host.current_epoch() {
            return Err(ClientEngineError::NeuroDraftEpochMismatch);
        }
        let clean_label = validate_staged_label(label)?;
        let ticket_lines = self.load_staged_sale_lines(&draft_id, expected_epoch)?;
        let parked_lines = self.collect_staged_sale_lines(now, &ticket_lines)?;
        let total_minor = self.compute_staged_cart_total(&parked_lines)?;
        let actor_id = self
            .active_session
            .as_ref()
            .map(ActiveSession::actor_id)
            .ok_or(ClientEngineError::VaultLocked)?;
        let parked_cart_id =
            self.save_staged_parked_cart(now, &actor_id, &clean_label, &parked_lines)?;
        self.touch_unlocked(now)?;
        Ok(StagedOrderOutcome {
            draft_id,
            parked_cart_id,
            label: clean_label,
            line_count: parked_lines.len(),
            total_minor,
        })
    }
}

fn extract_match_candidates(outcome: SkuMatchOutcome) -> Vec<SkuMatchCandidate> {
    match outcome {
        SkuMatchOutcome::Resolved(candidate) => vec![candidate],
        SkuMatchOutcome::Ambiguous { top_candidates } => top_candidates,
        SkuMatchOutcome::Unmapped => Vec::new(),
    }
}

fn enrich_suggestions(
    entries: &[CashierCatalogEntry],
    candidates: Vec<SkuMatchCandidate>,
) -> Vec<DuplicateSuggestion> {
    let by_id: BTreeMap<[u8; UUID_LEN], &CashierCatalogEntry> =
        entries.iter().map(|entry| (entry.item_id, entry)).collect();
    candidates
        .into_iter()
        .filter_map(|cand| {
            let entry = by_id.get(&cand.item_id)?;
            Some(DuplicateSuggestion {
                item_id: ItemId::from_bytes(cand.item_id),
                sku: entry.sku.clone(),
                item_name: entry.item_name.clone(),
                selling_price_minor: entry.selling_price_minor,
                score_bps: cand.score_bps,
            })
        })
        .collect()
}

fn validate_quick_sku_fields(
    sku: Option<String>,
    item_name: String,
    selling_price_minor: i64,
) -> Result<String, ClientEngineError> {
    let trimmed_name = item_name.trim();
    let price_ok = u64::try_from(selling_price_minor)
        .is_ok_and(|minor| minor > 0 && minor <= MAX_AMOUNT_MINOR);
    if trimmed_name.is_empty() || !price_ok {
        return Err(ClientEngineError::Domain(DomainError::InvalidPosPayload));
    }
    if sku.is_some_and(|raw| !raw.trim().is_empty()) {
        return Err(ClientEngineError::Domain(DomainError::InvalidPosPayload));
    }
    Ok(trimmed_name.to_owned())
}

fn validate_staged_label(raw: &str) -> Result<String, ClientEngineError> {
    let trimmed = raw.trim();
    if trimmed.len() > MAX_PARKED_CART_LABEL_BYTES || trimmed.chars().any(char::is_control) {
        return Err(ClientEngineError::InvalidParkedCartLabel);
    }
    Ok(trimmed.to_owned())
}
