//! Owner-only Quick SKU append-only merge & `OwnerReviewInbox` flows (`RFC 12B-5 P2`, `SPEC-12B1B-006`).

use atago_core::catalog_lww::EVENT_TYPE_CATALOG_ITEM_UPSERT;
use atago_core::constants::UUID_LEN;
use atago_core::error::DomainError;
use atago_core::idle_lock::MonotonicMicros;
use atago_core::ids::{ActorId, ItemId};
use atago_core::ports::{DeviceSecretPort, DeviceSecurityPort, EntropyPort};
use atago_core::signer::DeviceSignerPort;
use atago_neuro_core::{NeuroRoleKind, SessionEpochToken};
use atago_vault_sql::guarded::AtomicQuickSkuMergeInput;
use atago_vault_sql::provisional_sku::{
    ProvisionalResolution, ProvisionalSkuStatus, ResolveProvisionalInput, ResolveProvisionalOutcome,
};
use atago_vault_sql::record::SignedRecordInput;
use atago_vault_sql::review_resolutions::{
    NewReviewResolution, ReviewQueueKind, ReviewResolutionKind,
};

use super::ClientEngineCore;
use crate::error::ClientEngineError;
use crate::review_inbox::{
    oversell_review_storage_key, EmptySerialReviewSource, MergeQuickSkuOutcome,
    MergeQuickSkuRequest, OversellReviewItem, OwnerReviewInbox, QuickSkuReviewItem,
    ResolveReviewRequest, ResolveReviewTarget, SerialReviewItem, SerialReviewKey,
    SerialReviewSource, DEFAULT_MERGE_ALIAS_WEIGHT_BPS,
};
use crate::types::TimeSource;

const NIL_ID: [u8; UUID_LEN] = [0u8; UUID_LEN];
const FALLBACK_LOCATION_ID: [u8; UUID_LEN] = [0x01; UUID_LEN];

fn validate_merge_ids(req: &MergeQuickSkuRequest) -> Result<(), ClientEngineError> {
    let prov = *req.provisional_item_id.as_bytes();
    let canon = *req.canonical_item_id.as_bytes();
    if prov == NIL_ID || canon == NIL_ID || prov == canon {
        return Err(ClientEngineError::Domain(DomainError::InvalidPosPayload));
    }
    Ok(())
}

fn map_dismiss_provisional_error(err: DomainError) -> ClientEngineError {
    match err {
        DomainError::InvalidPosPayload => ClientEngineError::QuickSkuAlreadyResolved,
        other => ClientEngineError::from(other),
    }
}

fn non_empty_trimmed(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

impl<S, P, D, E, T> ClientEngineCore<S, P, D, E, T>
where
    S: DeviceSecretPort,
    P: DeviceSecurityPort,
    D: DeviceSignerPort,
    E: EntropyPort,
    T: TimeSource,
{
    /// Merges a pending provisional Quick SKU into an active canonical SKU (*append-only*).
    pub fn owner_merge_quick_sku(
        &mut self,
        req: MergeQuickSkuRequest,
    ) -> Result<MergeQuickSkuOutcome, ClientEngineError> {
        validate_merge_ids(&req)?;
        let (now, owner_actor) = self.require_owner_actor_unlocked()?;
        let unix_micros = self.require_non_negative_unix_micros()?;
        if let Some((replay, resolved_at)) = self.check_merge_preconditions(&req)? {
            self.append_review_decision(
                now,
                resolved_at,
                owner_actor,
                ReviewQueueKind::QuickSku,
                req.provisional_item_id.as_bytes(),
                ReviewResolutionKind::Reviewed,
            )?;
            self.touch_unlocked(now)?;
            return Ok(replay);
        }
        let (prov_stock, alias_text) = self.snapshot_provisional_for_merge(&req)?;
        self.commit_atomic_quick_sku_merge(now, unix_micros, owner_actor, &req)?;
        self.append_review_decision(
            now,
            unix_micros,
            owner_actor,
            ReviewQueueKind::QuickSku,
            req.provisional_item_id.as_bytes(),
            ReviewResolutionKind::Reviewed,
        )?;
        self.rebuild_active_projection(now)?;
        let weight_bps = req
            .alias_weight_bps
            .unwrap_or(DEFAULT_MERGE_ALIAS_WEIGHT_BPS);
        let alias_persisted = self.persist_merged_quick_sku_alias(
            owner_actor,
            alias_text.as_deref(),
            req.canonical_item_id,
            weight_bps,
        );
        self.touch_unlocked(now)?;
        Ok(MergeQuickSkuOutcome {
            provisional_item_id: req.provisional_item_id,
            canonical_item_id: req.canonical_item_id,
            alias_persisted,
            already_merged: false,
            stock_review_needed: prov_stock != 0,
            provisional_stock_qty_scaled: prov_stock,
        })
    }

    /// Reads the Owner-only review inbox with no external serial anomaly feed attached.
    pub fn owner_review_inbox(&mut self) -> Result<OwnerReviewInbox, ClientEngineError> {
        self.owner_review_inbox_with(&EmptySerialReviewSource)
    }

    /// Reads the Owner-only review inbox combining local Quick SKU, Oversell, and Serial queues.
    pub fn owner_review_inbox_with<R: SerialReviewSource>(
        &mut self,
        serial_source: &R,
    ) -> Result<OwnerReviewInbox, ClientEngineError> {
        let (now, owner_actor) = self.require_owner_actor_unlocked()?;
        self.reconcile_resolved_provisional_skus(now, owner_actor)?;
        let quick_skus = self.collect_pending_quick_skus()?;
        let oversells = self.collect_pending_oversells()?;
        let serial_anomalies = self.collect_pending_serial_anomalies(serial_source)?;
        self.touch_unlocked(now)?;
        Ok(OwnerReviewInbox {
            quick_skus,
            oversells,
            serial_anomalies,
        })
    }

    fn reconcile_resolved_provisional_skus(
        &mut self,
        now: MonotonicMicros,
        owner_actor: ActorId,
    ) -> Result<(), ClientEngineError> {
        let tenant_id = self.config.tenant_id;
        let rows = self
            .guard
            .as_ref()
            .ok_or(ClientEngineError::VaultLocked)?
            .list_resolved_provisional_skus(&tenant_id)?;
        for row in rows {
            if self.has_review_resolution_in_owner_vault(
                &tenant_id,
                ReviewQueueKind::QuickSku,
                &row.item_id,
            )? {
                continue;
            }
            let resolution = match row.status {
                ProvisionalSkuStatus::Merged => ReviewResolutionKind::Reviewed,
                ProvisionalSkuStatus::Dismissed => ReviewResolutionKind::Dismissed,
                ProvisionalSkuStatus::PendingMerge => continue,
            };
            let resolved_at = row.resolved_at_micros.unwrap_or(row.created_at_micros);
            self.append_review_decision(
                now,
                resolved_at,
                owner_actor,
                ReviewQueueKind::QuickSku,
                &row.item_id,
                resolution,
            )?;
        }
        Ok(())
    }

    /// Resolves one `OwnerReviewInbox` item using the default empty serial source.
    pub fn owner_resolve_review_item(
        &mut self,
        req: ResolveReviewRequest,
    ) -> Result<(), ClientEngineError> {
        let mut empty = EmptySerialReviewSource;
        self.owner_resolve_review_item_with(req, &mut empty)
    }

    /// Resolves one `OwnerReviewInbox` item and appends an audit decision in SQLCipher.
    pub fn owner_resolve_review_item_with<R: SerialReviewSource>(
        &mut self,
        req: ResolveReviewRequest,
        serial_source: &mut R,
    ) -> Result<(), ClientEngineError> {
        let (now, owner_actor) = self.require_owner_actor_unlocked()?;
        let unix_micros = self.require_non_negative_unix_micros()?;
        match req.target {
            ResolveReviewTarget::QuickSkuDismiss { item_id } => {
                self.resolve_quick_sku_dismiss(now, unix_micros, owner_actor, item_id)?;
            }
            ResolveReviewTarget::Oversell { item_id } => {
                self.resolve_oversell_item(now, unix_micros, owner_actor, item_id, req.resolution)?;
            }
            ResolveReviewTarget::SerialAnomaly { key } => {
                self.resolve_serial_anomaly_item(
                    now,
                    unix_micros,
                    owner_actor,
                    &key,
                    req.resolution,
                    serial_source,
                )?;
            }
        }
        self.touch_unlocked(now)
    }

    fn check_merge_preconditions(
        &self,
        req: &MergeQuickSkuRequest,
    ) -> Result<Option<(MergeQuickSkuOutcome, i64)>, ClientEngineError> {
        let guard = self.guard.as_ref().ok_or(ClientEngineError::VaultLocked)?;
        let Some(row) = guard
            .load_provisional_sku(&self.config.tenant_id, req.provisional_item_id.as_bytes())?
        else {
            return Err(ClientEngineError::QuickSkuNotFound);
        };
        if row.status != ProvisionalSkuStatus::PendingMerge {
            let same_target = row.status == ProvisionalSkuStatus::Merged
                && row.merged_into_item_id == Some(*req.canonical_item_id.as_bytes());
            if !same_target {
                return Err(ClientEngineError::QuickSkuAlreadyResolved);
            }
            let stock = guard
                .catalog_cache_item(&req.provisional_item_id)?
                .map_or(0, |c| c.stock_qty_scaled);
            let resolved_at = row.resolved_at_micros.unwrap_or(row.created_at_micros);
            return Ok(Some((
                MergeQuickSkuOutcome {
                    provisional_item_id: req.provisional_item_id,
                    canonical_item_id: req.canonical_item_id,
                    alias_persisted: false,
                    already_merged: true,
                    stock_review_needed: stock != 0,
                    provisional_stock_qty_scaled: stock,
                },
                resolved_at,
            )));
        }
        let canon = guard.catalog_cache_item(&req.canonical_item_id)?;
        if !canon.is_some_and(|c| c.is_active) {
            return Err(ClientEngineError::CanonicalSkuNotActive);
        }
        Ok(None)
    }

    fn snapshot_provisional_for_merge(
        &self,
        req: &MergeQuickSkuRequest,
    ) -> Result<(i64, Option<String>), ClientEngineError> {
        let guard = self.guard.as_ref().ok_or(ClientEngineError::VaultLocked)?;
        let prov_row = guard.catalog_cache_item(&req.provisional_item_id)?;
        let stock = prov_row.as_ref().map_or(0, |r| r.stock_qty_scaled);
        let alias = non_empty_trimmed(req.alias_text.as_deref())
            .or_else(|| non_empty_trimmed(prov_row.as_ref().and_then(|r| r.item_name.as_deref())))
            .or_else(|| non_empty_trimmed(prov_row.as_ref().and_then(|r| r.sku.as_deref())));
        Ok((stock, alias))
    }

    fn persist_merged_quick_sku_alias(
        &mut self,
        owner_actor: ActorId,
        alias_text: Option<&str>,
        canonical_item_id: ItemId,
        weight_bps: u16,
    ) -> bool {
        let Some(alias) = non_empty_trimmed(alias_text) else {
            return false;
        };
        self.try_persist_dual_neuro_alias(owner_actor, &alias, canonical_item_id, weight_bps)
            .is_ok()
    }

    fn try_persist_dual_neuro_alias(
        &mut self,
        owner_actor: ActorId,
        alias: &str,
        canonical_item_id: ItemId,
        weight_bps: u16,
    ) -> Result<(), ClientEngineError> {
        let snapshot_hash = self.current_neuro_catalog_snapshot_hash()?;
        let owner_token = self.active_neuro_epoch_token(snapshot_hash)?;
        let location = self.config.location_id.unwrap_or(FALLBACK_LOCATION_ID);
        let cashier_token = SessionEpochToken::new(
            self.config.tenant_id,
            *owner_actor.as_bytes(),
            location,
            NeuroRoleKind::Cashier,
            self.neuro_host.current_epoch(),
            snapshot_hash,
        )?;
        let paths = self.canonical_neuro_paths()?;
        let owner_master_key = self.derive_owner_neuro_store_master_key()?;
        let cashier_master_key = self.derive_cashier_neuro_store_master_key()?;
        let target = *canonical_item_id.as_bytes();
        let owner_store = self.neuro_host.owner_store_or_open(
            &paths,
            &owner_master_key,
            self.config.tenant_id,
        )?;
        owner_store.upsert_alias(&owner_token, alias, target, weight_bps)?;
        let cashier_store = self.neuro_host.cashier_store_or_open(
            &paths,
            &cashier_master_key,
            self.config.tenant_id,
        )?;
        cashier_store.upsert_alias(&cashier_token, alias, target, weight_bps)?;
        Ok(())
    }

    fn commit_atomic_quick_sku_merge(
        &mut self,
        now: MonotonicMicros,
        unix_micros: i64,
        owner_actor: ActorId,
        req: &MergeQuickSkuRequest,
    ) -> Result<(), ClientEngineError> {
        let (_, occurred_at, _, cert_validity) = self.prepare_signed_write()?;
        let body_cbor = super::encode_catalog_upsert_body(
            owner_actor,
            req.provisional_item_id,
            None,
            None,
            None,
            Some(false),
        )?;
        let event_id = self.fresh_event_id(occurred_at)?;
        let signed = SignedRecordInput {
            event_id,
            schema: 1,
            event_type: EVENT_TYPE_CATALOG_ITEM_UPSERT,
            body_cbor: &body_cbor,
            occurred_at_micros: occurred_at,
            cert_validity,
            step_up: None,
        };
        let resolve = ResolveProvisionalInput {
            tenant_id: &self.config.tenant_id,
            item_id: *req.provisional_item_id.as_bytes(),
            resolution: ProvisionalResolution::MergedInto(*req.canonical_item_id.as_bytes()),
            resolved_at_micros: unix_micros,
        };
        let guard = self.guard.as_mut().ok_or(ClientEngineError::VaultLocked)?;
        let mut session = super::vault_v2_session::make_active_vault_session(
            &mut self.v2_idle_tracker,
            &self.key_page,
            &mut self.vault,
        );
        let outcome = guard.record_merge_quick_sku_atomic(
            &mut session,
            &self.device_signer,
            &mut self.entropy,
            now,
            &AtomicQuickSkuMergeInput {
                signed: &signed,
                resolve: &resolve,
            },
        )?;
        match outcome {
            ResolveProvisionalOutcome::Resolved => Ok(()),
            ResolveProvisionalOutcome::NotFound => Err(ClientEngineError::QuickSkuNotFound),
            ResolveProvisionalOutcome::AlreadyResolved => {
                Err(ClientEngineError::QuickSkuAlreadyResolved)
            }
        }
    }

    fn collect_pending_quick_skus(&self) -> Result<Vec<QuickSkuReviewItem>, ClientEngineError> {
        let guard = self.guard.as_ref().ok_or(ClientEngineError::VaultLocked)?;
        let rows = guard.list_pending_provisional_skus(&self.config.tenant_id)?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let item_id = ItemId::from_bytes(row.item_id);
            let cat = guard.catalog_cache_item(&item_id)?;
            out.push(QuickSkuReviewItem {
                item_id,
                created_by: ActorId::from_bytes(row.actor_id),
                sku: cat.as_ref().and_then(|c| c.sku.clone()),
                item_name: cat.as_ref().and_then(|c| c.item_name.clone()),
                selling_price_minor: cat.as_ref().and_then(|c| c.selling_price_minor),
                stock_qty_scaled: cat.as_ref().map_or(0, |c| c.stock_qty_scaled),
                created_at_micros: row.created_at_micros,
            });
        }
        Ok(out)
    }

    fn collect_pending_oversells(&self) -> Result<Vec<OversellReviewItem>, ClientEngineError> {
        let guard = self.guard.as_ref().ok_or(ClientEngineError::VaultLocked)?;
        let rows = guard.active_cashier_catalog_cache()?;
        let mut out = Vec::new();
        for row in rows {
            if !row.oversell_flag {
                continue;
            }
            let key = oversell_review_storage_key(&row.item_id, row.stock_qty_scaled);
            if !self.has_review_resolution_in_owner_vault(
                &self.config.tenant_id,
                ReviewQueueKind::Oversell,
                &key,
            )? {
                out.push(OversellReviewItem {
                    item_id: row.item_id,
                    sku: row.sku,
                    item_name: row.item_name,
                    stock_qty_scaled: row.stock_qty_scaled,
                });
            }
        }
        Ok(out)
    }

    fn collect_pending_serial_anomalies<R: SerialReviewSource>(
        &self,
        serial_source: &R,
    ) -> Result<Vec<SerialReviewItem>, ClientEngineError> {
        let incoming = serial_source.pending_serial_reviews(&self.config.tenant_id)?;
        let mut out = Vec::with_capacity(incoming.len());
        for item in incoming {
            let key = item.key.to_storage_key()?;
            if !self.has_review_resolution_in_owner_vault(
                &self.config.tenant_id,
                ReviewQueueKind::SerialAnomaly,
                &key,
            )? {
                out.push(item);
            }
        }
        Ok(out)
    }

    fn resolve_quick_sku_dismiss(
        &mut self,
        now: MonotonicMicros,
        unix_micros: i64,
        owner_actor: ActorId,
        item_id: ItemId,
    ) -> Result<(), ClientEngineError> {
        if *item_id.as_bytes() == NIL_ID {
            return Err(ClientEngineError::InvalidReviewKey);
        }
        let input = ResolveProvisionalInput {
            tenant_id: &self.config.tenant_id,
            item_id: *item_id.as_bytes(),
            resolution: ProvisionalResolution::Dismissed,
            resolved_at_micros: unix_micros,
        };
        let guard = self.guard.as_mut().ok_or(ClientEngineError::VaultLocked)?;
        let mut session = super::vault_v2_session::make_active_vault_session(
            &mut self.v2_idle_tracker,
            &self.key_page,
            &mut self.vault,
        );
        let outcome = guard
            .resolve_provisional_sku(&mut session, now, &input)
            .map_err(map_dismiss_provisional_error)?;
        if outcome == ResolveProvisionalOutcome::NotFound {
            return Err(ClientEngineError::QuickSkuNotFound);
        }
        self.append_review_decision(
            now,
            unix_micros,
            owner_actor,
            ReviewQueueKind::QuickSku,
            item_id.as_bytes(),
            ReviewResolutionKind::Dismissed,
        )
    }

    fn append_review_decision(
        &mut self,
        now: MonotonicMicros,
        unix_micros: i64,
        owner_actor: ActorId,
        queue: ReviewQueueKind,
        item_key: &[u8],
        resolution: ReviewResolutionKind,
    ) -> Result<(), ClientEngineError> {
        let tenant_id = self.config.tenant_id;
        self.append_review_resolution_to_owner_vault(
            now,
            &NewReviewResolution {
                tenant_id: &tenant_id,
                queue,
                item_key,
                resolution,
                resolved_by: &owner_actor,
                resolved_at_micros: unix_micros,
            },
        )
    }

    fn resolve_oversell_item(
        &mut self,
        now: MonotonicMicros,
        unix_micros: i64,
        owner_actor: ActorId,
        item_id: ItemId,
        resolution: ReviewResolutionKind,
    ) -> Result<(), ClientEngineError> {
        if *item_id.as_bytes() == NIL_ID {
            return Err(ClientEngineError::InvalidReviewKey);
        }
        let guard = self.guard.as_ref().ok_or(ClientEngineError::VaultLocked)?;
        let stock_qty = guard
            .catalog_cache_item(&item_id)?
            .map_or(0, |row| row.stock_qty_scaled);
        let storage_key = oversell_review_storage_key(&item_id, stock_qty);
        self.append_review_decision(
            now,
            unix_micros,
            owner_actor,
            ReviewQueueKind::Oversell,
            &storage_key,
            resolution,
        )
    }

    fn resolve_serial_anomaly_item<R: SerialReviewSource>(
        &mut self,
        now: MonotonicMicros,
        unix_micros: i64,
        owner_actor: ActorId,
        key: &SerialReviewKey,
        resolution: ReviewResolutionKind,
        serial_source: &mut R,
    ) -> Result<(), ClientEngineError> {
        let storage_key = key.to_storage_key()?;
        if self.guard.is_none() {
            return Err(ClientEngineError::VaultLocked);
        }
        serial_source.resolve_serial_review(&self.config.tenant_id, key, resolution)?;
        self.append_review_decision(
            now,
            unix_micros,
            owner_actor,
            ReviewQueueKind::SerialAnomaly,
            &storage_key,
            resolution,
        )
    }
}
