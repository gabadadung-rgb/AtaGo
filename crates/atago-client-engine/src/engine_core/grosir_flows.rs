//! Owner-only `ClientEngineCore` wiring for `12B-5β S2` (margin policies, Dual-Basis Commodity
//! Shield, and Zero-HPP `BatchRepriceDraft`).
//!
//! All HPP and margin policies stay exclusively inside `owner_vault.db` (`OwnerGuardedDb`).
//! Zero HPP/margin columns or rows are ever written to `vault.db`.

use std::collections::BTreeMap;

use atago_core::catalog_lww::EVENT_TYPE_CATALOG_PRICE_UPDATE;
use atago_core::idle_lock::{LockState, MonotonicMicros};
use atago_core::ids::ItemId;
use atago_core::ports::{DeviceSecretPort, DeviceSecurityPort, EntropyPort};
use atago_core::signer::DeviceSignerPort;
use atago_vault_sql::owner_margin_policy::StoredOwnerMarginPolicy;
use atago_vault_sql::record::{SignedRecordInput, StepUpApproval};

use super::vault_v2_session::V2OwnerVaultSession;
use super::{encode_catalog_price_body, ActiveSession, ClientEngineCore};
use crate::error::ClientEngineError;
use crate::grosir::{
    build_batch_reprice_draft, evaluate_cost_floor, BatchRepriceDraft, CostFloorEvaluation,
    GrosirError, MarginPolicy, PriceTargetKind, RepriceCandidateInput,
};
use crate::types::{StepUpApproverCredentials, TimeSource};

/// Query item for building an Owner `BatchRepriceDraft` (`S2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwnerRepriceQuery {
    pub item_id: ItemId,
    pub target_kind: PriceTargetKind,
    pub last_supplier_cost_minor: Option<i64>,
    pub current_selling_price_minor: Option<i64>,
    pub kulakan_darurat: bool,
}

fn to_stored_policy(policy: &MarginPolicy) -> Result<StoredOwnerMarginPolicy, GrosirError> {
    policy.validate()?;
    Ok(StoredOwnerMarginPolicy {
        item_id: *policy.item_id.as_bytes(),
        min_margin_bps: policy.min_margin_bps,
        rounding_step_minor: policy.rounding_step_minor,
        volatile_commodity: policy.volatile_commodity,
        allow_loss_leader: policy.allow_loss_leader,
        updated_at_micros: policy.updated_at_micros,
    })
}

fn from_stored_policy(row: StoredOwnerMarginPolicy) -> Result<MarginPolicy, GrosirError> {
    let policy = MarginPolicy {
        item_id: ItemId::from_bytes(row.item_id),
        min_margin_bps: row.min_margin_bps,
        rounding_step_minor: row.rounding_step_minor,
        volatile_commodity: row.volatile_commodity,
        allow_loss_leader: row.allow_loss_leader,
        updated_at_micros: row.updated_at_micros,
    };
    policy.validate()?;
    Ok(policy)
}

impl<S, P, D, E, T> ClientEngineCore<S, P, D, E, T>
where
    S: DeviceSecretPort,
    P: DeviceSecurityPort,
    D: DeviceSignerPort,
    E: EntropyPort,
    T: TimeSource,
{
    pub(super) fn require_owner_unlocked_for_grosir(
        &mut self,
    ) -> Result<MonotonicMicros, ClientEngineError> {
        let now = MonotonicMicros(self.time_source.now_monotonic_micros());
        self.require_unlocked_guard(now)?;
        if self.sync_owner_guard_lock(now) {
            return Err(ClientEngineError::VaultLocked);
        }
        match self.active_session.as_ref() {
            Some(ActiveSession::Owner(_)) => {}
            Some(ActiveSession::Cashier(_)) => return Err(ClientEngineError::OwnerRoleRequired),
            None => return Err(ClientEngineError::VaultLocked),
        }
        if self.owner_guard.is_none()
            || self.v2_idle_tracker.is_none()
            || self.owner_dek_page.is_none()
        {
            return Err(ClientEngineError::VaultLocked);
        }
        Ok(now)
    }

    pub(super) fn read_owner_mac_map(&self) -> Result<BTreeMap<ItemId, i64>, ClientEngineError> {
        let mut map = BTreeMap::new();
        let Some(bytes) = self.read_owner_snapshot_from_owner_vault()? else {
            return Ok(map);
        };
        let view = bytes.view()?;
        for rec in view.items.iter() {
            let Some(val) = rec.cost_price_minor.as_ref() else {
                continue;
            };
            let mac = val.to_native();
            if mac >= 0 {
                map.insert(ItemId::from_bytes(rec.item_id), mac);
            }
        }
        Ok(map)
    }

    fn read_active_selling_price_minor(
        &self,
        item_id: &ItemId,
    ) -> Result<Option<i64>, ClientEngineError> {
        let guard = self.guard.as_ref().ok_or(ClientEngineError::VaultLocked)?;
        let Some(row) = guard.catalog_cache_item(item_id)? else {
            return Ok(None);
        };
        Ok(row.selling_price_minor)
    }

    /// Upserts one Owner-only per-SKU margin policy in `owner_vault.db` (`S2`).
    pub fn owner_save_margin_policy(
        &mut self,
        policy: MarginPolicy,
    ) -> Result<(), ClientEngineError> {
        let now = self.require_owner_unlocked_for_grosir()?;
        let stored = to_stored_policy(&policy)?;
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
        if tracker.state(now) == LockState::Locked {
            return Err(ClientEngineError::VaultLocked);
        }
        let mut owner_session = V2OwnerVaultSession {
            tracker,
            owner_page,
        };
        owner_guard.save_owner_margin_policy(&mut owner_session, now, &tenant_id, &stored)?;
        self.touch_unlocked(now)
    }

    /// Loads one Owner-only margin policy from `owner_vault.db` (`S2`).
    pub fn owner_load_margin_policy(
        &mut self,
        item_id: ItemId,
    ) -> Result<Option<MarginPolicy>, ClientEngineError> {
        let now = self.require_owner_unlocked_for_grosir()?;
        let owner_guard = self
            .owner_guard
            .as_ref()
            .ok_or(ClientEngineError::VaultLocked)?;
        let row =
            owner_guard.load_owner_margin_policy(&self.config.tenant_id, item_id.as_bytes())?;
        let policy = row.map(from_stored_policy).transpose()?;
        self.touch_unlocked(now)?;
        Ok(policy)
    }

    /// Lists all Owner-only margin policies from `owner_vault.db` (`S2`).
    pub fn owner_list_margin_policies(&mut self) -> Result<Vec<MarginPolicy>, ClientEngineError> {
        let now = self.require_owner_unlocked_for_grosir()?;
        let owner_guard = self
            .owner_guard
            .as_ref()
            .ok_or(ClientEngineError::VaultLocked)?;
        let rows = owner_guard.list_owner_margin_policies(&self.config.tenant_id)?;
        let policies = rows
            .into_iter()
            .map(from_stored_policy)
            .collect::<Result<Vec<_>, _>>()?;
        self.touch_unlocked(now)?;
        Ok(policies)
    }

    /// Evaluates the Dual-Basis Commodity Shield for one item using `owner_vault.db` MAC (`S2`).
    pub fn owner_evaluate_cost_floor(
        &mut self,
        item_id: ItemId,
        last_supplier_cost_minor: Option<i64>,
    ) -> Result<CostFloorEvaluation, ClientEngineError> {
        let now = self.require_owner_unlocked_for_grosir()?;
        let unix_us = self.require_non_negative_unix_micros()?;
        let mac = self
            .read_owner_mac_map()?
            .get(&item_id)
            .copied()
            .ok_or(ClientEngineError::ItemNotFound)?;
        let policy = self
            .owner_guard
            .as_ref()
            .ok_or(ClientEngineError::VaultLocked)?
            .load_owner_margin_policy(&self.config.tenant_id, item_id.as_bytes())?
            .map(from_stored_policy)
            .transpose()?
            .unwrap_or(MarginPolicy::default_for(item_id, unix_us)?);
        let eval = match self.active_session.as_ref() {
            Some(ActiveSession::Owner(owner)) => {
                evaluate_cost_floor(owner, &policy, mac, last_supplier_cost_minor)?
            }
            Some(ActiveSession::Cashier(_)) => return Err(ClientEngineError::OwnerRoleRequired),
            None => return Err(ClientEngineError::VaultLocked),
        };
        self.touch_unlocked(now)?;
        Ok(eval)
    }

    /// Builds a Zero-HPP `BatchRepriceDraft` from `owner_vault.db` HPP/policies and read-only
    /// `vault.db` selling prices (`S2`). Never writes HPP to `vault.db`.
    pub fn owner_build_batch_reprice_draft(
        &mut self,
        queries: &[OwnerRepriceQuery],
    ) -> Result<BatchRepriceDraft, ClientEngineError> {
        let now = self.require_owner_unlocked_for_grosir()?;
        let unix_us = self.require_non_negative_unix_micros()?;
        let mac_map = self.read_owner_mac_map()?;
        let owner_guard = self
            .owner_guard
            .as_ref()
            .ok_or(ClientEngineError::VaultLocked)?;
        let mut inputs = Vec::with_capacity(queries.len());
        for query in queries {
            let mac = mac_map
                .get(&query.item_id)
                .copied()
                .ok_or(ClientEngineError::ItemNotFound)?;
            let policy = owner_guard
                .load_owner_margin_policy(&self.config.tenant_id, query.item_id.as_bytes())?
                .map(from_stored_policy)
                .transpose()?
                .unwrap_or(MarginPolicy::default_for(query.item_id, unix_us)?);
            let current_price = match query.current_selling_price_minor {
                Some(p) => p,
                None => self
                    .read_active_selling_price_minor(&query.item_id)?
                    .ok_or(ClientEngineError::ItemPriceMissing)?,
            };
            inputs.push(RepriceCandidateInput {
                policy,
                target_kind: query.target_kind,
                mac_cost_minor: mac,
                last_supplier_cost_minor: query.last_supplier_cost_minor,
                current_selling_price_minor: current_price,
                kulakan_darurat: query.kulakan_darurat,
            });
        }
        let draft = match self.active_session.as_ref() {
            Some(ActiveSession::Owner(owner)) => build_batch_reprice_draft(owner, &inputs)?,
            Some(ActiveSession::Cashier(_)) => return Err(ClientEngineError::OwnerRoleRequired),
            None => return Err(ClientEngineError::VaultLocked),
        };
        self.touch_unlocked(now)?;
        Ok(draft)
    }

    /// Commits `GeneralWholesale` drafts via signed `catalog_price_update` events (`S2`).
    /// Refuses downward updates against the current active catalog price.
    pub fn owner_commit_batch_reprice_draft(
        &mut self,
        draft: &BatchRepriceDraft,
        approver: &StepUpApproverCredentials,
    ) -> Result<usize, ClientEngineError> {
        let now = self.require_owner_unlocked_for_grosir()?;
        let mut emitted = 0usize;
        for line in &draft.price_book_drafts {
            if line.target_kind != PriceTargetKind::GeneralWholesale {
                continue;
            }
            if let Some(current) = self.read_active_selling_price_minor(&line.item_id)? {
                if line.new_selling_price_minor < current {
                    return Err(ClientEngineError::Grosir(GrosirError::NegativeAmount));
                }
                if line.new_selling_price_minor == current {
                    continue;
                }
            }
            let (_, occurred_at, actor_id, cert_validity) = self.prepare_signed_write()?;
            let body_cbor = encode_catalog_price_body(
                actor_id,
                line.item_id,
                Some(line.new_selling_price_minor),
                None,
            )?;
            let event_id = self.fresh_event_id(occurred_at)?;
            let guard = self.guard.as_mut().ok_or(ClientEngineError::VaultLocked)?;
            let mut session = super::vault_v2_session::make_active_vault_session(
                &mut self.v2_idle_tracker,
                &self.key_page,
                &mut self.vault,
            );
            let _ = guard.record(
                &mut session,
                &self.device_signer,
                &mut self.entropy,
                now,
                &SignedRecordInput {
                    event_id,
                    schema: 1,
                    event_type: EVENT_TYPE_CATALOG_PRICE_UPDATE,
                    body_cbor: &body_cbor,
                    occurred_at_micros: occurred_at,
                    cert_validity,
                    step_up: Some(StepUpApproval {
                        approver_signer: &approver.signer,
                    }),
                },
            )?;
            emitted = emitted.saturating_add(1);
        }
        if emitted > 0 {
            self.rebuild_active_projection(now)?;
        }
        self.touch_unlocked(now)?;
        Ok(emitted)
    }
}
