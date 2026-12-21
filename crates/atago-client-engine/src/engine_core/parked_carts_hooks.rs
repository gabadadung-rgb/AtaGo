//! Parked-cart lifecycle and actionable diagnostic hooks for [`ClientEngineCore`] (`3I-alpha`).

use std::collections::BTreeMap;

use atago_core::cbor::{decode_deterministic, CborValue};
use atago_core::constants::UUID_LEN;
use atago_core::idle_lock::MonotonicMicros;
use atago_core::ids::EventId;
use atago_core::payload_shape::decode_payload;
use atago_core::ports::{DeviceSecretPort, DeviceSecurityPort, EntropyPort};
use atago_core::pos_m1::{SaleItemLine, EVENT_TYPE_SALE_REVERSAL};
use atago_core::signer::DeviceSignerPort;
use atago_vault_sql::parked_carts::{
    AutoIdleCartInput, ManualParkedCartInput, ParkedCartLine, AUTO_IDLE_CART_ID,
    MAX_MANUAL_PARKED_CARTS, MAX_PARKED_CART_LABEL_BYTES,
};
use atago_vault_sql::recovery::OutboxStatus;

use super::{extract_envelope_payload, ActiveSession, ClientEngineCore, EngineGuard};
use crate::diagnostics::{
    append_claimable_saga_alert, append_sync_overdue_alert, build_operational_alerts,
    evaluate_sync_overdue_status, OperationalAlertCounts, OperationalAlertView,
};
use crate::error::ClientEngineError;
use crate::types::{CatalogItemView, OutboxSummaryView, ParkedCartSummaryView, TimeSource};
use atago_core::type_registry::TimePolicy;
use atago_vault_sql::vault_recovery_sql::{
    compute_age_us, compute_effective_now_us, SyncOverdueScan,
};

const KEY_BODY: &str = "body";
const KEY_REVERSAL_OF: &str = "reversal_of";

impl<S, P, D, E, T> ClientEngineCore<S, P, D, E, T>
where
    S: DeviceSecretPort,
    P: DeviceSecurityPort,
    D: DeviceSignerPort,
    E: EntropyPort,
    T: TimeSource,
{
    pub(super) fn persist_active_cart_auto_idle(
        &mut self,
        now: MonotonicMicros,
    ) -> Result<(), ClientEngineError> {
        let actor_id = self
            .active_session
            .as_ref()
            .map(ActiveSession::actor_id)
            .ok_or(ClientEngineError::VaultLocked)?;
        let lines = self.cart_as_parked_lines();
        let updated_at_micros = self.time_source.now_unix_micros().max(0);
        let guard = self.guard.as_mut().ok_or(ClientEngineError::VaultLocked)?;
        let mut session = super::vault_v2_session::make_active_vault_session(
            &mut self.v2_idle_tracker,
            &self.key_page,
            &mut self.vault,
        );
        guard.save_auto_idle_cart(
            &mut session,
            now,
            &AutoIdleCartInput {
                tenant_id: &self.config.tenant_id,
                actor_id: &actor_id,
                lines: &lines,
                updated_at_micros,
            },
        )?;
        Ok(())
    }

    pub(super) fn restore_auto_idle_cart_for_active_actor(&mut self) {
        self.cart.clear();
        let Some(actor_id) = self.active_session.as_ref().map(ActiveSession::actor_id) else {
            return;
        };
        let Some(guard) = self.guard.as_ref() else {
            return;
        };
        let Ok(Some(stored)) = guard.load_auto_idle_cart(&self.config.tenant_id, &actor_id) else {
            return;
        };
        for line in stored.lines {
            self.cart.insert(line.item_id, line.qty_scaled);
        }
    }

    pub(super) fn clear_auto_idle_cart_before_shift_change(&mut self) {
        let now = MonotonicMicros(self.time_source.now_monotonic_micros());
        let Some(actor_id) = self.active_session.as_ref().map(ActiveSession::actor_id) else {
            return;
        };
        if let Some(guard) = self.guard.as_mut() {
            let mut session = super::vault_v2_session::make_active_vault_session(
                &mut self.v2_idle_tracker,
                &self.key_page,
                &mut self.vault,
            );
            let _ =
                guard.clear_auto_idle_cart(&mut session, now, &self.config.tenant_id, &actor_id);
        }
    }

    pub(super) fn handle_park_active_cart(
        &mut self,
        label: Option<String>,
    ) -> Result<(), ClientEngineError> {
        let now = MonotonicMicros(self.time_source.now_monotonic_micros());
        self.require_unlocked_guard(now)?;
        self.ensure_no_frozen_tender_saga()?;
        if self.cart.is_empty() {
            return Err(ClientEngineError::EmptyCart);
        }
        let clean_label = normalize_parked_label(label.as_deref())?;
        let actor_id = self
            .active_session
            .as_ref()
            .map(ActiveSession::actor_id)
            .ok_or(ClientEngineError::VaultLocked)?;
        let existing_count = self
            .guard
            .as_ref()
            .ok_or(ClientEngineError::VaultLocked)?
            .list_manual_parked_carts(&self.config.tenant_id, &actor_id)?
            .len();
        if existing_count >= MAX_MANUAL_PARKED_CARTS {
            return Err(ClientEngineError::ParkedCartLimitReached);
        }
        let mut cart_id = self.fresh_uuid_bytes()?;
        if cart_id == AUTO_IDLE_CART_ID {
            cart_id = self.fresh_uuid_bytes()?;
        }
        let lines = self.cart_as_parked_lines();
        let updated_at_micros = self.time_source.now_unix_micros().max(0);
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
                actor_id: &actor_id,
                cart_id,
                label: &clean_label,
                lines: &lines,
                updated_at_micros,
            },
        )?;
        self.cart.clear();
        let mut session = super::vault_v2_session::make_active_vault_session(
            &mut self.v2_idle_tracker,
            &self.key_page,
            &mut self.vault,
        );
        guard.clear_auto_idle_cart(&mut session, now, &self.config.tenant_id, &actor_id)?;
        self.touch_unlocked(now)
    }

    pub(super) fn handle_resume_parked_cart(
        &mut self,
        cart_id: [u8; UUID_LEN],
    ) -> Result<(), ClientEngineError> {
        let now = MonotonicMicros(self.time_source.now_monotonic_micros());
        self.require_unlocked_guard(now)?;
        self.ensure_no_frozen_tender_saga()?;
        if !self.cart.is_empty() {
            return Err(ClientEngineError::ActiveCartNotEmpty);
        }
        let actor_id = self
            .active_session
            .as_ref()
            .map(ActiveSession::actor_id)
            .ok_or(ClientEngineError::VaultLocked)?;
        let mut session = super::vault_v2_session::make_active_vault_session(
            &mut self.v2_idle_tracker,
            &self.key_page,
            &mut self.vault,
        );
        let stored = self
            .guard
            .as_mut()
            .ok_or(ClientEngineError::VaultLocked)?
            .take_manual_parked_cart(
                &mut session,
                now,
                &self.config.tenant_id,
                &actor_id,
                &cart_id,
            )?
            .ok_or(ClientEngineError::ParkedCartNotFound)?;
        self.cart.clear();
        for line in stored.lines {
            self.cart.insert(line.item_id, line.qty_scaled);
        }
        self.persist_active_cart_auto_idle(now)?;
        self.touch_unlocked(now)
    }

    pub(super) fn handle_discard_parked_cart(
        &mut self,
        cart_id: [u8; UUID_LEN],
    ) -> Result<(), ClientEngineError> {
        let now = MonotonicMicros(self.time_source.now_monotonic_micros());
        self.require_unlocked_guard(now)?;
        let actor_id = self
            .active_session
            .as_ref()
            .map(ActiveSession::actor_id)
            .ok_or(ClientEngineError::VaultLocked)?;
        let mut session = super::vault_v2_session::make_active_vault_session(
            &mut self.v2_idle_tracker,
            &self.key_page,
            &mut self.vault,
        );
        let deleted = self
            .guard
            .as_mut()
            .ok_or(ClientEngineError::VaultLocked)?
            .delete_manual_parked_cart(
                &mut session,
                now,
                &self.config.tenant_id,
                &actor_id,
                &cart_id,
            )?;
        if !deleted {
            return Err(ClientEngineError::ParkedCartNotFound);
        }
        self.touch_unlocked(now)
    }

    pub(super) fn build_parked_cart_views(&self) -> Vec<ParkedCartSummaryView> {
        let Some(actor_id) = self.active_session.as_ref().map(ActiveSession::actor_id) else {
            return Vec::new();
        };
        let Some(guard) = self.guard.as_ref() else {
            return Vec::new();
        };
        let Ok(carts) = guard.list_manual_parked_carts(&self.config.tenant_id, &actor_id) else {
            return Vec::new();
        };
        let mut price_by_item = BTreeMap::new();
        for row in guard.active_cashier_catalog_cache().unwrap_or_default() {
            if let Some(price) = row.selling_price_minor {
                price_by_item.insert(row.item_id, price);
            }
        }
        carts
            .into_iter()
            .map(|cart| ParkedCartSummaryView {
                cart_id: cart.cart_id,
                label: cart.label,
                total_lines: cart.lines.len(),
                total_minor: compute_parked_cart_total(&cart.lines, &price_by_item),
                updated_at_micros: cart.updated_at_micros,
            })
            .collect()
    }

    pub(super) fn build_live_operational_alerts(
        &self,
        catalog: &[CatalogItemView],
        outbox: &OutboxSummaryView,
        claimable_saga_count: usize,
    ) -> Vec<OperationalAlertView> {
        let pending_causal_count = self
            .guard
            .as_ref()
            .map_or(0, count_pending_causal_reversals);
        let oversell_item_count = catalog.iter().filter(|item| item.oversell_flag).count();
        let mut alerts = build_operational_alerts(OperationalAlertCounts {
            recovery_needed_count: outbox.recoverable_events.len(),
            quarantine_count: self.quarantined_ids.len(),
            pending_causal_count,
            oversell_item_count,
        });
        append_claimable_saga_alert(&mut alerts, claimable_saga_count);
        let overdue_status = self
            .guard
            .as_ref()
            .and_then(|g| scan_sync_overdue_from_guard(g, self.time_source.now_unix_micros()))
            .and_then(|scan| evaluate_sync_overdue_status(scan, self.config.offline_policy));
        append_sync_overdue_alert(&mut alerts, overdue_status);
        alerts
    }

    fn cart_as_parked_lines(&self) -> Vec<ParkedCartLine> {
        self.cart
            .iter()
            .map(|(item_id, qty_scaled)| ParkedCartLine {
                item_id: *item_id,
                qty_scaled: *qty_scaled,
            })
            .collect()
    }
}

fn normalize_parked_label(raw: Option<&str>) -> Result<String, ClientEngineError> {
    let trimmed = raw.unwrap_or("").trim();
    if trimmed.len() > MAX_PARKED_CART_LABEL_BYTES || trimmed.chars().any(char::is_control) {
        return Err(ClientEngineError::InvalidParkedCartLabel);
    }
    Ok(trimmed.to_owned())
}

fn compute_parked_cart_total(
    lines: &[ParkedCartLine],
    price_by_item: &BTreeMap<atago_core::ids::ItemId, i64>,
) -> i64 {
    let mut total: i64 = 0;
    for line in lines {
        let Some(&price) = price_by_item.get(&line.item_id) else {
            continue;
        };
        let Ok(price_u64) = u64::try_from(price) else {
            continue;
        };
        if let Ok(item_line) =
            SaleItemLine::from_qty_and_price(line.item_id, line.qty_scaled, price_u64)
        {
            if let Ok(sub) = i64::try_from(item_line.subtotal_minor) {
                total = total.saturating_add(sub);
            }
        }
    }
    total
}

fn count_pending_causal_reversals(guard: &EngineGuard) -> usize {
    let Ok(entries) = guard.list_outbox_entries() else {
        return 0;
    };
    let mut status_by_id = BTreeMap::new();
    for entry in &entries {
        status_by_id.insert(entry.event_id, entry.status);
    }
    let mut count = 0usize;
    for entry in &entries {
        if !matches!(entry.status, OutboxStatus::Pending | OutboxStatus::Sent) {
            continue;
        }
        let Ok(Some(cbor)) = guard.read_local_event_cbor(&entry.event_id) else {
            continue;
        };
        let Ok(payload) = extract_envelope_payload(&cbor) else {
            continue;
        };
        let Ok((_, view)) = decode_payload(&payload) else {
            continue;
        };
        if view.event_type != EVENT_TYPE_SALE_REVERSAL {
            continue;
        }
        let Some(parent_id) = extract_reversal_parent_from_payload(&payload) else {
            continue;
        };
        if status_by_id.get(&parent_id) != Some(&OutboxStatus::Acked) {
            count = count.saturating_add(1);
        }
    }
    count
}

fn extract_reversal_parent_from_payload(payload: &[u8]) -> Option<EventId> {
    let CborValue::Map(root_entries) = decode_deterministic(payload).ok()? else {
        return None;
    };
    let body_val = root_entries
        .iter()
        .find(|(k, _)| *k == KEY_BODY)
        .map(|(_, v)| v)?;
    let CborValue::Map(body_entries) = body_val else {
        return None;
    };
    let rev_val = body_entries
        .iter()
        .find(|(k, _)| *k == KEY_REVERSAL_OF)
        .map(|(_, v)| v)?;
    let CborValue::Bytes(bytes) = rev_val else {
        return None;
    };
    let arr = <[u8; UUID_LEN]>::try_from(*bytes).ok()?;
    Some(EventId::from_bytes(arr))
}

fn scan_sync_overdue_from_guard(
    guard: &EngineGuard,
    local_wall_clock_us: i64,
) -> Option<SyncOverdueScan> {
    let entries = guard.list_outbox_entries().ok()?;
    let last_local = guard.last_local_occurred_at().ok().flatten();
    let now_us = compute_effective_now_us(local_wall_clock_us, last_local);
    let registry = crate::peer_verify::pos_type_registry().ok()?;
    let mut scan = SyncOverdueScan {
        oldest_strict_lww_age_us: None,
        oldest_offline_pos_age_us: None,
        now_us,
        scanned_rows: 0,
    };
    for entry in entries {
        if matches!(entry.status, OutboxStatus::Pending | OutboxStatus::Sent) {
            record_guard_event_age(guard, &entry.event_id, now_us, &registry, &mut scan);
        }
    }
    Some(scan)
}

fn record_guard_event_age(
    guard: &EngineGuard,
    event_id: &EventId,
    now_us: i64,
    registry: &atago_core::type_registry::TypeRegistry,
    scan: &mut SyncOverdueScan,
) {
    scan.scanned_rows = scan.scanned_rows.saturating_add(1);
    let Ok(Some(cbor)) = guard.read_local_event_cbor(event_id) else {
        return;
    };
    let Ok(payload) = extract_envelope_payload(&cbor) else {
        return;
    };
    let Ok((_, view)) = decode_payload(&payload) else {
        return;
    };
    let Some(occurred_at) = extract_occurred_at_from_envelope(&cbor) else {
        return;
    };
    let age_us = compute_age_us(now_us, occurred_at);
    let slot = match registry.time_policy(view.event_type) {
        TimePolicy::StrictLww => &mut scan.oldest_strict_lww_age_us,
        TimePolicy::OfflinePos => &mut scan.oldest_offline_pos_age_us,
    };
    *slot = Some(slot.map_or(age_us, |prev| prev.max(age_us)));
}

fn extract_occurred_at_from_envelope(envelope_cbor: &[u8]) -> Option<i64> {
    let CborValue::Map(root_entries) = decode_deterministic(envelope_cbor).ok()? else {
        return None;
    };
    root_entries.iter().find_map(|(k, v)| match (*k, v) {
        (atago_core::constants::KEY_OCCURRED_AT, CborValue::Uint(ts)) => i64::try_from(*ts).ok(),
        _ => None,
    })
}
