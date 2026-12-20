//! Owner-only zero-downtime 30-second rolling audit queue & dual-mode UoM guidance
//! (`RFC 12B-5 S5`, `ADR-0175`).

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fmt;

use atago_core::constants::UUID_LEN;
use atago_core::ids::ItemId;
use atago_core::pos_m1::QTY_SCALE;

use crate::grosir::constants::{
    LOW_WATER_MAX_WHOLE_UNITS, MAX_DAILY_ROLLING_AUDIT_ITEMS, MAX_ROLLING_AUDIT_CANDIDATES,
    STALE_AUDIT_WINDOW_MICROS,
};
use crate::grosir::error::GrosirError;
use crate::grosir::reprice_batch::{build_stock_adjustment_draft, StockAdjustmentDraft};
use crate::session::{Owner, Session};

const NIL_ID: [u8; UUID_LEN] = [0u8; UUID_LEN];

/// Deterministic priority tier for the daily 5-item rolling audit queue (`S5.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditPriorityTier {
    Oversell,
    LowWater,
    HighValueStale,
}

const fn tier_rank(tier: AuditPriorityTier) -> u8 {
    match tier {
        AuditPriorityTier::Oversell => 0,
        AuditPriorityTier::LowWater => 1,
        AuditPriorityTier::HighValueStale => 2,
    }
}

/// Dual-mode unit handling guidance (`S5.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DualModeUnitGuidance {
    /// Factory-sealed packs without shrinkage (`dus <-> pcs`, `slop <-> bks`).
    AutoUnpackFromParent,
    /// Bulk/repacked goods with potential waste (`stock_assembly`).
    StockAssemblyWithWaste,
}

/// Classifies UoM conversion mode between automatic unpacking and assembly with waste.
pub const fn classify_uom_mode(is_factory_sealed_no_waste: bool) -> DualModeUnitGuidance {
    if is_factory_sealed_no_waste {
        DualModeUnitGuidance::AutoUnpackFromParent
    } else {
        DualModeUnitGuidance::StockAssemblyWithWaste
    }
}

/// Candidate SKU fed into the daily rolling audit queue generator.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RollingAuditCandidate {
    pub item_id: ItemId,
    pub oversell_flag: bool,
    pub primary_qty_scaled: i64,
    pub stock_value_minor: i64,
    pub last_audited_at_us: Option<i64>,
}

impl fmt::Debug for RollingAuditCandidate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RollingAuditCandidate")
            .field("item_id", &self.item_id)
            .field("oversell_flag", &self.oversell_flag)
            .field("primary_qty_scaled", &self.primary_qty_scaled)
            .field("stock_value_minor", &"[REDACTED]")
            .field("last_audited_at_us", &self.last_audited_at_us)
            .finish()
    }
}

/// Selected entry in the daily "5 Barang Cek Cepat Hari Ini" queue.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RollingAuditQueueItem {
    pub item_id: ItemId,
    pub priority: AuditPriorityTier,
    pub primary_qty_scaled: i64,
    pub stock_value_minor: i64,
    pub last_audited_at_us: Option<i64>,
}

impl fmt::Debug for RollingAuditQueueItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RollingAuditQueueItem")
            .field("item_id", &self.item_id)
            .field("priority", &self.priority)
            .field("primary_qty_scaled", &self.primary_qty_scaled)
            .field("stock_value_minor", &"[REDACTED]")
            .field("last_audited_at_us", &self.last_audited_at_us)
            .finish()
    }
}

/// Deterministic daily rolling audit queue (at most 5 unique SKUs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DailyRollingAuditPlan {
    pub utc_day_bucket: i64,
    pub items: Vec<RollingAuditQueueItem>,
}

fn classify_candidate(
    cand: &RollingAuditCandidate,
    now_us: i64,
    low_water_cap_scaled: i64,
) -> Option<AuditPriorityTier> {
    if cand.oversell_flag {
        return Some(AuditPriorityTier::Oversell);
    }
    if cand.primary_qty_scaled >= 0 && cand.primary_qty_scaled <= low_water_cap_scaled {
        return Some(AuditPriorityTier::LowWater);
    }
    let is_stale = match cand.last_audited_at_us {
        None => true,
        Some(ts) => ts <= now_us && now_us.saturating_sub(ts) > STALE_AUDIT_WINDOW_MICROS,
    };
    if is_stale {
        Some(AuditPriorityTier::HighValueStale)
    } else {
        None
    }
}

fn compare_queue_items(a: &RollingAuditQueueItem, b: &RollingAuditQueueItem) -> Ordering {
    tier_rank(a.priority)
        .cmp(&tier_rank(b.priority))
        .then_with(|| {
            if a.priority == AuditPriorityTier::LowWater {
                a.primary_qty_scaled.cmp(&b.primary_qty_scaled)
            } else {
                Ordering::Equal
            }
        })
        .then_with(|| b.stock_value_minor.cmp(&a.stock_value_minor))
        .then_with(|| a.item_id.as_bytes().cmp(b.item_id.as_bytes()))
}

fn should_replace(existing: &RollingAuditQueueItem, candidate: &RollingAuditQueueItem) -> bool {
    let old_r = tier_rank(existing.priority);
    let new_r = tier_rank(candidate.priority);
    new_r < old_r || (new_r == old_r && candidate.stock_value_minor > existing.stock_value_minor)
}

/// Builds the deterministic daily 5-item rolling audit queue for an Owner session.
///
/// ```compile_fail
/// use atago_client_engine::grosir::{build_daily_rolling_audit_queue, RollingAuditCandidate};
/// use atago_client_engine::session::{Cashier, Session};
/// fn cashier_cannot_build_audit_queue(
///     session: &Session<Cashier>,
///     candidates: &[RollingAuditCandidate],
/// ) {
///     let _ = build_daily_rolling_audit_queue(session, 1, 1_000, candidates);
/// }
/// ```
pub fn build_daily_rolling_audit_queue(
    _owner: &Session<Owner>,
    utc_day_bucket: i64,
    now_us: i64,
    candidates: &[RollingAuditCandidate],
) -> Result<DailyRollingAuditPlan, GrosirError> {
    if utc_day_bucket < 0 || now_us < 0 {
        return Err(GrosirError::InvalidAuditTimestamp);
    }
    if candidates.len() > MAX_ROLLING_AUDIT_CANDIDATES {
        return Err(GrosirError::BatchTooLarge);
    }
    let scale_i64 = i64::try_from(QTY_SCALE).map_err(|_| GrosirError::ArithmeticOverflow)?;
    let low_water_cap = scale_i64
        .checked_mul(LOW_WATER_MAX_WHOLE_UNITS)
        .ok_or(GrosirError::ArithmeticOverflow)?;

    let mut dedup: BTreeMap<[u8; UUID_LEN], RollingAuditQueueItem> = BTreeMap::new();
    for cand in candidates {
        if *cand.item_id.as_bytes() == NIL_ID {
            return Err(GrosirError::InvalidItemId);
        }
        if cand.stock_value_minor < 0 {
            return Err(GrosirError::NegativeAmount);
        }
        if cand.last_audited_at_us.is_some_and(|ts| ts < 0) {
            return Err(GrosirError::InvalidAuditTimestamp);
        }
        let Some(priority) = classify_candidate(cand, now_us, low_water_cap) else {
            continue;
        };
        let entry = RollingAuditQueueItem {
            item_id: cand.item_id,
            priority,
            primary_qty_scaled: cand.primary_qty_scaled,
            stock_value_minor: cand.stock_value_minor,
            last_audited_at_us: cand.last_audited_at_us,
        };
        let key = *cand.item_id.as_bytes();
        let replace = dedup
            .get(&key)
            .is_none_or(|existing| should_replace(existing, &entry));
        if replace {
            dedup.insert(key, entry);
        }
    }

    let mut items: Vec<RollingAuditQueueItem> = dedup.into_values().collect();
    items.sort_by(compare_queue_items);
    items.truncate(MAX_DAILY_ROLLING_AUDIT_ITEMS);
    Ok(DailyRollingAuditPlan {
        utc_day_bucket,
        items,
    })
}

/// Converts a physical count check into an optional `stock_adjustment` draft (`S5.1`).
/// Returns `Ok(None)` when physical count equals system stock.
pub fn build_rolling_audit_variance_draft(
    owner: &Session<Owner>,
    item_id: ItemId,
    system_qty_scaled: i64,
    counted_qty_scaled: i64,
) -> Result<Option<StockAdjustmentDraft>, GrosirError> {
    if counted_qty_scaled < 0 {
        return Err(GrosirError::InvalidQuantity);
    }
    let delta = counted_qty_scaled
        .checked_sub(system_qty_scaled)
        .ok_or(GrosirError::ArithmeticOverflow)?;
    if delta == 0 {
        return Ok(None);
    }
    build_stock_adjustment_draft(owner, item_id, delta).map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;
    use atago_core::clock_drift_check::CertValidityWindow;
    use atago_core::ids::ActorId;
    use atago_core::vault_policy::ProtectionLevel;

    fn test_owner() -> Result<Session<Owner>, Box<dyn std::error::Error>> {
        let cert = CertValidityWindow::new(0, 10_000_000)?;
        Ok(Session::<Owner>::new_owner(
            1,
            ActorId::from_bytes([0x22; 16]),
            cert,
            ProtectionLevel::Hardware,
            None,
            100,
            crate::session::OwnerVault::new_verified(),
        ))
    }

    #[test]
    fn queue_prioritizes_oversell_low_water_then_stale_and_caps_at_five(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let owner = test_owner()?;
        let now = STALE_AUDIT_WINDOW_MICROS + 10_000;
        let q = i64::try_from(QTY_SCALE)?;
        let fresh_ts = Some(now - STALE_AUDIT_WINDOW_MICROS);
        let stale_ts = Some(now - STALE_AUDIT_WINDOW_MICROS - 1);
        let future_ts = Some(now + 100);

        let candidates = [
            // Not eligible: healthy stock and exactly 30 days (not strictly > 30 days).
            RollingAuditCandidate {
                item_id: ItemId::from_bytes([0x01; 16]),
                oversell_flag: false,
                primary_qty_scaled: 20 * q,
                stock_value_minor: 999_000,
                last_audited_at_us: fresh_ts,
            },
            // Not eligible: future clock.
            RollingAuditCandidate {
                item_id: ItemId::from_bytes([0x02; 16]),
                oversell_flag: false,
                primary_qty_scaled: 20 * q,
                stock_value_minor: 999_000,
                last_audited_at_us: future_ts,
            },
            // Tier 3 stale high value.
            RollingAuditCandidate {
                item_id: ItemId::from_bytes([0x03; 16]),
                oversell_flag: false,
                primary_qty_scaled: 20 * q,
                stock_value_minor: 500_000,
                last_audited_at_us: stale_ts,
            },
            // Tier 3 never audited lower value.
            RollingAuditCandidate {
                item_id: ItemId::from_bytes([0x04; 16]),
                oversell_flag: false,
                primary_qty_scaled: 10 * q,
                stock_value_minor: 200_000,
                last_audited_at_us: None,
            },
            // Tier 3 never audited highest value.
            RollingAuditCandidate {
                item_id: ItemId::from_bytes([0x05; 16]),
                oversell_flag: false,
                primary_qty_scaled: 15 * q,
                stock_value_minor: 750_000,
                last_audited_at_us: None,
            },
            // Tier 2 low-water (exact 3 units boundary).
            RollingAuditCandidate {
                item_id: ItemId::from_bytes([0x06; 16]),
                oversell_flag: false,
                primary_qty_scaled: 3 * q,
                stock_value_minor: 100_000,
                last_audited_at_us: fresh_ts,
            },
            // Tier 2 low-water (0 units).
            RollingAuditCandidate {
                item_id: ItemId::from_bytes([0x07; 16]),
                oversell_flag: false,
                primary_qty_scaled: 0,
                stock_value_minor: 50_000,
                last_audited_at_us: fresh_ts,
            },
            // Tier 1 oversell (duplicate later with lower priority must stay Oversell).
            RollingAuditCandidate {
                item_id: ItemId::from_bytes([0x08; 16]),
                oversell_flag: true,
                primary_qty_scaled: -q,
                stock_value_minor: 300_000,
                last_audited_at_us: fresh_ts,
            },
            RollingAuditCandidate {
                item_id: ItemId::from_bytes([0x08; 16]),
                oversell_flag: false,
                primary_qty_scaled: 2 * q,
                stock_value_minor: 900_000,
                last_audited_at_us: None,
            },
        ];

        let plan = build_daily_rolling_audit_queue(&owner, 20_441, now, &candidates)?;
        assert_eq!(plan.items.len(), 5);
        let ids: Vec<u8> = plan
            .items
            .iter()
            .filter_map(|i| i.item_id.as_bytes().first().copied())
            .collect();
        assert_eq!(ids, vec![0x08, 0x07, 0x06, 0x05, 0x03]);
        assert!(!format!("{plan:?}").contains("750000"));
        assert!(!format!("{:?}", candidates).contains("999000"));

        let mut rev = candidates.to_vec();
        rev.reverse();
        assert_eq!(
            build_daily_rolling_audit_queue(&owner, 20_441, now, &rev)?,
            plan
        );
        Ok(())
    }

    #[test]
    fn uom_guidance_and_variance_draft_behave_as_specified(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let owner = test_owner()?;
        assert_eq!(
            classify_uom_mode(true),
            DualModeUnitGuidance::AutoUnpackFromParent
        );
        assert_eq!(
            classify_uom_mode(false),
            DualModeUnitGuidance::StockAssemblyWithWaste
        );
        let item = ItemId::from_bytes([0x0A; 16]);
        assert_eq!(
            build_rolling_audit_variance_draft(&owner, item, 10_000, 10_000)?,
            None
        );
        assert_eq!(
            build_rolling_audit_variance_draft(&owner, item, 10_000, -1),
            Err(GrosirError::InvalidQuantity)
        );
        let diff = build_rolling_audit_variance_draft(&owner, item, 10_000, 8_000)?;
        assert_eq!(diff.map(|d| d.qty_delta_scaled), Some(-2_000));
        Ok(())
    }
}
