//! Owner-only `SembakoGrosir` intelligence modules (`RFC 12B-5 S2/S3/S5`, `ADR-0175`).
//!
//! Strictly gated behind `Session<Owner>` witnesses. Zero HPP/margin data may cross into
//! `Session<Cashier>`, `atago-ffi`, `atago-agent`, or `atago-wasm`.
// TODO(spec): Cakupan sinkronisasi `owner_margin_policies` ke Phone Rescue masuk `12B-5γ`.

pub mod constants;
pub mod cost_floor;
pub mod error;
pub mod margin_policy;
pub mod reprice_batch;
pub mod rolling_audit;
pub mod supplier_guard;

pub use constants::{
    BPS_SCALE, DEFAULT_MIN_MARGIN_BPS, LOW_WATER_MAX_WHOLE_UNITS, MAX_BATCH_REPRICE_LINES,
    MAX_DAILY_ROLLING_AUDIT_ITEMS, MAX_EXCLUSIVE_MIN_MARGIN_BPS, MAX_ROLLING_AUDIT_CANDIDATES,
    STALE_AUDIT_WINDOW_MICROS,
};
pub use cost_floor::{
    evaluate_cost_floor, meets_min_margin, min_selling_price_minor, round_up_to_step,
    CostFloorEvaluation, EmptyOwnerCostSource, OwnerCostSnapshot, OwnerCostSource,
};
pub use error::GrosirError;
pub use margin_policy::MarginPolicy;
pub use reprice_batch::{
    build_batch_reprice_draft, build_stock_adjustment_draft, BatchRepriceDraft,
    PriceBookUpsertDraft, PriceTargetKind, RepriceCandidateInput, RepriceSuggestionLine,
    StockAdjustmentDraft,
};
pub use rolling_audit::{
    build_daily_rolling_audit_queue, build_rolling_audit_variance_draft, classify_uom_mode,
    AuditPriorityTier, DailyRollingAuditPlan, DualModeUnitGuidance, RollingAuditCandidate,
    RollingAuditQueueItem,
};
pub use supplier_guard::{
    compute_price_delta, compute_receipt_blake3, evaluate_supplier_price_and_bonus,
    normalize_cost_per_base_unit, PriceDelta, SupplierGuardEvaluation, SupplierGuardInput,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::{Owner, Session};
    use atago_core::clock_drift_check::CertValidityWindow;
    use atago_core::ids::{ActorId, ItemId};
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
    fn cost_floor_and_clearance_exposure_behave_as_specified(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let owner = test_owner()?;
        let id = ItemId::from_bytes([0x01; 16]);
        let mut policy = MarginPolicy::default_for(id, 1_000)?;
        policy.volatile_commodity = true;

        let rise = evaluate_cost_floor(&owner, &policy, 9_000, Some(9_500))?;
        assert_eq!(rise.cost_floor_minor, 9_500);
        assert!(rise.used_last_supplier_cost);
        assert!(!rise.clearance_exposure);
        assert!(!format!("{rise:?}").contains("9500"));

        let drop = evaluate_cost_floor(&owner, &policy, 9_500, Some(9_000))?;
        assert_eq!(drop.cost_floor_minor, 9_500);
        assert!(!drop.used_last_supplier_cost);
        assert!(drop.clearance_exposure);

        policy.volatile_commodity = false;
        let stable = evaluate_cost_floor(&owner, &policy, 9_000, Some(12_000))?;
        assert_eq!(stable.cost_floor_minor, 9_000);
        assert!(!stable.used_last_supplier_cost);
        Ok(())
    }

    #[test]
    fn margin_cross_multiply_ceil_and_round_up_are_exact() -> Result<(), Box<dyn std::error::Error>>
    {
        assert_eq!(min_selling_price_minor(9_600, 400)?, 10_000);
        assert!(meets_min_margin(10_000, 9_600, 400)?);
        assert!(!meets_min_margin(9_999, 9_600, 400)?);

        assert_eq!(min_selling_price_minor(10_000, 300)?, 10_310);
        assert!(meets_min_margin(10_310, 10_000, 300)?);
        assert!(!meets_min_margin(10_309, 10_000, 300)?);

        assert_eq!(round_up_to_step(10_310, 100)?, 10_400);
        assert_eq!(round_up_to_step(10_300, 100)?, 10_300);
        assert_eq!(round_up_to_step(10_310, 500)?, 10_500);
        assert_eq!(
            round_up_to_step(i64::MAX, 100),
            Err(GrosirError::ArithmeticOverflow)
        );
        assert_eq!(
            min_selling_price_minor(10_000, 10_000),
            Err(GrosirError::InvalidMinMarginBps)
        );
        Ok(())
    }

    #[test]
    fn batch_reprice_respects_guards_and_never_lowers_prices(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let owner = test_owner()?;
        let base_id = ItemId::from_bytes([0x0A; 16]);
        let mut general = MarginPolicy::default_for(base_id, 1_000)?;
        general.volatile_commodity = true;
        general.min_margin_bps = 300;
        general.rounding_step_minor = 500;

        let mut loss_leader = MarginPolicy::default_for(ItemId::from_bytes([0x0B; 16]), 1_000)?;
        loss_leader.allow_loss_leader = true;

        let emergency = MarginPolicy::default_for(ItemId::from_bytes([0x0C; 16]), 1_000)?;
        let contract = MarginPolicy::default_for(ItemId::from_bytes([0x0D; 16]), 1_000)?;

        let draft = build_batch_reprice_draft(
            &owner,
            &[
                RepriceCandidateInput {
                    policy: general,
                    target_kind: PriceTargetKind::GeneralWholesale,
                    mac_cost_minor: 9_800,
                    last_supplier_cost_minor: Some(10_000),
                    current_selling_price_minor: 10_200,
                    kulakan_darurat: false,
                },
                RepriceCandidateInput {
                    policy: loss_leader,
                    target_kind: PriceTargetKind::GeneralWholesale,
                    mac_cost_minor: 10_000,
                    last_supplier_cost_minor: None,
                    current_selling_price_minor: 9_500,
                    kulakan_darurat: false,
                },
                RepriceCandidateInput {
                    policy: emergency,
                    target_kind: PriceTargetKind::GeneralWholesale,
                    mac_cost_minor: 10_000,
                    last_supplier_cost_minor: Some(12_000),
                    current_selling_price_minor: 10_100,
                    kulakan_darurat: true,
                },
                RepriceCandidateInput {
                    policy: contract,
                    target_kind: PriceTargetKind::ContractWarung,
                    mac_cost_minor: 9_600,
                    last_supplier_cost_minor: None,
                    current_selling_price_minor: 9_800,
                    kulakan_darurat: false,
                },
            ],
        )?;
        assert_eq!(draft.skipped_loss_leader, 1);
        assert_eq!(draft.skipped_emergency_buy, 1);
        assert_eq!(draft.suggestions.len(), 2);
        assert_eq!(draft.price_book_drafts.len(), 1);
        assert_eq!(
            draft
                .price_book_drafts
                .first()
                .map(|d| d.new_selling_price_minor),
            Some(10_500)
        );
        assert!(draft
            .suggestions
            .get(1)
            .is_some_and(|s| s.contract_review_needed));
        Ok(())
    }
}
