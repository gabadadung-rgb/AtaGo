//! Draft-only `Batch Reprice` & `StockAdjustment` builders (`RFC 12B-5 S2`, `ADR-0175`).
//!
//! Produces unsigned drafts rather than signing ledger events directly. `PriceBookUpsertDraft`
//! carries ZERO cost/margin fields so it is safe to broadcast to cashier terminals over LAN P2P.

use std::fmt;

use atago_core::ids::ItemId;

use crate::grosir::constants::MAX_BATCH_REPRICE_LINES;
use crate::grosir::cost_floor::{
    evaluate_cost_floor, meets_min_margin, min_selling_price_minor, round_up_to_step,
};
use crate::grosir::error::GrosirError;
use crate::grosir::margin_policy::MarginPolicy;
use crate::{Owner, Session};

/// Separates general wholesale pricing from subscribed warung contract pricing (`S2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PriceTargetKind {
    GeneralWholesale,
    ContractWarung,
}

/// One candidate SKU evaluated during an Owner `Batch Reprice` pass.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RepriceCandidateInput {
    pub policy: MarginPolicy,
    pub target_kind: PriceTargetKind,
    pub mac_cost_minor: i64,
    pub last_supplier_cost_minor: Option<i64>,
    pub current_selling_price_minor: i64,
    pub kulakan_darurat: bool,
}

/// Zero-HPP draft ready for Owner confirmation and downstream `price_book_upsert` emission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PriceBookUpsertDraft {
    pub item_id: ItemId,
    pub target_kind: PriceTargetKind,
    pub new_selling_price_minor: i64,
}

/// Owner-facing suggestion row explaining why a price increase is proposed.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RepriceSuggestionLine {
    pub item_id: ItemId,
    pub target_kind: PriceTargetKind,
    pub cost_floor_minor: i64,
    pub current_selling_price_minor: i64,
    pub suggested_selling_price_minor: i64,
    pub contract_review_needed: bool,
    pub clearance_exposure: bool,
}

impl fmt::Debug for RepriceSuggestionLine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RepriceSuggestionLine")
            .field("item_id", &self.item_id)
            .field("target_kind", &self.target_kind)
            .field("cost_floor_minor", &"[REDACTED]")
            .field(
                "current_selling_price_minor",
                &self.current_selling_price_minor,
            )
            .field(
                "suggested_selling_price_minor",
                &self.suggested_selling_price_minor,
            )
            .field("contract_review_needed", &self.contract_review_needed)
            .field("clearance_exposure", &self.clearance_exposure)
            .finish()
    }
}

/// Aggregated result of [`build_batch_reprice_draft`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BatchRepriceDraft {
    pub suggestions: Vec<RepriceSuggestionLine>,
    pub price_book_drafts: Vec<PriceBookUpsertDraft>,
    pub clearance_alerts: Vec<ItemId>,
    pub skipped_loss_leader: usize,
    pub skipped_emergency_buy: usize,
}

/// Draft-only payload for explicit Owner `stock_adjustment` issuance (`S5`, `SPEC-12B5-003`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StockAdjustmentDraft {
    pub item_id: ItemId,
    pub qty_delta_scaled: i64,
}

fn evaluate_candidate(
    owner: &Session<Owner>,
    input: &RepriceCandidateInput,
    out: &mut BatchRepriceDraft,
) -> Result<(), GrosirError> {
    input.policy.validate()?;
    if input.current_selling_price_minor < 0 {
        return Err(GrosirError::NegativeAmount);
    }
    let floor_eval = evaluate_cost_floor(
        owner,
        &input.policy,
        input.mac_cost_minor,
        input.last_supplier_cost_minor,
    )?;
    if floor_eval.clearance_exposure {
        out.clearance_alerts.push(input.policy.item_id);
    }
    if input.policy.allow_loss_leader {
        out.skipped_loss_leader = out.skipped_loss_leader.saturating_add(1);
        return Ok(());
    }
    if input.kulakan_darurat {
        out.skipped_emergency_buy = out.skipped_emergency_buy.saturating_add(1);
        return Ok(());
    }
    let ok = meets_min_margin(
        input.current_selling_price_minor,
        floor_eval.cost_floor_minor,
        input.policy.min_margin_bps,
    )?;
    if ok {
        return Ok(());
    }
    let min_price =
        min_selling_price_minor(floor_eval.cost_floor_minor, input.policy.min_margin_bps)?;
    let rounded = round_up_to_step(min_price, input.policy.rounding_step_minor)?;
    let suggested = rounded.max(input.current_selling_price_minor);
    if suggested <= input.current_selling_price_minor {
        return Ok(());
    }
    out.suggestions.push(RepriceSuggestionLine {
        item_id: input.policy.item_id,
        target_kind: input.target_kind,
        cost_floor_minor: floor_eval.cost_floor_minor,
        current_selling_price_minor: input.current_selling_price_minor,
        suggested_selling_price_minor: suggested,
        contract_review_needed: input.target_kind == PriceTargetKind::ContractWarung,
        clearance_exposure: floor_eval.clearance_exposure,
    });
    if input.target_kind == PriceTargetKind::GeneralWholesale {
        out.price_book_drafts.push(PriceBookUpsertDraft {
            item_id: input.policy.item_id,
            target_kind: input.target_kind,
            new_selling_price_minor: suggested,
        });
    }
    Ok(())
}

/// Builds an Owner-only `BatchRepriceDraft` (strictly upward price suggestions only).
///
/// Requires `Session<Owner>` at compile time:
///
/// ```compile_fail
/// use atago_client_engine::grosir::build_batch_reprice_draft;
/// use atago_client_engine::{Cashier, Session};
/// fn must_not_compile(session: &Session<Cashier>) {
///     let _ = build_batch_reprice_draft(session, &[]);
/// }
/// ```
pub fn build_batch_reprice_draft(
    owner: &Session<Owner>,
    candidates: &[RepriceCandidateInput],
) -> Result<BatchRepriceDraft, GrosirError> {
    if candidates.len() > MAX_BATCH_REPRICE_LINES {
        return Err(GrosirError::BatchTooLarge);
    }
    let mut draft = BatchRepriceDraft::default();
    for candidate in candidates {
        evaluate_candidate(owner, candidate, &mut draft)?;
    }
    Ok(draft)
}

/// Builds a draft-only `StockAdjustmentDraft` (`qty_delta_scaled` must be non-zero).
pub fn build_stock_adjustment_draft(
    _owner: &Session<Owner>,
    item_id: ItemId,
    qty_delta_scaled: i64,
) -> Result<StockAdjustmentDraft, GrosirError> {
    if qty_delta_scaled == 0 {
        return Err(GrosirError::InvalidQuantity);
    }
    if *item_id.as_bytes() == [0u8; atago_core::constants::UUID_LEN] {
        return Err(GrosirError::InvalidItemId);
    }
    Ok(StockAdjustmentDraft {
        item_id,
        qty_delta_scaled,
    })
}
