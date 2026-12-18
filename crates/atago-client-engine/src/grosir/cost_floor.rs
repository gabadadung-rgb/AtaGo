//! Dual-basis commodity cost floor and integer margin math (`RFC 12B-5 S2`, `ADR-0175`).

use std::fmt;

use atago_core::constants::UUID_LEN;
use atago_core::ids::ItemId;

use crate::error::ClientEngineError;
use crate::grosir::constants::{BPS_SCALE, MAX_EXCLUSIVE_MIN_MARGIN_BPS};
use crate::grosir::error::GrosirError;
use crate::grosir::margin_policy::MarginPolicy;
use crate::industry_preset::is_valid_cash_rounding_step;
use crate::{Owner, Session};

/// Result of evaluating the Owner-only cost floor for one item.
/// `Debug` redacts monetary cost values so secrets never leak to logs.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct CostFloorEvaluation {
    pub item_id: ItemId,
    pub cost_floor_minor: i64,
    pub used_last_supplier_cost: bool,
    pub clearance_exposure: bool,
}

impl fmt::Debug for CostFloorEvaluation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CostFloorEvaluation")
            .field("item_id", &self.item_id)
            .field("cost_floor_minor", &"[REDACTED]")
            .field("used_last_supplier_cost", &self.used_last_supplier_cost)
            .field("clearance_exposure", &self.clearance_exposure)
            .finish()
    }
}

/// Owner-only cost and audit snapshot supplied by [`OwnerCostSource`].
/// `Debug` redacts monetary cost fields.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct OwnerCostSnapshot {
    pub item_id: ItemId,
    pub mac_cost_minor: i64,
    pub last_supplier_cost_minor: Option<i64>,
    pub stock_qty_scaled: i64,
    pub oversell_flag: bool,
    pub last_audited_day_bucket: Option<i64>,
}

impl fmt::Debug for OwnerCostSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OwnerCostSnapshot")
            .field("item_id", &self.item_id)
            .field("mac_cost_minor", &"[REDACTED]")
            .field("last_supplier_cost_minor", &"[REDACTED]")
            .field("stock_qty_scaled", &self.stock_qty_scaled)
            .field("oversell_flag", &self.oversell_flag)
            .field("last_audited_day_bucket", &self.last_audited_day_bucket)
            .finish()
    }
}

/// Pluggable port supplying Owner-only MAC, supplier cost, stock, and last audit day.
pub trait OwnerCostSource {
    fn owner_cost_snapshots(
        &self,
        tenant_id: &[u8; UUID_LEN],
    ) -> Result<Vec<OwnerCostSnapshot>, ClientEngineError>;
}

/// Default empty source when no Owner cost feed is attached.
#[derive(Debug, Default, Clone, Copy)]
pub struct EmptyOwnerCostSource;

impl OwnerCostSource for EmptyOwnerCostSource {
    fn owner_cost_snapshots(
        &self,
        _tenant_id: &[u8; UUID_LEN],
    ) -> Result<Vec<OwnerCostSnapshot>, ClientEngineError> {
        Ok(Vec::new())
    }
}

/// Evaluates the Dual-Basis Commodity Shield (`max(MAC, last_supplier_cost)` when volatile).
///
/// Requires `Session<Owner>` at compile time:
///
/// ```compile_fail
/// use atago_client_engine::grosir::{evaluate_cost_floor, MarginPolicy};
/// use atago_client_engine::{Cashier, Session};
/// fn must_not_compile(session: &Session<Cashier>, policy: &MarginPolicy) {
///     let _ = evaluate_cost_floor(session, policy, 9_000, Some(9_500));
/// }
/// ```
pub fn evaluate_cost_floor(
    _owner: &Session<Owner>,
    policy: &MarginPolicy,
    mac_cost_minor: i64,
    last_supplier_cost_minor: Option<i64>,
) -> Result<CostFloorEvaluation, GrosirError> {
    policy.validate()?;
    if mac_cost_minor < 0 {
        return Err(GrosirError::NegativeAmount);
    }
    if let Some(last) = last_supplier_cost_minor {
        if last < 0 {
            return Err(GrosirError::NegativeAmount);
        }
    }
    let (cost_floor_minor, used_last_supplier_cost, clearance_exposure) =
        if policy.volatile_commodity {
            match last_supplier_cost_minor {
                Some(last) if last > mac_cost_minor => (last, true, false),
                Some(last) if last < mac_cost_minor => (mac_cost_minor, false, true),
                _ => (mac_cost_minor, false, false),
            }
        } else {
            (mac_cost_minor, false, false)
        };
    Ok(CostFloorEvaluation {
        item_id: policy.item_id,
        cost_floor_minor,
        used_last_supplier_cost,
        clearance_exposure,
    })
}

/// Checks `(sell - floor) * 10_000 >= sell * bps` in `u128` with zero division.
pub fn meets_min_margin(
    selling_price_minor: i64,
    cost_floor_minor: i64,
    min_margin_bps: u16,
) -> Result<bool, GrosirError> {
    if selling_price_minor < 0 || cost_floor_minor < 0 {
        return Err(GrosirError::NegativeAmount);
    }
    if min_margin_bps >= MAX_EXCLUSIVE_MIN_MARGIN_BPS {
        return Err(GrosirError::InvalidMinMarginBps);
    }
    if selling_price_minor < cost_floor_minor {
        return Ok(false);
    }
    let sell = u128::try_from(selling_price_minor).map_err(|_| GrosirError::NegativeAmount)?;
    let floor = u128::try_from(cost_floor_minor).map_err(|_| GrosirError::NegativeAmount)?;
    let bps = u128::from(min_margin_bps);
    let lhs = sell
        .checked_sub(floor)
        .ok_or(GrosirError::ArithmeticOverflow)?
        .checked_mul(BPS_SCALE)
        .ok_or(GrosirError::ArithmeticOverflow)?;
    let rhs = sell
        .checked_mul(bps)
        .ok_or(GrosirError::ArithmeticOverflow)?;
    Ok(lhs >= rhs)
}

/// Computes `ceil(cost_floor * 10_000 / (10_000 - min_margin_bps))` using exact `u128` math.
pub fn min_selling_price_minor(
    cost_floor_minor: i64,
    min_margin_bps: u16,
) -> Result<i64, GrosirError> {
    if cost_floor_minor < 0 {
        return Err(GrosirError::NegativeAmount);
    }
    if min_margin_bps >= MAX_EXCLUSIVE_MIN_MARGIN_BPS {
        return Err(GrosirError::InvalidMinMarginBps);
    }
    let floor = u128::try_from(cost_floor_minor).map_err(|_| GrosirError::NegativeAmount)?;
    let denom = BPS_SCALE
        .checked_sub(u128::from(min_margin_bps))
        .ok_or(GrosirError::InvalidMinMarginBps)?;
    let numer = floor
        .checked_mul(BPS_SCALE)
        .ok_or(GrosirError::ArithmeticOverflow)?;
    let price = numer.div_ceil(denom);
    i64::try_from(price).map_err(|_| GrosirError::ArithmeticOverflow)
}

/// Rounds `amount_minor` strictly UP to the nearest multiple of `100` or `500`.
pub fn round_up_to_step(amount_minor: i64, step_minor: i64) -> Result<i64, GrosirError> {
    if amount_minor < 0 {
        return Err(GrosirError::NegativeAmount);
    }
    if !is_valid_cash_rounding_step(step_minor) {
        return Err(GrosirError::InvalidRoundingStep);
    }
    if amount_minor == 0 {
        return Ok(0);
    }
    let amt = u128::try_from(amount_minor).map_err(|_| GrosirError::NegativeAmount)?;
    let step = u128::try_from(step_minor).map_err(|_| GrosirError::InvalidRoundingStep)?;
    let rem = amt % step;
    let rounded = if rem == 0 {
        amt
    } else {
        amt.checked_add(step - rem)
            .ok_or(GrosirError::ArithmeticOverflow)?
    };
    i64::try_from(rounded).map_err(|_| GrosirError::ArithmeticOverflow)
}
