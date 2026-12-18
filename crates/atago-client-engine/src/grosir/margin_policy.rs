//! Owner-only per-SKU margin policy (`RFC 12B-5 S2`, `ADR-0175`).

use atago_core::constants::UUID_LEN;
use atago_core::ids::ItemId;

use crate::grosir::constants::{DEFAULT_MIN_MARGIN_BPS, MAX_EXCLUSIVE_MIN_MARGIN_BPS};
use crate::grosir::error::GrosirError;
use crate::industry_preset::{is_valid_cash_rounding_step, DEFAULT_CASH_ROUNDING_STEP_MINOR};

const NIL_ID: [u8; UUID_LEN] = [0u8; UUID_LEN];

/// Owner-only margin protection rule for one catalog item.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MarginPolicy {
    pub item_id: ItemId,
    pub min_margin_bps: u16,
    pub rounding_step_minor: i64,
    pub volatile_commodity: bool,
    pub allow_loss_leader: bool,
    pub updated_at_micros: i64,
}

impl MarginPolicy {
    /// Builds a validated default policy (`4%` margin, `Rp 100` step, non-volatile).
    pub fn default_for(item_id: ItemId, updated_at_micros: i64) -> Result<Self, GrosirError> {
        let policy = Self {
            item_id,
            min_margin_bps: DEFAULT_MIN_MARGIN_BPS,
            rounding_step_minor: DEFAULT_CASH_ROUNDING_STEP_MINOR,
            volatile_commodity: false,
            allow_loss_leader: false,
            updated_at_micros,
        };
        policy.validate()?;
        Ok(policy)
    }

    /// Validates all invariants before math or persistence.
    pub fn validate(&self) -> Result<(), GrosirError> {
        if *self.item_id.as_bytes() == NIL_ID {
            return Err(GrosirError::InvalidItemId);
        }
        if self.min_margin_bps >= MAX_EXCLUSIVE_MIN_MARGIN_BPS {
            return Err(GrosirError::InvalidMinMarginBps);
        }
        if !is_valid_cash_rounding_step(self.rounding_step_minor) {
            return Err(GrosirError::InvalidRoundingStep);
        }
        if self.updated_at_micros < 0 {
            return Err(GrosirError::NegativeAmount);
        }
        Ok(())
    }
}
