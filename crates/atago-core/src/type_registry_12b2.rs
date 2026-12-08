//! Aggregated type registration for Fase 12B-2 shift, treasury, equity, and daily close types.

use crate::cash_payout::register_cash_payout_type;
use crate::daily_close::register_daily_close_type;
use crate::equity_movement::register_equity_movement_type;
use crate::error::DomainError;
use crate::shift_close::register_shift_close_type;
use crate::shift_open::register_shift_open_type;
use crate::treasury_expense::register_treasury_expense_type;
use crate::treasury_transfer::register_treasury_transfer_type;
use crate::type_registry::TypeRegistry;

/// Registers all 7 event types of Fase 12B-2.
pub fn register_12b2_types(registry: &mut TypeRegistry) -> Result<(), DomainError> {
    register_shift_open_type(registry)?;
    register_shift_close_type(registry)?;
    register_cash_payout_type(registry)?;
    register_treasury_expense_type(registry)?;
    register_treasury_transfer_type(registry)?;
    register_equity_movement_type(registry)?;
    register_daily_close_type(registry)
}
