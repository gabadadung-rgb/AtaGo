//! Deterministic AR settlement allocation planner (`SPEC-12B3-010`,
//! RFC 12B-0 v5 §5.2, ADR-0166 D1, D2, D3, D5).
//!
//! Pure integer arithmetic (`u64`/`u128`), no I/O, no SQL.

use std::collections::{BTreeMap, BTreeSet};

use crate::ar_credit_common::{validate_u63, MAX_SETTLEMENT_INVOICES};
use crate::constants::{MAX_AMOUNT_MINOR, UUID_LEN};
use crate::error::DomainError;
use crate::shift_cash_common::{validate_non_nil_id, validate_positive_minor};

pub const INVOICE_STATUS_OPEN: &str = "OPEN";
pub const INVOICE_STATUS_PARTIAL: &str = "PARTIAL";
pub const INVOICE_STATUS_PAID: &str = "PAID";

/// Status of an open AR invoice after applying an allocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArInvoiceStatus {
    Open,
    Partial,
    Paid,
}

impl ArInvoiceStatus {
    pub const fn as_code(self) -> &'static str {
        match self {
            Self::Open => INVOICE_STATUS_OPEN,
            Self::Partial => INVOICE_STATUS_PARTIAL,
            Self::Paid => INVOICE_STATUS_PAID,
        }
    }
}

/// Snapshot of one open customer AR invoice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenArInvoice {
    pub sale_event_id: [u8; UUID_LEN],
    pub occurred_at_us: i64,
    pub remaining_minor: u64,
}

/// One explicit invoice allocation requested in `SPECIFIC_INVOICES` mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpecificInvoiceAllocation {
    pub sale_event_id: [u8; UUID_LEN],
    pub allocated_minor: u64,
}

/// One deterministic allocation output row to be appended to the projection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvoiceAllocation {
    pub sale_event_id: [u8; UUID_LEN],
    pub allocated_minor: u64,
    pub remaining_after_minor: u64,
    pub invoice_status: ArInvoiceStatus,
}

/// Deterministic allocation plan returned for both FIFO and SPECIFIC modes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettlementAllocationPlan {
    pub allocations: Vec<InvoiceAllocation>,
    pub applied_minor: u64,
    pub unapplied_minor: u64,
    pub needs_review: bool,
}

fn invalid() -> DomainError {
    DomainError::InvalidPosPayload
}

fn status_after(remaining_after_minor: u64) -> ArInvoiceStatus {
    if remaining_after_minor == 0 {
        ArInvoiceStatus::Paid
    } else {
        ArInvoiceStatus::Partial
    }
}

fn validate_open_invoices(open_invoices: &[OpenArInvoice]) -> Result<(), DomainError> {
    let mut seen = BTreeSet::new();
    for inv in open_invoices {
        validate_non_nil_id(&inv.sale_event_id)?;
        if inv.occurred_at_us < 0 {
            return Err(invalid());
        }
        validate_u63(inv.remaining_minor)?;
        if !seen.insert(inv.sale_event_id) {
            return Err(invalid());
        }
    }
    Ok(())
}

fn validate_specific_requests(requested: &[SpecificInvoiceAllocation]) -> Result<(), DomainError> {
    if requested.is_empty() || requested.len() > MAX_SETTLEMENT_INVOICES {
        return Err(invalid());
    }
    let mut seen = BTreeSet::new();
    let mut total: u128 = 0;
    for req in requested {
        validate_non_nil_id(&req.sale_event_id)?;
        validate_positive_minor(req.allocated_minor)?;
        if !seen.insert(req.sale_event_id) {
            return Err(invalid());
        }
        total = total
            .checked_add(u128::from(req.allocated_minor))
            .ok_or_else(invalid)?;
    }
    if total > u128::from(MAX_AMOUNT_MINOR) {
        return Err(invalid());
    }
    Ok(())
}

/// Plans deterministic FIFO allocation ordered by `(occurred_at_us ASC, sale_event_id ASC)`.
///
/// Any remainder above currently open invoices is recorded as `unapplied_minor` with
/// `needs_review = true` (ADR-0166 D1, D2, D3).
pub fn plan_fifo_allocation(
    open_invoices: &[OpenArInvoice],
    target_ar_minor: u64,
) -> Result<SettlementAllocationPlan, DomainError> {
    validate_positive_minor(target_ar_minor)?;
    validate_open_invoices(open_invoices)?;

    let mut eligible: Vec<OpenArInvoice> = open_invoices
        .iter()
        .copied()
        .filter(|inv| inv.remaining_minor > 0)
        .collect();
    eligible.sort_by_key(|inv| (inv.occurred_at_us, inv.sale_event_id));

    let mut allocations = Vec::new();
    let mut applied_minor: u64 = 0;
    let mut remaining_to_apply = target_ar_minor;

    for inv in eligible {
        if remaining_to_apply == 0 {
            break;
        }
        let allocated = remaining_to_apply.min(inv.remaining_minor);
        let remaining_after = inv
            .remaining_minor
            .checked_sub(allocated)
            .ok_or_else(invalid)?;
        allocations.push(InvoiceAllocation {
            sale_event_id: inv.sale_event_id,
            allocated_minor: allocated,
            remaining_after_minor: remaining_after,
            invoice_status: status_after(remaining_after),
        });
        applied_minor = applied_minor.checked_add(allocated).ok_or_else(invalid)?;
        remaining_to_apply = remaining_to_apply
            .checked_sub(allocated)
            .ok_or_else(invalid)?;
    }

    Ok(SettlementAllocationPlan {
        allocations,
        applied_minor,
        unapplied_minor: remaining_to_apply,
        needs_review: remaining_to_apply > 0,
    })
}

/// Plans deterministic `SPECIFIC_INVOICES` allocation (ADR-0166 D2, D5).
///
/// Missing invoices or amounts exceeding an invoice's open balance never halt projection:
/// excess is recorded in `unapplied_minor` and flags `needs_review = true`.
pub fn plan_specific_allocation(
    open_invoices: &[OpenArInvoice],
    requested: &[SpecificInvoiceAllocation],
) -> Result<SettlementAllocationPlan, DomainError> {
    validate_open_invoices(open_invoices)?;
    validate_specific_requests(requested)?;

    let open_map: BTreeMap<[u8; UUID_LEN], OpenArInvoice> = open_invoices
        .iter()
        .copied()
        .map(|inv| (inv.sale_event_id, inv))
        .collect();

    let mut allocations = Vec::new();
    let mut applied_minor: u64 = 0;
    let mut unapplied_minor: u64 = 0;

    for req in requested {
        let available = open_map
            .get(&req.sale_event_id)
            .map_or(0, |inv| inv.remaining_minor);
        let allocated = req.allocated_minor.min(available);
        let excess = req
            .allocated_minor
            .checked_sub(allocated)
            .ok_or_else(invalid)?;
        unapplied_minor = unapplied_minor.checked_add(excess).ok_or_else(invalid)?;
        if allocated > 0 {
            let remaining_after = available.checked_sub(allocated).ok_or_else(invalid)?;
            allocations.push(InvoiceAllocation {
                sale_event_id: req.sale_event_id,
                allocated_minor: allocated,
                remaining_after_minor: remaining_after,
                invoice_status: status_after(remaining_after),
            });
            applied_minor = applied_minor.checked_add(allocated).ok_or_else(invalid)?;
        }
    }

    Ok(SettlementAllocationPlan {
        allocations,
        applied_minor,
        unapplied_minor,
        needs_review: unapplied_minor > 0,
    })
}
