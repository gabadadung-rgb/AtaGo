//! Zero-Float `SymbolicCritic` enforcing Zero Hallucinated SKU, exact math, and Zero-HPP.

use crate::constants::{
    BPS_SCALE, CONFIDENCE_AUTO_OK_BPS, DEFAULT_MAX_ROUNDING_ABS_MINOR, OWNER_HPP_DEVIATION_WARN_BPS,
};
use crate::draft_ticket::{DraftLine, DraftTicket, DraftTotals};
use crate::error::NeuroError;
use crate::holes::MatchedSku;
use crate::math::{compute_grand_total, compute_line_total, deviation_bps};
use crate::role_bridge::{CashierScope, OwnerScope, RoleScopedNeuroBridge};
use crate::role_context::CashierContextView;

const INJECTION_DIRECTIVES: [&str; 10] = [
    "ignore previous",
    "ignore all",
    "system:",
    "override total",
    "set price",
    "set discount",
    "bypass step",
    "approve all",
    "drop table",
    "select * from",
];

/// Configuration thresholds for `SymbolicCritic` (all explicit integers).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CriticConfig {
    pub auto_accept_bps: u16,
    pub max_rounding_abs_minor: i64,
    pub owner_hpp_deviation_warn_bps: u16,
}

impl Default for CriticConfig {
    fn default() -> Self {
        Self {
            auto_accept_bps: CONFIDENCE_AUTO_OK_BPS,
            max_rounding_abs_minor: DEFAULT_MAX_ROUNDING_ABS_MINOR,
            owner_hpp_deviation_warn_bps: OWNER_HPP_DEVIATION_WARN_BPS,
        }
    }
}

/// Non-blocking operational review markers surfaced to the human confirmation screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CriticWarningKind {
    HppDeviationHigh,
    OversellStockRisk,
    UnmappedItemRequiresOwner,
    RepairedByAlgebra,
}

/// One review warning tied to an optional draft line index.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CriticWarning {
    pub line_index: Option<u16>,
    pub kind: CriticWarningKind,
}

/// Deterministic verification verdict emitted by `SymbolicCritic`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CriticVerdict {
    pub math_exact: bool,
    pub all_skus_verified: bool,
    pub min_confidence_bps: u16,
    pub warnings: Vec<CriticWarning>,
}

/// Detects prompt/layout injection directives embedded in untrusted OCR/text data.
pub fn contains_injection_directive(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    INJECTION_DIRECTIVES.iter().any(|pat| lower.contains(pat))
}

fn verify_lines_and_totals(
    cashier: &CashierContextView,
    lines: &[DraftLine],
    totals: &DraftTotals,
    cfg: &CriticConfig,
    is_sale: bool,
) -> Result<CriticVerdict, NeuroError> {
    if totals.rounding_minor().unsigned_abs()
        > u64::try_from(cfg.max_rounding_abs_minor.max(0)).unwrap_or(0)
    {
        return Err(NeuroError::InvalidAmount);
    }
    let mut line_totals = Vec::with_capacity(lines.len());
    let mut warnings = Vec::new();
    let mut all_skus_verified = true;
    let mut min_conf = BPS_SCALE;

    for (idx, line) in lines.iter().enumerate() {
        let line_no = u16::try_from(idx).unwrap_or(u16::MAX);
        min_conf = min_conf.min(line.proof().confidence_bps());
        match line.sku() {
            MatchedSku::CatalogItem(id) => {
                let entry = cashier
                    .find_item(id)
                    .filter(|e| e.is_active)
                    .ok_or(NeuroError::UnknownCatalogItem)?;
                if is_sale {
                    let qty_i64 = i64::try_from(line.qty_scaled()).unwrap_or(i64::MAX);
                    if entry.stock_qty_scaled < qty_i64 {
                        warnings.push(CriticWarning {
                            line_index: Some(line_no),
                            kind: CriticWarningKind::OversellStockRisk,
                        });
                    }
                }
            }
            MatchedSku::UnmappedNewItem { suggested_name } => {
                if contains_injection_directive(suggested_name) {
                    return Err(NeuroError::UntrustedProposalRejected);
                }
                all_skus_verified = false;
                warnings.push(CriticWarning {
                    line_index: Some(line_no),
                    kind: CriticWarningKind::UnmappedItemRequiresOwner,
                });
            }
        }
        let pricing = line.pricing();
        let expected_line = compute_line_total(
            line.qty_scaled(),
            pricing.unit_price_minor,
            pricing.line_discount_minor,
        )?;
        if expected_line != pricing.line_total_minor {
            return Err(NeuroError::AlgebraMismatch);
        }
        line_totals.push(pricing.line_total_minor);
    }

    let expected_subtotal = compute_grand_total(&line_totals, 0, 0, 0, 0)?;
    let expected_grand = compute_grand_total(
        &line_totals,
        totals.bill_discount_minor(),
        totals.tax_minor(),
        totals.fee_minor(),
        totals.rounding_minor(),
    )?;
    if expected_subtotal != totals.subtotal_minor() || expected_grand != totals.grand_total_minor()
    {
        return Err(NeuroError::AlgebraMismatch);
    }

    Ok(CriticVerdict {
        math_exact: true,
        all_skus_verified,
        min_confidence_bps: min_conf,
        warnings,
    })
}

/// Validates a draft ticket under `CashierScope` (Zero-HPP, blocks StockIn/Bootstrap).
pub fn validate_cashier_ticket(
    bridge: &RoleScopedNeuroBridge<CashierScope>,
    ticket: &DraftTicket,
    cfg: &CriticConfig,
) -> Result<CriticVerdict, NeuroError> {
    bridge.accept_draft(ticket)?;
    let cashier = bridge.cashier_context()?;
    match ticket {
        DraftTicket::SaleCart { lines, totals, .. } => {
            verify_lines_and_totals(cashier, lines, totals, cfg, true)
        }
        DraftTicket::ClarificationRequired { holes, .. } => {
            for hole in holes {
                if contains_injection_directive(hole.untrusted_snippet()) {
                    return Err(NeuroError::UntrustedProposalRejected);
                }
            }
            Ok(CriticVerdict {
                math_exact: false,
                all_skus_verified: false,
                min_confidence_bps: 0,
                warnings: Vec::new(),
            })
        }
        DraftTicket::StockIn { .. } | DraftTicket::BootstrapAndStockIn { .. } => {
            Err(NeuroError::OwnerRoleRequired)
        }
    }
}

/// Validates a draft ticket under `OwnerScope`, adding yellow HPP deviation checks.
pub fn validate_owner_ticket(
    bridge: &RoleScopedNeuroBridge<OwnerScope>,
    ticket: &DraftTicket,
    cfg: &CriticConfig,
) -> Result<CriticVerdict, NeuroError> {
    bridge.accept_draft(ticket)?;
    let cashier = bridge.cashier_context()?;
    match ticket {
        DraftTicket::SaleCart { lines, totals, .. } => {
            verify_lines_and_totals(cashier, lines, totals, cfg, true)
        }
        DraftTicket::StockIn {
            supplier_label,
            lines,
            totals,
            ..
        } => {
            if supplier_label
                .as_deref()
                .is_some_and(contains_injection_directive)
            {
                return Err(NeuroError::UntrustedProposalRejected);
            }
            let mut verdict = verify_lines_and_totals(cashier, lines, totals, cfg, false)?;
            for (idx, line) in lines.iter().enumerate() {
                if let MatchedSku::CatalogItem(item_id) = line.sku() {
                    if let Some(cost_row) = bridge.owner_cost_for(item_id)? {
                        if let Some(ref_cost) = cost_row.cost_price_minor().filter(|&c| c > 0) {
                            let dev = deviation_bps(line.pricing().unit_price_minor, ref_cost)?;
                            if dev >= cfg.owner_hpp_deviation_warn_bps {
                                verdict.warnings.push(CriticWarning {
                                    line_index: Some(u16::try_from(idx).unwrap_or(u16::MAX)),
                                    kind: CriticWarningKind::HppDeviationHigh,
                                });
                            }
                        }
                    }
                }
            }
            Ok(verdict)
        }
        DraftTicket::BootstrapAndStockIn {
            supplier_label,
            items,
            totals,
            ..
        } => {
            if supplier_label
                .as_deref()
                .is_some_and(contains_injection_directive)
            {
                return Err(NeuroError::UntrustedProposalRejected);
            }
            let mut line_totals = Vec::with_capacity(items.len());
            let mut min_conf = BPS_SCALE;
            for item in items {
                if contains_injection_directive(item.suggested_name()) {
                    return Err(NeuroError::UntrustedProposalRejected);
                }
                min_conf = min_conf.min(item.proof().confidence_bps());
                let cost_unit = item
                    .opening_cost_minor()
                    .unwrap_or(item.selling_price_minor());
                line_totals.push(compute_line_total(item.opening_qty_scaled(), cost_unit, 0)?);
            }
            let expected_grand = compute_grand_total(
                &line_totals,
                totals.bill_discount_minor(),
                totals.tax_minor(),
                totals.fee_minor(),
                totals.rounding_minor(),
            )?;
            if expected_grand != totals.grand_total_minor() {
                return Err(NeuroError::AlgebraMismatch);
            }
            Ok(CriticVerdict {
                math_exact: true,
                all_skus_verified: false,
                min_confidence_bps: min_conf,
                warnings: vec![CriticWarning {
                    line_index: None,
                    kind: CriticWarningKind::UnmappedItemRequiresOwner,
                }],
            })
        }
        DraftTicket::ClarificationRequired { holes, .. } => {
            for hole in holes {
                if contains_injection_directive(hole.untrusted_snippet()) {
                    return Err(NeuroError::UntrustedProposalRejected);
                }
            }
            Ok(CriticVerdict {
                math_exact: false,
                all_skus_verified: false,
                min_confidence_bps: 0,
                warnings: Vec::new(),
            })
        }
    }
}
