//! Proof-carrying draft tickets emitted by `atago-neuro-core` (draft-only, ADR-0172).
//!
//! No ticket grants write access to the ledger, vault, or signing keys.
//! Every ticket requires explicit human confirmation in `atago-client-engine`.

use std::fmt;

use zeroize::Zeroize;

use crate::constants::{
    MAX_DRAFT_LINES, MAX_SUPPLIER_LABEL_BYTES, MAX_TYPED_HOLES, MAX_UOM_CODE_BYTES,
    NEURO_MAX_AMOUNT_MINOR,
};
use crate::error::NeuroError;
use crate::holes::{
    validate_bounded_text, validate_optional_text, FieldProof, MatchedSku, TypedHole,
};

fn validate_non_negative_minor(amount: i64) -> Result<(), NeuroError> {
    if amount < 0 {
        return Err(NeuroError::InvalidAmount);
    }
    Ok(())
}

/// Integer pricing fields for one draft line (zero floats).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinePricing {
    pub unit_price_minor: i64,
    pub line_discount_minor: i64,
    pub line_total_minor: i64,
}

impl LinePricing {
    /// Ensures line amounts are non-negative minor rupiah values.
    pub fn validate(&self) -> Result<(), NeuroError> {
        validate_non_negative_minor(self.unit_price_minor)?;
        validate_non_negative_minor(self.line_discount_minor)?;
        validate_non_negative_minor(self.line_total_minor)?;
        Ok(())
    }
}

/// One proposed line item carrying provenance proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DraftLine {
    sku: MatchedSku,
    qty_scaled: u64,
    uom_code: String,
    pricing: LinePricing,
    needs_attention: bool,
    proof: FieldProof,
}

impl DraftLine {
    /// Constructs a validated draft line (`qty_scaled` in `1..=NEURO_MAX_AMOUNT_MINOR`).
    pub fn new(
        sku: MatchedSku,
        qty_scaled: u64,
        uom_code: String,
        pricing: LinePricing,
        needs_attention: bool,
        proof: FieldProof,
    ) -> Result<Self, NeuroError> {
        sku.validate()?;
        if qty_scaled == 0 || qty_scaled > NEURO_MAX_AMOUNT_MINOR {
            return Err(NeuroError::InvalidQuantity);
        }
        validate_bounded_text(&uom_code, MAX_UOM_CODE_BYTES)?;
        pricing.validate()?;
        Ok(Self {
            sku,
            qty_scaled,
            uom_code,
            pricing,
            needs_attention,
            proof,
        })
    }

    pub const fn sku(&self) -> &MatchedSku {
        &self.sku
    }

    pub const fn qty_scaled(&self) -> u64 {
        self.qty_scaled
    }

    pub fn uom_code(&self) -> &str {
        &self.uom_code
    }

    pub const fn pricing(&self) -> LinePricing {
        self.pricing
    }

    pub const fn needs_attention(&self) -> bool {
        self.needs_attention
    }

    pub const fn proof(&self) -> &FieldProof {
        &self.proof
    }
}

/// Document-level integer totals including `tax_minor` for VAT/PPN invoices (ADR-0172).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DraftTotals {
    subtotal_minor: i64,
    bill_discount_minor: i64,
    tax_minor: i64,
    fee_minor: i64,
    rounding_minor: i64,
    grand_total_minor: i64,
}

impl DraftTotals {
    /// Constructs validated non-negative totals with signed bounded `rounding_minor`.
    pub fn new(
        subtotal_minor: i64,
        bill_discount_minor: i64,
        tax_minor: i64,
        fee_minor: i64,
        rounding_minor: i64,
        grand_total_minor: i64,
    ) -> Result<Self, NeuroError> {
        validate_non_negative_minor(subtotal_minor)?;
        validate_non_negative_minor(bill_discount_minor)?;
        validate_non_negative_minor(tax_minor)?;
        validate_non_negative_minor(fee_minor)?;
        if rounding_minor == i64::MIN {
            return Err(NeuroError::InvalidAmount);
        }
        validate_non_negative_minor(grand_total_minor)?;
        Ok(Self {
            subtotal_minor,
            bill_discount_minor,
            tax_minor,
            fee_minor,
            rounding_minor,
            grand_total_minor,
        })
    }

    pub const fn subtotal_minor(&self) -> i64 {
        self.subtotal_minor
    }

    pub const fn bill_discount_minor(&self) -> i64 {
        self.bill_discount_minor
    }

    pub const fn tax_minor(&self) -> i64 {
        self.tax_minor
    }

    pub const fn fee_minor(&self) -> i64 {
        self.fee_minor
    }

    pub const fn rounding_minor(&self) -> i64 {
        self.rounding_minor
    }

    pub const fn grand_total_minor(&self) -> i64 {
        self.grand_total_minor
    }
}

/// Owner-only item bootstrap draft carrying redacted, zeroized opening cost (`12B-5`).
#[derive(Clone, PartialEq, Eq)]
pub struct BootstrapItemDraft {
    suggested_name: String,
    uom_code: String,
    selling_price_minor: i64,
    opening_qty_scaled: u64,
    opening_cost_minor: Option<i64>,
    proof: FieldProof,
}

impl BootstrapItemDraft {
    /// Constructs a validated bootstrap draft item for owner confirmation.
    pub fn new(
        suggested_name: String,
        uom_code: String,
        selling_price_minor: i64,
        opening_qty_scaled: u64,
        opening_cost_minor: Option<i64>,
        proof: FieldProof,
    ) -> Result<Self, NeuroError> {
        validate_bounded_text(&suggested_name, crate::constants::MAX_SUGGESTED_NAME_BYTES)?;
        validate_bounded_text(&uom_code, MAX_UOM_CODE_BYTES)?;
        validate_non_negative_minor(selling_price_minor)?;
        if opening_qty_scaled == 0 || opening_qty_scaled > NEURO_MAX_AMOUNT_MINOR {
            return Err(NeuroError::InvalidQuantity);
        }
        if let Some(cost) = opening_cost_minor {
            validate_non_negative_minor(cost)?;
        }
        Ok(Self {
            suggested_name,
            uom_code,
            selling_price_minor,
            opening_qty_scaled,
            opening_cost_minor,
            proof,
        })
    }

    pub fn suggested_name(&self) -> &str {
        &self.suggested_name
    }

    pub fn uom_code(&self) -> &str {
        &self.uom_code
    }

    pub const fn selling_price_minor(&self) -> i64 {
        self.selling_price_minor
    }

    pub const fn opening_qty_scaled(&self) -> u64 {
        self.opening_qty_scaled
    }

    pub const fn opening_cost_minor(&self) -> Option<i64> {
        self.opening_cost_minor
    }

    pub const fn proof(&self) -> &FieldProof {
        &self.proof
    }
}

impl fmt::Debug for BootstrapItemDraft {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BootstrapItemDraft")
            .field("suggested_name", &self.suggested_name)
            .field("uom_code", &self.uom_code)
            .field("selling_price_minor", &self.selling_price_minor)
            .field("opening_qty_scaled", &self.opening_qty_scaled)
            .finish_non_exhaustive()
    }
}

impl Zeroize for BootstrapItemDraft {
    fn zeroize(&mut self) {
        self.opening_cost_minor.zeroize();
    }
}

impl Drop for BootstrapItemDraft {
    fn drop(&mut self) {
        self.zeroize();
    }
}

fn validate_lines_bound(lines: &[DraftLine], anchor: &FieldProof) -> Result<(), NeuroError> {
    if lines.is_empty() {
        return Err(NeuroError::InvalidDraftTicket);
    }
    if lines.len() > MAX_DRAFT_LINES {
        return Err(NeuroError::CardinalityExceeded);
    }
    for line in lines {
        line.proof().ensure_bound_to(anchor)?;
    }
    Ok(())
}

fn validate_bootstrap_bound(
    items: &[BootstrapItemDraft],
    anchor: &FieldProof,
) -> Result<(), NeuroError> {
    if items.is_empty() {
        return Err(NeuroError::InvalidDraftTicket);
    }
    if items.len() > MAX_DRAFT_LINES {
        return Err(NeuroError::CardinalityExceeded);
    }
    for item in items {
        item.proof().ensure_bound_to(anchor)?;
    }
    Ok(())
}

/// Draft-only output of `atago-neuro-core` awaiting explicit human confirmation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DraftTicket {
    SaleCart {
        lines: Vec<DraftLine>,
        totals: DraftTotals,
        ticket_proof: FieldProof,
    },
    StockIn {
        supplier_label: Option<String>,
        lines: Vec<DraftLine>,
        totals: DraftTotals,
        ticket_proof: FieldProof,
    },
    BootstrapAndStockIn {
        supplier_label: Option<String>,
        items: Vec<BootstrapItemDraft>,
        totals: DraftTotals,
        ticket_proof: FieldProof,
    },
    ClarificationRequired {
        holes: Vec<TypedHole>,
        ticket_proof: FieldProof,
    },
}

impl DraftTicket {
    /// Returns the anchor provenance proof for this ticket.
    pub const fn ticket_proof(&self) -> &FieldProof {
        match self {
            Self::SaleCart { ticket_proof, .. }
            | Self::StockIn { ticket_proof, .. }
            | Self::BootstrapAndStockIn { ticket_proof, .. }
            | Self::ClarificationRequired { ticket_proof, .. } => ticket_proof,
        }
    }

    /// Returns `true` for owner-only tickets carrying supplier cost/stock-in intent.
    pub const fn requires_owner_role(&self) -> bool {
        matches!(
            self,
            Self::StockIn { .. } | Self::BootstrapAndStockIn { .. }
        )
    }

    /// Validates cardinality, supplier label bounds, and epoch/snapshot binding across all rows.
    pub fn validate(&self) -> Result<(), NeuroError> {
        match self {
            Self::SaleCart {
                lines,
                ticket_proof,
                ..
            } => validate_lines_bound(lines, ticket_proof),
            Self::StockIn {
                supplier_label,
                lines,
                ticket_proof,
                ..
            } => {
                validate_optional_text(supplier_label.as_deref(), MAX_SUPPLIER_LABEL_BYTES)?;
                validate_lines_bound(lines, ticket_proof)
            }
            Self::BootstrapAndStockIn {
                supplier_label,
                items,
                ticket_proof,
                ..
            } => {
                validate_optional_text(supplier_label.as_deref(), MAX_SUPPLIER_LABEL_BYTES)?;
                validate_bootstrap_bound(items, ticket_proof)
            }
            Self::ClarificationRequired {
                holes,
                ticket_proof,
            } => {
                if holes.is_empty() {
                    return Err(NeuroError::InvalidDraftTicket);
                }
                if holes.len() > MAX_TYPED_HOLES {
                    return Err(NeuroError::CardinalityExceeded);
                }
                for hole in holes {
                    hole.proof().ensure_bound_to(ticket_proof)?;
                }
                Ok(())
            }
        }
    }
}
