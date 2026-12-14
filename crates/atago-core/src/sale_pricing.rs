//! Pure pricing, discount, tax, and rounding kernel for Fase 12B-3.
//!
//! Covers `sale` and `sale_authorized` (RFC 12B-0 v5 chapters 4, 5.1, 8, 10.1, 10.7):
//! deterministic price precedence, line and bill discounts, service charge, tax modes,
//! cashier rounding, and split payment validation. Integer-only arithmetic with `u128`
//! and `i128` intermediates; no floats, no CBOR, no SQL, and no cost or margin output
//! (SAD section 8.2). The kernel never changes `admit()` or checks `#1`..`#15`.

use crate::constants::{MAX_AMOUNT_MINOR, MAX_CBOR_COLLECTION_ELEMENTS, MAX_RATE_BPS};
use crate::error::DomainError;
use crate::ids::{CustomerId, ItemId, LocationId, PromoId};

/// Fixed quantity scale factor mapping `qty_scaled` to SQL `NUMERIC(18,4)`.
pub const PRICING_QTY_SCALE: u64 = 10_000;

/// Maximum number of priced lines in one bill (CBOR collection cap, `ADR-0118`).
pub const MAX_PRICING_LINES: usize = MAX_CBOR_COLLECTION_ELEMENTS;

/// Maximum number of split payment legs accepted by the kernel.
pub const MAX_PAYMENT_LEGS: usize = 8;

/// Tax treatment of a bill (`12B-0 v5` chapter 10.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaxMode {
    /// No tax is charged; `tax_bps` must be zero.
    None,
    /// Tax is added on top of the taxable base.
    Exclusive,
    /// Tax is already contained in the taxable base (menu price includes tax).
    Inclusive,
}

/// Direction of the cashier rounding adjustment (`12B-0 v5` chapter 10.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoundingDirection {
    /// No rounding adjustment; `rounding_minor` must be zero.
    None,
    /// The bill is rounded up for the customer.
    Gain,
    /// The bill is rounded down for the customer.
    Loss,
}

/// Which deterministic rule produced the effective unit price (`12B-0 v5` chapter 4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PriceSource {
    /// `CustomerContractPrice` for `(customer_id, item_id, uom_code)`.
    CustomerContract,
    /// The highest reached wholesale quantity ladder for the customer tier.
    WholesaleTier,
    /// A time-bounded promo that wins against the base catalog price.
    Promo,
    /// The base catalog UoM price.
    BaseCatalog,
    /// A cashier-entered open price allowed by the catalog.
    OpenPrice,
}

/// Declared promo discount (`12B-0 v5` chapter 10.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PromoDiscount {
    /// Percentage discount in basis points (maximum `MAX_RATE_BPS`).
    PercentBps(u64),
    /// Fixed discount amount in minor currency units.
    FixedMinor(u64),
}

/// Customer contract price for one `(customer, item, uom)` triple.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContractPrice<'a> {
    pub customer_id: CustomerId,
    pub item_id: ItemId,
    pub uom_code: &'a str,
    pub unit_price_minor: u64,
}

/// One wholesale quantity ladder step for a customer tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TierPrice<'a> {
    pub customer_tier_code: &'a str,
    pub min_qty_scaled: u64,
    pub unit_price_minor: u64,
}

/// One promo target (`item_id`, `uom_code`, minimum quantity).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PromoTarget<'a> {
    pub item_id: ItemId,
    pub uom_code: &'a str,
    pub min_qty_scaled: u64,
}

/// Time-bounded promo rule as stored by `promo_upsert`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PromoRule<'a> {
    pub promo_id: PromoId,
    pub location_id: Option<LocationId>,
    pub start_at_utc_ms: u64,
    pub end_at_utc_ms: u64,
    pub discount: PromoDiscount,
    pub stackable: bool,
    pub is_active: bool,
    pub targets: &'a [PromoTarget<'a>],
}

/// Catalog data needed to price one line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CatalogLine<'a> {
    pub item_id: ItemId,
    pub uom_code: &'a str,
    pub base_unit_price_minor: u64,
    pub allow_open_price: bool,
    pub min_unit_price_minor: u64,
    pub tiers: &'a [TierPrice<'a>],
}

/// Complete input of one price resolution step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PriceQuery<'a> {
    pub customer_id: Option<CustomerId>,
    pub customer_tier_code: &'a str,
    pub location_id: LocationId,
    pub occurred_at_utc_ms: u64,
    pub qty_scaled: u64,
    pub open_price_minor: Option<u64>,
    pub contract_prices: &'a [ContractPrice<'a>],
    pub catalog: &'a CatalogLine<'a>,
    pub promos: &'a [PromoRule<'a>],
}

/// Effective unit price and subtotal of one line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinePrice {
    pub unit_price_minor: u64,
    pub source: PriceSource,
    pub line_subtotal_minor: u64,
    pub promo_id: Option<PromoId>,
    pub below_open_price_floor: bool,
}

/// Input of the bill-level totals computation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BillInput<'a> {
    pub line_nets: &'a [u64],
    pub manual_discount_minor: u64,
    pub service_charge_bps: u64,
    pub tax_mode: TaxMode,
    pub tax_bps: u64,
    pub rounding_direction: RoundingDirection,
    pub rounding_minor: u64,
}

/// Balanced bill totals (`12B-0 v5` chapter 4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BillTotals {
    pub gross_items_minor: u64,
    pub manual_discount_minor: u64,
    pub service_charge_minor: u64,
    pub tax_minor: u64,
    pub rounding_direction: RoundingDirection,
    pub rounding_minor: u64,
    pub net_payable_minor: u64,
}

/// Supported payment methods for one bill (`12B-0 v5` chapter 10.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaymentLegKind {
    Cash,
    BankQris,
    BankTransfer,
    ArCredit,
    CustomerAdvance,
    /// Digital payment settled through a gateway (QRIS dynamic, virtual account); ADR-0170 D2.
    DigitalClearing,
    /// EDC debit card payment; ADR-0170 D2.
    EdcDebit,
    /// EDC credit card payment; ADR-0170 D2.
    EdcCredit,
}

/// One split payment leg.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PaymentLeg {
    pub kind: PaymentLegKind,
    pub amount_minor: u64,
}

struct ResolvedPrice {
    unit_price_minor: u64,
    source: PriceSource,
    promo_id: Option<PromoId>,
    below_open_price_floor: bool,
}

/// Resolves the effective unit price and subtotal of one line.
pub fn resolve_line_price(query: &PriceQuery<'_>) -> Result<LinePrice, DomainError> {
    validate_quantity(query.qty_scaled)?;
    validate_amount(query.catalog.base_unit_price_minor)?;
    validate_amount(query.catalog.min_unit_price_minor)?;
    let resolved = match query.open_price_minor {
        Some(open_price) => resolve_open_price(query, open_price)?,
        None => resolve_listed_price(query)?,
    };
    let line_subtotal_minor = scale_amount(query.qty_scaled, resolved.unit_price_minor)?;
    Ok(LinePrice {
        unit_price_minor: resolved.unit_price_minor,
        source: resolved.source,
        line_subtotal_minor,
        promo_id: resolved.promo_id,
        below_open_price_floor: resolved.below_open_price_floor,
    })
}

/// Applies a line discount and returns `line_net_minor`.
pub fn apply_line_discount(
    line_subtotal_minor: u64,
    line_discount_minor: u64,
) -> Result<u64, DomainError> {
    validate_amount(line_subtotal_minor)?;
    if line_discount_minor > line_subtotal_minor {
        return Err(DomainError::InvalidPosPayload);
    }
    Ok(line_subtotal_minor - line_discount_minor)
}

/// Computes balanced bill totals (`12B-0 v5` chapter 4.2).
pub fn compute_bill_totals(input: &BillInput<'_>) -> Result<BillTotals, DomainError> {
    let gross_items_minor = sum_line_nets(input.line_nets)?;
    validate_amount(input.manual_discount_minor)?;
    if input.manual_discount_minor > gross_items_minor {
        return Err(DomainError::InvalidPosPayload);
    }
    let after_discount = gross_items_minor - input.manual_discount_minor;
    let service_charge_minor = percent_of(after_discount, input.service_charge_bps)?;
    let tax_base = after_discount
        .checked_add(service_charge_minor)
        .ok_or(DomainError::InvalidPosPayload)?;
    validate_amount(tax_base)?;
    let tax_minor = compute_tax(tax_base, input.tax_mode, input.tax_bps)?;
    validate_rounding(input.rounding_direction, input.rounding_minor)?;
    let net_payable_minor = net_payable(
        after_discount,
        service_charge_minor,
        tax_added_on_top(input.tax_mode, tax_minor),
        input.rounding_direction,
        input.rounding_minor,
    )?;
    if net_payable_minor == 0 {
        return Err(DomainError::InvalidPosPayload);
    }
    Ok(BillTotals {
        gross_items_minor,
        manual_discount_minor: input.manual_discount_minor,
        service_charge_minor,
        tax_minor,
        rounding_direction: input.rounding_direction,
        rounding_minor: input.rounding_minor,
        net_payable_minor,
    })
}

/// Validates that split payment legs cover the bill exactly.
pub fn validate_payment_legs(
    legs: &[PaymentLeg],
    net_payable_minor: u64,
    has_customer: bool,
) -> Result<(), DomainError> {
    if legs.is_empty() || legs.len() > MAX_PAYMENT_LEGS {
        return Err(DomainError::InvalidPosPayload);
    }
    if net_payable_minor == 0 || net_payable_minor > MAX_AMOUNT_MINOR {
        return Err(DomainError::InvalidPosPayload);
    }
    let mut total_minor: u64 = 0;
    let mut credit_legs: usize = 0;
    for leg in legs {
        if leg.amount_minor == 0 {
            return Err(DomainError::InvalidPosPayload);
        }
        total_minor = total_minor
            .checked_add(leg.amount_minor)
            .ok_or(DomainError::InvalidPosPayload)?;
        if leg.kind == PaymentLegKind::ArCredit {
            credit_legs += 1;
        }
        if matches!(
            leg.kind,
            PaymentLegKind::ArCredit | PaymentLegKind::CustomerAdvance
        ) && !has_customer
        {
            return Err(DomainError::InvalidPosPayload);
        }
    }
    if credit_legs > 1 || total_minor != net_payable_minor {
        return Err(DomainError::InvalidPosPayload);
    }
    Ok(())
}

/// Validates the cash-only rounding policy (`SPEC-12B3-011`).
pub fn validate_rounding_policy(
    direction: RoundingDirection,
    rounding_minor: u64,
    legs: &[PaymentLeg],
) -> Result<(), DomainError> {
    validate_rounding(direction, rounding_minor)?;
    if rounding_minor == 0 {
        return Ok(());
    }
    let cash_total = cash_total_minor(legs)?;
    let has_credit = legs.iter().any(|leg| leg.kind == PaymentLegKind::ArCredit);
    if cash_total == 0 || has_credit {
        return Err(DomainError::InvalidPosPayload);
    }
    // ADR-0170 D3: a rounding gain can never exceed the cash actually handed over.
    if direction == RoundingDirection::Gain && u128::from(rounding_minor) > cash_total {
        return Err(DomainError::InvalidPosPayload);
    }
    Ok(())
}

fn cash_total_minor(legs: &[PaymentLeg]) -> Result<u128, DomainError> {
    legs.iter()
        .filter(|leg| leg.kind == PaymentLegKind::Cash)
        .try_fold(0_u128, |total, leg| {
            total
                .checked_add(u128::from(leg.amount_minor))
                .ok_or(DomainError::InvalidPosPayload)
        })
}

fn resolve_open_price(
    query: &PriceQuery<'_>,
    open_price: u64,
) -> Result<ResolvedPrice, DomainError> {
    if !query.catalog.allow_open_price {
        return Err(DomainError::InvalidPosPayload);
    }
    validate_amount(open_price)?;
    Ok(ResolvedPrice {
        unit_price_minor: open_price,
        source: PriceSource::OpenPrice,
        promo_id: None,
        below_open_price_floor: open_price < query.catalog.min_unit_price_minor,
    })
}

fn resolve_listed_price(query: &PriceQuery<'_>) -> Result<ResolvedPrice, DomainError> {
    if let Some(unit_price_minor) = contract_unit_price(
        query.contract_prices,
        query.customer_id,
        query.catalog.item_id,
        query.catalog.uom_code,
    )? {
        return Ok(ResolvedPrice {
            unit_price_minor,
            source: PriceSource::CustomerContract,
            promo_id: None,
            below_open_price_floor: false,
        });
    }
    if let Some(unit_price_minor) = tier_unit_price(
        query.catalog.tiers,
        query.customer_tier_code,
        query.qty_scaled,
    )? {
        return Ok(ResolvedPrice {
            unit_price_minor,
            source: PriceSource::WholesaleTier,
            promo_id: None,
            below_open_price_floor: false,
        });
    }
    let base_price = query.catalog.base_unit_price_minor;
    if let Some((promo_id, unit_price_minor)) = best_promo_price(query, base_price)? {
        return Ok(ResolvedPrice {
            unit_price_minor,
            source: PriceSource::Promo,
            promo_id: Some(promo_id),
            below_open_price_floor: false,
        });
    }
    Ok(ResolvedPrice {
        unit_price_minor: base_price,
        source: PriceSource::BaseCatalog,
        promo_id: None,
        below_open_price_floor: false,
    })
}

fn contract_unit_price(
    prices: &[ContractPrice<'_>],
    customer_id: Option<CustomerId>,
    item_id: ItemId,
    uom_code: &str,
) -> Result<Option<u64>, DomainError> {
    let Some(customer_id) = customer_id else {
        return Ok(None);
    };
    let mut chosen: Option<u64> = None;
    for price in prices {
        if price.customer_id != customer_id
            || price.item_id != item_id
            || price.uom_code != uom_code
        {
            continue;
        }
        validate_amount(price.unit_price_minor)?;
        chosen = Some(match chosen {
            Some(current) => current.min(price.unit_price_minor),
            None => price.unit_price_minor,
        });
    }
    Ok(chosen)
}

fn tier_unit_price(
    tiers: &[TierPrice<'_>],
    tier_code: &str,
    qty_scaled: u64,
) -> Result<Option<u64>, DomainError> {
    let mut best: Option<(u64, u64)> = None;
    for tier in tiers {
        if tier.customer_tier_code != tier_code
            || tier.min_qty_scaled == 0
            || tier.min_qty_scaled > qty_scaled
        {
            continue;
        }
        validate_amount(tier.unit_price_minor)?;
        let replace = match best {
            None => true,
            Some((best_qty, best_price)) => {
                tier.min_qty_scaled > best_qty
                    || (tier.min_qty_scaled == best_qty && tier.unit_price_minor < best_price)
            }
        };
        if replace {
            best = Some((tier.min_qty_scaled, tier.unit_price_minor));
        }
    }
    Ok(best.map(|(_, unit_price_minor)| unit_price_minor))
}

fn best_promo_price(
    query: &PriceQuery<'_>,
    base_price: u64,
) -> Result<Option<(PromoId, u64)>, DomainError> {
    // E-113: stackable promos are never compounded; the lowest price wins.
    let mut best: Option<(PromoId, u64)> = None;
    for promo in query.promos {
        if !promo_matches(promo, query) {
            continue;
        }
        let price = promo_unit_price(base_price, promo.discount)?;
        let replace = match best {
            None => true,
            Some((best_id, best_price)) => {
                price < best_price || (price == best_price && promo.promo_id < best_id)
            }
        };
        if replace {
            best = Some((promo.promo_id, price));
        }
    }
    Ok(best)
}

fn promo_matches(promo: &PromoRule<'_>, query: &PriceQuery<'_>) -> bool {
    if !promo.is_active {
        return false;
    }
    if let Some(location_id) = promo.location_id {
        if location_id != query.location_id {
            return false;
        }
    }
    // E-114: both promo window boundaries are inclusive.
    if query.occurred_at_utc_ms < promo.start_at_utc_ms
        || query.occurred_at_utc_ms > promo.end_at_utc_ms
    {
        return false;
    }
    promo_target_hit(
        promo.targets,
        query.catalog.item_id,
        query.catalog.uom_code,
        query.qty_scaled,
    )
}

fn promo_target_hit(
    targets: &[PromoTarget<'_>],
    item_id: ItemId,
    uom_code: &str,
    qty_scaled: u64,
) -> bool {
    targets.iter().any(|target| {
        target.item_id == item_id
            && target.uom_code == uom_code
            && target.min_qty_scaled <= qty_scaled
    })
}

fn promo_unit_price(base_price: u64, discount: PromoDiscount) -> Result<u64, DomainError> {
    match discount {
        PromoDiscount::PercentBps(bps) => {
            let cut = percent_of(base_price, bps)?;
            Ok(base_price.saturating_sub(cut))
        }
        // E-120: FIXED_MINOR applies per unit and is clamped at zero.
        PromoDiscount::FixedMinor(value) => {
            validate_amount(value)?;
            Ok(base_price.saturating_sub(value))
        }
    }
}

fn compute_tax(base_minor: u64, mode: TaxMode, bps: u64) -> Result<u64, DomainError> {
    if bps > MAX_RATE_BPS {
        return Err(DomainError::InvalidPosPayload);
    }
    match mode {
        TaxMode::None if bps != 0 => Err(DomainError::InvalidPosPayload),
        TaxMode::None => Ok(0),
        TaxMode::Exclusive => percent_of(base_minor, bps),
        TaxMode::Inclusive => inclusive_tax_minor(base_minor, bps),
    }
}

fn inclusive_tax_minor(gross_minor: u64, bps: u64) -> Result<u64, DomainError> {
    if bps == 0 {
        return Ok(0);
    }
    if bps > MAX_RATE_BPS {
        return Err(DomainError::InvalidPosPayload);
    }
    let denominator = u128::from(MAX_RATE_BPS)
        .checked_add(u128::from(bps))
        .ok_or(DomainError::InvalidPosPayload)?;
    let product = u128::from(gross_minor)
        .checked_mul(u128::from(bps))
        .ok_or(DomainError::InvalidPosPayload)?;
    let tax_minor = to_minor(divide_half_up(product, denominator)?)?;
    if tax_minor > gross_minor {
        return Err(DomainError::InvalidPosPayload);
    }
    Ok(tax_minor)
}

/// Only exclusive tax raises the bill; inclusive tax is already inside the price (E-121).
fn tax_added_on_top(mode: TaxMode, tax_minor: u64) -> u64 {
    match mode {
        TaxMode::Exclusive => tax_minor,
        TaxMode::None | TaxMode::Inclusive => 0,
    }
}

fn net_payable(
    after_discount: u64,
    service_charge_minor: u64,
    added_tax_minor: u64,
    direction: RoundingDirection,
    rounding_minor: u64,
) -> Result<u64, DomainError> {
    let mut net = i128::from(after_discount)
        .checked_add(i128::from(service_charge_minor))
        .ok_or(DomainError::InvalidPosPayload)?
        .checked_add(i128::from(added_tax_minor))
        .ok_or(DomainError::InvalidPosPayload)?;
    net = match direction {
        RoundingDirection::None => net,
        RoundingDirection::Gain => net
            .checked_add(i128::from(rounding_minor))
            .ok_or(DomainError::InvalidPosPayload)?,
        RoundingDirection::Loss => net
            .checked_sub(i128::from(rounding_minor))
            .ok_or(DomainError::InvalidPosPayload)?,
    };
    if net <= 0 {
        return Err(DomainError::InvalidPosPayload);
    }
    let magnitude = u128::try_from(net).map_err(|_| DomainError::InvalidPosPayload)?;
    to_minor(magnitude)
}

fn sum_line_nets(line_nets: &[u64]) -> Result<u64, DomainError> {
    if line_nets.is_empty() || line_nets.len() > MAX_PRICING_LINES {
        return Err(DomainError::InvalidPosPayload);
    }
    let mut total: u64 = 0;
    for amount_minor in line_nets {
        validate_amount(*amount_minor)?;
        total = total
            .checked_add(*amount_minor)
            .ok_or(DomainError::InvalidPosPayload)?;
        validate_amount(total)?;
    }
    Ok(total)
}

fn validate_rounding(direction: RoundingDirection, rounding_minor: u64) -> Result<(), DomainError> {
    validate_amount(rounding_minor)?;
    match direction {
        RoundingDirection::None if rounding_minor != 0 => Err(DomainError::InvalidPosPayload),
        RoundingDirection::Gain | RoundingDirection::Loss if rounding_minor == 0 => {
            Err(DomainError::InvalidPosPayload)
        }
        _ => Ok(()),
    }
}

fn validate_quantity(qty_scaled: u64) -> Result<(), DomainError> {
    if qty_scaled == 0 || qty_scaled > MAX_AMOUNT_MINOR {
        return Err(DomainError::InvalidPosPayload);
    }
    Ok(())
}

fn validate_amount(amount_minor: u64) -> Result<(), DomainError> {
    if amount_minor > MAX_AMOUNT_MINOR {
        return Err(DomainError::InvalidPosPayload);
    }
    Ok(())
}

fn percent_of(value: u64, bps: u64) -> Result<u64, DomainError> {
    if bps > MAX_RATE_BPS {
        return Err(DomainError::InvalidPosPayload);
    }
    let product = u128::from(value)
        .checked_mul(u128::from(bps))
        .ok_or(DomainError::InvalidPosPayload)?;
    to_minor(divide_half_up(product, u128::from(MAX_RATE_BPS))?)
}

/// Scales `unit_price_minor` by `qty_scaled` using half-up integer division (`E-110`).
pub fn scale_amount(qty_scaled: u64, unit_price_minor: u64) -> Result<u64, DomainError> {
    let product = u128::from(qty_scaled)
        .checked_mul(u128::from(unit_price_minor))
        .ok_or(DomainError::InvalidPosPayload)?;
    // E-110: the qty x price residual is rounded half up.
    to_minor(divide_half_up(product, u128::from(PRICING_QTY_SCALE))?)
}

fn divide_half_up(numerator: u128, denominator: u128) -> Result<u128, DomainError> {
    if denominator == 0 {
        return Err(DomainError::InvalidPosPayload);
    }
    let half = denominator / 2;
    let shifted = numerator
        .checked_add(half)
        .ok_or(DomainError::InvalidPosPayload)?;
    Ok(shifted / denominator)
}

fn to_minor(value: u128) -> Result<u64, DomainError> {
    let amount_minor = u64::try_from(value).map_err(|_| DomainError::InvalidPosPayload)?;
    validate_amount(amount_minor)?;
    Ok(amount_minor)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn divide_half_up_rounds_exact_half_upward() -> Result<(), DomainError> {
        assert_eq!(divide_half_up(1_234_500, 10_000)?, 123);
        assert_eq!(divide_half_up(1_235_000, 10_000)?, 124);
        Ok(())
    }

    #[test]
    fn inclusive_tax_keeps_tax_inside_the_gross_amount() -> Result<(), DomainError> {
        let tax_minor = inclusive_tax_minor(45_000, 1_000)?;
        assert_eq!(tax_minor, 4_091);
        assert!(tax_minor < 45_000);
        Ok(())
    }

    #[test]
    fn rounding_amount_must_match_its_direction() {
        assert!(validate_rounding(RoundingDirection::None, 0).is_ok());
        assert!(validate_rounding(RoundingDirection::None, 1).is_err());
        assert!(validate_rounding(RoundingDirection::Gain, 0).is_err());
        assert!(validate_rounding(RoundingDirection::Loss, 5).is_ok());
    }
}
