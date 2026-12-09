//! Field-grounded contract vectors for the Fase 12B-3 pricing kernel.

use atago_core::error::DomainError;
use atago_core::ids::{CustomerId, ItemId, LocationId, PromoId};
use atago_core::sale_pricing::{
    apply_line_discount, compute_bill_totals, resolve_line_price, validate_payment_legs,
    validate_rounding_policy, BillInput, CatalogLine, ContractPrice, LinePrice, PaymentLeg,
    PaymentLegKind, PriceQuery, PriceSource, PromoDiscount, PromoRule, PromoTarget,
    RoundingDirection, TaxMode, TierPrice, PRICING_QTY_SCALE,
};

fn item(byte: u8) -> ItemId {
    ItemId::from_bytes([byte; 16])
}

fn location(byte: u8) -> LocationId {
    LocationId::from_bytes([byte; 16])
}

fn customer(byte: u8) -> CustomerId {
    CustomerId::from_bytes([byte; 16])
}

fn promo(byte: u8) -> PromoId {
    PromoId::from_bytes([byte; 16])
}

fn simple_line(
    item_id: ItemId,
    qty_scaled: u64,
    price_minor: u64,
) -> Result<LinePrice, DomainError> {
    let catalog = CatalogLine {
        item_id,
        uom_code: "PCS",
        base_unit_price_minor: price_minor,
        allow_open_price: false,
        min_unit_price_minor: 0,
        tiers: &[],
    };
    let query = PriceQuery {
        customer_id: None,
        customer_tier_code: "UMUM",
        location_id: location(9),
        occurred_at_utc_ms: 1_000,
        qty_scaled,
        open_price_minor: None,
        contract_prices: &[],
        catalog: &catalog,
        promos: &[],
    };
    resolve_line_price(&query)
}

fn base_bill() -> BillInput<'static> {
    BillInput {
        line_nets: &[10_000],
        manual_discount_minor: 0,
        service_charge_bps: 0,
        tax_mode: TaxMode::None,
        tax_bps: 0,
        rounding_direction: RoundingDirection::None,
        rounding_minor: 0,
    }
}

#[test]
fn warung_sembako_receipt_balances_with_cash_and_qris() -> Result<(), DomainError> {
    let lines = [
        simple_line(item(1), 2 * PRICING_QTY_SCALE, 3_500)?.line_subtotal_minor,
        simple_line(item(2), PRICING_QTY_SCALE, 72_000)?.line_subtotal_minor,
        simple_line(item(3), PRICING_QTY_SCALE, 22_000)?.line_subtotal_minor,
    ];
    assert_eq!(lines, [7_000, 72_000, 22_000]);
    let totals = compute_bill_totals(&BillInput {
        line_nets: &lines,
        manual_discount_minor: 0,
        service_charge_bps: 0,
        tax_mode: TaxMode::None,
        tax_bps: 0,
        rounding_direction: RoundingDirection::None,
        rounding_minor: 0,
    })?;
    assert_eq!(totals.net_payable_minor, 101_000);
    let legs = [
        PaymentLeg {
            kind: PaymentLegKind::Cash,
            amount_minor: 80_000,
        },
        PaymentLeg {
            kind: PaymentLegKind::BankQris,
            amount_minor: 21_000,
        },
    ];
    validate_payment_legs(&legs, totals.net_payable_minor, false)?;
    Ok(())
}

#[test]
fn fractional_weight_and_price_residual_round_half_up() -> Result<(), DomainError> {
    assert_eq!(
        simple_line(item(1), 2_500, 18_000)?.line_subtotal_minor,
        4_500
    );
    assert_eq!(
        simple_line(item(2), 2_500, 12_345)?.line_subtotal_minor,
        3_086
    );
    Ok(())
}

#[test]
fn highest_reached_wholesale_tier_wins() -> Result<(), DomainError> {
    let tiers = [
        TierPrice {
            customer_tier_code: "GROSIR",
            min_qty_scaled: 1,
            unit_price_minor: 9_500,
        },
        TierPrice {
            customer_tier_code: "GROSIR",
            min_qty_scaled: 100_000,
            unit_price_minor: 9_000,
        },
    ];
    let catalog = CatalogLine {
        item_id: item(1),
        uom_code: "PCS",
        base_unit_price_minor: 10_000,
        allow_open_price: false,
        min_unit_price_minor: 0,
        tiers: &tiers,
    };
    let query = PriceQuery {
        customer_id: None,
        customer_tier_code: "GROSIR",
        location_id: location(9),
        occurred_at_utc_ms: 1_000,
        qty_scaled: 120_000,
        open_price_minor: None,
        contract_prices: &[],
        catalog: &catalog,
        promos: &[],
    };
    let line = resolve_line_price(&query)?;
    assert_eq!(line.unit_price_minor, 9_000);
    assert_eq!(line.source, PriceSource::WholesaleTier);
    assert_eq!(line.line_subtotal_minor, 108_000);
    Ok(())
}

#[test]
fn customer_contract_beats_tier_and_promo() -> Result<(), DomainError> {
    let contracts = [ContractPrice {
        customer_id: customer(7),
        item_id: item(1),
        uom_code: "PCS",
        unit_price_minor: 8_000,
    }];
    let tiers = [TierPrice {
        customer_tier_code: "GROSIR",
        min_qty_scaled: 1,
        unit_price_minor: 7_000,
    }];
    let targets = [PromoTarget {
        item_id: item(1),
        uom_code: "PCS",
        min_qty_scaled: 1,
    }];
    let promos = [PromoRule {
        promo_id: promo(1),
        location_id: None,
        start_at_utc_ms: 0,
        end_at_utc_ms: 10_000,
        discount: PromoDiscount::FixedMinor(6_000),
        stackable: false,
        is_active: true,
        targets: &targets,
    }];
    let catalog = CatalogLine {
        item_id: item(1),
        uom_code: "PCS",
        base_unit_price_minor: 10_000,
        allow_open_price: false,
        min_unit_price_minor: 0,
        tiers: &tiers,
    };
    let query = PriceQuery {
        customer_id: Some(customer(7)),
        customer_tier_code: "GROSIR",
        location_id: location(9),
        occurred_at_utc_ms: 1_000,
        qty_scaled: 10_000,
        open_price_minor: None,
        contract_prices: &contracts,
        catalog: &catalog,
        promos: &promos,
    };
    let line = resolve_line_price(&query)?;
    assert_eq!(line.unit_price_minor, 8_000);
    assert_eq!(line.source, PriceSource::CustomerContract);
    Ok(())
}

#[test]
fn restaurant_inclusive_pb1_and_service_charge_balance() -> Result<(), DomainError> {
    let totals = compute_bill_totals(&BillInput {
        line_nets: &[45_000],
        manual_discount_minor: 0,
        service_charge_bps: 500,
        tax_mode: TaxMode::Inclusive,
        tax_bps: 1_000,
        rounding_direction: RoundingDirection::None,
        rounding_minor: 0,
    })?;
    assert_eq!(totals.service_charge_minor, 2_250);
    assert_eq!(totals.tax_minor, 4_295);
    // E-121: inclusive tax is already inside the price, so it is never added again.
    assert_eq!(totals.net_payable_minor, 47_250);
    assert_eq!(
        totals.net_payable_minor,
        totals.gross_items_minor + totals.service_charge_minor
    );
    Ok(())
}

#[test]
fn inclusive_tax_is_never_charged_twice_but_exclusive_is_added() -> Result<(), DomainError> {
    let inclusive = BillInput {
        line_nets: &[11_100],
        tax_mode: TaxMode::Inclusive,
        tax_bps: 1_100,
        ..base_bill()
    };
    let totals = compute_bill_totals(&inclusive)?;
    assert_eq!(
        (totals.tax_minor, totals.net_payable_minor),
        (1_100, 11_100)
    );
    let totals = compute_bill_totals(&BillInput {
        tax_mode: TaxMode::Exclusive,
        ..inclusive
    })?;
    assert_eq!(
        (totals.tax_minor, totals.net_payable_minor),
        (1_221, 12_321)
    );
    Ok(())
}

#[test]
fn inclusive_tax_keeps_discount_and_rounding_in_the_total() -> Result<(), DomainError> {
    let totals = compute_bill_totals(&BillInput {
        line_nets: &[47_300],
        manual_discount_minor: 300,
        tax_mode: TaxMode::Inclusive,
        tax_bps: 1_000,
        rounding_direction: RoundingDirection::Gain,
        rounding_minor: 500,
        ..base_bill()
    })?;
    assert_eq!(totals.tax_minor, 4_273);
    assert_eq!(totals.net_payable_minor, 47_500);
    Ok(())
}

#[test]
fn line_discount_cannot_exceed_line_subtotal() {
    assert!(apply_line_discount(3_000, 5_000).is_err());
    assert!(matches!(apply_line_discount(3_000, 3_000), Ok(0)));
    assert!(matches!(apply_line_discount(3_000, 1_000), Ok(2_000)));
}

#[test]
fn open_price_requires_permission_and_flags_floor() -> Result<(), DomainError> {
    let catalog = CatalogLine {
        item_id: item(1),
        uom_code: "PCS",
        base_unit_price_minor: 10_000,
        allow_open_price: true,
        min_unit_price_minor: 5_000,
        tiers: &[],
    };
    let query = PriceQuery {
        customer_id: None,
        customer_tier_code: "UMUM",
        location_id: location(9),
        occurred_at_utc_ms: 1_000,
        qty_scaled: 10_000,
        open_price_minor: Some(4_500),
        contract_prices: &[],
        catalog: &catalog,
        promos: &[],
    };
    let line = resolve_line_price(&query)?;
    assert_eq!(line.source, PriceSource::OpenPrice);
    assert!(line.below_open_price_floor);
    let locked = CatalogLine {
        allow_open_price: false,
        ..catalog
    };
    let blocked = PriceQuery {
        catalog: &locked,
        ..query
    };
    assert!(resolve_line_price(&blocked).is_err());
    Ok(())
}

#[test]
fn credit_leg_requires_customer_and_single_leg() {
    let credit = [PaymentLeg {
        kind: PaymentLegKind::ArCredit,
        amount_minor: 50_000,
    }];
    assert!(validate_payment_legs(&credit, 50_000, true).is_ok());
    assert!(validate_payment_legs(&credit, 50_000, false).is_err());
    let double = [
        PaymentLeg {
            kind: PaymentLegKind::ArCredit,
            amount_minor: 25_000,
        },
        PaymentLeg {
            kind: PaymentLegKind::ArCredit,
            amount_minor: 25_000,
        },
    ];
    assert!(validate_payment_legs(&double, 50_000, true).is_err());
    let short = [PaymentLeg {
        kind: PaymentLegKind::Cash,
        amount_minor: 40_000,
    }];
    assert!(validate_payment_legs(&short, 50_000, true).is_err());
}

#[test]
fn cash_rounding_requires_cash_and_no_credit() -> Result<(), DomainError> {
    let totals = compute_bill_totals(&BillInput {
        line_nets: &[47_300],
        manual_discount_minor: 0,
        service_charge_bps: 0,
        tax_mode: TaxMode::None,
        tax_bps: 0,
        rounding_direction: RoundingDirection::Gain,
        rounding_minor: 200,
    })?;
    assert_eq!(totals.net_payable_minor, 47_500);
    let cash = [PaymentLeg {
        kind: PaymentLegKind::Cash,
        amount_minor: 50_000,
    }];
    validate_rounding_policy(RoundingDirection::Gain, 200, &cash)?;
    let credit = [PaymentLeg {
        kind: PaymentLegKind::ArCredit,
        amount_minor: 47_500,
    }];
    assert!(validate_rounding_policy(RoundingDirection::Gain, 200, &credit).is_err());
    let qris = [PaymentLeg {
        kind: PaymentLegKind::BankQris,
        amount_minor: 47_500,
    }];
    assert!(validate_rounding_policy(RoundingDirection::Gain, 200, &qris).is_err());
    Ok(())
}

#[test]
fn promo_window_is_inclusive_and_ties_break_on_id() -> Result<(), DomainError> {
    let targets = [PromoTarget {
        item_id: item(1),
        uom_code: "PCS",
        min_qty_scaled: 1,
    }];
    let promos = [
        PromoRule {
            promo_id: promo(5),
            location_id: None,
            start_at_utc_ms: 1_000,
            end_at_utc_ms: 2_000,
            discount: PromoDiscount::FixedMinor(1_000),
            stackable: false,
            is_active: true,
            targets: &targets,
        },
        PromoRule {
            promo_id: promo(3),
            location_id: None,
            start_at_utc_ms: 1_000,
            end_at_utc_ms: 2_000,
            discount: PromoDiscount::FixedMinor(1_000),
            stackable: false,
            is_active: true,
            targets: &targets,
        },
    ];
    let catalog = CatalogLine {
        item_id: item(1),
        uom_code: "PCS",
        base_unit_price_minor: 10_000,
        allow_open_price: false,
        min_unit_price_minor: 0,
        tiers: &[],
    };
    let at_start = PriceQuery {
        customer_id: None,
        customer_tier_code: "UMUM",
        location_id: location(9),
        occurred_at_utc_ms: 1_000,
        qty_scaled: 10_000,
        open_price_minor: None,
        contract_prices: &[],
        catalog: &catalog,
        promos: &promos,
    };
    let line = resolve_line_price(&at_start)?;
    assert_eq!(line.source, PriceSource::Promo);
    assert_eq!(line.unit_price_minor, 9_000);
    assert!(matches!(line.promo_id, Some(found) if found == promo(3)));
    let before = PriceQuery {
        occurred_at_utc_ms: 999,
        ..at_start
    };
    assert_eq!(
        resolve_line_price(&before)?.source,
        PriceSource::BaseCatalog
    );
    let at_end = PriceQuery {
        occurred_at_utc_ms: 2_000,
        ..at_start
    };
    assert_eq!(resolve_line_price(&at_end)?.source, PriceSource::Promo);
    Ok(())
}

#[test]
fn bill_rejects_impossible_or_zero_totals() {
    let base = base_bill();
    assert!(compute_bill_totals(&base).is_ok());
    assert!(compute_bill_totals(&BillInput {
        manual_discount_minor: 20_000,
        ..base
    })
    .is_err());
    assert!(compute_bill_totals(&BillInput {
        tax_bps: 1_100,
        ..base
    })
    .is_err());
    assert!(compute_bill_totals(&BillInput {
        rounding_minor: 100,
        ..base
    })
    .is_err());
    assert!(compute_bill_totals(&BillInput {
        line_nets: &[0],
        ..base
    })
    .is_err());
    assert!(compute_bill_totals(&BillInput {
        line_nets: &[],
        ..base
    })
    .is_err());
}

#[test]
fn zero_quantity_and_excessive_quantity_are_rejected() {
    assert!(simple_line(item(1), 0, 10_000).is_err());
    assert!(simple_line(item(1), u64::MAX, 10_000).is_err());
}
