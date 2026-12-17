//! Fractional rounding parity tests aligning `13A-beta` math with `12B-3` (`sale_pricing`).

use atago_core::constants::MAX_AMOUNT_MINOR;
use atago_core::sale_pricing::{scale_amount, PRICING_QTY_SCALE};
use atago_neuro_core::constants::NEURO_QTY_SCALE;
use atago_neuro_core::{scale_amount_half_up, NeuroError};

#[test]
fn neuro_half_up_scaling_matches_12b3_sale_pricing_exactly() {
    assert_eq!(NEURO_QTY_SCALE, PRICING_QTY_SCALE);

    let qtys: [u64; 14] = [
        1, 2_500, 3_333, 5_000, 6_667, 7_500, 10_000, 12_500, 15_000, 27_500, 33_333, 100_000,
        1_234_567, 10_000_000,
    ];
    let prices: [i64; 15] = [
        0, 1, 2, 3, 5, 99, 1_000, 3_333, 4_999, 5_000, 12_501, 15_000, 18_500, 75_000, 999_999,
    ];

    for qty in qtys {
        for price in prices {
            let price_u64 = u64::try_from(price).expect("non-negative price");
            let core_res = scale_amount(qty, price_u64).expect("core scale_amount ok");
            let neuro_res = scale_amount_half_up(qty, price).expect("neuro scale_amount ok");
            assert_eq!(
                u64::try_from(neuro_res).expect("non-negative neuro result"),
                core_res,
                "parity mismatch for qty={qty}, price={price}"
            );
        }
    }

    // Explicit exact half-up boundaries (`0.4999 -> 0`, `0.5000 -> 1`).
    assert_eq!(scale_amount_half_up(1, 4_999), Ok(0));
    assert_eq!(scale_amount(1, 4_999), Ok(0));
    assert_eq!(scale_amount_half_up(1, 5_000), Ok(1));
    assert_eq!(scale_amount(1, 5_000), Ok(1));
}

#[test]
fn neuro_enforces_strict_zero_qty_and_matches_core_overflow_bounds() {
    // `atago_core::sale_pricing::scale_amount` is a pure arithmetic helper (`0 -> Ok(0)`),
    // while `atago_neuro_core::scale_amount_half_up` fails closed on zero quantity directly.
    assert_eq!(scale_amount(0, 10_000), Ok(0));
    assert_eq!(
        scale_amount_half_up(0, 10_000),
        Err(NeuroError::InvalidQuantity)
    );

    assert!(scale_amount(MAX_AMOUNT_MINOR, MAX_AMOUNT_MINOR).is_err());
    assert_eq!(
        scale_amount_half_up(MAX_AMOUNT_MINOR, i64::MAX),
        Err(NeuroError::InvalidAmount)
    );
}
