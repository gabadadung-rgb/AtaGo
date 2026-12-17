//! Parity tests keeping `atago-neuro-core` aligned with `atago-core` without runtime coupling.

use atago_core::constants::{INVENTORY_QTY_SCALE, MAX_AMOUNT_MINOR};
use atago_neuro_core::constants::{NEURO_MAX_AMOUNT_MINOR, NEURO_QTY_SCALE};

#[test]
fn neuro_core_constants_match_atago_core() {
    assert_eq!(NEURO_QTY_SCALE, INVENTORY_QTY_SCALE);
    assert_eq!(NEURO_MAX_AMOUNT_MINOR, MAX_AMOUNT_MINOR);
}
