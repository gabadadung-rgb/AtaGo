//! Owner-only supplier price-creep and missing-bonus guard (`RFC 12B-5 S3`, `ADR-0175`).
//!
//! Strictly integer-only (`u128` half-up normalization -> `i64` minor units) and gated behind
//! `Session<Owner>` witnesses.

use std::fmt;

use atago_core::constants::UUID_LEN;
use atago_core::ids::ItemId;
use atago_core::pos_m1::QTY_SCALE;

use crate::grosir::constants::BPS_SCALE;
use crate::grosir::error::GrosirError;
use crate::session::{Owner, Session};

const NIL_ID: [u8; UUID_LEN] = [0u8; UUID_LEN];

/// Signed integer price difference relative to one historical reference cost.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PriceDelta {
    pub delta_minor: i64,
    pub delta_bps: Option<i64>,
    pub is_creep: bool,
}

impl fmt::Debug for PriceDelta {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PriceDelta")
            .field("delta_minor", &"[REDACTED]")
            .field("delta_bps", &self.delta_bps.map(|_| "[REDACTED]"))
            .field("is_creep", &self.is_creep)
            .finish()
    }
}

/// Input data for evaluating one `stock_in` line against supplier price and bonus history.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SupplierGuardInput {
    pub item_id: ItemId,
    pub supplier_id: [u8; UUID_LEN],
    pub line_total_minor: i64,
    pub base_qty_scaled: i64,
    pub bonus_qty_scaled: i64,
    pub last_same_supplier_cost_minor: Option<i64>,
    pub cheapest_30d_any_supplier_minor: Option<i64>,
    pub had_prior_bonus_from_supplier: bool,
    pub promo_dismissed_at_us: Option<i64>,
}

/// Owner-only evaluation output for one incoming `stock_in` line (`S3`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SupplierGuardEvaluation {
    pub cost_per_base_minor: i64,
    pub vs_last_same_supplier: Option<PriceDelta>,
    pub vs_cheapest_30d_any_supplier: Option<PriceDelta>,
    pub missing_bonus: bool,
}

impl SupplierGuardEvaluation {
    /// Returns `true` when cost exceeds either the last invoice or the 30-day best price.
    pub fn is_price_creep(&self) -> bool {
        self.vs_last_same_supplier.is_some_and(|d| d.is_creep)
            || self
                .vs_cheapest_30d_any_supplier
                .is_some_and(|d| d.is_creep)
    }
}

impl fmt::Debug for SupplierGuardEvaluation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SupplierGuardEvaluation")
            .field("cost_per_base_minor", &"[REDACTED]")
            .field("vs_last_same_supplier", &self.vs_last_same_supplier)
            .field(
                "vs_cheapest_30d_any_supplier",
                &self.vs_cheapest_30d_any_supplier,
            )
            .field("missing_bonus", &self.missing_bonus)
            .finish()
    }
}

/// Normalizes a line total into `cost_per_base_unit` using exact `u128` half-up arithmetic.
pub fn normalize_cost_per_base_unit(
    line_total_minor: i64,
    base_qty_scaled: i64,
) -> Result<i64, GrosirError> {
    if line_total_minor < 0 {
        return Err(GrosirError::NegativeAmount);
    }
    if base_qty_scaled <= 0 {
        return Err(GrosirError::InvalidQuantity);
    }
    let total_u128 =
        u128::try_from(line_total_minor).map_err(|_| GrosirError::ArithmeticOverflow)?;
    let qty_u128 = u128::try_from(base_qty_scaled).map_err(|_| GrosirError::ArithmeticOverflow)?;
    let scaled = total_u128
        .checked_mul(u128::from(QTY_SCALE))
        .ok_or(GrosirError::ArithmeticOverflow)?;
    let rounded = scaled
        .checked_add(qty_u128 / 2)
        .ok_or(GrosirError::ArithmeticOverflow)?
        / qty_u128;
    i64::try_from(rounded).map_err(|_| GrosirError::ArithmeticOverflow)
}

/// Computes signed minor-unit and basis-point delta (`None` when `reference_minor == 0`).
pub fn compute_price_delta(
    current_minor: i64,
    reference_minor: i64,
) -> Result<PriceDelta, GrosirError> {
    if current_minor < 0 || reference_minor < 0 {
        return Err(GrosirError::NegativeAmount);
    }
    let diff_i128 = i128::from(current_minor) - i128::from(reference_minor);
    let delta_minor = i64::try_from(diff_i128).map_err(|_| GrosirError::ArithmeticOverflow)?;
    let delta_bps = if reference_minor == 0 {
        None
    } else {
        let ref_u128 =
            u128::try_from(reference_minor).map_err(|_| GrosirError::ArithmeticOverflow)?;
        let abs_diff = u128::from(current_minor.abs_diff(reference_minor));
        let scaled = abs_diff
            .checked_mul(BPS_SCALE)
            .ok_or(GrosirError::ArithmeticOverflow)?;
        let mag = scaled
            .checked_add(ref_u128 / 2)
            .ok_or(GrosirError::ArithmeticOverflow)?
            / ref_u128;
        let mag_i128 = i128::try_from(mag).map_err(|_| GrosirError::ArithmeticOverflow)?;
        let signed_i128 = if current_minor < reference_minor {
            -mag_i128
        } else {
            mag_i128
        };
        Some(i64::try_from(signed_i128).map_err(|_| GrosirError::ArithmeticOverflow)?)
    };
    Ok(PriceDelta {
        delta_minor,
        delta_bps,
        is_creep: current_minor > reference_minor,
    })
}

/// Computes the deterministic `BLAKE3` fingerprint for a non-empty receipt photo/artifact.
pub fn compute_receipt_blake3(artifact_bytes: &[u8]) -> Result<[u8; 32], GrosirError> {
    if artifact_bytes.is_empty() {
        return Err(GrosirError::EmptyReceiptArtifact);
    }
    Ok(*blake3::hash(artifact_bytes).as_bytes())
}

/// Evaluates price-creep and missing-bonus signals for an Owner session only.
///
/// ```compile_fail
/// use atago_client_engine::grosir::{evaluate_supplier_price_and_bonus, SupplierGuardInput};
/// use atago_client_engine::session::{Cashier, Session};
/// fn cashier_cannot_evaluate(session: &Session<Cashier>, input: &SupplierGuardInput) {
///     let _ = evaluate_supplier_price_and_bonus(session, input);
/// }
/// ```
pub fn evaluate_supplier_price_and_bonus(
    _session: &Session<Owner>,
    input: &SupplierGuardInput,
) -> Result<SupplierGuardEvaluation, GrosirError> {
    if input.item_id == ItemId::from_bytes(NIL_ID) {
        return Err(GrosirError::InvalidItemId);
    }
    if input.supplier_id == NIL_ID {
        return Err(GrosirError::InvalidSupplierId);
    }
    if input.bonus_qty_scaled < 0 {
        return Err(GrosirError::InvalidQuantity);
    }
    let cost_per_base_minor =
        normalize_cost_per_base_unit(input.line_total_minor, input.base_qty_scaled)?;
    let vs_last_same_supplier = input
        .last_same_supplier_cost_minor
        .map(|ref_minor| compute_price_delta(cost_per_base_minor, ref_minor))
        .transpose()?;
    let vs_cheapest_30d_any_supplier = input
        .cheapest_30d_any_supplier_minor
        .map(|ref_minor| compute_price_delta(cost_per_base_minor, ref_minor))
        .transpose()?;
    let missing_bonus = input.had_prior_bonus_from_supplier
        && input.bonus_qty_scaled == 0
        && input.promo_dismissed_at_us.is_none();
    Ok(SupplierGuardEvaluation {
        cost_per_base_minor,
        vs_last_same_supplier,
        vs_cheapest_30d_any_supplier,
        missing_bonus,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use atago_core::clock_drift_check::CertValidityWindow;
    use atago_core::ids::ActorId;
    use atago_core::vault_policy::ProtectionLevel;

    fn test_owner() -> Result<Session<Owner>, Box<dyn std::error::Error>> {
        let cert = CertValidityWindow::new(0, 10_000_000)?;
        Ok(Session::<Owner>::new_owner(
            1,
            ActorId::from_bytes([0x22; 16]),
            cert,
            ProtectionLevel::Hardware,
            None,
            100,
            crate::session::OwnerVault::new_verified(),
        ))
    }

    #[test]
    fn normalize_cost_handles_pack_differences_and_half_up(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let dus_40 = normalize_cost_per_base_unit(120_000, 40 * 10_000)?;
        let bal_20 = normalize_cost_per_base_unit(62_000, 20 * 10_000)?;
        assert_eq!(dus_40, 3_000);
        assert_eq!(bal_20, 3_100);
        assert_eq!(normalize_cost_per_base_unit(10_000, 30_000)?, 3_333);
        assert_eq!(normalize_cost_per_base_unit(20_000, 30_000)?, 6_667);
        assert_eq!(normalize_cost_per_base_unit(15_000, 20_000)?, 7_500);
        assert_eq!(
            normalize_cost_per_base_unit(10_000, 0),
            Err(GrosirError::InvalidQuantity)
        );
        assert_eq!(
            normalize_cost_per_base_unit(-1, 10_000),
            Err(GrosirError::NegativeAmount)
        );
        assert_eq!(
            normalize_cost_per_base_unit(i64::MAX, 1),
            Err(GrosirError::ArithmeticOverflow)
        );
        Ok(())
    }

    #[test]
    fn delta_and_guard_detect_creep_missing_bonus_and_redact_debug(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let owner = test_owner()?;
        let zero_ref = compute_price_delta(500, 0)?;
        assert_eq!(zero_ref.delta_bps, None);
        assert!(zero_ref.is_creep);

        let drop_delta = compute_price_delta(2_900, 3_000)?;
        assert_eq!(drop_delta.delta_minor, -100);
        assert_eq!(drop_delta.delta_bps, Some(-333));
        assert!(!drop_delta.is_creep);

        let input = SupplierGuardInput {
            item_id: ItemId::from_bytes([0x05; 16]),
            supplier_id: [0x09; 16],
            line_total_minor: 62_000,
            base_qty_scaled: 20 * 10_000,
            bonus_qty_scaled: 0,
            last_same_supplier_cost_minor: Some(3_000),
            cheapest_30d_any_supplier_minor: Some(2_950),
            had_prior_bonus_from_supplier: true,
            promo_dismissed_at_us: None,
        };
        let eval = evaluate_supplier_price_and_bonus(&owner, &input)?;
        assert_eq!(eval.cost_per_base_minor, 3_100);
        assert!(eval.is_price_creep());
        assert!(eval.missing_bonus);
        assert_eq!(eval.vs_last_same_supplier.map(|d| d.delta_minor), Some(100));
        assert_eq!(
            eval.vs_last_same_supplier.and_then(|d| d.delta_bps),
            Some(333)
        );
        assert_eq!(
            eval.vs_cheapest_30d_any_supplier.map(|d| d.delta_minor),
            Some(150)
        );
        let dbg = format!("{eval:?}");
        assert!(!dbg.contains("3100"));
        assert!(!dbg.contains("333"));

        let mut dismissed = input;
        dismissed.promo_dismissed_at_us = Some(999);
        assert!(!evaluate_supplier_price_and_bonus(&owner, &dismissed)?.missing_bonus);
        assert_eq!(
            compute_receipt_blake3(&[]),
            Err(GrosirError::EmptyReceiptArtifact)
        );
        assert_eq!(
            compute_receipt_blake3(b"nota-test")?,
            *blake3::hash(b"nota-test").as_bytes()
        );
        Ok(())
    }
}
