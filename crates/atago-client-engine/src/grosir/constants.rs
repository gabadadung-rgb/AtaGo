//! Named integer constants for Owner-only `SembakoGrosir` margin & reprice logic (`ADR-0175`).

/// Basis-point denominator (`10_000 bps = 100%`).
pub const BPS_SCALE: u128 = 10_000;
/// Strict exclusive upper bound for `min_margin_bps` (margin on selling price cannot reach 100%).
pub const MAX_EXCLUSIVE_MIN_MARGIN_BPS: u16 = 10_000;
/// Default minimum gross margin in basis points when creating a new policy (`4%`).
pub const DEFAULT_MIN_MARGIN_BPS: u16 = 400;
/// Upper bound on candidate lines processed in one `BatchRepriceDraft` pass.
pub const MAX_BATCH_REPRICE_LINES: usize = 500;
