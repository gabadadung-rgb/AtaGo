//! Named integer constants for Owner-only `SembakoGrosir` margin & reprice logic (`ADR-0175`).

/// Basis-point denominator (`10_000 bps = 100%`).
pub const BPS_SCALE: u128 = 10_000;
/// Strict exclusive upper bound for `min_margin_bps` (margin on selling price cannot reach 100%).
pub const MAX_EXCLUSIVE_MIN_MARGIN_BPS: u16 = 10_000;
/// Default minimum gross margin in basis points when creating a new policy (`4%`).
pub const DEFAULT_MIN_MARGIN_BPS: u16 = 400;
/// Upper bound on candidate lines processed in one `BatchRepriceDraft` pass.
pub const MAX_BATCH_REPRICE_LINES: usize = 500;
/// Maximum items selected in one daily 30-second rolling audit queue (`RFC 12B-5 S5`).
pub const MAX_DAILY_ROLLING_AUDIT_ITEMS: usize = 5;
/// Inclusive upper bound in whole primary units for the low-water rolling audit tier.
pub const LOW_WATER_MAX_WHOLE_UNITS: i64 = 3;
/// Minimum elapsed age (strictly greater than 30 days) for reserve stale-SKU audits.
pub const STALE_AUDIT_WINDOW_MICROS: i64 = 30_i64 * 24_i64 * 60_i64 * 60_i64 * 1_000_000_i64;
/// Upper bound on candidate rows evaluated in one rolling audit pass.
pub const MAX_ROLLING_AUDIT_CANDIDATES: usize = 5_000;
