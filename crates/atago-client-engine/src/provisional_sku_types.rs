//! Cashier-safe (Zero-HPP) types for duplicate SKU suggestion, guarded Quick/Provisional SKU
//! creation, and WhatsApp order draft staging to `parked_carts` (`RFC 12B-5 P2`, `ADR-0174`).

use atago_core::constants::UUID_LEN;
use atago_core::ids::ItemId;

/// One ranked duplicate SKU candidate surfaced before creating a Quick/Provisional SKU.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DuplicateSuggestion {
    pub item_id: ItemId,
    pub sku: Option<String>,
    pub item_name: Option<String>,
    pub selling_price_minor: Option<i64>,
    pub score_bps: u16,
}

/// Request to create a local Quick/Provisional SKU after duplicate check acknowledgement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuickSkuRequest {
    pub sku: Option<String>,
    pub item_name: String,
    pub selling_price_minor: i64,
    pub duplicate_check_acknowledged: bool,
}

/// Result of registering one Quick/Provisional SKU locally under the per-actor daily quota.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuickSkuOutcome {
    pub item_id: ItemId,
    pub utc_day_bucket: i64,
    pub used_today: u32,
    pub daily_quota: u32,
}

/// Result of staging a validated `DraftTicket::SaleCart` into encrypted local `parked_carts`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedOrderOutcome {
    pub draft_id: [u8; UUID_LEN],
    pub parked_cart_id: [u8; UUID_LEN],
    pub label: String,
    pub line_count: usize,
    pub total_minor: i64,
}
