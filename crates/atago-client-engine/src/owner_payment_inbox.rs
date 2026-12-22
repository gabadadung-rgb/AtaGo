//! Owner-only payment verification inbox views & typestate guard (`ADR-0174` P4, `RFC 12B-5` P4).
//!
//! Strictly Zero-HPP and zero PII: carries only 16-byte IDs, integer quantities, and timestamps.

use atago_core::constants::UUID_LEN;

/// Maximum pending `AwaitingPaymentCheck` tickets returned in one inbox read.
pub const MAX_OWNER_PAYMENT_INBOX_ITEMS: usize = 500;

/// One pending transfer/QRIS verification item surfaced to `Session<Owner>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwnerPaymentVerificationItem {
    pub ticket_id: [u8; UUID_LEN],
    pub sale_id: Option<[u8; UUID_LEN]>,
    pub parked_cart_id: Option<[u8; UUID_LEN]>,
    pub qty_ordered_scaled: i64,
    pub created_at_us: i64,
    pub updated_at_us: i64,
}

/// Queue of fulfillment tickets awaiting Owner payment verification (`AwaitingPaymentCheck`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OwnerPaymentVerificationInbox {
    pub items: Vec<OwnerPaymentVerificationItem>,
}

impl OwnerPaymentVerificationInbox {
    /// Returns the number of tickets awaiting Owner verification.
    pub fn pending_count(&self) -> usize {
        self.items.len()
    }
}
