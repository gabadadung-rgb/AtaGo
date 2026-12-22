//! Data transfer types for `fulfillment_tickets` and `fulfillment_handover_events`.
//!
//! Strictly Zero-HPP and zero PII: no price, cost, margin, or customer name/phone fields.

use atago_core::constants::{ED25519_SIG_LEN, UUID_LEN};
use atago_core::fulfillment::{FulfillmentStatus, HandoverProgress, PrintCopyCounter};

/// Maximum handover rows returned by one ticket listing call.
pub const MAX_HANDOVER_EVENTS_LIST: usize = 2_000;

/// Input for creating a new `fulfillment_tickets` row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewFulfillmentTicket {
    pub tenant_id: [u8; UUID_LEN],
    pub ticket_id: [u8; UUID_LEN],
    pub sale_id: Option<[u8; UUID_LEN]>,
    pub parked_cart_id: Option<[u8; UUID_LEN]>,
    pub initial_status: FulfillmentStatus,
    pub qty_ordered_scaled: i64,
    pub created_at_us: i64,
}

/// Persisted `fulfillment_tickets` row (Zero-HPP, zero PII).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredFulfillmentTicket {
    pub tenant_id: [u8; UUID_LEN],
    pub ticket_id: [u8; UUID_LEN],
    pub sale_id: Option<[u8; UUID_LEN]>,
    pub parked_cart_id: Option<[u8; UUID_LEN]>,
    pub status: FulfillmentStatus,
    pub qty_ordered_scaled: i64,
    pub over_collected: bool,
    pub print_copy_counts: PrintCopyCounter,
    pub release_owner_actor_id: Option<[u8; UUID_LEN]>,
    pub release_approved_at_us: Option<i64>,
    pub release_sig_ed25519: Option<[u8; ED25519_SIG_LEN]>,
    pub created_at_us: i64,
    pub updated_at_us: i64,
}

/// Input for appending one `fulfillment_handover_events` row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NewHandoverEvent {
    pub tenant_id: [u8; UUID_LEN],
    pub ticket_id: [u8; UUID_LEN],
    pub handover_id: [u8; UUID_LEN],
    pub line_item_id: [u8; UUID_LEN],
    pub qty_delta_scaled: i64,
    pub actor_id: [u8; UUID_LEN],
    pub device_id: [u8; UUID_LEN],
    pub occurred_at_us: i64,
    pub sig_ed25519: [u8; ED25519_SIG_LEN],
}

/// Persisted `fulfillment_handover_events` row (Zero-HPP, zero PII).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoredHandoverEvent {
    pub handover_id: [u8; UUID_LEN],
    pub line_item_id: [u8; UUID_LEN],
    pub qty_delta_scaled: i64,
    pub actor_id: [u8; UUID_LEN],
    pub device_id: [u8; UUID_LEN],
    pub occurred_at_us: i64,
    pub sig_ed25519: [u8; ED25519_SIG_LEN],
}

/// Outcome of recording one append-only handover event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandoverRecordOutcome {
    Recorded {
        progress: HandoverProgress,
        review_trigger_written: bool,
    },
    Duplicate {
        progress: HandoverProgress,
    },
}
