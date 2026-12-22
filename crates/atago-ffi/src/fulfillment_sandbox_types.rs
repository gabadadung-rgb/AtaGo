//! Zero-HPP, zero-PII UniFFI view types for fulfillment tickets, zone-split picking slips,
//! Sandbox Training Mode, and 90-Second Phone Rescue (`12B-5γ5`, `ADR-0174`, `ADR-0171`).
//!
//! Strictly contains zero pricing/margin fields on picking slips, zero raw customer PII,
//! and zero privileged vault references.

/// Monotonic fulfillment ticket lifecycle mirror (`RFC 12B-5 P3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, uniffi::Enum)]
pub enum FfiFulfillmentStatus {
    AwaitingPaymentCheck,
    PendingPickup,
    PartiallyCollected,
    HandedOver,
}

/// Physical warehouse zone used to split picking slips (`RFC 12B-5 S4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, uniffi::Enum)]
pub enum FfiWarehouseZone {
    HeavyWarehouse,
    HighValueCounter,
}

/// Zero-HPP, zero-PII fulfillment ticket summary displayed on Cashier/Warehouse UIs.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiFulfillmentTicketSummaryView {
    pub ticket_id_hex: String,
    pub sale_id_hex: Option<String>,
    pub parked_cart_id_hex: Option<String>,
    pub status: FfiFulfillmentStatus,
    pub qty_ordered_scaled: i64,
    pub over_collected: bool,
    pub total_print_copies: u64,
    pub created_at_us: i64,
    pub updated_at_us: i64,
}

/// Exact integer-only handover progress snapshot (`RFC 12B-5 P3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct FfiHandoverProgressView {
    pub qty_ordered_scaled: i64,
    pub qty_collected_scaled: i64,
    pub qty_remaining_scaled: i64,
    pub over_collected: bool,
    pub status: FfiFulfillmentStatus,
}

/// One line inside a zone-split picking slip (strictly zero price, zero margin, zero PII).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiPickingSlipZoneLineView {
    pub item_id_hex: String,
    pub item_name: String,
    pub unit_label: String,
    pub qty_ordered_scaled: i64,
    pub qty_collected_scaled: i64,
    pub qty_remaining_scaled: i64,
    pub over_collected: bool,
    pub koli_count: u64,
}

/// Rendered 32-column zone-split thermal picking slip (Zero-Price, Zero-HPP, Zero-PII).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiZonePickingSlipView {
    pub zone: FfiWarehouseZone,
    pub zone_header_label: String,
    pub ticket_id_hex: String,
    pub sale_id_hex: String,
    pub status: FfiFulfillmentStatus,
    pub copy_stamp: Option<String>,
    pub has_titip_sisa: bool,
    pub total_koli: u64,
    pub qr_payload_text: String,
    pub lines: Vec<FfiPickingSlipZoneLineView>,
    pub escpos_lines: Vec<String>,
    pub escpos_text: String,
}

/// External or monetary side effects strictly blocked while Sandbox Training Mode is active.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiSandboxBlockedSideEffect {
    PaymentGateway,
    EdcTerminal,
    PpobBiller,
    CashDrawerRj11,
    ServerSync,
    LanPeerSync,
    ProductionLedgerWrite,
}

/// Cashier-safe Sandbox Training Mode state snapshot (`RFC 12B-5 P5`).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiSandboxStatusView {
    pub active: bool,
    pub watermark: Option<String>,
    pub catalog_items_loaded: u64,
    pub training_tx_count: u64,
}

/// Honest, Zero-HPP result of a 90-Second Phone Rescue operation (`RFC 12B-5 P6`).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiPhoneRescueReportView {
    pub restored_catalog_items: u64,
    pub active_roster_seq: u64,
    pub offline_sales_ready_0ms: bool,
    pub vault_recovery_bin_separate: bool,
    pub parked_carts_recovered: bool,
    pub has_unsynced_local_parked_carts_hint: bool,
    pub honest_notice: String,
}

/// Session-scoped transient display state cleared on `lock_session` / `PinWipe`.
#[derive(Debug, Clone, Default)]
pub(crate) struct FfiGamma5ViewState {
    pub(crate) active_fulfillment_ticket: Option<FfiFulfillmentTicketSummaryView>,
    pub(crate) last_picking_slips: Vec<FfiZonePickingSlipView>,
    pub(crate) sandbox_status: Option<FfiSandboxStatusView>,
    pub(crate) last_phone_rescue: Option<FfiPhoneRescueReportView>,
}

/// Combined snapshot of active 12B-5γ5 Zero-HPP display state (cleared on lock/wipe).
#[derive(Debug, Clone, Default, uniffi::Record)]
pub struct FfiGamma5SnapshotView {
    pub active_fulfillment_ticket: Option<FfiFulfillmentTicketSummaryView>,
    pub last_picking_slips: Vec<FfiZonePickingSlipView>,
    pub sandbox_status: Option<FfiSandboxStatusView>,
    pub last_phone_rescue: Option<FfiPhoneRescueReportView>,
}

impl FfiGamma5ViewState {
    pub(crate) fn snapshot(&self) -> FfiGamma5SnapshotView {
        FfiGamma5SnapshotView {
            active_fulfillment_ticket: self.active_fulfillment_ticket.clone(),
            last_picking_slips: self.last_picking_slips.clone(),
            sandbox_status: self.sandbox_status.clone(),
            last_phone_rescue: self.last_phone_rescue.clone(),
        }
    }

    pub(crate) fn clear(&mut self) {
        self.active_fulfillment_ticket = None;
        self.last_picking_slips.clear();
        self.sandbox_status = None;
        self.last_phone_rescue = None;
    }
}
