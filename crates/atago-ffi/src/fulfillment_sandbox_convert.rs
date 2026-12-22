//! Pure 1:1 integer-only Zero-HPP conversions for fulfillment, zone-split picking slips,
//! Sandbox Training Mode, and 90-Second Phone Rescue (`12B-5γ5`, `ADR-0174`, `ADR-0171`).

use atago_client_engine::sandbox::{SandboxBlockedSideEffect, SANDBOX_WATERMARK};
use atago_client_engine::{
    FulfillmentStatus, HandoverProgress, PhoneRescueReport, PickingSlipZoneLine,
    StoredFulfillmentTicket, WarehouseZone, ZonePickingSlipView,
};

use crate::fulfillment_sandbox_types::{
    FfiFulfillmentStatus, FfiFulfillmentTicketSummaryView, FfiHandoverProgressView,
    FfiPhoneRescueReportView, FfiPickingSlipZoneLineView, FfiSandboxBlockedSideEffect,
    FfiSandboxStatusView, FfiWarehouseZone, FfiZonePickingSlipView,
};

fn encode_hex_16(bytes: &[u8; 16]) -> String {
    const HEX: [u8; 16] = *b"0123456789abcdef";
    let mut out = String::with_capacity(32);
    for b in bytes {
        if let Some(hi) = HEX.get(usize::from(b >> 4)) {
            out.push(char::from(*hi));
        }
        if let Some(lo) = HEX.get(usize::from(b & 0x0f)) {
            out.push(char::from(*lo));
        }
    }
    out
}

fn usize_to_u64(v: usize) -> u64 {
    u64::try_from(v).unwrap_or(u64::MAX)
}

/// Converts `FulfillmentStatus` to its UniFFI enum mirror.
pub const fn from_engine_fulfillment_status(status: FulfillmentStatus) -> FfiFulfillmentStatus {
    match status {
        FulfillmentStatus::AwaitingPaymentCheck => FfiFulfillmentStatus::AwaitingPaymentCheck,
        FulfillmentStatus::PendingPickup => FfiFulfillmentStatus::PendingPickup,
        FulfillmentStatus::PartiallyCollected => FfiFulfillmentStatus::PartiallyCollected,
        FulfillmentStatus::HandedOver => FfiFulfillmentStatus::HandedOver,
    }
}

/// Converts `WarehouseZone` to its UniFFI enum mirror.
pub const fn from_engine_warehouse_zone(zone: WarehouseZone) -> FfiWarehouseZone {
    match zone {
        WarehouseZone::HeavyWarehouse => FfiWarehouseZone::HeavyWarehouse,
        WarehouseZone::HighValueCounter => FfiWarehouseZone::HighValueCounter,
    }
}

/// Converts `SandboxBlockedSideEffect` to its UniFFI enum mirror.
pub const fn from_engine_sandbox_blocked_effect(
    effect: SandboxBlockedSideEffect,
) -> FfiSandboxBlockedSideEffect {
    match effect {
        SandboxBlockedSideEffect::PaymentGateway => FfiSandboxBlockedSideEffect::PaymentGateway,
        SandboxBlockedSideEffect::EdcTerminal => FfiSandboxBlockedSideEffect::EdcTerminal,
        SandboxBlockedSideEffect::PpobBiller => FfiSandboxBlockedSideEffect::PpobBiller,
        SandboxBlockedSideEffect::CashDrawerRj11 => FfiSandboxBlockedSideEffect::CashDrawerRj11,
        SandboxBlockedSideEffect::ServerSync => FfiSandboxBlockedSideEffect::ServerSync,
        SandboxBlockedSideEffect::LanPeerSync => FfiSandboxBlockedSideEffect::LanPeerSync,
        SandboxBlockedSideEffect::ProductionLedgerWrite => {
            FfiSandboxBlockedSideEffect::ProductionLedgerWrite
        }
    }
}

/// Converts a stored fulfillment ticket into a Zero-HPP, zero-PII UniFFI summary view.
pub fn from_stored_fulfillment_ticket(
    ticket: &StoredFulfillmentTicket,
) -> FfiFulfillmentTicketSummaryView {
    FfiFulfillmentTicketSummaryView {
        ticket_id_hex: encode_hex_16(&ticket.ticket_id),
        sale_id_hex: ticket.sale_id.as_ref().map(encode_hex_16),
        parked_cart_id_hex: ticket.parked_cart_id.as_ref().map(encode_hex_16),
        status: from_engine_fulfillment_status(ticket.status),
        qty_ordered_scaled: ticket.qty_ordered_scaled,
        over_collected: ticket.over_collected,
        total_print_copies: ticket.print_copy_counts.total_copies(),
        created_at_us: ticket.created_at_us,
        updated_at_us: ticket.updated_at_us,
    }
}

/// Converts exact integer-only `HandoverProgress` into its UniFFI view.
pub fn from_engine_handover_progress(progress: &HandoverProgress) -> FfiHandoverProgressView {
    let collected_i64 = i64::try_from(progress.qty_collected_scaled).unwrap_or(i64::MAX);
    FfiHandoverProgressView {
        qty_ordered_scaled: progress.qty_ordered_scaled,
        qty_collected_scaled: collected_i64,
        qty_remaining_scaled: progress.remaining_scaled,
        over_collected: progress.over_collected,
        status: from_engine_fulfillment_status(progress.derived_status),
    }
}

fn from_picking_slip_line(line: &PickingSlipZoneLine) -> FfiPickingSlipZoneLineView {
    FfiPickingSlipZoneLineView {
        item_id_hex: encode_hex_16(line.item_id.as_bytes()),
        item_name: line.item_name.clone(),
        unit_label: line.unit_label.clone(),
        qty_ordered_scaled: line.qty_ordered_scaled,
        qty_collected_scaled: line.qty_collected_scaled,
        qty_remaining_scaled: line.qty_remaining_scaled,
        over_collected: line.over_collected,
        koli_count: line.koli_count,
    }
}

/// Converts a rendered 32-column `ZonePickingSlipView` (Zero-Price, Zero-HPP, Zero-PII).
pub fn from_engine_zone_picking_slip(slip: &ZonePickingSlipView) -> FfiZonePickingSlipView {
    FfiZonePickingSlipView {
        zone: from_engine_warehouse_zone(slip.zone),
        zone_header_label: slip.zone.as_header_label().to_owned(),
        ticket_id_hex: encode_hex_16(&slip.ticket_id),
        sale_id_hex: encode_hex_16(&slip.sale_id),
        status: from_engine_fulfillment_status(slip.status),
        copy_stamp: slip.copy_stamp.clone(),
        has_titip_sisa: slip.has_titip_sisa,
        total_koli: slip.total_koli,
        qr_payload_text: slip.qr_payload_text.clone(),
        lines: slip.lines.iter().map(from_picking_slip_line).collect(),
        escpos_lines: slip.escpos_lines.clone(),
        escpos_text: slip.escpos_text.clone(),
    }
}

/// Builds a cashier-safe `FfiSandboxStatusView` carrying the mandatory watermark when active.
pub fn build_ffi_sandbox_status(
    active: bool,
    catalog_items_loaded: u64,
    training_tx_count: u64,
) -> FfiSandboxStatusView {
    FfiSandboxStatusView {
        active,
        watermark: if active {
            Some(SANDBOX_WATERMARK.to_owned())
        } else {
            None
        },
        catalog_items_loaded,
        training_tx_count,
    }
}

/// Converts an honest 90-Second Phone Rescue report into its Zero-HPP UniFFI view.
pub fn from_engine_phone_rescue_report(report: &PhoneRescueReport) -> FfiPhoneRescueReportView {
    FfiPhoneRescueReportView {
        restored_catalog_items: usize_to_u64(report.restored_catalog_items),
        active_roster_seq: report.active_roster_seq,
        offline_sales_ready_0ms: report.offline_sales_ready_0ms,
        vault_recovery_bin_separate: report.vault_recovery_bin_separate,
        parked_carts_recovered: report.parked_carts_recovered,
        has_unsynced_local_parked_carts_hint: report.has_unsynced_local_parked_carts_hint,
        honest_notice: report.honest_notice.clone(),
    }
}
