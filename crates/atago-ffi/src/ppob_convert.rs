//! Pure 1:1 integer-only conversions for PPOB UniFFI views (`12B-4δ3`, Zero-HPP).

use atago_client_engine::{
    ClientPpobBillerStatus, ClientPpobIntentSnapshot, ReceiptPpobDetailsView,
};
use atago_core::ppob_common::PpobProductKind;

use crate::formatting::format_idr_minor;
use crate::ppob_types::{
    FfiPpobBillerStatus, FfiPpobIntentView, FfiPpobProductKind, FfiReceiptPpobDetailsView,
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

fn u64_to_i64_clamped(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

pub const fn from_engine_ppob_product_kind(kind: PpobProductKind) -> FfiPpobProductKind {
    match kind {
        PpobProductKind::Prepaid => FfiPpobProductKind::Prepaid,
        PpobProductKind::Postpaid => FfiPpobProductKind::Postpaid,
    }
}

pub const fn from_engine_ppob_biller_status(status: ClientPpobBillerStatus) -> FfiPpobBillerStatus {
    match status {
        ClientPpobBillerStatus::Pending => FfiPpobBillerStatus::Pending,
        ClientPpobBillerStatus::Success => FfiPpobBillerStatus::Success,
        ClientPpobBillerStatus::Failed => FfiPpobBillerStatus::Failed,
        ClientPpobBillerStatus::NeedsRefund => FfiPpobBillerStatus::NeedsRefund,
    }
}

pub fn from_engine_receipt_ppob_details(
    details: &ReceiptPpobDetailsView,
) -> FfiReceiptPpobDetailsView {
    FfiReceiptPpobDetailsView {
        product_code: details.product_code.clone(),
        product_name: details.product_name.clone(),
        product_kind: from_engine_ppob_product_kind(details.product_kind),
        customer_target_masked: details.customer_target_masked.clone(),
        bill_amount_minor: details.bill_amount_minor,
        bill_amount_formatted: format_idr_minor(details.bill_amount_minor),
        customer_admin_minor: details.customer_admin_minor,
        customer_admin_formatted: format_idr_minor(details.customer_admin_minor),
        biller_status: from_engine_ppob_biller_status(details.biller_status),
        serial_or_token: details.serial_or_token.clone(),
        biller_ref: details.biller_ref.clone(),
    }
}

pub fn from_engine_ppob_intent_snapshot(snap: &ClientPpobIntentSnapshot) -> FfiPpobIntentView {
    let bill_i64 = u64_to_i64_clamped(snap.bill_amount_minor);
    let admin_i64 = u64_to_i64_clamped(snap.customer_admin_minor);
    let sell_i64 = u64_to_i64_clamped(snap.sell_price_minor);
    FfiPpobIntentView {
        intent_id_hex: encode_hex_16(&snap.intent_id),
        profile_id_hex: encode_hex_16(&snap.profile_id),
        location_id_hex: encode_hex_16(&snap.location_id),
        biller_provider_code: snap.biller_provider_code.clone(),
        external_ref: snap.external_ref.clone(),
        product_code: snap.product_code.clone(),
        product_kind: from_engine_ppob_product_kind(snap.product_kind),
        customer_target_masked: snap.customer_target_masked.clone(),
        bill_amount_minor: bill_i64,
        bill_amount_formatted: format_idr_minor(bill_i64),
        customer_admin_minor: admin_i64,
        customer_admin_formatted: format_idr_minor(admin_i64),
        sell_price_minor: sell_i64,
        sell_price_formatted: format_idr_minor(sell_i64),
        inquiry_ref: snap.inquiry_ref.clone(),
        biller_status: from_engine_ppob_biller_status(snap.biller_status),
        serial_or_token: snap.serial_or_token.clone(),
        expires_at_us: snap.expires_at_us,
        settled_event_id_hex: snap.settled_event_id.as_ref().map(encode_hex_16),
        needs_review: snap.needs_review,
        hold_reason: snap.hold_reason.clone(),
        server_now_micros: snap.server_now_micros,
    }
}

pub(crate) fn opt_details(
    details: &Option<ReceiptPpobDetailsView>,
) -> Option<FfiReceiptPpobDetailsView> {
    details.as_ref().map(from_engine_receipt_ppob_details)
}

pub(crate) fn opt_intent(snap: &Option<ClientPpobIntentSnapshot>) -> Option<FfiPpobIntentView> {
    snap.as_ref().map(from_engine_ppob_intent_snapshot)
}
