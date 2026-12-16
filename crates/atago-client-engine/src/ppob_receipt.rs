//! 32-column thermal ESC/POS formatting helpers for `ReceiptKind::PpobReceipt` (`RFC 12B-4 §5.4`).
//!
//! Strictly Zero-HPP: renders only product info, masked customer target, customer price, biller
//! status, and full non-truncated Token/SN lines (`<= 32` characters per line).

use atago_core::ppob_common::PpobProductKind;

use crate::constants::RECEIPT_WIDTH_CHARS;
use crate::receipt::{format_idr_minor, format_two_col, BuildReceiptInput, ReceiptKind};

const fn kind_label(kind: PpobProductKind) -> &'static str {
    match kind {
        PpobProductKind::Prepaid => "PRABAYAR",
        PpobProductKind::Postpaid => "PASCABAYAR",
    }
}

fn push_wrapped_exact(out: &mut Vec<String>, text: &str, width: usize) {
    if text.is_empty() || width == 0 {
        return;
    }
    let mut current = String::new();
    let mut count: usize = 0;
    for ch in text.chars() {
        if count >= width {
            out.push(core::mem::take(&mut current));
            count = 0;
        }
        current.push(ch);
        count = count.saturating_add(1);
    }
    if !current.is_empty() {
        out.push(current);
    }
}

fn push_labeled_wrapped(out: &mut Vec<String>, label: &str, value: &str) {
    let combined = format!("{label}{value}");
    push_wrapped_exact(out, &combined, RECEIPT_WIDTH_CHARS);
}

/// Appends the PPOB product, masked target, status, and reference section (`<= 32` cols/line).
pub(crate) fn push_ppob_details(out: &mut Vec<String>, input: &BuildReceiptInput, separator: &str) {
    if input.kind != ReceiptKind::PpobReceipt {
        return;
    }
    let Some(ref ppob) = input.ppob_details else {
        return;
    };
    push_labeled_wrapped(out, "Produk : ", &ppob.product_name);
    push_labeled_wrapped(out, "Kode   : ", &ppob.product_code);
    push_labeled_wrapped(out, "Jenis  : ", kind_label(ppob.product_kind));
    push_labeled_wrapped(out, "Tujuan : ", &ppob.customer_target_masked);
    push_labeled_wrapped(out, "Status : ", ppob.biller_status.receipt_label());
    if let Some(ref bref) = ppob.biller_ref {
        if !bref.is_empty() {
            push_labeled_wrapped(out, "Ref    : ", bref);
        }
    }
    out.push(separator.to_owned());
}

/// Appends optional bill principal and customer admin fee rows before `TOTAL BAYAR`.
pub(crate) fn push_ppob_amounts(out: &mut Vec<String>, input: &BuildReceiptInput) {
    if input.kind != ReceiptKind::PpobReceipt {
        return;
    }
    let Some(ref ppob) = input.ppob_details else {
        return;
    };
    if ppob.bill_amount_minor > 0 && ppob.bill_amount_minor != input.total_minor {
        out.push(format_two_col(
            "TAGIHAN",
            &format_idr_minor(ppob.bill_amount_minor),
            RECEIPT_WIDTH_CHARS,
        ));
    }
    if ppob.customer_admin_minor > 0 {
        out.push(format_two_col(
            "ADMIN",
            &format_idr_minor(ppob.customer_admin_minor),
            RECEIPT_WIDTH_CHARS,
        ));
    }
}

/// Appends full wrapped Token PLN / Serial Number lines (`<= 32` cols/line, never truncated).
pub(crate) fn push_ppob_token(out: &mut Vec<String>, input: &BuildReceiptInput, separator: &str) {
    if input.kind != ReceiptKind::PpobReceipt {
        return;
    }
    let Some(ref ppob) = input.ppob_details else {
        return;
    };
    let Some(ref sn) = ppob.serial_or_token else {
        return;
    };
    if sn.is_empty() {
        return;
    }
    out.push(separator.to_owned());
    out.push("TOKEN / SN:".to_owned());
    push_wrapped_exact(out, sn, RECEIPT_WIDTH_CHARS);
}
