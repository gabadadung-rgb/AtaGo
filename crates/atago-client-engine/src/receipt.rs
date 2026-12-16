//! Integer-only thermal `ReceiptViewState` builder (`SAD §2.1, §6.2 #5, ADR-0122, ADR-0169`).
//!
//! Strictly Zero-HPP: never carries cost price, COGS, or margin fields.

use atago_core::ids::{ActorId, EventId, ItemId};
use atago_core::pos_m1::QTY_SCALE;

use crate::constants::RECEIPT_WIDTH_CHARS;
use crate::ppob_types::ReceiptPpobDetailsView;

/// All cashier-facing thermal receipt & proof kinds (`ADR-0169` D5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiptKind {
    Sale,
    SaleReversal,
    SalesReturn,
    CustomerDeposit,
    DebtSettlement,
    ContainerLoanReturn,
    ContainerDepositRefund,
    SupplierContainerExchange,
    PpobReceipt,
}

/// One line item on a thermal receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptLineView {
    pub item_id: ItemId,
    pub sku: Option<String>,
    pub item_name: String,
    pub qty_scaled: u64,
    pub unit_price_minor: i64,
    pub subtotal_minor: i64,
}

/// One payment method leg printed on a multi-payment receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptPaymentLegView {
    pub method_label: String,
    pub amount_minor: i64,
}

/// One returnable container movement summary printed on a receipt (Zero-HPP).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptContainerSummaryView {
    pub container_item_id: ItemId,
    pub item_name: String,
    pub sold_full_qty_scaled: u64,
    pub empty_returned_qty_scaled: u64,
    pub bought_or_deposit_qty_scaled: u64,
    pub loan_qty_scaled: u64,
}

/// Complete receipt view & ESC/POS-ready 32-column text generated strictly inside Rust.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptViewState {
    pub receipt_id: EventId,
    pub kind: ReceiptKind,
    pub store_name: String,
    pub occurred_at_micros: i64,
    pub cashier_actor_id: ActorId,
    pub approver_actor_id: Option<ActorId>,
    pub reversal_of: Option<EventId>,
    pub receipt_seq: Option<u64>,
    pub order_label: Option<String>,
    pub lines: Vec<ReceiptLineView>,
    pub discount_minor: i64,
    pub service_charge_minor: i64,
    pub tax_minor: i64,
    pub rounding_minor: i64,
    pub total_minor: i64,
    pub payment_legs: Vec<ReceiptPaymentLegView>,
    pub container_summary: Vec<ReceiptContainerSummaryView>,
    pub ppob_details: Option<ReceiptPpobDetailsView>,
    pub note: Option<String>,
    pub cash_received_minor: Option<i64>,
    pub change_minor: Option<i64>,
    pub escpos_lines: Vec<String>,
    pub escpos_text: String,
}

/// Input parameters for constructing a [`ReceiptViewState`].
pub struct BuildReceiptInput {
    pub receipt_id: EventId,
    pub kind: ReceiptKind,
    pub store_name: String,
    pub occurred_at_micros: i64,
    pub cashier_actor_id: ActorId,
    pub approver_actor_id: Option<ActorId>,
    pub reversal_of: Option<EventId>,
    pub receipt_seq: Option<u64>,
    pub order_label: Option<String>,
    pub lines: Vec<ReceiptLineView>,
    pub discount_minor: i64,
    pub service_charge_minor: i64,
    pub tax_minor: i64,
    pub rounding_minor: i64,
    pub total_minor: i64,
    pub payment_legs: Vec<ReceiptPaymentLegView>,
    pub container_summary: Vec<ReceiptContainerSummaryView>,
    pub ppob_details: Option<ReceiptPpobDetailsView>,
    pub note: Option<String>,
    pub cash_received_minor: Option<i64>,
    pub change_minor: Option<i64>,
}

/// Builds a 32-column thermal [`ReceiptViewState`] using exact integer arithmetic only.
pub fn build_receipt_view(input: BuildReceiptInput) -> ReceiptViewState {
    let mut escpos_lines = Vec::new();
    let separator = "-".repeat(RECEIPT_WIDTH_CHARS);
    push_receipt_header(&mut escpos_lines, &input, &separator);
    push_receipt_items(&mut escpos_lines, input.kind, &input.lines, &separator);
    push_receipt_containers(&mut escpos_lines, &input.container_summary, &separator);
    crate::ppob_receipt::push_ppob_details(&mut escpos_lines, &input, &separator);
    push_receipt_totals(&mut escpos_lines, &input, &separator);

    let escpos_text = escpos_lines.join("\n");
    ReceiptViewState {
        receipt_id: input.receipt_id,
        kind: input.kind,
        store_name: input.store_name,
        occurred_at_micros: input.occurred_at_micros,
        cashier_actor_id: input.cashier_actor_id,
        approver_actor_id: input.approver_actor_id,
        reversal_of: input.reversal_of,
        receipt_seq: input.receipt_seq,
        order_label: input.order_label,
        lines: input.lines,
        discount_minor: input.discount_minor,
        service_charge_minor: input.service_charge_minor,
        tax_minor: input.tax_minor,
        rounding_minor: input.rounding_minor,
        total_minor: input.total_minor,
        payment_legs: input.payment_legs,
        container_summary: input.container_summary,
        ppob_details: input.ppob_details,
        note: input.note,
        cash_received_minor: input.cash_received_minor,
        change_minor: input.change_minor,
        escpos_lines,
        escpos_text,
    }
}

const fn receipt_title(kind: ReceiptKind) -> &'static str {
    match kind {
        ReceiptKind::Sale => "STRUK PENJUALAN",
        ReceiptKind::SaleReversal => "STRUK VOID / BATAL",
        ReceiptKind::SalesReturn => "STRUK RETUR PENJUALAN",
        ReceiptKind::CustomerDeposit => "BUKTI UANG MUKA",
        ReceiptKind::DebtSettlement => "BUKTI PELUNASAN PIUTANG",
        ReceiptKind::ContainerLoanReturn => "BUKTI KEMBALI WADAH",
        ReceiptKind::ContainerDepositRefund => "BUKTI REFUND JAMINAN",
        ReceiptKind::SupplierContainerExchange => "BUKTI TUKAR WADAH AGEN",
        ReceiptKind::PpobReceipt => "STRUK TRANSAKSI PPOB",
    }
}

const fn receipt_total_label(kind: ReceiptKind) -> &'static str {
    match kind {
        ReceiptKind::Sale => "TOTAL",
        ReceiptKind::SaleReversal => "TOTAL VOID",
        ReceiptKind::SalesReturn => "TOTAL RETUR",
        ReceiptKind::CustomerDeposit => "UANG MUKA",
        ReceiptKind::DebtSettlement => "TOTAL BAYAR",
        ReceiptKind::ContainerLoanReturn => "TOTAL WADAH",
        ReceiptKind::ContainerDepositRefund => "TOTAL REFUND",
        ReceiptKind::SupplierContainerExchange => "TOTAL TUKAR",
        ReceiptKind::PpobReceipt => "TOTAL BAYAR",
    }
}

fn push_receipt_header(out: &mut Vec<String>, input: &BuildReceiptInput, separator: &str) {
    out.push(center_text(&input.store_name, RECEIPT_WIDTH_CHARS));
    out.push(center_text(receipt_title(input.kind), RECEIPT_WIDTH_CHARS));
    if let Some(seq) = input.receipt_seq {
        out.push(format!("Struk: #{seq}"));
    }
    out.push(format!(
        "No: {}",
        short_hex_prefix(input.receipt_id.as_bytes())
    ));
    if let Some(ref label) = input.order_label {
        if !label.is_empty() {
            out.push(truncate_chars(
                &format!("Ket: {label}"),
                RECEIPT_WIDTH_CHARS,
            ));
        }
    }
    if let Some(orig) = input.reversal_of {
        out.push(format!("Ref: {}", short_hex_prefix(orig.as_bytes())));
    }
    out.push(format!(
        "Kasir: {}",
        short_hex_prefix(input.cashier_actor_id.as_bytes())
    ));
    if let Some(approver) = input.approver_actor_id {
        out.push(format!(
            "Otorisator: {}",
            short_hex_prefix(approver.as_bytes())
        ));
    }
    out.push(separator.to_owned());
}

fn push_receipt_items(
    out: &mut Vec<String>,
    kind: ReceiptKind,
    lines: &[ReceiptLineView],
    separator: &str,
) {
    if lines.is_empty() {
        return;
    }
    for line in lines {
        out.push(truncate_chars(&line.item_name, RECEIPT_WIDTH_CHARS));
        let qty_str = format_qty_scaled(line.qty_scaled);
        let unit_str = format_idr_minor(line.unit_price_minor);
        let left = format!("  {qty_str} x {unit_str}");
        let sub = match kind {
            ReceiptKind::SaleReversal | ReceiptKind::SalesReturn => {
                format!("-{}", format_idr_minor(line.subtotal_minor))
            }
            _ => format_idr_minor(line.subtotal_minor),
        };
        out.push(format_two_col(&left, &sub, RECEIPT_WIDTH_CHARS));
    }
    out.push(separator.to_owned());
}

fn push_receipt_containers(
    out: &mut Vec<String>,
    containers: &[ReceiptContainerSummaryView],
    separator: &str,
) {
    if containers.is_empty() {
        return;
    }
    out.push("WADAH TUKAR".to_owned());
    for row in containers {
        out.push(truncate_chars(&row.item_name, RECEIPT_WIDTH_CHARS));
        let summary = format!(
            "  Isi:{} Ksg:{} B/J:{} Pjm:{}",
            format_qty_scaled(row.sold_full_qty_scaled),
            format_qty_scaled(row.empty_returned_qty_scaled),
            format_qty_scaled(row.bought_or_deposit_qty_scaled),
            format_qty_scaled(row.loan_qty_scaled),
        );
        out.push(truncate_chars(&summary, RECEIPT_WIDTH_CHARS));
    }
    out.push(separator.to_owned());
}

fn push_receipt_adjustments(out: &mut Vec<String>, input: &BuildReceiptInput) {
    if input.discount_minor > 0 {
        out.push(format_two_col(
            "DISKON",
            &format!("-{}", format_idr_minor(input.discount_minor)),
            RECEIPT_WIDTH_CHARS,
        ));
    }
    if input.service_charge_minor > 0 {
        out.push(format_two_col(
            "LAYANAN",
            &format_idr_minor(input.service_charge_minor),
            RECEIPT_WIDTH_CHARS,
        ));
    }
    if input.tax_minor > 0 {
        out.push(format_two_col(
            "PAJAK",
            &format_idr_minor(input.tax_minor),
            RECEIPT_WIDTH_CHARS,
        ));
    }
    if input.rounding_minor != 0 {
        out.push(format_two_col(
            "BULAT",
            &format_idr_minor(input.rounding_minor),
            RECEIPT_WIDTH_CHARS,
        ));
    }
}

fn push_receipt_totals(out: &mut Vec<String>, input: &BuildReceiptInput, separator: &str) {
    push_receipt_adjustments(out, input);
    crate::ppob_receipt::push_ppob_amounts(out, input);
    let total_str = match input.kind {
        ReceiptKind::SaleReversal | ReceiptKind::SalesReturn => {
            format!("-{}", format_idr_minor(input.total_minor))
        }
        _ => format_idr_minor(input.total_minor),
    };
    out.push(format_two_col(
        receipt_total_label(input.kind),
        &total_str,
        RECEIPT_WIDTH_CHARS,
    ));
    for leg in &input.payment_legs {
        out.push(format_two_col(
            &leg.method_label,
            &format_idr_minor(leg.amount_minor),
            RECEIPT_WIDTH_CHARS,
        ));
    }
    if let Some(cash) = input.cash_received_minor {
        out.push(format_two_col(
            "TUNAI",
            &format_idr_minor(cash),
            RECEIPT_WIDTH_CHARS,
        ));
    }
    if let Some(change) = input.change_minor {
        out.push(format_two_col(
            "KEMBALI",
            &format_idr_minor(change),
            RECEIPT_WIDTH_CHARS,
        ));
    }
    crate::ppob_receipt::push_ppob_token(out, input, separator);
    if let Some(ref note) = input.note {
        if !note.is_empty() {
            out.push(truncate_chars(
                &format!("Catatan: {note}"),
                RECEIPT_WIDTH_CHARS,
            ));
        }
    }
    out.push(separator.to_owned());
    out.push(center_text("Terima kasih", RECEIPT_WIDTH_CHARS));
}

/// Formats integer minor IDR amount without floating-point arithmetic (`Rp15.000`).
pub fn format_idr_minor(amount: i64) -> String {
    let negative = amount < 0;
    let digits = amount.unsigned_abs().to_string();
    let mut grouped = String::with_capacity(digits.len().saturating_add(digits.len() / 3));
    let total = digits.len();
    for (idx, ch) in digits.chars().enumerate() {
        let rem = total.saturating_sub(idx);
        if idx > 0 && rem % 3 == 0 {
            grouped.push('.');
        }
        grouped.push(ch);
    }
    if negative {
        format!("-Rp{grouped}")
    } else {
        format!("Rp{grouped}")
    }
}

/// Formats `qty_scaled` (`QTY_SCALE = 10_000`) cleanly using integer division & modulo only.
pub fn format_qty_scaled(qty_scaled: u64) -> String {
    let whole = qty_scaled / QTY_SCALE;
    let frac = qty_scaled % QTY_SCALE;
    if frac == 0 {
        return whole.to_string();
    }
    let frac_padded = format!("{frac:04}");
    let trimmed = frac_padded.trim_end_matches('0');
    format!("{whole}.{trimmed}")
}

fn short_hex_prefix(bytes: &[u8; 16]) -> String {
    const HEX: [u8; 16] = *b"0123456789abcdef";
    let mut out = String::with_capacity(8);
    for b in bytes.iter().take(4) {
        if let Some(hi) = HEX.get(usize::from(b >> 4)) {
            out.push(char::from(*hi));
        }
        if let Some(lo) = HEX.get(usize::from(b & 0x0f)) {
            out.push(char::from(*lo));
        }
    }
    out
}

fn truncate_chars(text: &str, max_cols: usize) -> String {
    text.chars().take(max_cols).collect()
}

fn center_text(text: &str, width: usize) -> String {
    let trimmed = truncate_chars(text, width);
    let len = trimmed.chars().count();
    if len >= width {
        return trimmed;
    }
    let pad = width.saturating_sub(len) / 2;
    format!("{}{trimmed}", " ".repeat(pad))
}

pub(crate) fn format_two_col(left: &str, right: &str, width: usize) -> String {
    let right_len = right.chars().count();
    if right_len >= width {
        return truncate_chars(right, width);
    }
    let max_left = width.saturating_sub(right_len).saturating_sub(1);
    let left_trimmed = truncate_chars(left, max_left);
    let left_len = left_trimmed.chars().count();
    let spaces = width.saturating_sub(left_len).saturating_sub(right_len);
    format!("{left_trimmed}{}{right}", " ".repeat(spaces))
}
