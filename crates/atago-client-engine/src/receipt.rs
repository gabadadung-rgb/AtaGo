//! Integer-only thermal `ReceiptViewState` builder (`SAD §2.1, ADR-0122 §4.1`).

use atago_core::ids::{ActorId, EventId, ItemId};
use atago_core::pos_m1::QTY_SCALE;

use crate::constants::RECEIPT_WIDTH_CHARS;

/// Whether the printed receipt represents a `"sale"` or `"sale_reversal"` (void).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiptKind {
    Sale,
    SaleReversal,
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
    pub lines: Vec<ReceiptLineView>,
    pub total_minor: i64,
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
    pub lines: Vec<ReceiptLineView>,
    pub total_minor: i64,
    pub cash_received_minor: Option<i64>,
    pub change_minor: Option<i64>,
}

/// Builds a 32-column thermal [`ReceiptViewState`] using exact integer arithmetic only.
pub fn build_receipt_view(input: BuildReceiptInput) -> ReceiptViewState {
    let mut escpos_lines = Vec::new();
    let separator = "-".repeat(RECEIPT_WIDTH_CHARS);
    push_receipt_header(&mut escpos_lines, &input, &separator);
    push_receipt_items(&mut escpos_lines, input.kind, &input.lines, &separator);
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
        lines: input.lines,
        total_minor: input.total_minor,
        cash_received_minor: input.cash_received_minor,
        change_minor: input.change_minor,
        escpos_lines,
        escpos_text,
    }
}

fn push_receipt_header(out: &mut Vec<String>, input: &BuildReceiptInput, separator: &str) {
    out.push(center_text(&input.store_name, RECEIPT_WIDTH_CHARS));
    let title = match input.kind {
        ReceiptKind::Sale => "STRUK PENJUALAN",
        ReceiptKind::SaleReversal => "STRUK VOID / BATAL",
    };
    out.push(center_text(title, RECEIPT_WIDTH_CHARS));
    out.push(format!(
        "No: {}",
        short_hex_prefix(input.receipt_id.as_bytes())
    ));
    if let Some(orig) = input.reversal_of {
        out.push(format!("Batal: {}", short_hex_prefix(orig.as_bytes())));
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
    for line in lines {
        out.push(truncate_chars(&line.item_name, RECEIPT_WIDTH_CHARS));
        let qty_str = format_qty_scaled(line.qty_scaled);
        let unit_str = format_idr_minor(line.unit_price_minor);
        let left = format!("  {qty_str} x {unit_str}");
        let sub = match kind {
            ReceiptKind::Sale => format_idr_minor(line.subtotal_minor),
            ReceiptKind::SaleReversal => format!("-{}", format_idr_minor(line.subtotal_minor)),
        };
        out.push(format_two_col(&left, &sub, RECEIPT_WIDTH_CHARS));
    }
    out.push(separator.to_owned());
}

fn push_receipt_totals(out: &mut Vec<String>, input: &BuildReceiptInput, separator: &str) {
    let (label, total_str) = match input.kind {
        ReceiptKind::Sale => ("TOTAL", format_idr_minor(input.total_minor)),
        ReceiptKind::SaleReversal => (
            "TOTAL VOID",
            format!("-{}", format_idr_minor(input.total_minor)),
        ),
    };
    out.push(format_two_col(label, &total_str, RECEIPT_WIDTH_CHARS));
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

fn format_two_col(left: &str, right: &str, width: usize) -> String {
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
