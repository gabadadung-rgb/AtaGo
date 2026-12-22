//! Zone-split thermal picking slip builder (32-column ESC/POS, Zero-Price, Zero-HPP, Zero-PII)
//! (`ADR-0174` P3/S4, `RFC 12B-5` P3/S4).
//!
//! Splits order items into `HeavyWarehouse` and `HighValueCounter` slips with exact integer
//! `TOTAL KOLI`, optional *Titip Sisa* (remaining uncollected qty), offline QR commitment
//! (`ATAGO_RECEIPT_QR_V1:`), and mandatory `[SALINAN #N]` stamp from `PrintCopyCounter`.
//! Selling prices, rupiah subtotals, HPP/margin, and raw customer PII are NEVER emitted.

use atago_core::constants::UUID_LEN;
use atago_core::error::DomainError;
use atago_core::fulfillment::{
    FulfillmentStatus, PrintCopyCounter, ReceiptQrCommitment, RECEIPT_QR_DOMAIN,
};
use atago_core::ids::ItemId;
use atago_core::pos_m1::QTY_SCALE;

use crate::constants::RECEIPT_WIDTH_CHARS;

const QR_DOMAIN_STR: &str = "ATAGO_RECEIPT_QR_V1:";
const SEPARATOR: &str = "--------------------------------";
const NIL_ID: [u8; UUID_LEN] = [0u8; UUID_LEN];

/// Physical fulfillment zone used to split picking slips (`RFC 12B-5 S4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WarehouseZone {
    HeavyWarehouse,
    HighValueCounter,
}

impl WarehouseZone {
    /// Human-readable header label printed on the 32-column thermal picking slip.
    pub const fn as_header_label(self) -> &'static str {
        match self {
            Self::HeavyWarehouse => "GUDANG BERAT / KARUNGAN",
            Self::HighValueCounter => "KONTER NILAI TINGGI",
        }
    }
}

/// One line item supplied to the zone-split picking slip builder (Zero-Price, Zero-HPP).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PickingSlipItemInput {
    pub item_id: ItemId,
    pub item_name: String,
    pub qty_ordered_scaled: i64,
    pub qty_collected_scaled: i64,
    pub unit_label: String,
    pub zone: WarehouseZone,
    pub koli_count: u64,
}

/// Complete input for rendering one or two zone-split picking slips.
#[derive(Debug, Clone)]
pub struct PickingSlipInput<'a> {
    pub ticket_id: [u8; UUID_LEN],
    pub sale_id: [u8; UUID_LEN],
    pub store_name: String,
    pub status: FulfillmentStatus,
    pub items: Vec<PickingSlipItemInput>,
    pub qr_commitment: &'a ReceiptQrCommitment,
    pub print_copy_counts: &'a PrintCopyCounter,
}

/// One computed line inside a single warehouse zone slip (exact integers, zero prices).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PickingSlipZoneLine {
    pub item_id: ItemId,
    pub item_name: String,
    pub unit_label: String,
    pub qty_ordered_scaled: i64,
    pub qty_collected_scaled: i64,
    pub qty_remaining_scaled: i64,
    pub over_collected: bool,
    pub koli_count: u64,
}

/// Rendered zone-specific picking slip ready for 32-column thermal ESC/POS output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZonePickingSlipView {
    pub zone: WarehouseZone,
    pub ticket_id: [u8; UUID_LEN],
    pub sale_id: [u8; UUID_LEN],
    pub status: FulfillmentStatus,
    pub copy_stamp: Option<String>,
    pub has_titip_sisa: bool,
    pub total_koli: u64,
    pub qr_payload_text: String,
    pub lines: Vec<PickingSlipZoneLine>,
    pub escpos_lines: Vec<String>,
    pub escpos_text: String,
}

/// Builds zone-split picking slips for `HeavyWarehouse` and `HighValueCounter`.
///
/// Omits empty zones. Rejects empty item lists, nil IDs, mismatched QR `sale_id`,
/// non-positive ordered quantities, negative collected quantities, or `u64` koli overflow.
pub fn build_zone_split_picking_slips(
    input: PickingSlipInput<'_>,
) -> Result<Vec<ZonePickingSlipView>, DomainError> {
    validate_slip_input(&input)?;
    let qr_payload_text = format_qr_payload(input.qr_commitment);
    let copy_stamp = input.print_copy_counts.copy_stamp();

    let mut heavy = Vec::new();
    let mut counter = Vec::new();
    for item in input.items {
        let line = build_zone_line(item)?;
        let zone = line.0;
        match zone {
            WarehouseZone::HeavyWarehouse => heavy.push(line.1),
            WarehouseZone::HighValueCounter => counter.push(line.1),
        }
    }

    let mut slips = Vec::with_capacity(2);
    if !heavy.is_empty() {
        slips.push(render_zone_slip(
            RenderZoneSlipParams {
                zone: WarehouseZone::HeavyWarehouse,
                ticket_id: &input.ticket_id,
                sale_id: &input.sale_id,
                store_name: &input.store_name,
                status: input.status,
                copy_stamp: copy_stamp.clone(),
                qr_payload_text: &qr_payload_text,
            },
            heavy,
        )?);
    }
    if !counter.is_empty() {
        slips.push(render_zone_slip(
            RenderZoneSlipParams {
                zone: WarehouseZone::HighValueCounter,
                ticket_id: &input.ticket_id,
                sale_id: &input.sale_id,
                store_name: &input.store_name,
                status: input.status,
                copy_stamp,
                qr_payload_text: &qr_payload_text,
            },
            counter,
        )?);
    }
    Ok(slips)
}

struct RenderZoneSlipParams<'a> {
    zone: WarehouseZone,
    ticket_id: &'a [u8; UUID_LEN],
    sale_id: &'a [u8; UUID_LEN],
    store_name: &'a str,
    status: FulfillmentStatus,
    copy_stamp: Option<String>,
    qr_payload_text: &'a str,
}

fn validate_slip_input(input: &PickingSlipInput<'_>) -> Result<(), DomainError> {
    if input.ticket_id == NIL_ID || input.sale_id == NIL_ID || input.items.is_empty() {
        return Err(DomainError::InvalidPosPayload);
    }
    if input.qr_commitment.sale_id != input.sale_id {
        return Err(DomainError::InvalidPosPayload);
    }
    Ok(())
}

fn build_zone_line(
    item: PickingSlipItemInput,
) -> Result<(WarehouseZone, PickingSlipZoneLine), DomainError> {
    if item.qty_ordered_scaled <= 0 || item.qty_collected_scaled < 0 {
        return Err(DomainError::InvalidPosPayload);
    }
    let over_collected = item.qty_collected_scaled > item.qty_ordered_scaled;
    let qty_remaining_scaled = if over_collected {
        0
    } else {
        item.qty_ordered_scaled
            .saturating_sub(item.qty_collected_scaled)
    };
    let line = PickingSlipZoneLine {
        item_id: item.item_id,
        item_name: item.item_name,
        unit_label: item.unit_label,
        qty_ordered_scaled: item.qty_ordered_scaled,
        qty_collected_scaled: item.qty_collected_scaled,
        qty_remaining_scaled,
        over_collected,
        koli_count: item.koli_count,
    };
    Ok((item.zone, line))
}

fn render_zone_slip(
    params: RenderZoneSlipParams<'_>,
    lines: Vec<PickingSlipZoneLine>,
) -> Result<ZonePickingSlipView, DomainError> {
    let mut total_koli: u64 = 0;
    let mut has_titip_sisa = false;
    for line in &lines {
        total_koli = total_koli
            .checked_add(line.koli_count)
            .ok_or(DomainError::InvalidPosPayload)?;
        if line.qty_collected_scaled > 0 && line.qty_remaining_scaled > 0 {
            has_titip_sisa = true;
        }
    }

    let mut escpos_lines = Vec::new();
    push_slip_header(&mut escpos_lines, &params);
    push_slip_items(&mut escpos_lines, &lines);
    push_slip_footer(
        &mut escpos_lines,
        total_koli,
        has_titip_sisa,
        params.qr_payload_text,
    );
    let escpos_text = escpos_lines.join("\n");

    Ok(ZonePickingSlipView {
        zone: params.zone,
        ticket_id: *params.ticket_id,
        sale_id: *params.sale_id,
        status: params.status,
        copy_stamp: params.copy_stamp,
        has_titip_sisa,
        total_koli,
        qr_payload_text: params.qr_payload_text.to_owned(),
        lines,
        escpos_lines,
        escpos_text,
    })
}

fn push_slip_header(out: &mut Vec<String>, params: &RenderZoneSlipParams<'_>) {
    out.push(center_text(params.store_name, RECEIPT_WIDTH_CHARS));
    out.push(center_text("SLIP AMBIL GUDANG", RECEIPT_WIDTH_CHARS));
    out.push(center_text(
        params.zone.as_header_label(),
        RECEIPT_WIDTH_CHARS,
    ));
    if let Some(ref stamp) = params.copy_stamp {
        out.push(center_text(stamp, RECEIPT_WIDTH_CHARS));
    }
    out.push(SEPARATOR.to_owned());
    out.push(format!("Tiket: {}", short_hex_prefix(params.ticket_id)));
    out.push(format!("Nota : {}", short_hex_prefix(params.sale_id)));
    out.push(format!("Status: {}", status_display_label(params.status)));
    out.push(SEPARATOR.to_owned());
}

fn push_slip_items(out: &mut Vec<String>, lines: &[PickingSlipZoneLine]) {
    for line in lines {
        let name = truncate_chars(&line.item_name, RECEIPT_WIDTH_CHARS);
        out.push(name);
        let unit = if line.unit_label.trim().is_empty() {
            "unit"
        } else {
            line.unit_label.trim()
        };
        let ordered = format_scaled_qty(line.qty_ordered_scaled);
        let detail = format!("  {ordered} {unit} ({} koli)", line.koli_count);
        out.push(truncate_chars(&detail, RECEIPT_WIDTH_CHARS));
        if line.qty_collected_scaled > 0 && line.qty_remaining_scaled > 0 {
            let taken = format_scaled_qty(line.qty_collected_scaled);
            let rem = format_scaled_qty(line.qty_remaining_scaled);
            let titip = format!("  AMBIL:{taken} SISA:{rem} {unit}");
            out.push(truncate_chars(&titip, RECEIPT_WIDTH_CHARS));
        } else if line.over_collected {
            out.push("  PERLU CEK: LEBIH AMBIL".to_owned());
        }
    }
    out.push(SEPARATOR.to_owned());
}

fn push_slip_footer(
    out: &mut Vec<String>,
    total_koli: u64,
    has_titip_sisa: bool,
    qr_payload_text: &str,
) {
    out.push(format!("TOTAL KOLI: {total_koli}"));
    if has_titip_sisa {
        out.push(center_text("TITIP SISA AKTIF", RECEIPT_WIDTH_CHARS));
    }
    out.push(SEPARATOR.to_owned());
    out.push(format!("QR: {QR_DOMAIN_STR}"));
    let body = qr_payload_text
        .strip_prefix(QR_DOMAIN_STR)
        .unwrap_or(qr_payload_text);
    for chunk in chunk_chars(body, RECEIPT_WIDTH_CHARS) {
        out.push(chunk);
    }
    debug_assert_eq!(RECEIPT_QR_DOMAIN, QR_DOMAIN_STR.as_bytes());
}

/// Formats a price-free offline QR commitment string: `ATAGO_RECEIPT_QR_V1:<sale_hex>:<hash8_hex>`.
pub fn format_qr_payload(commitment: &ReceiptQrCommitment) -> String {
    let mut out = String::with_capacity(QR_DOMAIN_STR.len() + 32 + 1 + 16);
    out.push_str(QR_DOMAIN_STR);
    push_hex(&mut out, &commitment.sale_id);
    out.push(':');
    push_hex(&mut out, &commitment.hash_8byte);
    out
}

const fn status_display_label(status: FulfillmentStatus) -> &'static str {
    match status {
        FulfillmentStatus::AwaitingPaymentCheck => "MENUNGGU CEK BAYAR",
        FulfillmentStatus::PendingPickup => "SIAP DIAMBIL",
        FulfillmentStatus::PartiallyCollected => "TITIP SISA",
        FulfillmentStatus::HandedOver => "SELESAI DIAMBIL",
    }
}

fn format_scaled_qty(qty_scaled: i64) -> String {
    let scale = i64::try_from(QTY_SCALE).unwrap_or(10_000);
    let whole = qty_scaled / scale;
    let frac = (qty_scaled % scale).unsigned_abs();
    if frac == 0 {
        return whole.to_string();
    }
    let frac_str = format!("{frac:04}");
    let trimmed = frac_str.trim_end_matches('0');
    format!("{whole}.{trimmed}")
}

fn short_hex_prefix(bytes: &[u8]) -> String {
    let take = bytes.len().min(6);
    let mut out = String::with_capacity(take * 2);
    if let Some(slice) = bytes.get(..take) {
        push_hex(&mut out, slice);
    }
    out
}

fn push_hex(out: &mut String, bytes: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &b in bytes {
        let hi = usize::from(b >> 4);
        let lo = usize::from(b & 0x0f);
        if let (Some(&hc), Some(&lc)) = (HEX.get(hi), HEX.get(lo)) {
            out.push(char::from(hc));
            out.push(char::from(lc));
        }
    }
}

fn center_text(text: &str, width: usize) -> String {
    let truncated = truncate_chars(text.trim(), width);
    let len = truncated.chars().count();
    if len >= width {
        return truncated;
    }
    let pad = (width - len) / 2;
    let mut out = String::with_capacity(width);
    for _ in 0..pad {
        out.push(' ');
    }
    out.push_str(&truncated);
    out
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    text.chars().take(max_chars).collect()
}

fn chunk_chars(text: &str, width: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    for ch in text.chars() {
        current.push(ch);
        if current.chars().count() >= width {
            out.push(std::mem::take(&mut current));
        }
    }
    if !current.is_empty() {
        out.push(current);
    }
    out
}
