//! Integer-only cart calculation and POS M-1 CBOR payload builders (ADR-0121, ADR-0141).
//!
//! Zero floating-point arithmetic is permitted (`CLAUDE.md §5.1`).

use atago_core::constants::{MAX_JOURNAL_ENTRIES, UUID_LEN};
use atago_core::ids::{ActorId, EventId, ItemId};
use atago_core::pos_m1::{
    encode_sale_payload, encode_sale_reversal_payload, parse_sale_payload,
    parse_sale_reversal_payload, verify_reversal_matches_parent_sale, SaleItemLine, SaleJournalIds,
    SaleReversalSpec, SaleSpec, QTY_SCALE,
};

use crate::types::{WebCartLine, WebErrorCode, WebReceiptLineView, WebReceiptPreview};

/// Computes exact integer line subtotal `(qty_scaled * unit_price_minor) / 10_000`
/// and aggregates the total minor amount using checked `i64` arithmetic.
pub fn build_receipt_preview_readonly(
    lines: &[WebCartLine],
    step_up_threshold_minor: i64,
) -> Result<WebReceiptPreview, WebErrorCode> {
    if lines.is_empty() || lines.len() > MAX_JOURNAL_ENTRIES || step_up_threshold_minor < 0 {
        return Err(WebErrorCode::InvalidQuantityOrAmount);
    }

    let scale = i128::from(QTY_SCALE);
    let mut views = Vec::with_capacity(lines.len());
    let mut total_minor: i64 = 0;

    for line in lines {
        if line.qty_scaled <= 0 || line.unit_price_minor <= 0 {
            return Err(WebErrorCode::InvalidQuantityOrAmount);
        }
        let product = i128::from(line.qty_scaled)
            .checked_mul(i128::from(line.unit_price_minor))
            .ok_or(WebErrorCode::AmountOverflow)?;
        if product % scale != 0 {
            return Err(WebErrorCode::InvalidQuantityOrAmount);
        }
        let subtotal_i128 = product / scale;
        let subtotal_minor =
            i64::try_from(subtotal_i128).map_err(|_| WebErrorCode::AmountOverflow)?;
        if subtotal_minor <= 0 {
            return Err(WebErrorCode::InvalidQuantityOrAmount);
        }
        total_minor = total_minor
            .checked_add(subtotal_minor)
            .ok_or(WebErrorCode::AmountOverflow)?;

        views.push(WebReceiptLineView {
            item_id: line.item_id,
            sku: line.sku.clone(),
            item_name: line.item_name.clone(),
            unit_price_minor: line.unit_price_minor,
            qty_scaled: line.qty_scaled,
            subtotal_minor,
        });
    }

    let step_up_required = step_up_threshold_minor > 0 && total_minor >= step_up_threshold_minor;

    Ok(WebReceiptPreview {
        total_items_count: views.len(),
        lines: views,
        total_minor,
        step_up_required,
    })
}

/// Builds a canonical deterministic CBOR `"sale"` payload (`ADR-0121`) from validated UI lines.
pub fn encode_vt_sale_payload_readonly(
    actor_id: &[u8; UUID_LEN],
    lines: &[WebCartLine],
    debit_cash_entry_id: &[u8; UUID_LEN],
    credit_sales_entry_id: &[u8; UUID_LEN],
) -> Result<Vec<u8>, WebErrorCode> {
    if lines.is_empty() || debit_cash_entry_id == credit_sales_entry_id {
        return Err(WebErrorCode::InvalidQuantityOrAmount);
    }

    let mut sale_items = Vec::with_capacity(lines.len());
    for line in lines {
        let qty_u64 =
            u64::try_from(line.qty_scaled).map_err(|_| WebErrorCode::InvalidQuantityOrAmount)?;
        let price_u64 = u64::try_from(line.unit_price_minor)
            .map_err(|_| WebErrorCode::InvalidQuantityOrAmount)?;
        if qty_u64 == 0 || price_u64 == 0 {
            return Err(WebErrorCode::InvalidQuantityOrAmount);
        }
        let item =
            SaleItemLine::from_qty_and_price(ItemId::from_bytes(line.item_id), qty_u64, price_u64)
                .map_err(|_| WebErrorCode::InvalidQuantityOrAmount)?;
        sale_items.push(item);
    }

    let spec = SaleSpec {
        actor_id: ActorId::from_bytes(*actor_id),
        items: sale_items,
        journal_ids: SaleJournalIds {
            debit_cash_entry_id: *debit_cash_entry_id,
            credit_sales_entry_id: *credit_sales_entry_id,
        },
    };
    encode_sale_payload(&spec).map_err(|_| WebErrorCode::InvalidPayloadShape)
}

/// Builds and cross-checks a canonical deterministic CBOR `"sale_reversal"` payload (`ADR-0121`).
pub fn encode_vt_sale_reversal_payload_readonly(
    actor_id: &[u8; UUID_LEN],
    parent_event_id: &[u8; UUID_LEN],
    parent_sale_payload: &[u8],
    replacement_entry_ids: &[[u8; UUID_LEN]],
) -> Result<Vec<u8>, WebErrorCode> {
    let parent_sale =
        parse_sale_payload(parent_sale_payload).map_err(|_| WebErrorCode::InvalidPayloadShape)?;
    let spec = SaleReversalSpec {
        actor_id: ActorId::from_bytes(*actor_id),
        parent_event_id: EventId::from_bytes(*parent_event_id),
        parent_sale_payload,
        replacement_entry_ids: replacement_entry_ids.to_vec(),
    };
    let reversal_bytes =
        encode_sale_reversal_payload(&spec).map_err(|_| WebErrorCode::InvalidPayloadShape)?;
    let decoded_reversal = parse_sale_reversal_payload(&reversal_bytes)
        .map_err(|_| WebErrorCode::InvalidPayloadShape)?;
    verify_reversal_matches_parent_sale(&parent_sale, &decoded_reversal)
        .map_err(|_| WebErrorCode::InvalidPayloadShape)?;
    Ok(reversal_bytes)
}
