//! Pure bounded JSON/hex codecs for Zero-HPP fulfillment, zone-split picking slips,
//! Sandbox Training Mode, and 90-Second Phone Rescue IPC routes (`12B-5γ5`).

use std::collections::BTreeMap;

use atago_client_engine::{
    FulfillmentStatus, PhoneRescueReport, PickingSlipItemInput, ReceiptQrCommitment, WarehouseZone,
    ZonePickingSlipView,
};
use atago_core::constants::UUID_LEN;
use atago_core::ids::ItemId;
use atago_vault_sql::fulfillment_types::{HandoverRecordOutcome, StoredFulfillmentTicket};

use crate::config::AgentError;
use crate::ipc_router::{hex16, json_quote, parse_hex_uuid, JsonVal};

pub(crate) const MAX_HEX_PAYLOAD_BYTES: usize = 64 * 1024;

pub(crate) fn decode_hex_bytes(raw: &str, max_bytes: usize) -> Result<Vec<u8>, AgentError> {
    let trimmed = raw.trim();
    if !trimmed.len().is_multiple_of(2) || trimmed.len() / 2 > max_bytes {
        return Err(AgentError::PeripheralIoFailed(
            "Payload hex tidak valid atau melebihi batas ukuran.".to_owned(),
        ));
    }
    let mut out = Vec::with_capacity(trimmed.len() / 2);
    let bytes = trimmed.as_bytes();
    let mut idx = 0usize;
    while let (Some(&hi), Some(&lo)) = (bytes.get(idx), bytes.get(idx.saturating_add(1))) {
        out.push((hex_nibble(hi)? << 4) | hex_nibble(lo)?);
        idx = idx.saturating_add(2);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, AgentError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(AgentError::PeripheralIoFailed(
            "Karakter hex tidak valid.".to_owned(),
        )),
    }
}

pub(crate) fn decode_hex_fixed<const N: usize>(raw: &str) -> Result<[u8; N], AgentError> {
    let bytes = decode_hex_bytes(raw, N)?;
    if bytes.len() != N {
        return Err(AgentError::PeripheralIoFailed(
            "Panjang payload hex tidak sesuai.".to_owned(),
        ));
    }
    let mut arr = [0u8; N];
    arr.copy_from_slice(&bytes);
    Ok(arr)
}

pub(crate) fn req_str(map: &BTreeMap<String, JsonVal>, key: &str) -> Result<String, AgentError> {
    match map.get(key) {
        Some(JsonVal::Str(s)) => Ok(s.clone()),
        _ => Err(AgentError::PeripheralIoFailed(format!(
            "Field wajib '{key}' tidak valid atau hilang."
        ))),
    }
}

pub(crate) fn req_uuid(
    map: &BTreeMap<String, JsonVal>,
    key: &str,
) -> Result<[u8; UUID_LEN], AgentError> {
    parse_hex_uuid(&req_str(map, key)?)
}

pub(crate) fn req_i64(map: &BTreeMap<String, JsonVal>, key: &str) -> Result<i64, AgentError> {
    match map.get(key) {
        Some(JsonVal::Int(v)) => Ok(*v),
        Some(JsonVal::Uint(u)) => i64::try_from(*u)
            .map_err(|_| AgentError::PeripheralIoFailed("Nilai integer melampaui i64.".to_owned())),
        _ => Err(AgentError::PeripheralIoFailed(format!(
            "Field wajib '{key}' harus berupa bilangan bulat."
        ))),
    }
}

pub(crate) fn req_u64(map: &BTreeMap<String, JsonVal>, key: &str) -> Result<u64, AgentError> {
    match map.get(key) {
        Some(JsonVal::Uint(u)) => Ok(*u),
        Some(JsonVal::Int(v)) if *v >= 0 => u64::try_from(*v)
            .map_err(|_| AgentError::PeripheralIoFailed("Nilai integer negatif.".to_owned())),
        _ => Err(AgentError::PeripheralIoFailed(format!(
            "Field wajib '{key}' harus berupa bilangan bulat non-negatif."
        ))),
    }
}

pub(crate) fn parse_zone(raw: &str) -> Result<WarehouseZone, AgentError> {
    match raw {
        "HEAVY_WAREHOUSE" => Ok(WarehouseZone::HeavyWarehouse),
        "HIGH_VALUE_COUNTER" => Ok(WarehouseZone::HighValueCounter),
        _ => Err(AgentError::PeripheralIoFailed(
            "Zona gudang tidak dikenal.".to_owned(),
        )),
    }
}

pub(crate) fn parse_status(raw: &str) -> Result<FulfillmentStatus, AgentError> {
    match raw {
        "AWAITING_PAYMENT_CHECK" => Ok(FulfillmentStatus::AwaitingPaymentCheck),
        "PENDING_PICKUP" => Ok(FulfillmentStatus::PendingPickup),
        "PARTIALLY_COLLECTED" => Ok(FulfillmentStatus::PartiallyCollected),
        "HANDED_OVER" => Ok(FulfillmentStatus::HandedOver),
        _ => Err(AgentError::PeripheralIoFailed(
            "Status fulfillment tidak dikenal.".to_owned(),
        )),
    }
}

pub(crate) fn parse_single_slip_item(
    map: &BTreeMap<String, JsonVal>,
) -> Result<PickingSlipItemInput, AgentError> {
    Ok(PickingSlipItemInput {
        item_id: ItemId::from_bytes(req_uuid(map, "item_id")?),
        item_name: req_str(map, "item_name")?,
        qty_ordered_scaled: req_i64(map, "qty_ordered_scaled")?,
        qty_collected_scaled: req_i64(map, "qty_collected_scaled")?,
        unit_label: req_str(map, "unit_label")?,
        zone: parse_zone(&req_str(map, "zone")?)?,
        koli_count: req_u64(map, "koli_count")?,
    })
}

pub(crate) fn parse_qr_commitment(
    map: &BTreeMap<String, JsonVal>,
    sale_id: [u8; UUID_LEN],
) -> Result<ReceiptQrCommitment, AgentError> {
    Ok(ReceiptQrCommitment {
        sale_id,
        total_minor: req_i64(map, "qr_total_minor")?,
        hash_8byte: decode_hex_fixed::<8>(&req_str(map, "qr_hash_hex")?)?,
    })
}

pub(crate) fn serialize_ticket(t: &StoredFulfillmentTicket) -> String {
    let sale = t
        .sale_id
        .as_ref()
        .map_or_else(|| "null".to_owned(), |id| json_quote(&hex16(id)));
    let parked = t
        .parked_cart_id
        .as_ref()
        .map_or_else(|| "null".to_owned(), |id| json_quote(&hex16(id)));
    format!(
        "{{\"ok\":true,\"ticket\":{{\"ticket_id\":{},\"sale_id\":{},\"parked_cart_id\":{},\"status\":{},\"qty_ordered_scaled\":{},\"over_collected\":{},\"total_print_copies\":{},\"created_at_us\":{},\"updated_at_us\":{}}}}}",
        json_quote(&hex16(&t.ticket_id)),
        sale,
        parked,
        json_quote(t.status.as_db_str()),
        t.qty_ordered_scaled,
        t.over_collected,
        t.print_copy_counts.total_copies(),
        t.created_at_us,
        t.updated_at_us,
    )
}

pub(crate) fn serialize_handover_outcome(out: &HandoverRecordOutcome) -> String {
    let (duplicate, progress, trigger_written) = match out {
        HandoverRecordOutcome::Recorded {
            progress,
            review_trigger_written,
        } => (false, progress, *review_trigger_written),
        HandoverRecordOutcome::Duplicate { progress } => (true, progress, false),
    };
    format!(
        "{{\"ok\":true,\"duplicate\":{},\"status\":{},\"qty_ordered_scaled\":{},\"qty_collected_scaled\":{},\"over_collected\":{},\"review_trigger_written\":{}}}",
        duplicate,
        json_quote(progress.derived_status.as_db_str()),
        progress.qty_ordered_scaled,
        progress.qty_collected_scaled,
        progress.over_collected,
        trigger_written,
    )
}

pub(crate) fn serialize_slips(slips: &[ZonePickingSlipView]) -> String {
    let parts: Vec<String> = slips
        .iter()
        .map(|s| {
            let zone_code = match s.zone {
                WarehouseZone::HeavyWarehouse => "HEAVY_WAREHOUSE",
                WarehouseZone::HighValueCounter => "HIGH_VALUE_COUNTER",
            };
            let copy_json = s
                .copy_stamp
                .as_deref()
                .map_or_else(|| "null".to_owned(), json_quote);
            let lines_json: Vec<String> = s
                .lines
                .iter()
                .map(|l| {
                    format!(
                        "{{\"item_id\":{},\"item_name\":{},\"unit_label\":{},\"qty_ordered_scaled\":{},\"qty_collected_scaled\":{},\"qty_remaining_scaled\":{},\"over_collected\":{},\"koli_count\":{}}}",
                        json_quote(&hex16(l.item_id.as_bytes())),
                        json_quote(&l.item_name),
                        json_quote(&l.unit_label),
                        l.qty_ordered_scaled,
                        l.qty_collected_scaled,
                        l.qty_remaining_scaled,
                        l.over_collected,
                        l.koli_count,
                    )
                })
                .collect();
            let escpos_json: Vec<String> = s.escpos_lines.iter().map(|l| json_quote(l)).collect();
            format!(
                "{{\"zone\":{},\"zone_header_label\":{},\"ticket_id\":{},\"sale_id\":{},\"status\":{},\"copy_stamp\":{},\"has_titip_sisa\":{},\"total_koli\":{},\"qr_payload_text\":{},\"lines\":[{}],\"escpos_lines\":[{}],\"escpos_text\":{}}}",
                json_quote(zone_code),
                json_quote(s.zone.as_header_label()),
                json_quote(&hex16(&s.ticket_id)),
                json_quote(&hex16(&s.sale_id)),
                json_quote(s.status.as_db_str()),
                copy_json,
                s.has_titip_sisa,
                s.total_koli,
                json_quote(&s.qr_payload_text),
                lines_json.join(","),
                escpos_json.join(","),
                json_quote(&s.escpos_text),
            )
        })
        .collect();
    format!("[{}]", parts.join(","))
}

pub(crate) fn serialize_rescue_report(r: &PhoneRescueReport) -> String {
    format!(
        "{{\"ok\":true,\"restored_catalog_items\":{},\"active_roster_seq\":{},\"offline_sales_ready_0ms\":{},\"vault_recovery_bin_separate\":{},\"parked_carts_recovered\":{},\"has_unsynced_local_parked_carts_hint\":{},\"honest_notice\":{}}}",
        r.restored_catalog_items,
        r.active_roster_seq,
        r.offline_sales_ready_0ms,
        r.vault_recovery_bin_separate,
        r.parked_carts_recovered,
        r.has_unsynced_local_parked_carts_hint,
        json_quote(&r.honest_notice),
    )
}
