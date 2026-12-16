//! Schema-2 `sale` CBOR builders validated through `parse_and_validate_sale_v2_with_journal`.

use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::constants::{
    EXT_NS_SEMBAKO_PACK, KEY_ACTOR_ID, KEY_ENTRIES, KEY_EXT, SALE_V2_SCHEMA_VERSION, UUID_LEN,
};
use atago_core::pos_m1::QTY_SCALE;
use atago_core::sale_journal_match::{
    parse_and_validate_sale_v2_with_journal, ACCOUNT_BANK_QRIS, ACCOUNT_CLEARING_DIGITAL_PAYMENT,
    ACCOUNT_SALES,
};
use atago_core::sale_pricing::PaymentLegKind;
use atago_core::sale_v2::EVENT_TYPE_SALE_V2;
use atago_sim::error::SimError;
use atago_sim::types::{build_journal_pair, SimOutcome};

use crate::harness::S30Harness;

pub struct OnlineSaleV2Spec<'a> {
    pub receipt_seq: u64,
    pub order_label: &'a str,
    pub leg_kind: PaymentLegKind,
    pub amount_minor: u64,
    pub external_ref: &'a str,
}

fn leg_method_and_account(kind: PaymentLegKind) -> Result<(&'static str, &'static str), SimError> {
    match kind {
        PaymentLegKind::DigitalClearing => {
            Ok(("DIGITAL_CLEARING", ACCOUNT_CLEARING_DIGITAL_PAYMENT))
        }
        PaymentLegKind::BankQris => Ok(("BANK_QRIS", ACCOUNT_BANK_QRIS)),
        _ => Err(SimError::InvalidArg(
            "unsupported online sale leg kind in S30".into(),
        )),
    }
}

fn build_single_line_map<'a>(
    item_id: &'a [u8; UUID_LEN],
    amount_minor: u64,
) -> Vec<Vec<(&'static str, CborValue<'a>)>> {
    vec![vec![
        ("base_qty_scaled", CborValue::Uint(QTY_SCALE)),
        ("item_id", CborValue::Bytes(item_id)),
        ("line_discount_minor", CborValue::Uint(0)),
        ("line_net_minor", CborValue::Uint(amount_minor)),
        ("line_subtotal_minor", CborValue::Uint(amount_minor)),
        ("qty_scaled", CborValue::Uint(QTY_SCALE)),
        ("serial_numbers", CborValue::TextList(Vec::new())),
        ("unit_price_minor", CborValue::Uint(amount_minor)),
        ("uom_code", CborValue::Text("PCS")),
    ]]
}

fn build_single_leg_map<'a>(
    method_code: &'static str,
    amount_minor: u64,
    external_ref: &'a str,
) -> Vec<Vec<(&'static str, CborValue<'a>)>> {
    vec![vec![
        ("amount_minor", CborValue::Uint(amount_minor)),
        ("external_ref", CborValue::Text(external_ref)),
        ("method_code", CborValue::Text(method_code)),
    ]]
}

fn build_sembako_pack<'a>(
    client_intent_id: &'a [u8; UUID_LEN],
    location_id: &'a [u8; UUID_LEN],
    item_bytes: &'a [u8; UUID_LEN],
    spec: &'a OnlineSaleV2Spec<'a>,
    method_code: &'static str,
) -> Vec<(&'static str, CborValue<'a>)> {
    let lines = build_single_line_map(item_bytes, spec.amount_minor);
    let legs = build_single_leg_map(method_code, spec.amount_minor, spec.external_ref);
    vec![
        ("client_intent_id", CborValue::Bytes(client_intent_id)),
        ("lines", CborValue::MapList(lines)),
        ("location_id", CborValue::Bytes(location_id)),
        ("manual_discount_minor", CborValue::Uint(0)),
        ("order_label", CborValue::Text(spec.order_label)),
        ("payment_legs", CborValue::MapList(legs)),
        ("policy_epoch", CborValue::Uint(0)),
        ("price_book_code", CborValue::Text("WALK_IN")),
        ("receipt_seq", CborValue::Uint(spec.receipt_seq)),
        ("rounding_direction", CborValue::Text("NONE")),
        ("rounding_minor", CborValue::Uint(0)),
        ("service_charge_bps", CborValue::Uint(0)),
        ("service_charge_minor", CborValue::Uint(0)),
        ("tax_bps", CborValue::Uint(0)),
        ("tax_minor", CborValue::Uint(0)),
        ("tax_mode", CborValue::Text("NONE")),
    ]
}

fn encode_online_sale_v2_body(
    h: &mut S30Harness,
    spec: &OnlineSaleV2Spec<'_>,
    method_code: &'static str,
    debit_account: &'static str,
) -> Result<Vec<u8>, SimError> {
    let e1 = h.rng.derive_uuid(b"s30_sale_v2_e1");
    let e2 = h.rng.derive_uuid(b"s30_sale_v2_e2");
    let client_intent_id = h.rng.derive_uuid(b"s30_sale_v2_intent");
    let actor = h.online_pos_client.actor_id();
    let item_bytes = *h.item_rice.as_bytes();
    let entries = build_journal_pair(
        &e1,
        &e2,
        debit_account,
        ACCOUNT_SALES,
        spec.amount_minor,
        spec.amount_minor,
    );
    let pack = build_sembako_pack(
        &client_intent_id,
        &h.location_id,
        &item_bytes,
        spec,
        method_code,
    );
    let ext = CborValue::Map(vec![(EXT_NS_SEMBAKO_PACK, CborValue::Map(pack))]);
    let body = CborValue::Map(vec![
        (KEY_ACTOR_ID, CborValue::Bytes(actor.as_bytes())),
        (KEY_ENTRIES, entries),
        (KEY_EXT, ext),
    ]);
    let bytes = encode(&body)?;
    let _ = decode_deterministic(&bytes)?;
    Ok(bytes)
}

pub fn record_validated_online_sale_v2(
    h: &mut S30Harness,
    spec: &OnlineSaleV2Spec<'_>,
) -> Result<u64, SimError> {
    let (method_code, debit_account) = leg_method_and_account(spec.leg_kind)?;
    let body = encode_online_sale_v2_body(h, spec, method_code, debit_account)?;
    let (env, outcome) =
        h.record_and_admit_sim_client(false, SALE_V2_SCHEMA_VERSION, EVENT_TYPE_SALE_V2, &body)?;
    if outcome != SimOutcome::Admitted {
        return Err(SimError::Invariant(format!(
            "online sale v2 on {debit_account} not admitted: {outcome:?}"
        )));
    }
    let (sale, totals, _) =
        parse_and_validate_sale_v2_with_journal(EVENT_TYPE_SALE_V2, &env.payload)?;
    let leg = sale
        .payment_legs
        .first()
        .ok_or_else(|| SimError::Invariant("parsed online sale v2 missing payment leg".into()))?;
    if sale.payment_legs.len() != 1
        || totals.net_payable_minor != spec.amount_minor
        || leg.kind != spec.leg_kind
        || leg.external_ref != spec.external_ref
    {
        return Err(SimError::Invariant(
            "parsed online sale v2 does not match expected leg/totals".into(),
        ));
    }
    Ok(u64::from(outcome == SimOutcome::Admitted))
}
