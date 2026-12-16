//! Real `ClientEngineCore` PPOB flows, Zero-HPP receipt checks, and peer `ppob_settled` rejection.

use atago_client_engine::receipt::{build_receipt_view, BuildReceiptInput, ReceiptPaymentLegView};
use atago_client_engine::{
    pos_type_registry, ClientEngineError, ClientPpobBillerStatus, Intent, PpobDepositTopupRequest,
    PpobRefundRequest, PpobSaleRequest, ReceiptKind, ReceiptPpobDetailsView, RECEIPT_WIDTH_CHARS,
};
use atago_core::constants::UUID_LEN;
use atago_core::decision::RejectCode;
use atago_core::ids::ActorId;
use atago_core::payload_shape::PayloadView;
use atago_core::ppob_common::{
    PpobPaymentMethod, PpobProductKind, PpobRefundMethod, EVENT_TYPE_PPOB_DEPOSIT_TOPUP,
    EVENT_TYPE_PPOB_SETTLED, PPOB_SCHEMA_VERSION,
};
use atago_core::ppob_deposit_topup::{encode_ppob_deposit_topup, PpobDepositTopup};
use atago_core::shift_cash_common::TreasuryAccount;
use atago_sim::error::SimError;
use atago_sim::types::{EnvelopeData, SimOutcome};

use crate::envelope_codec::{encode_envelope_for_peer_ingest, extract_body_cbor};
use crate::harness::{map_engine_err, S31Harness};

pub const TOPUP_MINOR: u64 = 500_000;
pub const PREPAID_SELL_MINOR: u64 = 52_500;
pub const POSTPAID_SELL_MINOR: u64 = 153_000;
pub const FAILED_SELL_MINOR: u64 = 26_500;

pub struct ClientPpobIds {
    pub prepaid_sale_id: [u8; UUID_LEN],
    pub prepaid_intent_id: [u8; UUID_LEN],
    pub postpaid_sale_id: [u8; UUID_LEN],
    pub postpaid_intent_id: [u8; UUID_LEN],
    pub failed_intent_id: [u8; UUID_LEN],
    pub client_events_admitted: u64,
}

fn verify_client_registry_isolation() -> Result<(), SimError> {
    let reg = pos_type_registry()?;
    let settled = PayloadView {
        schema: PPOB_SCHEMA_VERSION,
        event_type: EVENT_TYPE_PPOB_SETTLED,
        actor_id: ActorId::from_bytes([0xaa; UUID_LEN]),
    };
    if atago_core::type_registry::check_known_type(&settled, &reg) != Err(RejectCode::UnknownType) {
        return Err(SimError::Invariant(
            "pos_type_registry must reject ppob_settled".into(),
        ));
    }
    Ok(())
}

fn admit_deposit_topup(h: &mut S31Harness) -> Result<(), SimError> {
    let topup_id = h.rng.derive_uuid(b"s31_topup_id");
    let spec = PpobDepositTopup {
        location_id: h.location_id,
        topup_id,
        source_account: TreasuryAccount::CashVault,
        amount_minor: TOPUP_MINOR,
        external_ref: "VA-TOPUP-S31".to_owned(),
        note: "Modal deposit PPOB".to_owned(),
    };
    let dr = h.rng.derive_uuid(b"s31_topup_dr");
    let cr = h.rng.derive_uuid(b"s31_topup_cr");
    let full = encode_ppob_deposit_topup(*h.topup_client.actor_id().as_bytes(), &spec, dr, cr)?;
    let body = extract_body_cbor(&full)?;
    let env_ok = h.record_sim_envelope(
        false,
        PPOB_SCHEMA_VERSION,
        EVENT_TYPE_PPOB_DEPOSIT_TOPUP,
        &body,
        true,
    )?;
    let mut env_no_sup = env_ok.clone();
    env_no_sup.approver_actor_id = None;
    env_no_sup.sig_approver_ed25519 = None;
    h.world.set_clock_now(env_ok.occurred_at_us);
    let idx_no_sup = h.world.submit_to_inbox(env_no_sup)?;
    let no_sup = h.world.process_inbox_item(idx_no_sup)?;
    if no_sup != SimOutcome::Rejected(RejectCode::StepUpRequired) {
        return Err(SimError::Invariant(format!(
            "topup without approver must be StepUpRequired, got {no_sup:?}"
        )));
    }
    let idx_ok = h.world.submit_to_inbox(env_ok)?;
    let ok = h.world.process_inbox_item(idx_ok)?;
    if ok != SimOutcome::Admitted {
        return Err(SimError::Invariant(format!(
            "topup with supervisor must admit, got {ok:?}"
        )));
    }
    Ok(())
}

fn record_and_bridge_sale(
    h: &mut S31Harness,
    req: PpobSaleRequest,
) -> Result<[u8; UUID_LEN], SimError> {
    h.time.advance_seconds(1);
    let out = h
        .pos_engine
        .dispatch_local(Intent::RecordPpobSale(Box::new(req)))
        .map_err(|(e, _)| map_engine_err(e))?;
    let rcpt = out
        .state
        .last_receipt
        .as_ref()
        .ok_or_else(|| SimError::Invariant("missing PPOB sale receipt".into()))?;
    if rcpt.kind != ReceiptKind::PpobReceipt {
        return Err(SimError::Invariant(
            "expected ReceiptKind::PpobReceipt".into(),
        ));
    }
    let _ = h.bridge_client_event_to_world(&rcpt.receipt_id)?;
    Ok(*rcpt.receipt_id.as_bytes())
}

pub fn run_client_ppob_sales_and_refund(h: &mut S31Harness) -> Result<ClientPpobIds, SimError> {
    verify_client_registry_isolation()?;
    admit_deposit_topup(h)?;

    let prepaid_intent_id = h.rng.derive_uuid(b"s31_prepaid_intent");
    let postpaid_intent_id = h.rng.derive_uuid(b"s31_postpaid_intent");
    let failed_intent_id = h.rng.derive_uuid(b"s31_failed_intent");

    // 1. Prepaid CASH sale.
    let prepaid_sale_id = record_and_bridge_sale(
        h,
        PpobSaleRequest {
            location_id: h.location_id,
            intent_id: prepaid_intent_id,
            product_code: "PLN_TOKEN_50K".to_owned(),
            product_name: "Token PLN 50K".to_owned(),
            product_kind: PpobProductKind::Prepaid,
            raw_customer_target: "081234567890".to_owned(),
            payment_method: PpobPaymentMethod::Cash,
            payment_external_ref: String::new(),
            sell_price_minor: PREPAID_SELL_MINOR,
            customer_admin_minor: 2_500,
            bill_amount_minor: Some(50_000),
            cash_received_minor: Some(100_000),
        },
    )?;

    // Negative check: EDC_DEBIT without external_ref must fail.
    let bad_edc = h
        .pos_engine
        .dispatch_local(Intent::RecordPpobSale(Box::new(PpobSaleRequest {
            location_id: h.location_id,
            intent_id: postpaid_intent_id,
            product_code: "PLN_POSTPAID".to_owned(),
            product_name: "Tagihan PLN Bulanan".to_owned(),
            product_kind: PpobProductKind::Postpaid,
            raw_customer_target: "530012345678".to_owned(),
            payment_method: PpobPaymentMethod::EdcDebit,
            payment_external_ref: String::new(),
            sell_price_minor: POSTPAID_SELL_MINOR,
            customer_admin_minor: 3_000,
            bill_amount_minor: Some(150_000),
            cash_received_minor: None,
        })));
    if bad_edc.is_ok() {
        return Err(SimError::Invariant(
            "EDC_DEBIT ppob_sale without payment_external_ref must fail".into(),
        ));
    }

    // 2. Postpaid EDC_DEBIT sale with valid external_ref.
    let postpaid_sale_id = record_and_bridge_sale(
        h,
        PpobSaleRequest {
            location_id: h.location_id,
            intent_id: postpaid_intent_id,
            product_code: "PLN_POSTPAID".to_owned(),
            product_name: "Tagihan PLN Bulanan".to_owned(),
            product_kind: PpobProductKind::Postpaid,
            raw_customer_target: "530012345678".to_owned(),
            payment_method: PpobPaymentMethod::EdcDebit,
            payment_external_ref: "BCA:001122334455:APPR99".to_owned(),
            sell_price_minor: POSTPAID_SELL_MINOR,
            customer_admin_minor: 3_000,
            bill_amount_minor: Some(150_000),
            cash_received_minor: None,
        },
    )?;

    // 3. Prepaid CASH sale that will fail at biller -> refunded via Step-Up.
    let failed_sale_id = record_and_bridge_sale(
        h,
        PpobSaleRequest {
            location_id: h.location_id,
            intent_id: failed_intent_id,
            product_code: "PULSA_25K".to_owned(),
            product_name: "Pulsa 25K".to_owned(),
            product_kind: PpobProductKind::Prepaid,
            raw_customer_target: "081299990000".to_owned(),
            payment_method: PpobPaymentMethod::Cash,
            payment_external_ref: String::new(),
            sell_price_minor: FAILED_SELL_MINOR,
            customer_admin_minor: 1_500,
            bill_amount_minor: Some(25_000),
            cash_received_minor: Some(30_000),
        },
    )?;

    h.time.advance_seconds(1);
    let out_ref = h
        .pos_engine
        .dispatch_local(Intent::RecordPpobRefund(Box::new(PpobRefundRequest {
            location_id: h.location_id,
            sale_event_id: failed_sale_id,
            intent_id: failed_intent_id,
            product_code: "PULSA_25K".to_owned(),
            product_name: "Pulsa 25K".to_owned(),
            customer_target_masked: "0812****0000".to_owned(),
            refund_method: PpobRefundMethod::Cash,
            refund_minor: FAILED_SELL_MINOR,
            note: "Biller gagal memproses pesanan".to_owned(),
            approver: h.supervisor.step_up(),
        })))
        .map_err(|(e, _)| map_engine_err(e))?;
    let ref_rcpt = out_ref
        .state
        .last_receipt
        .as_ref()
        .ok_or_else(|| SimError::Invariant("missing refund receipt".into()))?;
    let _ = h.bridge_client_event_to_world(&ref_rcpt.receipt_id)?;

    Ok(ClientPpobIds {
        prepaid_sale_id,
        prepaid_intent_id,
        postpaid_sale_id,
        postpaid_intent_id,
        failed_intent_id,
        client_events_admitted: 4,
    })
}

pub fn verify_post_flow_client_guards(
    h: &mut S31Harness,
    settled_env: &EnvelopeData,
    prepaid_token: &str,
) -> Result<[u8; 32], SimError> {
    // 1. Local topup rejects self-approval, accepts supervisor.
    let self_err = h
        .pos_engine
        .dispatch_local(Intent::RecordPpobDepositTopup(Box::new(
            PpobDepositTopupRequest {
                location_id: h.location_id,
                topup_id: h.rng.derive_uuid(b"s31_local_topup"),
                source_account: TreasuryAccount::CashVault,
                amount_minor: 100_000,
                external_ref: "VA-LOC-01".to_owned(),
                note: "Uji lokal".to_owned(),
                approver: h.cashier.step_up(),
            },
        )));
    if !matches!(self_err, Err((ClientEngineError::StepUpRequired, _))) {
        return Err(SimError::Invariant("self-approved topup must fail".into()));
    }
    let before = h.pos_engine.view_state().outbox.pending_count;
    h.pos_engine
        .dispatch_local(Intent::RecordPpobDepositTopup(Box::new(
            PpobDepositTopupRequest {
                location_id: h.location_id,
                topup_id: h.rng.derive_uuid(b"s31_local_topup_ok"),
                source_account: TreasuryAccount::CashVault,
                amount_minor: 100_000,
                external_ref: "VA-LOC-02".to_owned(),
                note: "Uji lokal sah".to_owned(),
                approver: h.supervisor.step_up(),
            },
        )))
        .map_err(|(e, _)| map_engine_err(e))?;
    if h.pos_engine.view_state().outbox.pending_count != before.saturating_add(1) {
        return Err(SimError::Invariant(
            "local topup did not enqueue outbox".into(),
        ));
    }

    // 2. Peer ingest rejects server-only ppob_settled fail-closed.
    let raw_settled = encode_envelope_for_peer_ingest(settled_env)?;
    let peer_res = h.pos_engine.dispatch_local(Intent::IngestPeerEnvelope {
        envelope_cbor: raw_settled,
    });
    if peer_res.is_ok() {
        return Err(SimError::Invariant(
            "client peer ingest must reject ppob_settled".into(),
        ));
    }

    // 3. Final 32-col ESC/POS PPOB receipt wraps long Token PLN & enforces Zero-HPP.
    let rcpt = build_receipt_view(BuildReceiptInput {
        receipt_id: settled_env.event_id,
        kind: ReceiptKind::PpobReceipt,
        store_name: "Warung PPOB Maju".to_owned(),
        occurred_at_micros: h.time.unix(),
        cashier_actor_id: h.cashier.actor_id,
        approver_actor_id: None,
        reversal_of: None,
        receipt_seq: Some(1),
        order_label: None,
        lines: Vec::new(),
        discount_minor: 0,
        service_charge_minor: 0,
        tax_minor: 0,
        rounding_minor: 0,
        total_minor: 52_500,
        payment_legs: vec![ReceiptPaymentLegView {
            method_label: "TUNAI".to_owned(),
            amount_minor: 52_500,
        }],
        container_summary: Vec::new(),
        ppob_details: Some(ReceiptPpobDetailsView {
            product_code: "PLN_TOKEN_50K".to_owned(),
            product_name: "Token PLN 50K".to_owned(),
            product_kind: PpobProductKind::Prepaid,
            customer_target_masked: "0812****7890".to_owned(),
            bill_amount_minor: 50_000,
            customer_admin_minor: 2_500,
            biller_status: ClientPpobBillerStatus::Success,
            serial_or_token: Some(prepaid_token.to_owned()),
            biller_ref: Some("atg_ppob_pre_01".to_owned()),
        }),
        note: None,
        cash_received_minor: Some(100_000),
        change_minor: Some(47_500),
    });
    for line in &rcpt.escpos_lines {
        if line.chars().count() > RECEIPT_WIDTH_CHARS {
            return Err(SimError::Invariant(format!(
                "receipt line > 32 cols: {line}"
            )));
        }
    }
    if !rcpt.escpos_lines.join("").contains(prepaid_token) {
        return Err(SimError::Invariant(
            "receipt truncated prepaid token".into(),
        ));
    }
    let locked = h
        .pos_engine
        .dispatch_local(Intent::LockShiftChange)
        .map_err(|(e, _)| map_engine_err(e))?;
    if locked.state.last_receipt.is_some() || locked.state.active_ppob_intent.is_some() {
        return Err(SimError::Invariant(
            "shift lock failed to clear PPOB state".into(),
        ));
    }
    let mut digest = [0u8; 32];
    digest.copy_from_slice(blake3::hash(rcpt.escpos_text.as_bytes()).as_bytes());
    Ok(digest)
}
