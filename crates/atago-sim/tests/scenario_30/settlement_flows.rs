//! Scenario 30 settlement orchestration driven by verified `GatewayEvidence` and observed EDC legs.

use atago_core::constants::UUID_LEN;
use atago_core::digital_payment::DigitalPaymentSettled;
use atago_core::digital_payment_common::{
    ClearingChannel, SettlementBankAccount, SettlementMode, DIGITAL_PAYMENT_SCHEMA_VERSION,
    EVENT_TYPE_DIGITAL_PAYMENT_SETTLED,
};
use atago_core::digital_payment_journal_match::{
    encode_digital_payment_settled, expected_digital_payment_journal_row_count,
};
use atago_core::sale_pricing::PaymentLegKind;
use atago_server::payment_gateway_types::GatewaySettlementDetail;
use atago_sim::error::SimError;
use atago_sim::types::{extract_body_bytes, EnvelopeData, SimOutcome};

use crate::gateway_flows::{run_gateway_flows, GatewayEvidence};
use crate::harness::S30Harness;
use crate::ledger_checks::verify_ledger_balances;
use crate::sale_bodies::{record_validated_online_sale_v2, OnlineSaleV2Spec};
use crate::tender_flows::TenderFlowMetrics;

const QRIS_STATIC_GROSS: u64 = 40_000;
const QRIS_STATIC_MDR: u64 = 280;
const QRIS_STATIC_NET: u64 = 39_720;
const EDC_DEBIT_MDR: u64 = 1_000;
const EDC_CREDIT_MDR: u64 = 400;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettlementFlowMetrics {
    pub qris_dyn_instruction: String,
    pub va_instruction: String,
    pub online_sales_admitted: u64,
    pub settlements_admitted: u64,
    pub replay_detected: bool,
    pub expired_intent_verified: bool,
    pub total_debit_minor: i128,
    pub total_credit_minor: i128,
    pub total_mdr_fee_minor: i128,
    pub orphan_liability_minor: i128,
}

fn require_detail<'a>(
    opt: &'a Option<GatewaySettlementDetail>,
    ctx: &str,
) -> Result<&'a GatewaySettlementDetail, SimError> {
    opt.as_ref()
        .ok_or_else(|| SimError::Invariant(format!("missing gateway settlement detail for {ctx}")))
}

fn spec_from_gateway(
    location_id: [u8; UUID_LEN],
    mode: SettlementMode,
    external_ref: &str,
    intent_id: [u8; UUID_LEN],
    detail: &GatewaySettlementDetail,
    note: &str,
) -> DigitalPaymentSettled {
    DigitalPaymentSettled {
        location_id,
        clearing_channel: detail.clearing_channel,
        settlement_bank_account: detail.settlement_bank_account,
        settlement_mode: mode,
        external_ref: external_ref.to_owned(),
        gross_minor: detail.gross_minor,
        mdr_fee_minor: detail.mdr_fee_minor,
        net_settled_minor: detail.net_settled_minor,
        intent_id: Some(intent_id),
        note: note.to_owned(),
    }
}

fn submit_settlement(
    h: &mut S30Harness,
    spec: &DigitalPaymentSettled,
) -> Result<(EnvelopeData, SimOutcome), SimError> {
    let row_count = expected_digital_payment_journal_row_count(spec)?;
    let mut entry_ids: Vec<[u8; UUID_LEN]> = Vec::with_capacity(row_count);
    for _ in 0..row_count {
        entry_ids.push(h.rng.derive_uuid(b"s30_dp_entry"));
    }
    let actor_bytes = *h.settler_client.actor_id().as_bytes();
    let full_payload = encode_digital_payment_settled(actor_bytes, spec, &entry_ids)?;
    let body_cbor = extract_body_bytes(&full_payload)?;
    let (env, outcome) = h.record_and_admit_sim_client(
        true,
        DIGITAL_PAYMENT_SCHEMA_VERSION,
        EVENT_TYPE_DIGITAL_PAYMENT_SETTLED,
        &body_cbor,
    )?;
    if outcome != SimOutcome::Admitted {
        return Err(SimError::Invariant(format!(
            "settlement {} not admitted: {outcome:?}",
            spec.external_ref
        )));
    }
    Ok((env, outcome))
}

fn record_online_and_static_sales_v2(
    h: &mut S30Harness,
    ev: &GatewayEvidence,
) -> Result<u64, SimError> {
    let qris_detail = require_detail(&ev.qris_dyn_webhook.settlement, "qris_dyn")?;
    let va_detail = require_detail(&ev.va_status.settlement, "va")?;
    let specs = [
        OnlineSaleV2Spec {
            receipt_seq: 1,
            order_label: "S30-QRIS-DYN",
            leg_kind: PaymentLegKind::DigitalClearing,
            amount_minor: qris_detail.gross_minor,
            external_ref: &ev.qris_dyn_webhook.external_ref,
        },
        OnlineSaleV2Spec {
            receipt_seq: 2,
            order_label: "S30-VA",
            leg_kind: PaymentLegKind::DigitalClearing,
            amount_minor: va_detail.gross_minor,
            external_ref: &ev.va_status.external_ref,
        },
        OnlineSaleV2Spec {
            receipt_seq: 3,
            order_label: "S30-QRIS-STATIC",
            leg_kind: PaymentLegKind::BankQris,
            amount_minor: QRIS_STATIC_GROSS,
            external_ref: "",
        },
    ];
    let mut admitted: u64 = 0;
    for spec in &specs {
        admitted = admitted.saturating_add(record_validated_online_sale_v2(h, spec)?);
    }
    Ok(admitted)
}

fn make_edc_batch_spec(
    location_id: [u8; UUID_LEN],
    channel: ClearingChannel,
    external_ref: &str,
    gross: u64,
    mdr: u64,
    note: &str,
) -> DigitalPaymentSettled {
    DigitalPaymentSettled {
        location_id,
        clearing_channel: channel,
        settlement_bank_account: SettlementBankAccount::BankTransfer,
        settlement_mode: SettlementMode::ClearingSettlement,
        external_ref: external_ref.to_owned(),
        gross_minor: gross,
        mdr_fee_minor: mdr,
        net_settled_minor: gross.saturating_sub(mdr),
        intent_id: None,
        note: note.to_owned(),
    }
}

fn build_edc_and_static_specs(
    location_id: [u8; UUID_LEN],
    edc_dr: u64,
    edc_cr: u64,
) -> [DigitalPaymentSettled; 3] {
    [
        make_edc_batch_spec(
            location_id,
            ClearingChannel::EdcDebit,
            "EDC-BATCH-DEBIT-S30",
            edc_dr,
            EDC_DEBIT_MDR,
            "Batch settlement EDC Debit S30",
        ),
        make_edc_batch_spec(
            location_id,
            ClearingChannel::EdcCredit,
            "EDC-BATCH-CREDIT-S30",
            edc_cr,
            EDC_CREDIT_MDR,
            "Batch settlement EDC Kredit S30",
        ),
        DigitalPaymentSettled {
            location_id,
            clearing_channel: ClearingChannel::QrisStatic,
            settlement_bank_account: SettlementBankAccount::BankQris,
            settlement_mode: SettlementMode::StaticMdrDeduction,
            external_ref: "QRIS-STATIC-MDR-S30".to_owned(),
            gross_minor: QRIS_STATIC_GROSS,
            mdr_fee_minor: QRIS_STATIC_MDR,
            net_settled_minor: QRIS_STATIC_NET,
            intent_id: None,
            note: "Potongan MDR QRIS Statis E-229".to_owned(),
        },
    ]
}

fn build_gateway_specs(
    location_id: [u8; UUID_LEN],
    ev: &GatewayEvidence,
) -> Result<[DigitalPaymentSettled; 3], SimError> {
    let qris_d = require_detail(&ev.qris_dyn_webhook.settlement, "qris_dyn")?;
    let va_d = require_detail(&ev.va_status.settlement, "va")?;
    let orphan_d = require_detail(&ev.orphan_webhook.settlement, "orphan")?;
    Ok([
        spec_from_gateway(
            location_id,
            SettlementMode::ClearingSettlement,
            &ev.qris_dyn_webhook.external_ref,
            ev.qris_dyn_intent_id,
            qris_d,
            "Settlement QRIS Dinamis S30",
        ),
        spec_from_gateway(
            location_id,
            SettlementMode::ClearingSettlement,
            &ev.va_status.external_ref,
            ev.va_intent_id,
            va_d,
            "Settlement VA S30",
        ),
        spec_from_gateway(
            location_id,
            SettlementMode::OrphanOverpayment,
            &ev.orphan_webhook.external_ref,
            ev.orphan_intent_id,
            orphan_d,
            "Dana terlambat pasca-batal E-253",
        ),
    ])
}

fn build_all_settlement_specs(
    location_id: [u8; UUID_LEN],
    ev: &GatewayEvidence,
    tender: &TenderFlowMetrics,
) -> Result<Vec<DigitalPaymentSettled>, SimError> {
    let [qris_s, va_s, orphan_s] = build_gateway_specs(location_id, ev)?;
    let mut specs = vec![qris_s, va_s];
    specs.extend(build_edc_and_static_specs(
        location_id,
        tender.edc_debit_settled_target_minor,
        tender.edc_credit_settled_target_minor,
    ));
    specs.push(orphan_s);
    Ok(specs)
}

fn admit_all_settlements(
    h: &mut S30Harness,
    specs: &[DigitalPaymentSettled],
) -> Result<(EnvelopeData, u64, i128, i128), SimError> {
    let mut admitted: u64 = 0;
    let mut expected_mdr: i128 = 0;
    let mut expected_orphan: i128 = 0;
    let mut first_env: Option<EnvelopeData> = None;
    for spec in specs {
        let (env, outcome) = submit_settlement(h, spec)?;
        if first_env.is_none() {
            first_env = Some(env);
        }
        admitted = admitted.saturating_add(u64::from(outcome == SimOutcome::Admitted));
        expected_mdr += i128::from(spec.mdr_fee_minor);
        if spec.settlement_mode == SettlementMode::OrphanOverpayment {
            expected_orphan += i128::from(spec.gross_minor);
        }
    }
    let replay_env = first_env.ok_or_else(|| {
        SimError::Invariant("missing first settlement envelope for replay".into())
    })?;
    Ok((replay_env, admitted, expected_mdr, expected_orphan))
}

fn verify_settlement_replay(h: &mut S30Harness, env: EnvelopeData) -> Result<bool, SimError> {
    let len_before = h.world.ledger().len();
    let replay_idx = h.world.submit_to_inbox(env)?;
    let replay_out = h.world.process_inbox_item(replay_idx)?;
    let len_after = h.world.ledger().len();
    let detected = replay_out == SimOutcome::AlreadyApplied && len_after == len_before;
    if !detected {
        return Err(SimError::Invariant(format!(
            "replayed settlement must return AlreadyApplied without appending: {replay_out:?}"
        )));
    }
    Ok(detected)
}

pub fn run_settlement_flows(
    h: &mut S30Harness,
    tender: &TenderFlowMetrics,
) -> Result<SettlementFlowMetrics, SimError> {
    let ev = run_gateway_flows(h)?;
    let online_sales_admitted = record_online_and_static_sales_v2(h, &ev)?;
    let specs = build_all_settlement_specs(h.location_id, &ev, tender)?;
    let (replay_env, admitted, expected_mdr, expected_orphan) = admit_all_settlements(h, &specs)?;
    let replay_detected = verify_settlement_replay(h, replay_env)?;
    let audit = verify_ledger_balances(h.world.ledger(), expected_mdr, expected_orphan, admitted)?;
    Ok(SettlementFlowMetrics {
        qris_dyn_instruction: ev.qris_dyn_instruction,
        va_instruction: ev.va_instruction,
        online_sales_admitted,
        settlements_admitted: audit.ledger_settlement_rows,
        replay_detected,
        expired_intent_verified: ev.expired_intent_verified,
        total_debit_minor: audit.total_debit_minor,
        total_credit_minor: audit.total_credit_minor,
        total_mdr_fee_minor: audit.total_mdr_fee_minor,
        orphan_liability_minor: audit.orphan_liability_minor,
    })
}
