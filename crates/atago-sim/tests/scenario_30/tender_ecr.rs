//! Scenario 30 Mode 2 Integrated ECR disconnect, inquiry lock, and anti-double-charge flow.

use std::sync::Arc;

use atago_client_engine::{
    ClientEngineError, EcrApprovedSlip, EcrCardKind, EdcPortError, Intent, TenderLegStatus,
    TenderSagaStatus,
};
use atago_core::constants::UUID_LEN;
use atago_core::pos_m1::QTY_SCALE;
use atago_core::sale_journal_match::parse_and_validate_sale_v2_with_journal;
use atago_core::sale_v2::EVENT_TYPE_SALE_V2;
use atago_sim::error::SimError;
use atago_sim::types::SimOutcome;

use crate::harness::{map_engine_err, S30Harness};
use crate::mock_ecr::{MockEcr, MockEcrStats};
use crate::tender_split::{default_begin, find_receipt_id, require_err, sum_edc_legs};

const ECR_SALE_AMOUNT_MINOR: i64 = 70_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EcrFlowOutcome {
    pub edc_debit_minor: u64,
    pub edc_credit_minor: u64,
    pub admitted_events: u64,
    pub ecr_stats: MockEcrStats,
}

fn start_ecr_saga_and_interrupt(h: &mut S30Harness) -> Result<[u8; UUID_LEN], SimError> {
    h.pos_engine
        .dispatch_local(Intent::AddCartItem {
            item_id: h.item_rice,
            qty_scaled: QTY_SCALE,
        })
        .map_err(|(e, _)| map_engine_err(e))?;
    h.pos_engine
        .dispatch_local(Intent::BeginTenderSaga(Box::new(default_begin(
            h.rng.derive_uuid(b"s30_saga_ecr"),
        ))))
        .map_err(|(e, _)| map_engine_err(e))?;
    require_err(
        h.pos_engine.dispatch_local(Intent::CaptureEcrEdcLeg {
            amount_minor: ECR_SALE_AMOUNT_MINOR,
            card_kind: EcrCardKind::Debit,
            ecr_idempotency_key: "ecr:s30:leg1".to_owned(),
        }),
        ClientEngineError::EdcPort(EdcPortError::ConnectionInterrupted),
        "ECR connection interrupted",
    )?;
    let leg = h
        .pos_engine
        .view_state()
        .active_tender_saga
        .and_then(|s| s.legs.first().cloned())
        .ok_or_else(|| SimError::Invariant("missing ECR leg after drop".into()))?;
    if leg.status != TenderLegStatus::EcrInquiryRequired {
        return Err(SimError::Invariant(
            "ECR leg must be EcrInquiryRequired".into(),
        ));
    }
    Ok(leg.leg_id)
}

fn assert_ecr_retry_and_abort_blocked(h: &mut S30Harness) -> Result<(), SimError> {
    require_err(
        h.pos_engine.dispatch_local(Intent::CaptureEcrEdcLeg {
            amount_minor: ECR_SALE_AMOUNT_MINOR,
            card_kind: EcrCardKind::Debit,
            ecr_idempotency_key: "ecr:s30:leg2".to_owned(),
        }),
        ClientEngineError::EcrInquiryRequiredBeforeRetry,
        "blind ECR retry blocked",
    )?;
    require_err(
        h.pos_engine.dispatch_local(Intent::AbortTenderSaga),
        ClientEngineError::EcrInquiryRequiredBeforeRetry,
        "abort blocked during ECR inquiry",
    )
}

fn inquire_and_seal_ecr_saga(
    h: &mut S30Harness,
    leg_id: [u8; UUID_LEN],
) -> Result<(u64, u64, u64), SimError> {
    let out_inq = h
        .pos_engine
        .dispatch_local(Intent::InquireLastEcrTx { leg_id })
        .map_err(|(e, _)| map_engine_err(e))?;
    let saga_after = out_inq
        .state
        .active_tender_saga
        .as_ref()
        .ok_or_else(|| SimError::Invariant("missing saga after ECR inquiry".into()))?;
    if saga_after.status != TenderSagaStatus::ReadyToSeal {
        return Err(SimError::Invariant(
            "ECR saga not ReadyToSeal after Approved inquiry".into(),
        ));
    }
    h.time.advance_seconds(1);
    let out_seal = h
        .pos_engine
        .dispatch_local(Intent::SealTenderSaga {
            cash_received_minor: None,
            step_up: None,
        })
        .map_err(|(e, _)| map_engine_err(e))?;
    let sale_id = find_receipt_id(&out_seal.events)?;
    let (payload, outcome) = h.bridge_client_event_to_world(&sale_id)?;
    let (sale, _, _) = parse_and_validate_sale_v2_with_journal(EVENT_TYPE_SALE_V2, &payload)?;
    let (debit, credit) = sum_edc_legs(&sale);
    Ok((debit, credit, u64::from(outcome == SimOutcome::Admitted)))
}

pub fn run_mode2_ecr_anti_double_charge(h: &mut S30Harness) -> Result<EcrFlowOutcome, SimError> {
    let mock_ecr = Arc::new(MockEcr::new_drop_once_then_approve(EcrApprovedSlip {
        card_kind: EcrCardKind::Debit,
        card_network: "GPN".to_owned(),
        rrn: "987654321011".to_owned(),
        approval_code: "998877".to_owned(),
        batch_no: Some("002".to_owned()),
        trace_no: Some("000321".to_owned()),
    }));
    h.pos_engine.set_edc_terminal_port(mock_ecr.clone());

    let leg_id = start_ecr_saga_and_interrupt(h)?;
    assert_ecr_retry_and_abort_blocked(h)?;
    let (edc_debit_minor, edc_credit_minor, admitted_events) =
        inquire_and_seal_ecr_saga(h, leg_id)?;

    let ecr_stats = mock_ecr
        .stats()
        .map_err(|e| SimError::Invariant(format!("mock ecr stats: {e}")))?;
    if ecr_stats.sale_calls != 1 || ecr_stats.inquiry_calls != 1 || ecr_stats.charges_executed != 1
    {
        return Err(SimError::Invariant(format!(
            "ECR must charge exactly once, got {ecr_stats:?}"
        )));
    }
    Ok(EcrFlowOutcome {
        edc_debit_minor,
        edc_credit_minor,
        admitted_events,
        ecr_stats,
    })
}
