//! Scenario 30 split-tender standalone EDC, E-230 rounding headroom, Price Freeze, and PCI guards.

use atago_client_engine::{
    contains_forbidden_pci_pattern, BeginTenderSagaRequest, ClientEngineError, EcrCardKind,
    EdcPortError, EngineEvent, Intent, PaymentMethodKind, StandaloneEdcSlipInput, TenderSagaStatus,
};
use atago_core::constants::UUID_LEN;
use atago_core::ids::EventId;
use atago_core::pos_m1::QTY_SCALE;
use atago_core::sale_journal_match::parse_and_validate_sale_v2_with_journal;
use atago_core::sale_pricing::{PaymentLegKind, RoundingDirection, TaxMode};
use atago_core::sale_v2::{PriceBookCode, SaleV2, EVENT_TYPE_SALE_V2};
use atago_sim::error::SimError;
use atago_sim::types::SimOutcome;

use crate::harness::{map_engine_err, S30Harness};

const SPLIT_ROUNDING_GAIN_MINOR: u64 = 300;
const SPLIT_EXPECTED_NET_PAYABLE_MINOR: u64 = 70_300;
const SPLIT_EDC_DEBIT_MINOR: i64 = 30_000;
const SPLIT_EDC_CREDIT_MINOR: i64 = 20_000;
const SPLIT_CASH_RESIDUAL_MINOR: i64 = 20_300;
const SPLIT_CASH_RECEIVED_MINOR: i64 = 25_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SplitFlowOutcome {
    pub edc_debit_minor: u64,
    pub edc_credit_minor: u64,
    pub admitted_events: u64,
}

pub(crate) fn default_begin(saga_id: [u8; UUID_LEN]) -> BeginTenderSagaRequest {
    BeginTenderSagaRequest {
        saga_id,
        order_label: "MEJA-30".to_owned(),
        price_book_code: PriceBookCode::WalkIn,
        customer_id: None,
        tax_mode: TaxMode::None,
        service_charge_bps: 0,
        tax_bps: 0,
        manual_discount_minor: 0,
        rounding_direction: RoundingDirection::None,
        rounding_minor: 0,
        containers: Vec::new(),
        container_sales_minor: 0,
        container_deposit_minor: 0,
    }
}

pub(crate) fn require_err(
    res: Result<
        atago_client_engine::engine_core::DispatchOutput,
        (ClientEngineError, Vec<EngineEvent>),
    >,
    expected: ClientEngineError,
    ctx: &str,
) -> Result<(), SimError> {
    match res {
        Err((actual, _)) if actual == expected => Ok(()),
        Err((actual, _)) => Err(SimError::Invariant(format!(
            "{ctx}: expected {expected:?}, got {actual:?}"
        ))),
        Ok(_) => Err(SimError::Invariant(format!(
            "{ctx}: expected {expected:?}, got Ok"
        ))),
    }
}

pub(crate) fn find_receipt_id(events: &[EngineEvent]) -> Result<EventId, SimError> {
    events
        .iter()
        .find_map(|ev| match ev {
            EngineEvent::ReceiptIssued { receipt, .. } => Some(receipt.receipt_id),
            _ => None,
        })
        .ok_or_else(|| SimError::Invariant("missing ReceiptIssued event".into()))
}

pub(crate) fn sum_edc_legs(sale: &SaleV2) -> (u64, u64) {
    let mut debit: u64 = 0;
    let mut credit: u64 = 0;
    for leg in &sale.payment_legs {
        match leg.kind {
            PaymentLegKind::EdcDebit => debit = debit.saturating_add(leg.amount_minor),
            PaymentLegKind::EdcCredit => credit = credit.saturating_add(leg.amount_minor),
            _ => {}
        }
    }
    (debit, credit)
}

fn assert_rounding_headroom_guard(h: &mut S30Harness) -> Result<(), SimError> {
    // E-230 rounding headroom: net_payable = 70_300, CASH needs >= 300.
    require_err(
        h.pos_engine
            .dispatch_local(Intent::CaptureStandaloneEdcLeg {
                amount_minor: 70_100,
                slip: StandaloneEdcSlipInput {
                    card_kind: EcrCardKind::Debit,
                    card_network: "GPN".to_owned(),
                    rrn: "123456789012".to_owned(),
                    approval_code: "123456".to_owned(),
                    batch_no: None,
                    trace_no: Some("0001".to_owned()),
                },
            }),
        ClientEngineError::InvalidPaymentPlan,
        "rounding headroom guard",
    )
}

fn assert_pci_detector_and_slip_pan(h: &mut S30Harness) -> Result<(), SimError> {
    if !contains_forbidden_pci_pattern("4111111111111111")
        || !contains_forbidden_pci_pattern("%BTRACK1")
        || !contains_forbidden_pci_pattern(";1234=2512")
        || contains_forbidden_pci_pattern("GPN:123456789012:AB1234")
    {
        return Err(SimError::Invariant(
            "contains_forbidden_pci_pattern failed expected checks".into(),
        ));
    }
    require_err(
        h.pos_engine
            .dispatch_local(Intent::CaptureStandaloneEdcLeg {
                amount_minor: SPLIT_EDC_DEBIT_MINOR,
                slip: StandaloneEdcSlipInput {
                    card_kind: EcrCardKind::Debit,
                    card_network: "VISA".to_owned(),
                    rrn: "4111111111111111".to_owned(),
                    approval_code: "123456".to_owned(),
                    batch_no: None,
                    trace_no: None,
                },
            }),
        ClientEngineError::EdcPort(EdcPortError::InvalidSlipMetadata),
        "standalone slip PAN rejection",
    )
}

fn assert_residual_pci_rejection(h: &mut S30Harness) -> Result<(), SimError> {
    // Residual external_ref passes length/non-control checks, isolating Track-1/2 and PAN rules.
    for (label, bad_ref) in [
        ("residual Track-1 sentinel", "%BTRACK1"),
        ("residual Track-2 sentinel", ";1234=2512"),
        ("residual PAN", "4111111111111111"),
    ] {
        require_err(
            h.pos_engine.dispatch_local(Intent::AddResidualTenderLeg {
                method: PaymentMethodKind::Cash,
                amount_minor: SPLIT_CASH_RESIDUAL_MINOR,
                external_ref: bad_ref.to_owned(),
            }),
            ClientEngineError::InvalidPaymentPlan,
            label,
        )?;
    }
    Ok(())
}

fn capture_debit_and_check_price_freeze(h: &mut S30Harness) -> Result<(), SimError> {
    h.pos_engine
        .dispatch_local(Intent::CaptureStandaloneEdcLeg {
            amount_minor: SPLIT_EDC_DEBIT_MINOR,
            slip: StandaloneEdcSlipInput {
                card_kind: EcrCardKind::Debit,
                card_network: "GPN".to_owned(),
                rrn: "123456789012".to_owned(),
                approval_code: "AB1234".to_owned(),
                batch_no: Some("001".to_owned()),
                trace_no: Some("000123".to_owned()),
            },
        })
        .map_err(|(e, _)| map_engine_err(e))?;
    require_err(
        h.pos_engine.dispatch_local(Intent::AddCartItem {
            item_id: h.item_rice,
            qty_scaled: QTY_SCALE,
        }),
        ClientEngineError::TenderSagaActiveCartFrozen,
        "price freeze AddCartItem",
    )?;
    require_err(
        h.pos_engine.dispatch_local(Intent::ClearCart),
        ClientEngineError::TenderSagaActiveCartFrozen,
        "price freeze ClearCart",
    )
}

fn capture_credit_and_cash_legs(h: &mut S30Harness) -> Result<(), SimError> {
    h.pos_engine
        .dispatch_local(Intent::CaptureStandaloneEdcLeg {
            amount_minor: SPLIT_EDC_CREDIT_MINOR,
            slip: StandaloneEdcSlipInput {
                card_kind: EcrCardKind::Credit,
                card_network: "VISA".to_owned(),
                rrn: "987654321098".to_owned(),
                approval_code: "CD5678".to_owned(),
                batch_no: None,
                trace_no: Some("000456".to_owned()),
            },
        })
        .map_err(|(e, _)| map_engine_err(e))?;
    let out_cash = h
        .pos_engine
        .dispatch_local(Intent::AddResidualTenderLeg {
            method: PaymentMethodKind::Cash,
            amount_minor: SPLIT_CASH_RESIDUAL_MINOR,
            external_ref: String::new(),
        })
        .map_err(|(e, _)| map_engine_err(e))?;
    let view = out_cash
        .state
        .active_tender_saga
        .as_ref()
        .ok_or_else(|| SimError::Invariant("missing active saga after CASH".into()))?;
    if view.status != TenderSagaStatus::ReadyToSeal || view.remaining_payable_minor != 0 {
        return Err(SimError::Invariant(
            "saga not ReadyToSeal after CASH".into(),
        ));
    }
    Ok(())
}

fn assert_external_first_guard(h: &mut S30Harness) -> Result<(), SimError> {
    require_err(
        h.pos_engine
            .dispatch_local(Intent::CaptureStandaloneEdcLeg {
                amount_minor: 1_000,
                slip: StandaloneEdcSlipInput {
                    card_kind: EcrCardKind::Debit,
                    card_network: "GPN".to_owned(),
                    rrn: "111222333444".to_owned(),
                    approval_code: "ZZ9999".to_owned(),
                    batch_no: None,
                    trace_no: None,
                },
            }),
        ClientEngineError::TenderSagaExternalBeforeResidual,
        "external-first guard",
    )
}

fn seal_and_parse_split_sale(h: &mut S30Harness) -> Result<SplitFlowOutcome, SimError> {
    h.time.advance_seconds(1);
    let out_seal = h
        .pos_engine
        .dispatch_local(Intent::SealTenderSaga {
            cash_received_minor: Some(SPLIT_CASH_RECEIVED_MINOR),
            step_up: None,
        })
        .map_err(|(e, _)| map_engine_err(e))?;
    let sale_id = find_receipt_id(&out_seal.events)?;
    let (payload, outcome) = h.bridge_client_event_to_world(&sale_id)?;
    let (sale, totals, _) = parse_and_validate_sale_v2_with_journal(EVENT_TYPE_SALE_V2, &payload)?;
    if sale.payment_legs.len() != 3 || totals.net_payable_minor != SPLIT_EXPECTED_NET_PAYABLE_MINOR
    {
        return Err(SimError::Invariant(
            "unexpected split sale legs or net_payable".into(),
        ));
    }
    let (edc_debit_minor, edc_credit_minor) = sum_edc_legs(&sale);
    Ok(SplitFlowOutcome {
        edc_debit_minor,
        edc_credit_minor,
        admitted_events: u64::from(outcome == SimOutcome::Admitted),
    })
}

pub fn run_split_standalone_edc_and_rounding(
    h: &mut S30Harness,
) -> Result<SplitFlowOutcome, SimError> {
    h.pos_engine
        .dispatch_local(Intent::AddCartItem {
            item_id: h.item_rice,
            qty_scaled: QTY_SCALE,
        })
        .map_err(|(e, _)| map_engine_err(e))?;
    let mut begin = default_begin(h.rng.derive_uuid(b"s30_saga_split"));
    begin.rounding_direction = RoundingDirection::Gain;
    begin.rounding_minor = SPLIT_ROUNDING_GAIN_MINOR;
    h.pos_engine
        .dispatch_local(Intent::BeginTenderSaga(Box::new(begin)))
        .map_err(|(e, _)| map_engine_err(e))?;
    assert_rounding_headroom_guard(h)?;
    assert_pci_detector_and_slip_pan(h)?;
    assert_residual_pci_rejection(h)?;
    capture_debit_and_check_price_freeze(h)?;
    capture_credit_and_cash_legs(h)?;
    assert_external_first_guard(h)?;
    seal_and_parse_split_sale(h)
}
