//! Pure validation, status transition, bill snapshot, and receipt helpers for `TenderSaga`.

use atago_core::constants::UUID_LEN;
use atago_core::sale_container::ContainerRow;
use atago_core::sale_pricing::{RoundingDirection, TaxMode, MAX_PAYMENT_LEGS};
use atago_core::sale_v2::PriceBookCode;
use atago_core::tender_saga_takeover::{BillSnapshotInput, BillSnapshotLineInput};
use atago_vault_sql::tender_sagas::{
    StoredBillContainer, StoredBillLine, StoredBillSnapshot, TenderLegStatus, TenderSagaRecord,
    TenderSagaStatus,
};

use super::sale_v2_flows::{parse_payment_method_code, payment_method_label, ComputedBill};
use crate::edc_port::MAX_ECR_IDEMPOTENCY_KEY_BYTES;
use crate::error::ClientEngineError;
use crate::receipt::{
    build_receipt_view, BuildReceiptInput, ReceiptKind, ReceiptPaymentLegView, ReceiptViewState,
};
use crate::types::{
    BeginTenderSagaRequest, CartLineView, PaymentLegInput, PaymentMethodKind,
    SaleV2CheckoutRequest, StepUpApproverCredentials, StepUpMetadata,
};

pub(super) const MAX_COMPENSATION_REF_BYTES: usize = 64;
pub(super) const VA_PENDING_RECEIPT_NOTE: &str = "MENUNGGU PEMBAYARAN VA";

pub(super) fn saga_is_price_frozen(saga: &TenderSagaRecord) -> bool {
    !saga.status.is_terminal()
        && (saga.captured_external_legs_count() > 0
            || saga.pending_external_legs_count() > 0
            || saga.captured_total_minor() > 0
            || saga.status != TenderSagaStatus::DraftCart)
}

pub(super) fn has_unresolved_ecr_inquiry(saga: &TenderSagaRecord) -> bool {
    saga.legs
        .iter()
        .any(|l| l.status == TenderLegStatus::EcrInquiryRequired)
}

fn active_captured_or_pending_count(saga: &TenderSagaRecord) -> usize {
    saga.legs
        .iter()
        .filter(|l| {
            !matches!(
                l.status,
                TenderLegStatus::Cancelled | TenderLegStatus::Compensated
            )
        })
        .count()
}

fn committed_or_pending_total(saga: &TenderSagaRecord) -> u64 {
    saga.legs
        .iter()
        .filter(|l| {
            !matches!(
                l.status,
                TenderLegStatus::Cancelled | TenderLegStatus::Compensated
            )
        })
        .fold(0u64, |acc, l| acc.saturating_add(l.amount_minor))
}

fn has_local_residual_leg(saga: &TenderSagaRecord) -> bool {
    saga.legs.iter().any(|l| {
        l.status == TenderLegStatus::Captured
            && matches!(l.method_code.as_str(), "CASH" | "AR_CREDIT")
    })
}

pub(super) fn validate_external_leg_addition(
    saga: &TenderSagaRecord,
    amount_u64: u64,
) -> Result<(), ClientEngineError> {
    if matches!(
        saga.status,
        TenderSagaStatus::CompensatingRequired
            | TenderSagaStatus::Sealed
            | TenderSagaStatus::AbortedCompensated
    ) {
        return Err(ClientEngineError::TenderSagaInvalidState);
    }
    if has_local_residual_leg(saga) {
        return Err(ClientEngineError::TenderSagaExternalBeforeResidual);
    }
    if active_captured_or_pending_count(saga) >= MAX_PAYMENT_LEGS {
        return Err(ClientEngineError::InvalidPaymentPlan);
    }
    let next_total = committed_or_pending_total(saga)
        .checked_add(amount_u64)
        .ok_or(ClientEngineError::InvalidPaymentPlan)?;
    if next_total > saga.bill.net_payable_minor {
        return Err(ClientEngineError::InvalidPaymentPlan);
    }
    // Preserve minimum CASH headroom when bill uses cash rounding (E-230).
    if saga.bill.rounding_minor > 0 {
        let min_cash = if saga.bill.rounding_direction == "GAIN" {
            saga.bill.rounding_minor
        } else {
            1
        };
        let remaining = saga.bill.net_payable_minor.saturating_sub(next_total);
        if remaining < min_cash {
            return Err(ClientEngineError::InvalidPaymentPlan);
        }
    }
    Ok(())
}

pub(super) fn validate_residual_leg_addition(
    saga: &TenderSagaRecord,
    method: PaymentMethodKind,
    amount_u64: u64,
) -> Result<(), ClientEngineError> {
    if active_captured_or_pending_count(saga) >= MAX_PAYMENT_LEGS {
        return Err(ClientEngineError::InvalidPaymentPlan);
    }
    if method == PaymentMethodKind::ArCredit {
        if saga.bill.customer_id.is_none() || saga.bill.rounding_minor > 0 {
            return Err(ClientEngineError::InvalidPaymentPlan);
        }
        let already_ar = saga
            .legs
            .iter()
            .any(|l| l.status == TenderLegStatus::Captured && l.method_code == "AR_CREDIT");
        if already_ar {
            return Err(ClientEngineError::InvalidPaymentPlan);
        }
    }
    let next_total = committed_or_pending_total(saga)
        .checked_add(amount_u64)
        .ok_or(ClientEngineError::InvalidPaymentPlan)?;
    if next_total > saga.bill.net_payable_minor {
        return Err(ClientEngineError::InvalidPaymentPlan);
    }
    Ok(())
}

pub(super) fn recompute_saga_status(saga: &mut TenderSagaRecord) {
    if matches!(
        saga.status,
        TenderSagaStatus::Sealed
            | TenderSagaStatus::CompensatingRequired
            | TenderSagaStatus::AbortedCompensated
    ) {
        return;
    }
    let captured = saga.captured_total_minor();
    let pending = saga.pending_external_legs_count();
    if pending == 0 && captured == saga.bill.net_payable_minor && captured > 0 {
        saga.status = TenderSagaStatus::ReadyToSeal;
    } else if pending > 0 || captured > 0 {
        saga.status = TenderSagaStatus::CollectingTenders;
    } else {
        saga.status = TenderSagaStatus::DraftCart;
    }
}

pub(super) fn positive_u64(amount_minor: i64) -> Result<u64, ClientEngineError> {
    if amount_minor <= 0 {
        return Err(ClientEngineError::InvalidPaymentPlan);
    }
    u64::try_from(amount_minor).map_err(|_| ClientEngineError::InvalidPaymentPlan)
}

pub(super) fn validate_ecr_key(key: &str) -> Result<(), ClientEngineError> {
    if key.is_empty()
        || key.len() > MAX_ECR_IDEMPOTENCY_KEY_BYTES
        || !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b':' || b == b'_' || b == b'-')
    {
        return Err(ClientEngineError::InvalidPaymentPlan);
    }
    Ok(())
}

pub(super) fn hex_short_id(id: &[u8; UUID_LEN]) -> String {
    const HEX: [u8; 16] = *b"0123456789abcdef";
    let mut out = String::with_capacity(16);
    for b in id.iter().take(8) {
        if let Some(hi) = HEX.get(usize::from(b >> 4)) {
            out.push(char::from(*hi));
        }
        if let Some(lo) = HEX.get(usize::from(b & 0x0f)) {
            out.push(char::from(*lo));
        }
    }
    out
}

pub(super) fn build_placeholder_checkout_req(
    req: &BeginTenderSagaRequest,
) -> SaleV2CheckoutRequest {
    SaleV2CheckoutRequest {
        client_intent_id: req.saga_id,
        order_label: req.order_label.clone(),
        price_book_code: req.price_book_code,
        customer_id: req.customer_id,
        tax_mode: req.tax_mode,
        service_charge_bps: req.service_charge_bps,
        tax_bps: req.tax_bps,
        manual_discount_minor: req.manual_discount_minor,
        rounding_direction: req.rounding_direction,
        rounding_minor: req.rounding_minor,
        cash_received_minor: None,
        payment_legs: Vec::new(),
        containers: req.containers.clone(),
        container_sales_minor: req.container_sales_minor,
        container_deposit_minor: req.container_deposit_minor,
        step_up: None,
    }
}

pub(super) fn build_stored_bill_snapshot(
    location_id: [u8; UUID_LEN],
    cart_lines: &[CartLineView],
    req: &BeginTenderSagaRequest,
    computed: &ComputedBill,
) -> Result<StoredBillSnapshot, ClientEngineError> {
    let mut lines = Vec::with_capacity(cart_lines.len());
    for line in cart_lines {
        let unit_price =
            u64::try_from(line.unit_price_minor).map_err(|_| ClientEngineError::InvalidQuantity)?;
        let sub =
            u64::try_from(line.subtotal_minor).map_err(|_| ClientEngineError::InvalidQuantity)?;
        lines.push(StoredBillLine {
            item_id: line.item_id,
            uom_code: line.uom_code.clone(),
            qty_scaled: line.qty_scaled,
            base_qty_scaled: line.qty_scaled,
            unit_price_minor: unit_price,
            line_subtotal_minor: sub,
            line_discount_minor: 0,
            line_net_minor: sub,
            serial_numbers: Vec::new(),
        });
    }
    let containers = req
        .containers
        .iter()
        .map(|c| StoredBillContainer {
            container_item_id: c.container_item_id,
            sold_full_qty_scaled: c.sold_full_qty_scaled,
            empty_returned_qty_scaled: c.empty_returned_qty_scaled,
            bought_or_deposit_qty_scaled: c.bought_or_deposit_qty_scaled,
            loan_qty_scaled: c.loan_qty_scaled,
        })
        .collect();
    Ok(StoredBillSnapshot {
        location_id,
        price_book_code: price_book_to_str(req.price_book_code).to_owned(),
        customer_id: req.customer_id,
        order_label: req.order_label.clone(),
        tax_mode: tax_mode_to_str(req.tax_mode).to_owned(),
        service_charge_bps: req.service_charge_bps,
        service_charge_minor: computed.service_charge_minor,
        tax_bps: req.tax_bps,
        tax_minor: computed.tax_minor,
        manual_discount_minor: req.manual_discount_minor,
        rounding_direction: rounding_to_str(req.rounding_direction).to_owned(),
        rounding_minor: req.rounding_minor,
        container_sales_minor: req.container_sales_minor,
        container_deposit_minor: req.container_deposit_minor,
        net_payable_minor: computed.net_payable_minor,
        lines,
        containers,
    })
}

pub(super) fn to_core_bill_snapshot(
    bill: &StoredBillSnapshot,
) -> Result<BillSnapshotInput, ClientEngineError> {
    let lines = bill
        .lines
        .iter()
        .map(|l| BillSnapshotLineInput {
            item_id: l.item_id,
            uom_code: l.uom_code.clone(),
            qty_scaled: l.qty_scaled,
            base_qty_scaled: l.base_qty_scaled,
            unit_price_minor: l.unit_price_minor,
            line_subtotal_minor: l.line_subtotal_minor,
            line_discount_minor: l.line_discount_minor,
            line_net_minor: l.line_net_minor,
            serial_numbers: l.serial_numbers.clone(),
        })
        .collect();
    let containers = bill
        .containers
        .iter()
        .map(|c| ContainerRow {
            container_item_id: c.container_item_id,
            sold_full_qty_scaled: c.sold_full_qty_scaled,
            empty_returned_qty_scaled: c.empty_returned_qty_scaled,
            bought_or_deposit_qty_scaled: c.bought_or_deposit_qty_scaled,
            loan_qty_scaled: c.loan_qty_scaled,
        })
        .collect();
    Ok(BillSnapshotInput {
        location_id: bill.location_id,
        price_book_code: parse_price_book(&bill.price_book_code)?,
        customer_id: bill.customer_id,
        order_label: bill.order_label.clone(),
        tax_mode: parse_tax_mode(&bill.tax_mode)?,
        service_charge_bps: bill.service_charge_bps,
        service_charge_minor: bill.service_charge_minor,
        tax_bps: bill.tax_bps,
        tax_minor: bill.tax_minor,
        manual_discount_minor: bill.manual_discount_minor,
        rounding_direction: parse_rounding(&bill.rounding_direction)?,
        rounding_minor: bill.rounding_minor,
        container_sales_minor: bill.container_sales_minor,
        container_deposit_minor: bill.container_deposit_minor,
        net_payable_minor: bill.net_payable_minor,
        lines,
        containers,
    })
}

pub(super) fn build_sale_v2_from_saga(
    saga: &TenderSagaRecord,
    cash_received_minor: Option<i64>,
    step_up: Option<(StepUpApproverCredentials, StepUpMetadata)>,
) -> Result<(SaleV2CheckoutRequest, Vec<String>, bool), ClientEngineError> {
    let mut payment_legs = Vec::new();
    let mut external_refs = Vec::new();
    let mut has_va_pending = false;
    for leg in &saga.legs {
        if leg.status != TenderLegStatus::Captured {
            continue;
        }
        let method = parse_payment_method_code(&leg.method_code)?;
        let amount_minor =
            i64::try_from(leg.amount_minor).map_err(|_| ClientEngineError::InvalidPaymentPlan)?;
        payment_legs.push(PaymentLegInput {
            method,
            amount_minor,
        });
        external_refs.push(leg.external_ref.clone());
        if leg.va_invoice_authorized {
            has_va_pending = true;
        }
    }
    let containers = saga
        .bill
        .containers
        .iter()
        .map(|c| ContainerRow {
            container_item_id: c.container_item_id,
            sold_full_qty_scaled: c.sold_full_qty_scaled,
            empty_returned_qty_scaled: c.empty_returned_qty_scaled,
            bought_or_deposit_qty_scaled: c.bought_or_deposit_qty_scaled,
            loan_qty_scaled: c.loan_qty_scaled,
        })
        .collect();
    let req = SaleV2CheckoutRequest {
        client_intent_id: saga.saga_id,
        order_label: saga.bill.order_label.clone(),
        price_book_code: parse_price_book(&saga.bill.price_book_code)?,
        customer_id: saga.bill.customer_id,
        tax_mode: parse_tax_mode(&saga.bill.tax_mode)?,
        service_charge_bps: saga.bill.service_charge_bps,
        tax_bps: saga.bill.tax_bps,
        manual_discount_minor: saga.bill.manual_discount_minor,
        rounding_direction: parse_rounding(&saga.bill.rounding_direction)?,
        rounding_minor: saga.bill.rounding_minor,
        cash_received_minor,
        payment_legs,
        containers,
        container_sales_minor: saga.bill.container_sales_minor,
        container_deposit_minor: saga.bill.container_deposit_minor,
        step_up,
    };
    Ok((req, external_refs, has_va_pending))
}

pub(super) struct SagaReceiptParams<'a> {
    pub(super) receipt_id: atago_core::ids::EventId,
    pub(super) store_name: String,
    pub(super) occurred_at_micros: i64,
    pub(super) cashier_actor_id: atago_core::ids::ActorId,
    pub(super) approver_actor_id: Option<atago_core::ids::ActorId>,
    pub(super) receipt_seq: u64,
    pub(super) lines: Vec<crate::receipt::ReceiptLineView>,
    pub(super) req: &'a SaleV2CheckoutRequest,
    pub(super) bill: &'a ComputedBill,
    pub(super) container_summary: Vec<crate::receipt::ReceiptContainerSummaryView>,
    pub(super) change_minor: Option<i64>,
    pub(super) note: Option<String>,
}

pub(super) fn build_saga_receipt_from_params(
    p: SagaReceiptParams<'_>,
) -> Result<ReceiptViewState, ClientEngineError> {
    let signed_rounding = match p.req.rounding_direction {
        RoundingDirection::None => 0i64,
        RoundingDirection::Gain => i64::try_from(p.req.rounding_minor)
            .map_err(|_| ClientEngineError::InvalidPaymentPlan)?,
        RoundingDirection::Loss => -i64::try_from(p.req.rounding_minor)
            .map_err(|_| ClientEngineError::InvalidPaymentPlan)?,
    };
    let payment_legs = p
        .req
        .payment_legs
        .iter()
        .map(|leg| ReceiptPaymentLegView {
            method_label: payment_method_label(leg.method).to_owned(),
            amount_minor: leg.amount_minor,
        })
        .collect();
    Ok(build_receipt_view(BuildReceiptInput {
        receipt_id: p.receipt_id,
        kind: ReceiptKind::Sale,
        store_name: p.store_name,
        occurred_at_micros: p.occurred_at_micros,
        cashier_actor_id: p.cashier_actor_id,
        approver_actor_id: p.approver_actor_id,
        reversal_of: None,
        receipt_seq: Some(p.receipt_seq),
        order_label: (!p.req.order_label.is_empty()).then(|| p.req.order_label.clone()),
        lines: p.lines,
        discount_minor: i64::try_from(p.req.manual_discount_minor)
            .map_err(|_| ClientEngineError::InvalidPaymentPlan)?,
        service_charge_minor: i64::try_from(p.bill.service_charge_minor)
            .map_err(|_| ClientEngineError::InvalidPaymentPlan)?,
        tax_minor: i64::try_from(p.bill.tax_minor)
            .map_err(|_| ClientEngineError::InvalidPaymentPlan)?,
        rounding_minor: signed_rounding,
        total_minor: i64::try_from(p.bill.net_payable_minor)
            .map_err(|_| ClientEngineError::InvalidPaymentPlan)?,
        payment_legs,
        container_summary: p.container_summary,
        ppob_details: None,
        note: p.note,
        cash_received_minor: p.req.cash_received_minor,
        change_minor: p.change_minor,
    }))
}

const fn price_book_to_str(code: PriceBookCode) -> &'static str {
    match code {
        PriceBookCode::WalkIn => "WALK_IN",
        PriceBookCode::Gofood => "GOFOOD",
        PriceBookCode::Grabfood => "GRABFOOD",
        PriceBookCode::Reseller => "RESELLER",
    }
}

fn parse_price_book(raw: &str) -> Result<PriceBookCode, ClientEngineError> {
    match raw {
        "WALK_IN" => Ok(PriceBookCode::WalkIn),
        "GOFOOD" => Ok(PriceBookCode::Gofood),
        "GRABFOOD" => Ok(PriceBookCode::Grabfood),
        "RESELLER" => Ok(PriceBookCode::Reseller),
        _ => Err(ClientEngineError::InvalidPaymentPlan),
    }
}

const fn tax_mode_to_str(mode: TaxMode) -> &'static str {
    match mode {
        TaxMode::None => "NONE",
        TaxMode::Exclusive => "EXCLUSIVE",
        TaxMode::Inclusive => "INCLUSIVE",
    }
}

fn parse_tax_mode(raw: &str) -> Result<TaxMode, ClientEngineError> {
    match raw {
        "NONE" => Ok(TaxMode::None),
        "EXCLUSIVE" => Ok(TaxMode::Exclusive),
        "INCLUSIVE" => Ok(TaxMode::Inclusive),
        _ => Err(ClientEngineError::InvalidPaymentPlan),
    }
}

const fn rounding_to_str(dir: RoundingDirection) -> &'static str {
    match dir {
        RoundingDirection::None => "NONE",
        RoundingDirection::Gain => "GAIN",
        RoundingDirection::Loss => "LOSS",
    }
}

fn parse_rounding(raw: &str) -> Result<RoundingDirection, ClientEngineError> {
    match raw {
        "NONE" => Ok(RoundingDirection::None),
        "GAIN" => Ok(RoundingDirection::Gain),
        "LOSS" => Ok(RoundingDirection::Loss),
        _ => Err(ClientEngineError::InvalidPaymentPlan),
    }
}
