//! Local SQLCipher signing flows for PPOB Non-Custodial events (`RFC 12B-4 §5`, Zero-HPP).

use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::clock_drift_check::CertValidityWindow;
use atago_core::constants::{KEY_BODY, UUID_LEN};
use atago_core::idle_lock::MonotonicMicros;
use atago_core::ids::{ActorId, EventId};
use atago_core::ports::{DeviceSecretPort, DeviceSecurityPort, EntropyPort};
use atago_core::ppob_common::{
    compute_ppob_target_hash, PpobPaymentMethod, PpobProductKind, PpobRefundMethod,
    EVENT_TYPE_PPOB_DEPOSIT_TOPUP, EVENT_TYPE_PPOB_REFUND, EVENT_TYPE_PPOB_SALE,
    PPOB_SCHEMA_VERSION,
};
use atago_core::ppob_deposit_topup::{encode_ppob_deposit_topup, PpobDepositTopup};
use atago_core::ppob_refund::{encode_ppob_refund, PpobRefund};
use atago_core::ppob_sale::{encode_ppob_sale, PpobSale};
use atago_core::signer::{ActorSignerPort, DeviceSignerPort};
use atago_vault_sql::record::{SignedRecordInput, StepUpApproval};

use super::ClientEngineCore;
use crate::error::ClientEngineError;
use crate::ppob_types::{
    mask_client_customer_target, ClientPpobBillerStatus, PpobDepositTopupRequest,
    PpobRefundRequest, PpobSaleRequest, ReceiptPpobDetailsView,
};
use crate::receipt::{
    build_receipt_view, BuildReceiptInput, ReceiptKind, ReceiptPaymentLegView, ReceiptViewState,
};
use crate::types::{EngineEvent, TimeSource};

struct PpobRecordArgs<'a> {
    event_type: &'a str,
    body_cbor: &'a [u8],
    approver: Option<&'a dyn ActorSignerPort>,
}

fn extract_body_bytes(full_payload: &[u8]) -> Result<Vec<u8>, ClientEngineError> {
    let root = decode_deterministic(full_payload)?;
    let CborValue::Map(entries) = root else {
        return Err(ClientEngineError::PpobInvalidRequest);
    };
    let body = entries
        .iter()
        .find(|(k, _)| *k == KEY_BODY)
        .map(|(_, v)| v)
        .ok_or(ClientEngineError::PpobInvalidRequest)?;
    Ok(encode(body)?)
}

const fn ppob_payment_label(method: PpobPaymentMethod) -> &'static str {
    match method {
        PpobPaymentMethod::Cash => "TUNAI",
        PpobPaymentMethod::BankQris => "QRIS",
        PpobPaymentMethod::BankTransfer => "TRANSFER BANK",
        PpobPaymentMethod::DigitalClearing => "PEMBAYARAN DIGITAL",
        PpobPaymentMethod::EdcDebit => "EDC DEBIT",
        PpobPaymentMethod::EdcCredit => "EDC KREDIT",
    }
}

const fn ppob_refund_label(method: PpobRefundMethod) -> &'static str {
    match method {
        PpobRefundMethod::Cash => "REFUND TUNAI",
        PpobRefundMethod::BankTransfer => "REFUND TRANSFER",
    }
}

fn validate_ppob_cash_change(
    method: PpobPaymentMethod,
    sell_i64: i64,
    cash_received: Option<i64>,
) -> Result<(Option<i64>, Option<i64>), ClientEngineError> {
    match (method, cash_received) {
        (PpobPaymentMethod::Cash, Some(cash)) => {
            if cash < sell_i64 {
                return Err(ClientEngineError::InsufficientCashReceived);
            }
            let change = cash
                .checked_sub(sell_i64)
                .ok_or(ClientEngineError::InvalidPaymentPlan)?;
            Ok((Some(cash), Some(change)))
        }
        (PpobPaymentMethod::Cash, None) | (_, None) => Ok((None, None)),
        (_, Some(_)) => Err(ClientEngineError::InvalidPaymentPlan),
    }
}

struct PpobSaleReceiptArgs {
    event_id: EventId,
    store_name: String,
    occurred_at_micros: i64,
    actor_id: ActorId,
    sell_i64: i64,
    admin_i64: i64,
    bill_i64: i64,
    cash_received_minor: Option<i64>,
    change_minor: Option<i64>,
}

fn build_ppob_sale_receipt(args: PpobSaleReceiptArgs, req: PpobSaleRequest) -> ReceiptViewState {
    build_receipt_view(BuildReceiptInput {
        receipt_id: args.event_id,
        kind: ReceiptKind::PpobReceipt,
        store_name: args.store_name,
        occurred_at_micros: args.occurred_at_micros,
        cashier_actor_id: args.actor_id,
        approver_actor_id: None,
        reversal_of: None,
        receipt_seq: None,
        order_label: None,
        lines: Vec::new(),
        discount_minor: 0,
        service_charge_minor: 0,
        tax_minor: 0,
        rounding_minor: 0,
        total_minor: args.sell_i64,
        payment_legs: vec![ReceiptPaymentLegView {
            method_label: ppob_payment_label(req.payment_method).to_owned(),
            amount_minor: args.sell_i64,
        }],
        container_summary: Vec::new(),
        ppob_details: Some(ReceiptPpobDetailsView {
            product_code: req.product_code,
            product_name: req.product_name,
            product_kind: req.product_kind,
            customer_target_masked: mask_client_customer_target(&req.raw_customer_target),
            bill_amount_minor: args.bill_i64,
            customer_admin_minor: args.admin_i64,
            biller_status: ClientPpobBillerStatus::Pending,
            serial_or_token: None,
            biller_ref: (!req.payment_external_ref.is_empty()).then_some(req.payment_external_ref),
        }),
        note: None,
        cash_received_minor: args.cash_received_minor,
        change_minor: args.change_minor,
    })
}

fn build_ppob_refund_receipt(
    event_id: EventId,
    store_name: String,
    occurred_at_micros: i64,
    actor_id: ActorId,
    approver_id: ActorId,
    refund_i64: i64,
    req: PpobRefundRequest,
) -> ReceiptViewState {
    build_receipt_view(BuildReceiptInput {
        receipt_id: event_id,
        kind: ReceiptKind::PpobReceipt,
        store_name,
        occurred_at_micros,
        cashier_actor_id: actor_id,
        approver_actor_id: Some(approver_id),
        reversal_of: Some(EventId::from_bytes(req.sale_event_id)),
        receipt_seq: None,
        order_label: None,
        lines: Vec::new(),
        discount_minor: 0,
        service_charge_minor: 0,
        tax_minor: 0,
        rounding_minor: 0,
        total_minor: refund_i64,
        payment_legs: vec![ReceiptPaymentLegView {
            method_label: ppob_refund_label(req.refund_method).to_owned(),
            amount_minor: refund_i64,
        }],
        container_summary: Vec::new(),
        ppob_details: Some(ReceiptPpobDetailsView {
            product_code: req.product_code,
            product_name: req.product_name,
            product_kind: PpobProductKind::Prepaid,
            customer_target_masked: req.customer_target_masked,
            bill_amount_minor: refund_i64,
            customer_admin_minor: 0,
            biller_status: ClientPpobBillerStatus::NeedsRefund,
            serial_or_token: None,
            biller_ref: None,
        }),
        note: Some(req.note),
        cash_received_minor: None,
        change_minor: None,
    })
}

impl<S, P, D, E, T> ClientEngineCore<S, P, D, E, T>
where
    S: DeviceSecretPort,
    P: DeviceSecurityPort,
    D: DeviceSignerPort,
    E: EntropyPort,
    T: TimeSource,
{
    fn commit_ppob_event(
        &mut self,
        now: MonotonicMicros,
        occurred_at: i64,
        cert_validity: CertValidityWindow,
        args: PpobRecordArgs<'_>,
    ) -> Result<(EventId, i64), ClientEngineError> {
        let event_id = self.fresh_event_id(occurred_at)?;
        let step_up = args.approver.map(|signer| StepUpApproval {
            approver_signer: signer,
        });
        let guard = self.guard.as_mut().ok_or(ClientEngineError::VaultLocked)?;
        let mut session = super::vault_v2_session::make_active_vault_session(
            &mut self.v2_idle_tracker,
            &self.key_page,
            &mut self.vault,
        );
        let committed_at = guard.record(
            &mut session,
            &self.device_signer,
            &mut self.entropy,
            now,
            &SignedRecordInput {
                event_id,
                schema: PPOB_SCHEMA_VERSION,
                event_type: args.event_type,
                body_cbor: args.body_cbor,
                occurred_at_micros: occurred_at,
                cert_validity,
                step_up,
            },
        )?;
        Ok((event_id, committed_at))
    }

    fn emit_ppob_receipt(
        &mut self,
        now: MonotonicMicros,
        intent_id: [u8; UUID_LEN],
        receipt: ReceiptViewState,
        events: &mut Vec<EngineEvent>,
    ) -> Result<(), ClientEngineError> {
        self.last_ppob_receipt_intent_id = Some(intent_id);
        self.last_receipt = Some(receipt.clone());
        events.push(EngineEvent::ReceiptIssued {
            session_epoch: self.session_epoch,
            receipt,
        });
        self.touch_unlocked(now)
    }

    pub(super) fn handle_record_ppob_sale(
        &mut self,
        req: PpobSaleRequest,
        events: &mut Vec<EngineEvent>,
    ) -> Result<(), ClientEngineError> {
        let (now, occurred_at, actor_id, cert_validity) = self.prepare_signed_write()?;
        let sell_i64 = i64::try_from(req.sell_price_minor)
            .map_err(|_| ClientEngineError::InvalidPaymentPlan)?;
        let admin_i64 = i64::try_from(req.customer_admin_minor)
            .map_err(|_| ClientEngineError::InvalidPaymentPlan)?;
        let (cash_received_minor, change_minor) =
            validate_ppob_cash_change(req.payment_method, sell_i64, req.cash_received_minor)?;
        let target_hash = compute_ppob_target_hash(
            &self.config.tenant_id,
            &req.product_code,
            &req.raw_customer_target,
        )?;
        let spec = PpobSale {
            location_id: req.location_id,
            intent_id: req.intent_id,
            product_code: req.product_code.clone(),
            product_kind: req.product_kind,
            target_hash,
            payment_method: req.payment_method,
            payment_external_ref: req.payment_external_ref.clone(),
            sell_price_minor: req.sell_price_minor,
            customer_admin_minor: req.customer_admin_minor,
        };
        let debit_id = self.fresh_uuidv7_bytes(occurred_at)?;
        let credit_id = self.fresh_uuidv7_bytes(occurred_at)?;
        let payload = encode_ppob_sale(*actor_id.as_bytes(), &spec, debit_id, credit_id)?;
        let body_cbor = extract_body_bytes(&payload)?;
        let args = PpobRecordArgs {
            event_type: EVENT_TYPE_PPOB_SALE,
            body_cbor: &body_cbor,
            approver: None,
        };
        let (event_id, committed_at) =
            self.commit_ppob_event(now, occurred_at, cert_validity, args)?;
        let bill_u64 = req.bill_amount_minor.unwrap_or_else(|| {
            req.sell_price_minor
                .saturating_sub(req.customer_admin_minor)
        });
        let bill_i64 =
            i64::try_from(bill_u64).map_err(|_| ClientEngineError::InvalidPaymentPlan)?;
        let intent_id = req.intent_id;
        let receipt = build_ppob_sale_receipt(
            PpobSaleReceiptArgs {
                event_id,
                store_name: self.config.store_name.clone(),
                occurred_at_micros: committed_at,
                actor_id,
                sell_i64,
                admin_i64,
                bill_i64,
                cash_received_minor,
                change_minor,
            },
            req,
        );
        self.emit_ppob_receipt(now, intent_id, receipt, events)
    }

    pub(super) fn handle_record_ppob_refund(
        &mut self,
        req: PpobRefundRequest,
        events: &mut Vec<EngineEvent>,
    ) -> Result<(), ClientEngineError> {
        let (now, occurred_at, actor_id, cert_validity) = self.prepare_signed_write()?;
        let approver_id = req.approver.signer.actor_id();
        if approver_id == actor_id {
            return Err(ClientEngineError::StepUpRequired);
        }
        let refund_i64 =
            i64::try_from(req.refund_minor).map_err(|_| ClientEngineError::InvalidPaymentPlan)?;
        let spec = PpobRefund {
            location_id: req.location_id,
            sale_event_id: req.sale_event_id,
            intent_id: req.intent_id,
            refund_method: req.refund_method,
            refund_minor: req.refund_minor,
            note: req.note.clone(),
        };
        let debit_id = self.fresh_uuidv7_bytes(occurred_at)?;
        let credit_id = self.fresh_uuidv7_bytes(occurred_at)?;
        let payload = encode_ppob_refund(*actor_id.as_bytes(), &spec, debit_id, credit_id)?;
        let body_cbor = extract_body_bytes(&payload)?;
        let args = PpobRecordArgs {
            event_type: EVENT_TYPE_PPOB_REFUND,
            body_cbor: &body_cbor,
            approver: Some(&req.approver.signer),
        };
        let (event_id, committed_at) =
            self.commit_ppob_event(now, occurred_at, cert_validity, args)?;
        let intent_id = req.intent_id;
        let receipt = build_ppob_refund_receipt(
            event_id,
            self.config.store_name.clone(),
            committed_at,
            actor_id,
            approver_id,
            refund_i64,
            req,
        );
        self.emit_ppob_receipt(now, intent_id, receipt, events)
    }

    pub(super) fn handle_record_ppob_deposit_topup(
        &mut self,
        req: PpobDepositTopupRequest,
    ) -> Result<(), ClientEngineError> {
        let (now, occurred_at, actor_id, cert_validity) = self.prepare_signed_write()?;
        if req.approver.signer.actor_id() == actor_id {
            return Err(ClientEngineError::StepUpRequired);
        }
        let spec = PpobDepositTopup {
            location_id: req.location_id,
            topup_id: req.topup_id,
            source_account: req.source_account,
            amount_minor: req.amount_minor,
            external_ref: req.external_ref,
            note: req.note,
        };
        let debit_id = self.fresh_uuidv7_bytes(occurred_at)?;
        let credit_id = self.fresh_uuidv7_bytes(occurred_at)?;
        let payload = encode_ppob_deposit_topup(*actor_id.as_bytes(), &spec, debit_id, credit_id)?;
        let body_cbor = extract_body_bytes(&payload)?;
        let args = PpobRecordArgs {
            event_type: EVENT_TYPE_PPOB_DEPOSIT_TOPUP,
            body_cbor: &body_cbor,
            approver: Some(&req.approver.signer),
        };
        let _ = self.commit_ppob_event(now, occurred_at, cert_validity, args)?;
        self.touch_unlocked(now)
    }
}
