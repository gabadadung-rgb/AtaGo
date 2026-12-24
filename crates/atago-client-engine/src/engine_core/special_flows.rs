//! Single-intent cashier flows for `sales_return`, `3F` (`customer_deposit_in`, `debt_settlement`),
//! and `3H` (`container_loan_return`, `container_deposit_refund`, `supplier_container_exchange`).

use std::collections::BTreeMap;

use atago_core::ar_credit_common::CustomerPaymentMethod;
use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::constants::{
    EXT_NS_RETURNS, EXT_NS_STEP_UP, INVENTORY_SCHEMA_VERSION, KEY_ACTOR_ID, KEY_BODY, KEY_ENTRIES,
    KEY_EXT, KEY_OBSERVED_VALUE, KEY_REASON_CODE, KEY_THRESHOLD_VALUE, UUID_LEN,
};
use atago_core::container_common::DepositRefundMethod;
use atago_core::container_deposit_refund::{
    encode_container_deposit_refund, ContainerDepositRefund, EVENT_TYPE_CONTAINER_DEPOSIT_REFUND,
};
use atago_core::container_loan_return::{
    encode_container_loan_return, ContainerLoanReturn, EVENT_TYPE_CONTAINER_LOAN_RETURN,
};
use atago_core::customer_deposit_in::{
    encode_customer_deposit_in, CustomerDepositIn, EVENT_TYPE_CUSTOMER_DEPOSIT_IN,
};
use atago_core::debt_settlement::{
    encode_debt_settlement, DebtSettlement, DebtSettlementJournalSplit, EVENT_TYPE_DEBT_SETTLEMENT,
};
use atago_core::error::DomainError;
use atago_core::ext_step_up::StepUpReasonCode;
use atago_core::ids::{ActorId, EventId, ItemId};
use atago_core::journal_rows::{JournalRow, JournalSide};
use atago_core::payload::encode_validated_payload;
use atago_core::ports::{DeviceSecretPort, DeviceSecurityPort, EntropyPort};
use atago_core::sale_journal_match::{ACCOUNT_CASH_DRAWER, ACCOUNT_TAX_PAYABLE};
use atago_core::sales_return::{RefundMethod, EVENT_TYPE_SALES_RETURN};
use atago_core::sales_return_journal_match::{
    parse_and_validate_sales_return_with_journal, refund_credit_account, ACCOUNT_SALES_RETURN,
};
use atago_core::shift_open::{
    encode_shift_open, parse_shift_open, ShiftOpenSpec, EVENT_TYPE_SHIFT_OPEN,
};
use atago_core::signer::{ActorSignerPort, DeviceSignerPort};
use atago_core::stock_journal_match::{ACCOUNT_AP_SUPPLIER, ACCOUNT_CASH_VAULT, ACCOUNT_INVENTORY};
use atago_core::supplier_container_exchange::{
    encode_supplier_container_exchange, SupplierContainerExchange,
    EVENT_TYPE_SUPPLIER_CONTAINER_EXCHANGE,
};
use atago_vault_sql::record::{SignedRecordInput, StepUpApproval};

use super::sale_v2_flows::encode_journal_row_maps;
use super::ClientEngineCore;
use crate::error::ClientEngineError;
use crate::receipt::{
    build_receipt_view, BuildReceiptInput, ReceiptContainerSummaryView, ReceiptKind,
    ReceiptLineView, ReceiptPaymentLegView, ReceiptViewState,
};
use crate::types::{
    ContainerDepositRefundRequest, ContainerLoanReturnRequest, CustomerDepositRequest,
    DebtSettlementRequest, EngineEvent, SalesReturnRequest, SupplierContainerExchangeRequest,
    TimeSource,
};

struct SpecialRecordArgs<'a> {
    event_type: &'static str,
    body_cbor: &'a [u8],
    approver: Option<&'a atago_core::signer::SoftwareEd25519ActorSigner>,
}

impl<S, P, D, E, T> ClientEngineCore<S, P, D, E, T>
where
    S: DeviceSecretPort,
    P: DeviceSecurityPort,
    D: DeviceSignerPort,
    E: EntropyPort,
    T: TimeSource,
{
    pub(super) fn handle_record_sales_return(
        &mut self,
        req: SalesReturnRequest,
        events: &mut Vec<EngineEvent>,
    ) -> Result<(), ClientEngineError> {
        let location_id = self.require_configured_location()?;
        let (now, occurred_at, actor_id, cert_validity) = self.prepare_signed_write()?;
        let return_id = self.fresh_uuid_bytes()?;
        let total_refund = sum_sales_return_minor(&req)?;
        let entries = self.build_sales_return_entries(&req, total_refund, occurred_at)?;
        let body_cbor = encode_sales_return_body(
            actor_id,
            return_id,
            location_id,
            &req,
            total_refund,
            &entries,
        )?;
        let full_payload = encode_validated_payload(
            INVENTORY_SCHEMA_VERSION,
            EVENT_TYPE_SALES_RETURN,
            &body_cbor,
            &actor_id,
        )?;
        let _ = parse_and_validate_sales_return_with_journal(&full_payload)?;

        let approver_id = req.approver.signer.actor_id();
        let (event_id, committed_at) = self.commit_special_event(
            now,
            occurred_at,
            cert_validity,
            SpecialRecordArgs {
                event_type: EVENT_TYPE_SALES_RETURN,
                body_cbor: &body_cbor,
                approver: Some(&req.approver.signer),
            },
        )?;
        self.rebuild_active_projection(now)?;
        let names = self.load_item_name_map();
        let receipt_lines = req
            .lines
            .iter()
            .map(|line| {
                let refund_i64 = i64::try_from(line.refund_minor).unwrap_or(0);
                ReceiptLineView {
                    item_id: line.item_id,
                    sku: None,
                    item_name: names
                        .get(&line.item_id)
                        .cloned()
                        .unwrap_or_else(|| "Barang Retur".to_owned()),
                    qty_scaled: line.qty_scaled,
                    unit_price_minor: refund_i64,
                    subtotal_minor: refund_i64,
                }
            })
            .collect();
        let receipt = build_receipt_view(BuildReceiptInput {
            receipt_id: event_id,
            kind: ReceiptKind::SalesReturn,
            store_name: self.config.store_name.clone(),
            occurred_at_micros: committed_at,
            cashier_actor_id: actor_id,
            approver_actor_id: Some(approver_id),
            reversal_of: Some(req.original_sale_event_id),
            receipt_seq: None,
            order_label: None,
            lines: receipt_lines,
            discount_minor: 0,
            service_charge_minor: 0,
            tax_minor: i64::try_from(req.tax_refund_minor).unwrap_or(0),
            rounding_minor: 0,
            total_minor: i64::try_from(total_refund)
                .map_err(|_| ClientEngineError::InvalidPaymentPlan)?,
            payment_legs: vec![ReceiptPaymentLegView {
                method_label: refund_method_label(req.refund_method).to_owned(),
                amount_minor: i64::try_from(total_refund)
                    .map_err(|_| ClientEngineError::InvalidPaymentPlan)?,
            }],
            container_summary: Vec::new(),
            ppob_details: None,
            note: None,
            cash_received_minor: None,
            change_minor: None,
        });
        self.emit_receipt_and_touch(now, receipt, events)
    }

    pub(super) fn handle_record_customer_deposit(
        &mut self,
        req: CustomerDepositRequest,
        events: &mut Vec<EngineEvent>,
    ) -> Result<(), ClientEngineError> {
        let location_id = self.require_configured_location()?;
        let (now, occurred_at, actor_id, cert_validity) = self.prepare_signed_write()?;
        let spec = CustomerDepositIn {
            customer_id: req.customer_id,
            location_id,
            amount_minor: req.amount_minor,
            method: req.method,
            note: req.note.clone(),
        };
        let debit_id = self.fresh_uuidv7_bytes(occurred_at)?;
        let credit_id = self.fresh_uuidv7_bytes(occurred_at)?;
        let full_payload =
            encode_customer_deposit_in(*actor_id.as_bytes(), &spec, debit_id, credit_id)?;
        let body_cbor = extract_body_cbor(&full_payload)?;
        let (event_id, committed_at) = self.commit_special_event(
            now,
            occurred_at,
            cert_validity,
            SpecialRecordArgs {
                event_type: EVENT_TYPE_CUSTOMER_DEPOSIT_IN,
                body_cbor: &body_cbor,
                approver: None,
            },
        )?;
        let amount_i64 =
            i64::try_from(req.amount_minor).map_err(|_| ClientEngineError::InvalidPaymentPlan)?;
        let receipt = build_receipt_view(BuildReceiptInput {
            receipt_id: event_id,
            kind: ReceiptKind::CustomerDeposit,
            store_name: self.config.store_name.clone(),
            occurred_at_micros: committed_at,
            cashier_actor_id: actor_id,
            approver_actor_id: None,
            reversal_of: None,
            receipt_seq: None,
            order_label: None,
            lines: Vec::new(),
            discount_minor: 0,
            service_charge_minor: 0,
            tax_minor: 0,
            rounding_minor: 0,
            total_minor: amount_i64,
            payment_legs: vec![ReceiptPaymentLegView {
                method_label: customer_method_label(req.method).to_owned(),
                amount_minor: amount_i64,
            }],
            container_summary: Vec::new(),
            ppob_details: None,
            note: (!req.note.is_empty()).then_some(req.note),
            cash_received_minor: None,
            change_minor: None,
        });
        self.emit_receipt_and_touch(now, receipt, events)
    }

    pub(super) fn handle_record_debt_settlement(
        &mut self,
        req: DebtSettlementRequest,
        events: &mut Vec<EngineEvent>,
    ) -> Result<(), ClientEngineError> {
        let location_id = self.require_configured_location()?;
        let (now, occurred_at, actor_id, cert_validity) = self.prepare_signed_write()?;
        let spec = DebtSettlement {
            customer_id: req.customer_id,
            location_id,
            allocation_mode: req.allocation_mode,
            allow_advance_credit: req.allow_advance_credit,
            paid_minor: req.paid_minor,
            method: req.method,
            specific_invoices: req.specific_invoices,
        };
        let split = DebtSettlementJournalSplit {
            ar_minor: req.ar_minor,
            advance_minor: req.advance_minor,
        };
        let debit_id = self.fresh_uuidv7_bytes(occurred_at)?;
        let ar_id = self.fresh_uuidv7_bytes(occurred_at)?;
        let adv_id = if req.advance_minor > 0 {
            Some(self.fresh_uuidv7_bytes(occurred_at)?)
        } else {
            None
        };
        let full_payload =
            encode_debt_settlement(*actor_id.as_bytes(), &spec, split, debit_id, ar_id, adv_id)?;
        let body_cbor = extract_body_cbor(&full_payload)?;
        let (event_id, committed_at) = self.commit_special_event(
            now,
            occurred_at,
            cert_validity,
            SpecialRecordArgs {
                event_type: EVENT_TYPE_DEBT_SETTLEMENT,
                body_cbor: &body_cbor,
                approver: None,
            },
        )?;
        let paid_i64 =
            i64::try_from(req.paid_minor).map_err(|_| ClientEngineError::InvalidPaymentPlan)?;
        let receipt = build_receipt_view(BuildReceiptInput {
            receipt_id: event_id,
            kind: ReceiptKind::DebtSettlement,
            store_name: self.config.store_name.clone(),
            occurred_at_micros: committed_at,
            cashier_actor_id: actor_id,
            approver_actor_id: None,
            reversal_of: None,
            receipt_seq: None,
            order_label: None,
            lines: Vec::new(),
            discount_minor: 0,
            service_charge_minor: 0,
            tax_minor: 0,
            rounding_minor: 0,
            total_minor: paid_i64,
            payment_legs: vec![ReceiptPaymentLegView {
                method_label: customer_method_label(req.method).to_owned(),
                amount_minor: paid_i64,
            }],
            container_summary: Vec::new(),
            ppob_details: None,
            note: None,
            cash_received_minor: None,
            change_minor: None,
        });
        self.emit_receipt_and_touch(now, receipt, events)
    }

    pub(super) fn handle_record_container_loan_return(
        &mut self,
        req: ContainerLoanReturnRequest,
        events: &mut Vec<EngineEvent>,
    ) -> Result<(), ClientEngineError> {
        let location_id = self.require_configured_location()?;
        let (now, occurred_at, actor_id, cert_validity) = self.prepare_signed_write()?;
        let return_id = self.fresh_uuid_bytes()?;
        let spec = ContainerLoanReturn {
            return_id,
            location_id,
            customer_id: req.customer_id,
            note: req.note.clone(),
            rows: req.rows.clone(),
        };
        let full_payload = encode_container_loan_return(*actor_id.as_bytes(), &spec)?;
        let body_cbor = extract_body_cbor(&full_payload)?;
        let (event_id, committed_at) = self.commit_special_event(
            now,
            occurred_at,
            cert_validity,
            SpecialRecordArgs {
                event_type: EVENT_TYPE_CONTAINER_LOAN_RETURN,
                body_cbor: &body_cbor,
                approver: None,
            },
        )?;
        let names = self.load_item_name_map();
        let container_summary = req
            .rows
            .iter()
            .map(|r| ReceiptContainerSummaryView {
                container_item_id: r.container_item_id,
                item_name: names
                    .get(&r.container_item_id)
                    .cloned()
                    .unwrap_or_else(|| "Wadah Tukar".to_owned()),
                sold_full_qty_scaled: 0,
                empty_returned_qty_scaled: r.empty_returned_qty_scaled,
                bought_or_deposit_qty_scaled: 0,
                loan_qty_scaled: 0,
            })
            .collect();
        let receipt = build_receipt_view(BuildReceiptInput {
            receipt_id: event_id,
            kind: ReceiptKind::ContainerLoanReturn,
            store_name: self.config.store_name.clone(),
            occurred_at_micros: committed_at,
            cashier_actor_id: actor_id,
            approver_actor_id: None,
            reversal_of: None,
            receipt_seq: None,
            order_label: None,
            lines: Vec::new(),
            discount_minor: 0,
            service_charge_minor: 0,
            tax_minor: 0,
            rounding_minor: 0,
            total_minor: 0,
            payment_legs: Vec::new(),
            container_summary,
            ppob_details: None,
            note: (!req.note.is_empty()).then_some(req.note),
            cash_received_minor: None,
            change_minor: None,
        });
        self.emit_receipt_and_touch(now, receipt, events)
    }

    pub(super) fn handle_record_container_deposit_refund(
        &mut self,
        req: ContainerDepositRefundRequest,
        events: &mut Vec<EngineEvent>,
    ) -> Result<(), ClientEngineError> {
        let location_id = self.require_configured_location()?;
        let (now, occurred_at, actor_id, cert_validity) = self.prepare_signed_write()?;
        let refund_id = self.fresh_uuid_bytes()?;
        let spec = ContainerDepositRefund {
            refund_id,
            location_id,
            customer_id: req.customer_id,
            method: req.method,
            note: req.note.clone(),
            rows: req.rows.clone(),
        };
        let total_refund = spec.total_refund_minor()?;
        let debit_id = self.fresh_uuidv7_bytes(occurred_at)?;
        let credit_id = self.fresh_uuidv7_bytes(occurred_at)?;
        let full_payload =
            encode_container_deposit_refund(*actor_id.as_bytes(), &spec, debit_id, credit_id)?;
        let body_cbor = extract_body_cbor(&full_payload)?;
        let approver_id = req.approver.signer.actor_id();
        let (event_id, committed_at) = self.commit_special_event(
            now,
            occurred_at,
            cert_validity,
            SpecialRecordArgs {
                event_type: EVENT_TYPE_CONTAINER_DEPOSIT_REFUND,
                body_cbor: &body_cbor,
                approver: Some(&req.approver.signer),
            },
        )?;
        let names = self.load_item_name_map();
        let container_summary = req
            .rows
            .iter()
            .map(|r| ReceiptContainerSummaryView {
                container_item_id: r.container_item_id,
                item_name: names
                    .get(&r.container_item_id)
                    .cloned()
                    .unwrap_or_else(|| "Wadah Tukar".to_owned()),
                sold_full_qty_scaled: 0,
                empty_returned_qty_scaled: r.empty_returned_qty_scaled,
                bought_or_deposit_qty_scaled: 0,
                loan_qty_scaled: 0,
            })
            .collect();
        let total_i64 =
            i64::try_from(total_refund).map_err(|_| ClientEngineError::InvalidPaymentPlan)?;
        let receipt = build_receipt_view(BuildReceiptInput {
            receipt_id: event_id,
            kind: ReceiptKind::ContainerDepositRefund,
            store_name: self.config.store_name.clone(),
            occurred_at_micros: committed_at,
            cashier_actor_id: actor_id,
            approver_actor_id: Some(approver_id),
            reversal_of: None,
            receipt_seq: None,
            order_label: None,
            lines: Vec::new(),
            discount_minor: 0,
            service_charge_minor: 0,
            tax_minor: 0,
            rounding_minor: 0,
            total_minor: total_i64,
            payment_legs: vec![ReceiptPaymentLegView {
                method_label: deposit_refund_label(req.method).to_owned(),
                amount_minor: total_i64,
            }],
            container_summary,
            ppob_details: None,
            note: (!req.note.is_empty()).then_some(req.note),
            cash_received_minor: None,
            change_minor: None,
        });
        self.emit_receipt_and_touch(now, receipt, events)
    }

    pub(super) fn handle_record_supplier_container_exchange(
        &mut self,
        req: SupplierContainerExchangeRequest,
        events: &mut Vec<EngineEvent>,
    ) -> Result<(), ClientEngineError> {
        let location_id = self.require_configured_location()?;
        let (now, occurred_at, actor_id, cert_validity) = self.prepare_signed_write()?;
        let exchange_id = self.fresh_uuid_bytes()?;
        let spec = SupplierContainerExchange {
            exchange_id,
            location_id,
            supplier_id: req.supplier_id,
            supplier_ref: req.supplier_ref.clone(),
            note: req.note.clone(),
            rows: req.rows.clone(),
        };
        let total_cost = spec.total_cost_minor()?;
        let entries = self.build_supplier_exchange_entries(&req, total_cost, occurred_at)?;
        let full_payload =
            encode_supplier_container_exchange(*actor_id.as_bytes(), &spec, &entries)?;
        let body_cbor = extract_body_cbor(&full_payload)?;
        let (event_id, committed_at) = self.commit_special_event(
            now,
            occurred_at,
            cert_validity,
            SpecialRecordArgs {
                event_type: EVENT_TYPE_SUPPLIER_CONTAINER_EXCHANGE,
                body_cbor: &body_cbor,
                approver: None,
            },
        )?;
        let names = self.load_item_name_map();
        let container_summary = req
            .rows
            .iter()
            .map(|r| ReceiptContainerSummaryView {
                container_item_id: r.container_item_id,
                item_name: names
                    .get(&r.container_item_id)
                    .cloned()
                    .unwrap_or_else(|| "Wadah Tukar".to_owned()),
                sold_full_qty_scaled: r.received_full_qty_scaled,
                empty_returned_qty_scaled: r.sent_empty_qty_scaled,
                bought_or_deposit_qty_scaled: 0,
                loan_qty_scaled: 0,
            })
            .collect();
        let total_i64 =
            i64::try_from(total_cost).map_err(|_| ClientEngineError::InvalidPaymentPlan)?;
        let receipt = build_receipt_view(BuildReceiptInput {
            receipt_id: event_id,
            kind: ReceiptKind::SupplierContainerExchange,
            store_name: self.config.store_name.clone(),
            occurred_at_micros: committed_at,
            cashier_actor_id: actor_id,
            approver_actor_id: None,
            reversal_of: None,
            receipt_seq: None,
            order_label: (!req.supplier_ref.is_empty()).then_some(req.supplier_ref),
            lines: Vec::new(),
            discount_minor: 0,
            service_charge_minor: 0,
            tax_minor: 0,
            rounding_minor: 0,
            total_minor: total_i64,
            payment_legs: Vec::new(),
            container_summary,
            ppob_details: None,
            note: (!req.note.is_empty()).then_some(req.note),
            cash_received_minor: None,
            change_minor: None,
        });
        self.emit_receipt_and_touch(now, receipt, events)
    }

    fn commit_special_event(
        &mut self,
        now: atago_core::idle_lock::MonotonicMicros,
        occurred_at: i64,
        cert_validity: atago_core::clock_drift_check::CertValidityWindow,
        args: SpecialRecordArgs<'_>,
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
                schema: INVENTORY_SCHEMA_VERSION,
                event_type: args.event_type,
                body_cbor: args.body_cbor,
                occurred_at_micros: occurred_at,
                cert_validity,
                step_up,
            },
        )?;
        Ok((event_id, committed_at))
    }

    fn emit_receipt_and_touch(
        &mut self,
        now: atago_core::idle_lock::MonotonicMicros,
        receipt: ReceiptViewState,
        events: &mut Vec<EngineEvent>,
    ) -> Result<(), ClientEngineError> {
        self.last_receipt = Some(receipt.clone());
        events.push(EngineEvent::ReceiptIssued {
            session_epoch: self.session_epoch,
            receipt,
        });
        self.touch_unlocked(now)
    }

    pub(super) fn handle_open_shift(
        &mut self,
        opening_cash_minor: u64,
        location_id_override: Option<[u8; UUID_LEN]>,
    ) -> Result<(), ClientEngineError> {
        let location_id = match location_id_override {
            Some(loc) if loc != [0u8; UUID_LEN] => loc,
            Some(_) => return Err(ClientEngineError::LocationNotConfigured),
            None => self.require_configured_location()?,
        };
        let (now, occurred_at, actor_id, cert_validity) = self.prepare_signed_write()?;
        let shift_id = self.fresh_uuidv7_bytes(occurred_at)?;
        let debit_id = self.fresh_uuidv7_bytes(occurred_at)?;
        let credit_id = self.fresh_uuidv7_bytes(occurred_at)?;
        let amount_minor = i64::try_from(opening_cash_minor).map_err(|_| {
            ClientEngineError::InvalidConfig("Nominal modal awal laci melebihi batas.".to_owned())
        })?;
        let spec = ShiftOpenSpec {
            actor_id,
            shift_id,
            location_id: atago_core::ids::LocationId::from_bytes(location_id),
            opening_cash_minor,
            entries: vec![
                JournalRow {
                    entry_id: debit_id,
                    account_code: ACCOUNT_CASH_DRAWER.to_owned(),
                    side: JournalSide::Debit,
                    amount_minor,
                },
                JournalRow {
                    entry_id: credit_id,
                    account_code: ACCOUNT_CASH_VAULT.to_owned(),
                    side: JournalSide::Credit,
                    amount_minor,
                },
            ],
        };
        let full_payload = encode_shift_open(&spec)?;
        let _ = parse_shift_open(&full_payload)?;
        let body_cbor = extract_body_cbor(&full_payload)?;
        let _ = self.commit_special_event(
            now,
            occurred_at,
            cert_validity,
            SpecialRecordArgs {
                event_type: EVENT_TYPE_SHIFT_OPEN,
                body_cbor: &body_cbor,
                approver: None,
            },
        )?;
        self.touch_unlocked(now)
    }

    fn build_sales_return_entries(
        &mut self,
        req: &SalesReturnRequest,
        total_refund: u64,
        occurred_at: i64,
    ) -> Result<Vec<JournalRow>, ClientEngineError> {
        if req.tax_refund_minor >= total_refund {
            return Err(ClientEngineError::InvalidPaymentPlan);
        }
        let sales_return_debit = total_refund - req.tax_refund_minor;
        let mut rows = vec![JournalRow {
            entry_id: self.fresh_uuidv7_bytes(occurred_at)?,
            account_code: ACCOUNT_SALES_RETURN.to_owned(),
            side: JournalSide::Debit,
            amount_minor: i64::try_from(sales_return_debit)
                .map_err(|_| ClientEngineError::InvalidPaymentPlan)?,
        }];
        if req.tax_refund_minor > 0 {
            rows.push(JournalRow {
                entry_id: self.fresh_uuidv7_bytes(occurred_at)?,
                account_code: ACCOUNT_TAX_PAYABLE.to_owned(),
                side: JournalSide::Debit,
                amount_minor: i64::try_from(req.tax_refund_minor)
                    .map_err(|_| ClientEngineError::InvalidPaymentPlan)?,
            });
        }
        rows.push(JournalRow {
            entry_id: self.fresh_uuidv7_bytes(occurred_at)?,
            account_code: refund_credit_account(req.refund_method).to_owned(),
            side: JournalSide::Credit,
            amount_minor: i64::try_from(total_refund)
                .map_err(|_| ClientEngineError::InvalidPaymentPlan)?,
        });
        Ok(rows)
    }

    fn build_supplier_exchange_entries(
        &mut self,
        req: &SupplierContainerExchangeRequest,
        total_cost: u64,
        occurred_at: i64,
    ) -> Result<Vec<JournalRow>, ClientEngineError> {
        let total_i64 =
            i64::try_from(total_cost).map_err(|_| ClientEngineError::InvalidPaymentPlan)?;
        let mut rows = vec![JournalRow {
            entry_id: self.fresh_uuidv7_bytes(occurred_at)?,
            account_code: ACCOUNT_INVENTORY.to_owned(),
            side: JournalSide::Debit,
            amount_minor: total_i64,
        }];
        for (acct, amt) in [
            (ACCOUNT_CASH_DRAWER, req.cash_drawer_minor),
            (ACCOUNT_CASH_VAULT, req.cash_vault_minor),
            (ACCOUNT_AP_SUPPLIER, req.ap_supplier_minor),
        ] {
            if amt > 0 {
                rows.push(JournalRow {
                    entry_id: self.fresh_uuidv7_bytes(occurred_at)?,
                    account_code: acct.to_owned(),
                    side: JournalSide::Credit,
                    amount_minor: i64::try_from(amt)
                        .map_err(|_| ClientEngineError::InvalidPaymentPlan)?,
                });
            }
        }
        Ok(rows)
    }

    fn load_item_name_map(&self) -> BTreeMap<ItemId, String> {
        let mut out = BTreeMap::new();
        let rows = self
            .guard
            .as_ref()
            .and_then(|g| g.active_cashier_catalog_cache().ok())
            .unwrap_or_default();
        for row in rows {
            if let Some(name) = row.item_name {
                out.insert(row.item_id, name);
            }
        }
        out
    }
}

fn sum_sales_return_minor(req: &SalesReturnRequest) -> Result<u64, ClientEngineError> {
    let mut sum: u128 = 0;
    for line in &req.lines {
        sum = sum
            .checked_add(u128::from(line.refund_minor))
            .ok_or(ClientEngineError::InvalidPaymentPlan)?;
    }
    if sum == 0 {
        return Err(ClientEngineError::InvalidPaymentPlan);
    }
    u64::try_from(sum).map_err(|_| ClientEngineError::InvalidPaymentPlan)
}

fn encode_sales_return_body(
    actor_id: ActorId,
    return_id: [u8; UUID_LEN],
    location_id: [u8; UUID_LEN],
    req: &SalesReturnRequest,
    total_refund_minor: u64,
    entries: &[JournalRow],
) -> Result<Vec<u8>, ClientEngineError> {
    let line_maps: Vec<Vec<(&str, CborValue<'_>)>> = req
        .lines
        .iter()
        .map(|line| {
            let serials: Vec<&str> = line.serial_numbers.iter().map(String::as_str).collect();
            vec![
                ("base_qty_scaled", CborValue::Uint(line.base_qty_scaled)),
                ("item_id", CborValue::Bytes(line.item_id.as_bytes())),
                ("qty_scaled", CborValue::Uint(line.qty_scaled)),
                ("refund_minor", CborValue::Uint(line.refund_minor)),
                ("restock", CborValue::Uint(u64::from(line.restock))),
                ("serial_numbers", CborValue::TextList(serials)),
                ("uom_code", CborValue::Text(&line.uom_code)),
            ]
        })
        .collect();
    let mut returns_fields = vec![
        ("lines", CborValue::MapList(line_maps)),
        ("location_id", CborValue::Bytes(&location_id)),
        (
            "original_sale_event_id",
            CborValue::Bytes(req.original_sale_event_id.as_bytes()),
        ),
        (
            "refund_method_code",
            CborValue::Text(refund_method_str(req.refund_method)),
        ),
        ("return_id", CborValue::Bytes(&return_id)),
    ];
    if let Some(ref cid) = req.customer_id {
        returns_fields.push(("customer_id", CborValue::Bytes(cid)));
    }
    let step_up = CborValue::Map(vec![
        (KEY_OBSERVED_VALUE, CborValue::Uint(total_refund_minor)),
        (
            KEY_REASON_CODE,
            CborValue::Text(StepUpReasonCode::SalesReturn.as_str()),
        ),
        (KEY_THRESHOLD_VALUE, CborValue::Uint(0)),
    ]);
    let entry_maps = encode_journal_row_maps(entries)?;
    let body = CborValue::Map(vec![
        (KEY_ACTOR_ID, CborValue::Bytes(actor_id.as_bytes())),
        (KEY_ENTRIES, CborValue::MapList(entry_maps)),
        (
            KEY_EXT,
            CborValue::Map(vec![
                (EXT_NS_RETURNS, CborValue::Map(returns_fields)),
                (EXT_NS_STEP_UP, step_up),
            ]),
        ),
    ]);
    let bytes = encode(&body)?;
    let _ = decode_deterministic(&bytes)?;
    Ok(bytes)
}

fn extract_body_cbor(full_payload: &[u8]) -> Result<Vec<u8>, ClientEngineError> {
    let root = decode_deterministic(full_payload)?;
    let CborValue::Map(entries) = root else {
        return Err(ClientEngineError::Domain(DomainError::MalformedCbor));
    };
    for (k, v) in entries {
        if k == KEY_BODY {
            return Ok(encode(&v)?);
        }
    }
    Err(ClientEngineError::Domain(DomainError::MalformedCbor))
}

const fn refund_method_str(method: RefundMethod) -> &'static str {
    match method {
        RefundMethod::Cash => "CASH",
        RefundMethod::BankTransfer => "BANK_TRANSFER",
        RefundMethod::ArCredit => "AR_CREDIT",
        RefundMethod::CustomerAdvance => "CUSTOMER_ADVANCE",
    }
}

const fn refund_method_label(method: RefundMethod) -> &'static str {
    match method {
        RefundMethod::Cash => "Tunai",
        RefundMethod::BankTransfer => "Transfer",
        RefundMethod::ArCredit => "Potong Kasbon",
        RefundMethod::CustomerAdvance => "Uang Muka",
    }
}

const fn customer_method_label(method: CustomerPaymentMethod) -> &'static str {
    match method {
        CustomerPaymentMethod::Cash => "Tunai",
        CustomerPaymentMethod::BankQris => "QRIS",
        CustomerPaymentMethod::BankTransfer => "Transfer",
    }
}

const fn deposit_refund_label(method: DepositRefundMethod) -> &'static str {
    match method {
        DepositRefundMethod::Cash => "Tunai",
        DepositRefundMethod::BankTransfer => "Transfer",
    }
}
