//! Residual tender legs, abort/compensation, and atomic sealing for `TenderSaga`.

use atago_core::constants::{SALE_V2_SCHEMA_VERSION, UUID_LEN};
use atago_core::idle_lock::MonotonicMicros;
use atago_core::payload::encode_validated_payload;
use atago_core::ports::{DeviceSecretPort, DeviceSecurityPort, EntropyPort};
use atago_core::sale_journal_match::parse_and_validate_sale_v2_with_journal;
use atago_core::sale_v2::{EVENT_TYPE_SALE_AUTHORIZED, EVENT_TYPE_SALE_V2};
use atago_core::shift_cash_common::MAX_EXTERNAL_REF_BYTES;
use atago_core::signer::{ActorSignerPort, DeviceSignerPort};
use atago_core::tender_saga_takeover::compute_bill_snapshot_digest;
use atago_vault_sql::record::{SignedRecordInput, StepUpApproval};
use atago_vault_sql::tender_sagas::{
    is_external_clearing_method, StoredBillSnapshot, StoredTenderSagaLeg, TenderCompensationRecord,
    TenderLegStatus, TenderSagaRecord, TenderSagaStatus,
};

use super::sale_v2_flows::{
    compute_v2_cash_change, encode_sale_v2_body_with_refs, payment_method_code, ComputedBill,
    SaleV2BodyWithRefsArgs,
};
use super::tender_saga_support::{
    build_saga_receipt_from_params, build_sale_v2_from_saga, has_unresolved_ecr_inquiry,
    positive_u64, recompute_saga_status, to_core_bill_snapshot, validate_residual_leg_addition,
    SagaReceiptParams, MAX_COMPENSATION_REF_BYTES, VA_PENDING_RECEIPT_NOTE,
};
use super::{build_sale_and_receipt_lines, ActiveSession, ClientEngineCore};
use crate::edc_port::contains_forbidden_pci_pattern;
use crate::error::ClientEngineError;
use crate::types::{
    CartLineView, EngineEvent, PaymentMethodKind, RecordCompensationRequest,
    StepUpApproverCredentials, StepUpMetadata, TimeSource,
};

impl<S, P, D, E, T> ClientEngineCore<S, P, D, E, T>
where
    S: DeviceSecretPort,
    P: DeviceSecurityPort,
    D: DeviceSignerPort,
    E: EntropyPort,
    T: TimeSource,
{
    pub(super) fn handle_add_residual_tender_leg(
        &mut self,
        method: PaymentMethodKind,
        amount_minor: i64,
        external_ref: String,
    ) -> Result<(), ClientEngineError> {
        let now = MonotonicMicros(self.time_source.now_monotonic_micros());
        self.require_unlocked_guard(now)?;
        if matches!(
            method,
            PaymentMethodKind::DigitalClearing
                | PaymentMethodKind::EdcDebit
                | PaymentMethodKind::EdcCredit
        ) {
            return Err(ClientEngineError::InvalidPaymentPlan);
        }
        let amount_u64 = positive_u64(amount_minor)?;
        if external_ref.len() > MAX_EXTERNAL_REF_BYTES
            || external_ref.chars().any(char::is_control)
            || contains_forbidden_pci_pattern(&external_ref)
        {
            return Err(ClientEngineError::InvalidPaymentPlan);
        }
        let mut saga = self.load_owned_active_saga()?;
        if matches!(
            saga.status,
            TenderSagaStatus::CompensatingRequired
                | TenderSagaStatus::Sealed
                | TenderSagaStatus::AbortedCompensated
        ) {
            return Err(ClientEngineError::TenderSagaInvalidState);
        }
        if saga.pending_external_legs_count() > 0 {
            return Err(ClientEngineError::TenderSagaPendingLegMustResolve);
        }
        validate_residual_leg_addition(&saga, method, amount_u64)?;
        let leg_id = self.fresh_uuid_bytes()?;
        saga.legs.push(StoredTenderSagaLeg {
            leg_id,
            method_code: payment_method_code(method).to_owned(),
            amount_minor: amount_u64,
            external_ref,
            status: TenderLegStatus::Captured,
            gateway_profile_id: None,
            gateway_channel: None,
            payment_instruction: None,
            expires_at_us: None,
            ecr_idempotency_key: None,
            va_invoice_authorized: false,
            compensation: None,
        });
        recompute_saga_status(&mut saga);
        saga.updated_at_micros = self.time_source.now_unix_micros().max(0);
        self.persist_saga_record(now, &saga)?;
        self.touch_unlocked(now)
    }

    pub(super) fn handle_remove_unsealed_local_leg(
        &mut self,
        leg_id: [u8; UUID_LEN],
    ) -> Result<(), ClientEngineError> {
        let now = MonotonicMicros(self.time_source.now_monotonic_micros());
        self.require_unlocked_guard(now)?;
        let mut saga = self.load_owned_active_saga()?;
        if saga.status == TenderSagaStatus::CompensatingRequired {
            return Err(ClientEngineError::TenderSagaInvalidState);
        }
        let pos = saga
            .legs
            .iter()
            .position(|l| l.leg_id == leg_id)
            .ok_or(ClientEngineError::TenderSagaInvalidState)?;
        let removable = saga
            .legs
            .get(pos)
            .map(|l| !is_external_clearing_method(&l.method_code))
            .unwrap_or(false);
        if !removable {
            return Err(ClientEngineError::TenderSagaCompensationRequired);
        }
        saga.legs.remove(pos);
        recompute_saga_status(&mut saga);
        saga.updated_at_micros = self.time_source.now_unix_micros().max(0);
        self.persist_saga_record(now, &saga)?;
        self.touch_unlocked(now)
    }

    pub(super) fn handle_abort_tender_saga(&mut self) -> Result<(), ClientEngineError> {
        let now = MonotonicMicros(self.time_source.now_monotonic_micros());
        self.require_unlocked_guard(now)?;
        let mut saga = self.load_owned_active_saga()?;
        if has_unresolved_ecr_inquiry(&saga) {
            return Err(ClientEngineError::EcrInquiryRequiredBeforeRetry);
        }
        if saga.pending_external_legs_count() > 0 {
            return Err(ClientEngineError::TenderSagaPendingLegMustResolve);
        }
        if saga.captured_external_legs_count() > 0 {
            saga.status = TenderSagaStatus::CompensatingRequired;
            saga.updated_at_micros = self.time_source.now_unix_micros().max(0);
            self.persist_saga_record(now, &saga)?;
            return self.touch_unlocked(now);
        }
        let actor_id = saga.owner_actor_id;
        let guard = self.guard.as_mut().ok_or(ClientEngineError::VaultLocked)?;
        let mut session = super::vault_v2_session::make_active_vault_session(
            &mut self.v2_idle_tracker,
            &self.key_page,
            &mut self.vault,
        );
        let _ = guard.delete_uncommitted_tender_saga(
            &mut session,
            now,
            &self.config.tenant_id,
            &actor_id,
            &saga.saga_id,
        )?;
        self.touch_unlocked(now)
    }

    pub(super) fn handle_record_tender_leg_compensation(
        &mut self,
        req: RecordCompensationRequest,
    ) -> Result<(), ClientEngineError> {
        let now = MonotonicMicros(self.time_source.now_monotonic_micros());
        self.require_unlocked_guard(now)?;
        let trimmed = req.reference.trim();
        if trimmed.is_empty()
            || trimmed.len() > MAX_COMPENSATION_REF_BYTES
            || trimmed.chars().any(char::is_control)
            || contains_forbidden_pci_pattern(trimmed)
        {
            return Err(ClientEngineError::InvalidPaymentPlan);
        }
        let mut saga = self.load_owned_active_saga()?;
        if saga.status != TenderSagaStatus::CompensatingRequired {
            return Err(ClientEngineError::TenderSagaInvalidState);
        }
        let recorded_at_micros = self.time_source.now_unix_micros().max(0);
        let leg = saga
            .legs
            .iter_mut()
            .find(|l| l.leg_id == req.leg_id)
            .ok_or(ClientEngineError::TenderSagaInvalidState)?;
        if !is_external_clearing_method(&leg.method_code) || leg.status != TenderLegStatus::Captured
        {
            return Err(ClientEngineError::TenderSagaInvalidState);
        }
        leg.status = TenderLegStatus::Compensated;
        leg.compensation = Some(TenderCompensationRecord {
            kind: req.kind,
            reference: trimmed.to_owned(),
            recorded_at_micros,
        });
        if saga.captured_external_legs_count() == 0 {
            saga.status = TenderSagaStatus::AbortedCompensated;
        }
        saga.updated_at_micros = recorded_at_micros;
        self.persist_saga_record(now, &saga)?;
        if saga.status == TenderSagaStatus::AbortedCompensated {
            self.cart.clear();
            self.persist_active_cart_auto_idle(now)?;
        }
        self.touch_unlocked(now)
    }

    pub(super) fn handle_seal_tender_saga(
        &mut self,
        cash_received_minor: Option<i64>,
        step_up: Option<(StepUpApproverCredentials, StepUpMetadata)>,
        events: &mut Vec<EngineEvent>,
    ) -> Result<(), ClientEngineError> {
        let (now, occurred_at, actor_id, cert_validity) = self.prepare_signed_write()?;
        let mut saga = self.load_owned_active_saga()?;
        if saga.status != TenderSagaStatus::ReadyToSeal || saga.pending_external_legs_count() > 0 {
            return Err(ClientEngineError::TenderSagaInvalidState);
        }
        let recomputed_digest = compute_bill_snapshot_digest(&to_core_bill_snapshot(&saga.bill)?)?;
        if recomputed_digest != saga.bill_snapshot_digest {
            return Err(ClientEngineError::TenderSagaInvalidState);
        }
        let (req, external_refs, has_va_pending) =
            build_sale_v2_from_saga(&saga, cash_received_minor, step_up)?;
        let cart_lines = self.build_cart_lines_from_frozen_bill(&saga.bill)?;
        let (_, receipt_lines) = build_sale_and_receipt_lines(&cart_lines)?;
        let computed = ComputedBill {
            gross_items_minor: saga
                .bill
                .lines
                .iter()
                .fold(0u64, |acc, l| acc.saturating_add(l.line_net_minor)),
            service_charge_minor: saga.bill.service_charge_minor,
            tax_minor: saga.bill.tax_minor,
            net_payable_minor: saga.bill.net_payable_minor,
        };
        let change_minor = compute_v2_cash_change(&req, computed.net_payable_minor)?;
        let receipt_seq = self.next_receipt_seq();
        let event_type = if req.step_up.is_some() {
            EVENT_TYPE_SALE_AUTHORIZED
        } else {
            EVENT_TYPE_SALE_V2
        };
        let entries = self.build_v2_journal_rows(&req, &computed)?;
        let body_cbor = encode_sale_v2_body_with_refs(&SaleV2BodyWithRefsArgs {
            actor_id,
            location_id: saga.bill.location_id,
            receipt_seq,
            cart_lines: &cart_lines,
            req: &req,
            external_refs: &external_refs,
            bill: &computed,
            entries: &entries,
        })?;
        let full_payload =
            encode_validated_payload(SALE_V2_SCHEMA_VERSION, event_type, &body_cbor, &actor_id)?;
        let _ = parse_and_validate_sale_v2_with_journal(event_type, &full_payload)?;

        let sale_event_id = self.fresh_event_id(occurred_at)?;
        let approver_id = req.step_up.as_ref().map(|(a, _)| a.signer.actor_id());
        let step_up_approval = req.step_up.as_ref().map(|(a, _)| StepUpApproval {
            approver_signer: &a.signer,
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
                event_id: sale_event_id,
                schema: SALE_V2_SCHEMA_VERSION,
                event_type,
                body_cbor: &body_cbor,
                occurred_at_micros: occurred_at,
                cert_validity,
                step_up: step_up_approval,
            },
        )?;

        saga.status = TenderSagaStatus::Sealed;
        saga.sealed_sale_event_id = Some(sale_event_id);
        saga.updated_at_micros = committed_at.max(0);
        self.persist_saga_record(now, &saga)?;

        let container_summary = self.build_container_summary(&req.containers);
        self.cart.clear();
        self.persist_active_cart_auto_idle(now)?;
        self.rebuild_active_projection(now)?;

        let receipt = build_saga_receipt_from_params(SagaReceiptParams {
            receipt_id: sale_event_id,
            store_name: self.config.store_name.clone(),
            occurred_at_micros: committed_at,
            cashier_actor_id: actor_id,
            approver_actor_id: approver_id,
            receipt_seq,
            lines: receipt_lines,
            req: &req,
            bill: &computed,
            container_summary,
            change_minor,
            note: has_va_pending.then(|| VA_PENDING_RECEIPT_NOTE.to_owned()),
        })?;
        self.last_receipt = Some(receipt.clone());
        events.push(EngineEvent::ReceiptIssued {
            session_epoch: self.session_epoch,
            receipt,
        });
        self.touch_unlocked(now)
    }

    pub(super) fn persist_saga_record(
        &mut self,
        now: MonotonicMicros,
        record: &TenderSagaRecord,
    ) -> Result<(), ClientEngineError> {
        let guard = self.guard.as_mut().ok_or(ClientEngineError::VaultLocked)?;
        let mut session = super::vault_v2_session::make_active_vault_session(
            &mut self.v2_idle_tracker,
            &self.key_page,
            &mut self.vault,
        );
        guard.upsert_tender_saga(&mut session, now, record)?;
        Ok(())
    }

    pub(super) fn load_owned_active_saga(&self) -> Result<TenderSagaRecord, ClientEngineError> {
        let actor_id = self
            .active_session
            .as_ref()
            .map(ActiveSession::actor_id)
            .ok_or(ClientEngineError::VaultLocked)?;
        let guard = self.guard.as_ref().ok_or(ClientEngineError::VaultLocked)?;
        guard
            .load_active_tender_saga(&self.config.tenant_id, &actor_id)?
            .ok_or(ClientEngineError::TenderSagaNotFound)
    }

    fn build_cart_lines_from_frozen_bill(
        &self,
        bill: &StoredBillSnapshot,
    ) -> Result<Vec<CartLineView>, ClientEngineError> {
        let catalog_rows = self
            .guard
            .as_ref()
            .and_then(|g| g.active_cashier_catalog_cache().ok())
            .unwrap_or_default();
        let mut out = Vec::with_capacity(bill.lines.len());
        for line in &bill.lines {
            let meta = catalog_rows.iter().find(|r| r.item_id == line.item_id);
            let unit_price_minor = i64::try_from(line.unit_price_minor)
                .map_err(|_| ClientEngineError::InvalidQuantity)?;
            let subtotal_minor = i64::try_from(line.line_net_minor)
                .map_err(|_| ClientEngineError::InvalidQuantity)?;
            out.push(CartLineView {
                item_id: line.item_id,
                sku: meta.and_then(|m| m.sku.clone()),
                uom_code: line.uom_code.clone(),
                item_name: meta
                    .and_then(|m| m.item_name.clone())
                    .unwrap_or_else(|| "Barang POS".to_owned()),
                qty_scaled: line.qty_scaled,
                unit_price_minor,
                subtotal_minor,
            });
        }
        Ok(out)
    }
}
